// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasarkeeper

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// ZNode is one node in the deterministic ZooKeeper / ClickHouse Keeper tree.
type ZNode struct {
	Path       string              `json:"path"`
	Data       []byte              `json:"data,omitempty"`
	ACLs       []ACL               `json:"acls,omitempty"`
	Stat       Stat                `json:"stat"`
	SeqCounter int32               `json:"seq_counter"`
	Children   map[string]struct{} `json:"-"`
}

func (n *ZNode) clone() *ZNode {
	if n == nil {
		return nil
	}
	cp := *n
	if n.Data != nil {
		cp.Data = append([]byte(nil), n.Data...)
	}
	if n.ACLs != nil {
		cp.ACLs = append([]ACL(nil), n.ACLs...)
	}
	if n.Children != nil {
		cp.Children = make(map[string]struct{}, len(n.Children))
		for k := range n.Children {
			cp.Children[k] = struct{}{}
		}
	}
	return &cp
}

// SessionRecord stores deterministic consensus state for one active client session.
type SessionRecord struct {
	ID         int64               `json:"id"`
	TimeoutMs  int32               `json:"timeout_ms"`
	Password   [PasswordLength]byte `json:"password"`
	CreatedMs  int64               `json:"created_ms"`
	Ephemerals map[string]struct{} `json:"-"`
}

// MutationKind identifies a replicated state machine operation committed via Quasar.
type MutationKind uint8

const (
	MutRequest MutationKind = iota + 1
	MutSessionCreate
	MutSessionExpire
	MutImportSnapshot
	MutImportBatch
)

// ImportBatch is a chunked set of persistent znodes committed atomically via
// Quasar consensus during zero-downtime migration from legacy Keeper storage.
type ImportBatch struct {
	Nodes   []ZNode `json:"nodes"`
	MaxZxid int64   `json:"max_zxid,omitempty"`
	Compact bool    `json:"compact,omitempty"`
}

// Mutation is the deterministic payload committed in a Quasar finalized entry.
type Mutation struct {
	Kind        MutationKind         `json:"kind"`
	SessionID   int64                `json:"session_id,omitempty"`
	TimeoutMs   int32                `json:"timeout_ms,omitempty"`
	Password    [PasswordLength]byte `json:"password,omitempty"`
	Request     *Request             `json:"request,omitempty"`
	Snapshot    *TreeSnapshot        `json:"snapshot,omitempty"`
	ImportBatch *ImportBatch         `json:"import_batch,omitempty"`
}

// WatchTrigger describes a state transition that must fire matching watches.
type WatchTrigger struct {
	Path string
	Type WatchEventType
}

// TreeSnapshot is a deterministic, portable snapshot of the full Keeper znode tree
// and active sessions. Used for WAL compaction, peer catch-up, and zero-downtime
// znode migration from live ClickHouse Keeper into Quasar Keeper.
type TreeSnapshot struct {
	Zxid       int64           `json:"zxid"`
	LastHeight uint64          `json:"last_height"`
	LastHash   [32]byte        `json:"last_hash,omitempty"`
	ExactSeq   bool            `json:"exact_seq,omitempty"`
	Nodes      []ZNode         `json:"nodes"`
	Sessions   []SessionRecord `json:"sessions,omitempty"`
}

// Tree is the deterministic, concurrency-safe ZooKeeper znode state machine.
type Tree struct {
	mu           sync.RWMutex
	zxid         int64
	nodes        map[string]*ZNode
	sessions     map[int64]*SessionRecord
	approxBytes  int64
	ephemerals   int64
	nextSeqAlloc int64
	stateHash    [32]byte
}

// NewTree constructs an initialized Keeper tree with root "/" and virtual
// ClickHouse Keeper capability nodes under "/keeper".
func NewTree() *Tree {
	t := &Tree{
		nodes:    make(map[string]*ZNode, 256),
		sessions: make(map[int64]*SessionRecord, 32),
	}
	t.seedSystemNodes()
	return t
}

func (t *Tree) seedSystemNodes() {
	if _, ok := t.nodes["/"]; !ok {
		t.nodes["/"] = &ZNode{
			Path:     "/",
			ACLs:     DefaultACLs(),
			Children: make(map[string]struct{}),
		}
	}
	t.ensureSystemNode("/keeper", nil)
	t.ensureSystemNode("/keeper/api_version", []byte("1"))
	t.ensureSystemNode("/keeper/feature_flags", KeeperFeatureFlagsBytes())
	t.recomputeStateHashLocked()
}

func (t *Tree) ensureSystemNode(path string, data []byte) {
	if existing, ok := t.nodes[path]; ok {
		existing.Data = append([]byte(nil), data...)
		existing.Stat.DataLength = int32(len(data))
		return
	}
	parent := parentPath(path)
	name := baseName(path)
	if p, ok := t.nodes[parent]; ok {
		if p.Children == nil {
			p.Children = make(map[string]struct{})
		}
		if _, exists := p.Children[name]; !exists {
			p.Children[name] = struct{}{}
			p.Stat.NumChildren = int32(len(p.Children))
		}
	}
	t.nodes[path] = &ZNode{
		Path:     path,
		Data:     append([]byte(nil), data...),
		ACLs:     DefaultACLs(),
		Stat:     Stat{DataLength: int32(len(data))},
		Children: make(map[string]struct{}),
	}
}

// Zxid returns the highest applied transaction ID.
func (t *Tree) Zxid() int64 {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.zxid
}

// StateHash returns the O(1) incrementally maintained deterministic SHA-256
// multiset digest over all ZNodes and active SessionRecords in the tree.
func (t *Tree) StateHash() [32]byte {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.stateHash
}

// RecomputeStateHash recomputes the full tree StateHash from scratch (used by
// verification tests to prove incremental StateHash matches a full scan).
func (t *Tree) RecomputeStateHash() [32]byte {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.computeFullStateHashLocked()
}

func (t *Tree) recomputeStateHashLocked() {
	t.stateHash = t.computeFullStateHashLocked()
}

func (t *Tree) computeFullStateHashLocked() [32]byte {
	var acc [32]byte
	for _, n := range t.nodes {
		xorHash(&acc, hashZNode(n))
	}
	for _, s := range t.sessions {
		xorHash(&acc, hashSession(s))
	}
	return acc
}

func xorHash(dst *[32]byte, h [32]byte) {
	for i := range dst {
		dst[i] ^= h[i]
	}
}

func hashZNode(n *ZNode) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte("qk-znode-v1:"))
	var buf [88]byte
	binary.BigEndian.PutUint64(buf[0:8], uint64(len(n.Path)))
	_, _ = h.Write(buf[0:8])
	_, _ = h.Write([]byte(n.Path))
	binary.BigEndian.PutUint64(buf[0:8], uint64(len(n.Data)))
	_, _ = h.Write(buf[0:8])
	_, _ = h.Write(n.Data)
	binary.BigEndian.PutUint64(buf[0:8], uint64(n.Stat.Czxid))
	binary.BigEndian.PutUint64(buf[8:16], uint64(n.Stat.Mzxid))
	binary.BigEndian.PutUint64(buf[16:24], uint64(n.Stat.Ctime))
	binary.BigEndian.PutUint64(buf[24:32], uint64(n.Stat.Mtime))
	binary.BigEndian.PutUint32(buf[32:36], uint32(n.Stat.Version))
	binary.BigEndian.PutUint32(buf[36:40], uint32(n.Stat.Cversion))
	binary.BigEndian.PutUint32(buf[40:44], uint32(n.Stat.Aversion))
	binary.BigEndian.PutUint64(buf[44:52], uint64(n.Stat.EphemeralOwner))
	binary.BigEndian.PutUint32(buf[52:56], uint32(n.Stat.DataLength))
	binary.BigEndian.PutUint32(buf[56:60], uint32(n.Stat.NumChildren))
	binary.BigEndian.PutUint64(buf[60:68], uint64(n.Stat.Pzxid))
	binary.BigEndian.PutUint32(buf[68:72], uint32(n.SeqCounter))
	binary.BigEndian.PutUint32(buf[72:76], uint32(len(n.ACLs)))
	_, _ = h.Write(buf[0:76])
	for _, a := range n.ACLs {
		binary.BigEndian.PutUint32(buf[0:4], uint32(a.Permissions))
		binary.BigEndian.PutUint32(buf[4:8], uint32(len(a.Scheme)))
		binary.BigEndian.PutUint32(buf[8:12], uint32(len(a.ID)))
		_, _ = h.Write(buf[0:12])
		_, _ = h.Write([]byte(a.Scheme))
		_, _ = h.Write([]byte(a.ID))
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func hashSession(s *SessionRecord) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte("qk-sess-v1:"))
	var buf [20]byte
	binary.BigEndian.PutUint64(buf[0:8], uint64(s.ID))
	binary.BigEndian.PutUint32(buf[8:12], uint32(s.TimeoutMs))
	binary.BigEndian.PutUint64(buf[12:20], uint64(s.CreatedMs))
	_, _ = h.Write(buf[:])
	_, _ = h.Write(s.Password[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// Stats returns live znode count, ephemeral count, and approximate data bytes.
func (t *Tree) Stats() (znodeCount int, ephemeralCount int, approxDataBytes int64) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.nodes), int(t.ephemerals), t.approxBytes
}

// captureSnapshot copies the znode tree and active sessions together with the
// matching StateHash under one read lock, without sorting or encoding. Data and
// ACLs are replaced on write, never mutated in place, so the copy shares them.
func (t *Tree) captureSnapshot() (TreeSnapshot, [32]byte) {
	t.mu.RLock()
	defer t.mu.RUnlock()

	snap := TreeSnapshot{
		Zxid:     t.zxid,
		ExactSeq: true,
		Nodes:    make([]ZNode, 0, len(t.nodes)),
		Sessions: make([]SessionRecord, 0, len(t.sessions)),
	}
	for _, n := range t.nodes {
		snap.Nodes = append(snap.Nodes, ZNode{
			Path:       n.Path,
			Data:       n.Data,
			ACLs:       n.ACLs,
			Stat:       n.Stat,
			SeqCounter: n.SeqCounter,
		})
	}
	for _, sr := range t.sessions {
		snap.Sessions = append(snap.Sessions, SessionRecord{
			ID:        sr.ID,
			TimeoutMs: sr.TimeoutMs,
			Password:  sr.Password,
			CreatedMs: sr.CreatedMs,
		})
	}
	return snap, t.stateHash
}

// sortDeterministic orders nodes by path and sessions by ID.
func (s *TreeSnapshot) sortDeterministic() {
	sort.Slice(s.Nodes, func(i, j int) bool { return s.Nodes[i].Path < s.Nodes[j].Path })
	sort.Slice(s.Sessions, func(i, j int) bool { return s.Sessions[i].ID < s.Sessions[j].ID })
}

// ExportSnapshot returns a deterministic sorted snapshot of the entire znode
// tree. The returned Data and ACLs are shared with the tree and must not be modified.
func (t *Tree) ExportSnapshot(lastHeight uint64) TreeSnapshot {
	snap, _ := t.captureSnapshot()
	snap.LastHeight = lastHeight
	snap.sortDeterministic()
	return snap
}

// ImportSnapshot replaces the tree contents deterministically from snap.
func (t *Tree) ImportSnapshot(snap TreeSnapshot) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.importSnapshotLocked(snap)
}

func (t *Tree) importSnapshotLocked(snap TreeSnapshot) {
	t.nodes = make(map[string]*ZNode, len(snap.Nodes)+4)
	t.sessions = make(map[int64]*SessionRecord, len(snap.Sessions)+4)
	t.approxBytes = 0
	t.ephemerals = 0
	t.zxid = snap.Zxid

	for _, sr := range snap.Sessions {
		cp := sr
		cp.Ephemerals = make(map[string]struct{})
		t.sessions[cp.ID] = &cp
	}

	// Ensure "/" exists first.
	t.nodes["/"] = &ZNode{
		Path:     "/",
		ACLs:     DefaultACLs(),
		Children: make(map[string]struct{}),
	}

	// Sort by depth/lexicographic so parents are linked cleanly.
	sorted := make([]ZNode, len(snap.Nodes))
	copy(sorted, snap.Nodes)
	sort.Slice(sorted, func(i, j int) bool {
		if len(sorted[i].Path) != len(sorted[j].Path) {
			return len(sorted[i].Path) < len(sorted[j].Path)
		}
		return sorted[i].Path < sorted[j].Path
	})

	for _, raw := range sorted {
		p, ok := normalizePath(raw.Path)
		if !ok {
			continue
		}
		n := &ZNode{
			Path:       p,
			Data:       append([]byte(nil), raw.Data...),
			ACLs:       append([]ACL(nil), raw.ACLs...),
			Stat:       raw.Stat,
			SeqCounter: raw.SeqCounter,
			Children:   make(map[string]struct{}),
		}
		if len(n.ACLs) == 0 {
			n.ACLs = DefaultACLs()
		}
		n.Stat.DataLength = int32(len(n.Data))
		t.nodes[p] = n
		t.approxBytes += int64(len(p) + len(n.Data))
		if n.Stat.EphemeralOwner != 0 {
			t.ephemerals++
			if sess, exists := t.sessions[n.Stat.EphemeralOwner]; exists {
				sess.Ephemerals[p] = struct{}{}
			}
		}
	}

	// Rebuild parent -> children links, NumChildren counts, and monotonic SeqCounter.
	for p, n := range t.nodes {
		if n.Stat.Czxid > t.zxid {
			t.zxid = n.Stat.Czxid
		}
		if n.Stat.Mzxid > t.zxid {
			t.zxid = n.Stat.Mzxid
		}
		if n.Stat.Pzxid > t.zxid {
			t.zxid = n.Stat.Pzxid
		}
		if p == "/" {
			continue
		}
		par := parentPath(p)
		if pn, ok := t.nodes[par]; ok {
			bn := baseName(p)
			pn.Children[bn] = struct{}{}
			if !snap.ExactSeq {
				if seq, hasSeq := parseTrailingSeq10(bn); hasSeq && seq+1 > pn.SeqCounter {
					pn.SeqCounter = seq + 1
				}
			}
		}
	}
	for _, n := range t.nodes {
		n.Stat.NumChildren = int32(len(n.Children))
		if !snap.ExactSeq && n.Stat.Cversion > n.SeqCounter {
			n.SeqCounter = n.Stat.Cversion
		}
	}

	t.seedSystemNodes()
}

func (t *Tree) applyImportBatchLocked(batch ImportBatch) {
	for _, raw := range batch.Nodes {
		if raw.Stat.EphemeralOwner != 0 {
			continue
		}
		p, ok := normalizePath(raw.Path)
		if !ok || p == "/" {
			continue
		}
		if p == "/keeper" || strings.HasPrefix(p, "/keeper/") {
			continue
		}
		// Ensure ancestor chain exists if a parent was not yet imported.
		t.ensureParentsLocked(p)

		dataCopy := append([]byte(nil), raw.Data...)
		acls := raw.ACLs
		if len(acls) == 0 {
			acls = DefaultACLs()
		} else {
			acls = append([]ACL(nil), acls...)
		}
		st := raw.Stat
		st.EphemeralOwner = 0
		st.DataLength = int32(len(dataCopy))

		if st.Czxid > t.zxid {
			t.zxid = st.Czxid
		}
		if st.Mzxid > t.zxid {
			t.zxid = st.Mzxid
		}
		if st.Pzxid > t.zxid {
			t.zxid = st.Pzxid
		}

		if existing, exists := t.nodes[p]; exists {
			t.approxBytes += int64(len(dataCopy)) - int64(len(existing.Data))
			existing.Data = dataCopy
			existing.ACLs = acls
			st.NumChildren = int32(len(existing.Children))
			existing.Stat = st
			if raw.SeqCounter > existing.SeqCounter {
				existing.SeqCounter = raw.SeqCounter
			}
			if st.Cversion > existing.SeqCounter {
				existing.SeqCounter = st.Cversion
			}
		} else {
			seq := raw.SeqCounter
			if st.Cversion > seq {
				seq = st.Cversion
			}
			t.nodes[p] = &ZNode{
				Path:       p,
				Data:       dataCopy,
				ACLs:       acls,
				Stat:       st,
				SeqCounter: seq,
				Children:   make(map[string]struct{}),
			}
			t.approxBytes += int64(len(p) + len(dataCopy))
		}

		par := parentPath(p)
		if pn, ok := t.nodes[par]; ok {
			bn := baseName(p)
			if pn.Children == nil {
				pn.Children = make(map[string]struct{})
			}
			pn.Children[bn] = struct{}{}
			pn.Stat.NumChildren = int32(len(pn.Children))
			if seq, hasSeq := parseTrailingSeq10(bn); hasSeq && seq+1 > pn.SeqCounter {
				pn.SeqCounter = seq + 1
			}
			if pn.Stat.Cversion > pn.SeqCounter {
				pn.SeqCounter = pn.Stat.Cversion
			}
		}
	}
	if batch.MaxZxid > t.zxid {
		t.zxid = batch.MaxZxid
	}
	t.recomputeStateHashLocked()
}

func (t *Tree) ensureParentsLocked(path string) {
	par := parentPath(path)
	if par == "/" {
		return
	}
	if _, ok := t.nodes[par]; ok {
		return
	}
	t.ensureParentsLocked(par)
	n := &ZNode{
		Path:     par,
		ACLs:     DefaultACLs(),
		Children: make(map[string]struct{}),
	}
	t.nodes[par] = n
	t.approxBytes += int64(len(par))
	gp := parentPath(par)
	if gpn, ok := t.nodes[gp]; ok {
		bn := baseName(par)
		gpn.Children[bn] = struct{}{}
		gpn.Stat.NumChildren = int32(len(gpn.Children))
	}
}

// parseTrailingSeq10 extracts a trailing 10-digit ZooKeeper sequential number
// (e.g. "log-0000012345" -> 12345, "0000000007" -> 7) so migrated sequential
// counters never collide with existing ClickHouse ReplicatedMergeTree znodes.
func parseTrailingSeq10(name string) (int32, bool) {
	if len(name) < 10 {
		return 0, false
	}
	tail := name[len(name)-10:]
	for i := 0; i < 10; i++ {
		if tail[i] < '0' || tail[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseInt(tail, 10, 32)
	if err != nil || v < 0 {
		return 0, false
	}
	return int32(v), true
}

// SessionExists reports whether sessionID is currently active in consensus state.
func (t *Tree) SessionExists(sessionID int64) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	_, ok := t.sessions[sessionID]
	return ok
}

// ActiveSessions returns a snapshot slice of active sessions.
func (t *Tree) ActiveSessions() []SessionRecord {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]SessionRecord, 0, len(t.sessions))
	for _, s := range t.sessions {
		out = append(out, SessionRecord{
			ID:        s.ID,
			TimeoutMs: s.TimeoutMs,
			Password:  s.Password,
			CreatedMs: s.CreatedMs,
		})
	}
	return out
}

// Read executes a read-only ZooKeeper request (including MultiRead) against a
// consistent point-in-time snapshot of the tree and returns the wire Response
// plus any watches to register for the calling session.
func (t *Tree) Read(req Request) (Response, []WatchSpec) {
	return t.ReadWithWatches(req, nil)
}

// ReadWithWatches executes a read-only request and invokes onWatch while still
// holding the tree read lock, guaranteeing linearizable watch registration so
// no concurrent Apply can slip between the snapshot read and watch insertion.
func (t *Tree) ReadWithWatches(req Request, onWatch func([]WatchSpec)) (Response, []WatchSpec) {
	t.mu.RLock()
	defer t.mu.RUnlock()

	var (
		resp    Response
		watches []WatchSpec
	)
	if req.Op == OpMultiRead {
		resp = Response{XID: req.XID, Zxid: t.zxid, Op: req.Op, Err: ErrZOK}
		resp.SubResps = make([]Response, 0, len(req.SubRequests))
		for _, sub := range req.SubRequests {
			sr, ws := t.execReadLocked(sub)
			sr.Zxid = t.zxid
			resp.SubResps = append(resp.SubResps, sr)
			watches = append(watches, ws...)
		}
	} else {
		resp, watches = t.execReadLocked(req)
		resp.XID = req.XID
		resp.Zxid = t.zxid
	}
	if onWatch != nil && len(watches) > 0 {
		onWatch(watches)
	}
	return resp, watches
}

// WatchSpec describes a watch to register on a client session after a Read.
type WatchSpec struct {
	Path  string
	Kind  WatchKind
	Force bool // true for Exists (register even on ZNONODE)
}

// WatchKind distinguishes data/existence watches from child-list watches.
type WatchKind uint8

const (
	WatchData WatchKind = iota + 1
	WatchChild
)

func (t *Tree) execReadLocked(req Request) (Response, []WatchSpec) {
	resp := Response{Op: req.Op, Zxid: t.zxid}
	path, ok := normalizePath(req.Path)
	if !ok {
		resp.Err = ErrZBadArguments
		return resp, nil
	}

	var watches []WatchSpec
	switch req.Op {
	case OpExists:
		n, exists := t.nodes[path]
		if req.Watch {
			watches = append(watches, WatchSpec{Path: path, Kind: WatchData, Force: true})
		}
		if !exists {
			resp.Err = ErrZNoNode
			return resp, watches
		}
		resp.Stat = n.Stat
		resp.Err = ErrZOK
		return resp, watches

	case OpGet:
		n, exists := t.nodes[path]
		if !exists {
			resp.Err = ErrZNoNode
			return resp, nil
		}
		if req.Watch {
			watches = append(watches, WatchSpec{Path: path, Kind: WatchData})
		}
		resp.Data = append([]byte(nil), n.Data...)
		resp.Stat = n.Stat
		resp.Err = ErrZOK
		return resp, watches

	case OpGetACL:
		n, exists := t.nodes[path]
		if !exists {
			resp.Err = ErrZNoNode
			return resp, nil
		}
		resp.ACLs = append([]ACL(nil), n.ACLs...)
		resp.Stat = n.Stat
		resp.Err = ErrZOK
		return resp, nil

	case OpSimpleList, OpList, OpFilteredList, OpFilteredListWithStatsAndData:
		n, exists := t.nodes[path]
		if !exists {
			resp.Err = ErrZNoNode
			return resp, nil
		}
		if req.Watch {
			watches = append(watches, WatchSpec{Path: path, Kind: WatchChild})
		}
		names := make([]string, 0, len(n.Children))
		for c := range n.Children {
			if req.Op == OpFilteredList || req.Op == OpFilteredListWithStatsAndData {
				if req.ListFilter != ListFilterAll {
					cp := joinPath(path, c)
					cn, ok := t.nodes[cp]
					if !ok {
						continue
					}
					isEph := cn.Stat.EphemeralOwner != 0
					if req.ListFilter == ListFilterEphemeralOnly && !isEph {
						continue
					}
					if req.ListFilter == ListFilterPersistentOnly && isEph {
						continue
					}
				}
			}
			names = append(names, c)
		}
		sort.Strings(names)
		resp.Children = names
		resp.Stat = n.Stat
		if req.Op == OpFilteredListWithStatsAndData {
			if req.WithStat {
				resp.ChildStats = make([]Stat, len(names))
			}
			if req.WithData {
				resp.ChildData = make([][]byte, len(names))
			}
			for i, c := range names {
				cp := joinPath(path, c)
				if cn, ok := t.nodes[cp]; ok {
					if req.WithStat {
						resp.ChildStats[i] = cn.Stat
					}
					if req.WithData {
						resp.ChildData[i] = append([]byte(nil), cn.Data...)
					}
				}
			}
		}
		resp.Err = ErrZOK
		return resp, watches

	case OpCheck, OpCheckNotExists, OpCheckStat:
		resp.Err = t.checkLocked(req, path)
		return resp, nil

	default:
		resp.Err = ErrZUnimplemented
		return resp, nil
	}
}

func (t *Tree) checkLocked(req Request, path string) ErrorCode {
	n, exists := t.nodes[path]
	if req.Op == OpCheckNotExists {
		if exists && (req.Version == -1 || req.Version == n.Stat.Version) {
			return ErrZNodeExists
		}
		return ErrZOK
	}
	if !exists {
		return ErrZNoNode
	}
	if req.Version != -1 && req.Version != n.Stat.Version {
		return ErrZBadVersion
	}
	if req.Op == OpCheckStat && req.StatToCheck != nil {
		if !matchStat(n.Stat, *req.StatToCheck) {
			return ErrZBadVersion
		}
	}
	return ErrZOK
}

func matchStat(actual, want Stat) bool {
	if want.Czxid != -1 && want.Czxid != actual.Czxid {
		return false
	}
	if want.Mzxid != -1 && want.Mzxid != actual.Mzxid {
		return false
	}
	if want.Ctime != -1 && want.Ctime != actual.Ctime {
		return false
	}
	if want.Mtime != -1 && want.Mtime != actual.Mtime {
		return false
	}
	if want.Version != -1 && want.Version != actual.Version {
		return false
	}
	if want.Cversion != -1 && want.Cversion != actual.Cversion {
		return false
	}
	if want.Aversion != -1 && want.Aversion != actual.Aversion {
		return false
	}
	if want.EphemeralOwner != -1 && want.EphemeralOwner != actual.EphemeralOwner {
		return false
	}
	if want.DataLength != -1 && want.DataLength != actual.DataLength {
		return false
	}
	if want.NumChildren != -1 && want.NumChildren != actual.NumChildren {
		return false
	}
	if want.Pzxid != -1 && want.Pzxid != actual.Pzxid {
		return false
	}
	return true
}

// undoEntry records a single reversible change to t.nodes/t.sessions for O(ops)
// atomic Multi rollback without copying the entire znode tree.
type undoEntry struct {
	path          string
	hadPrev       bool
	prevNode      *ZNode
	prevBytes     int64
	prevEph       int64
	prevStateHash [32]byte
	ephSessionID  int64
	ephAdded      bool
	ephRemoved    bool
}

// Apply deterministically applies a Quasar-finalized Mutation at (zxid, tsMs)
// and returns the Response and triggered WatchTriggers.
func (t *Tree) Apply(zxid, tsMs int64, mut Mutation) (Response, []WatchTrigger) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if zxid > t.zxid {
		t.zxid = zxid
	}

	switch mut.Kind {
	case MutImportSnapshot:
		if mut.Snapshot != nil {
			t.importSnapshotLocked(*mut.Snapshot)
			if zxid > t.zxid {
				t.zxid = zxid
			}
		}
		return Response{Zxid: t.zxid, Err: ErrZOK}, nil

	case MutImportBatch:
		if mut.ImportBatch != nil {
			t.applyImportBatchLocked(*mut.ImportBatch)
		}
		return Response{Zxid: t.zxid, Err: ErrZOK}, nil

	case MutSessionCreate:
		if _, exists := t.sessions[mut.SessionID]; !exists {
			sr := &SessionRecord{
				ID:         mut.SessionID,
				TimeoutMs:  mut.TimeoutMs,
				Password:   mut.Password,
				CreatedMs:  tsMs,
				Ephemerals: make(map[string]struct{}),
			}
			t.sessions[mut.SessionID] = sr
			xorHash(&t.stateHash, hashSession(sr))
		}
		return Response{Zxid: t.zxid, Err: ErrZOK}, nil

	case MutSessionExpire:
		triggers := t.expireSessionLocked(zxid, mut.SessionID)
		return Response{Zxid: t.zxid, Op: OpClose, Err: ErrZOK}, triggers

	case MutRequest:
		if mut.Request == nil {
			return Response{Zxid: t.zxid, Err: ErrZBadArguments}, nil
		}
		req := *mut.Request
		if req.Op == OpClose {
			triggers := t.expireSessionLocked(zxid, mut.SessionID)
			return Response{XID: req.XID, Zxid: t.zxid, Op: OpClose, Err: ErrZOK}, triggers
		}
		if req.Op == OpMulti {
			resp, triggers := t.applyMultiLocked(zxid, tsMs, mut.SessionID, req)
			resp.XID = req.XID
			resp.Zxid = t.zxid
			return resp, triggers
		}
		resp, triggers := t.applySingleLocked(zxid, tsMs, mut.SessionID, req, nil)
		resp.XID = req.XID
		resp.Zxid = t.zxid
		return resp, triggers

	default:
		return Response{Zxid: t.zxid, Err: ErrZBadArguments}, nil
	}
}

func (t *Tree) expireSessionLocked(zxid, sessionID int64) []WatchTrigger {
	sess, ok := t.sessions[sessionID]
	if !ok {
		return nil
	}
	ephs := make([]string, 0, len(sess.Ephemerals))
	for p := range sess.Ephemerals {
		ephs = append(ephs, p)
	}
	sort.Strings(ephs)
	xorHash(&t.stateHash, hashSession(sess))
	delete(t.sessions, sessionID)

	var triggers []WatchTrigger
	for _, p := range ephs {
		n, exists := t.nodes[p]
		if !exists {
			continue
		}
		par := parentPath(p)
		if pn, ok := t.nodes[par]; ok {
			xorHash(&t.stateHash, hashZNode(pn))
			delete(pn.Children, baseName(p))
			pn.Stat.NumChildren = int32(len(pn.Children))
			pn.Stat.Cversion++
			pn.Stat.Pzxid = zxid
			xorHash(&t.stateHash, hashZNode(pn))
		}
		t.approxBytes -= int64(len(p) + len(n.Data))
		t.ephemerals--
		xorHash(&t.stateHash, hashZNode(n))
		delete(t.nodes, p)
		triggers = append(triggers,
			WatchTrigger{Path: p, Type: EventDeleted},
			WatchTrigger{Path: par, Type: EventChild},
		)
	}
	return triggers
}

func (t *Tree) applyMultiLocked(zxid, tsMs, sessionID int64, req Request) (Response, []WatchTrigger) {
	resp := Response{Op: OpMulti, Zxid: t.zxid, Err: ErrZOK}
	n := len(req.SubRequests)
	if n == 0 {
		return resp, nil
	}

	var undo []undoEntry
	var triggers []WatchTrigger
	subResps := make([]Response, 0, n)

	for i, sub := range req.SubRequests {
		sr, wt := t.applySingleLocked(zxid, tsMs, sessionID, sub, &undo)
		sr.Zxid = t.zxid
		if sr.Err != ErrZOK {
			// Rollback ALL mutations in reverse order so Multi is strictly atomic!
			t.rollbackLocked(undo)
			errResps := make([]Response, n)
			for j := 0; j < n; j++ {
				switch {
				case j < i:
					errResps[j] = Response{Op: OpError, Err: ErrZOK, Zxid: t.zxid}
				case j == i:
					errResps[j] = Response{Op: OpError, Err: sr.Err, Zxid: t.zxid}
				default:
					errResps[j] = Response{Op: OpError, Err: ErrZRuntimeInconsistency, Zxid: t.zxid}
				}
			}
			resp.SubResps = errResps
			resp.MultiFailed = true
			return resp, nil
		}
		subResps = append(subResps, sr)
		triggers = append(triggers, wt...)
	}

	resp.SubResps = subResps
	return resp, triggers
}

func (t *Tree) rollbackLocked(undo []undoEntry) {
	for i := len(undo) - 1; i >= 0; i-- {
		u := undo[i]
		if u.hadPrev {
			t.nodes[u.path] = u.prevNode
		} else {
			delete(t.nodes, u.path)
		}
		t.approxBytes = u.prevBytes
		t.ephemerals = u.prevEph
		t.stateHash = u.prevStateHash
		if u.ephSessionID != 0 {
			if sess, ok := t.sessions[u.ephSessionID]; ok {
				if u.ephAdded {
					delete(sess.Ephemerals, u.path)
				}
				if u.ephRemoved {
					sess.Ephemerals[u.path] = struct{}{}
				}
			}
		}
	}
}

func (t *Tree) recordUndo(undo *[]undoEntry, path string) {
	if undo == nil {
		return
	}
	prev, had := t.nodes[path]
	*undo = append(*undo, undoEntry{
		path:          path,
		hadPrev:       had,
		prevNode:      prev.clone(),
		prevBytes:     t.approxBytes,
		prevEph:       t.ephemerals,
		prevStateHash: t.stateHash,
	})
}

func (t *Tree) applySingleLocked(zxid, tsMs, sessionID int64, req Request, undo *[]undoEntry) (Response, []WatchTrigger) {
	resp := Response{Op: req.Op, Zxid: t.zxid}

	switch req.Op {
	case OpCheck, OpCheckNotExists, OpCheckStat:
		path, ok := normalizePath(req.Path)
		if !ok {
			resp.Err = ErrZBadArguments
			return resp, nil
		}
		resp.Err = t.checkLocked(req, path)
		return resp, nil

	case OpCreate, OpCreate2, OpCreateIfNotExists:
		return t.applyCreateLocked(zxid, tsMs, sessionID, req, undo)

	case OpRemove, OpTryRemove:
		return t.applyRemoveLocked(zxid, req, undo)

	case OpRemoveRecursive:
		return t.applyRemoveRecursiveLocked(zxid, req, undo)

	case OpSet:
		return t.applySetLocked(zxid, tsMs, req, undo)

	case OpSetACL:
		return t.applySetACLLocked(zxid, req, undo)

	default:
		resp.Err = ErrZUnimplemented
		return resp, nil
	}
}

func (t *Tree) applyCreateLocked(zxid, tsMs, sessionID int64, req Request, undo *[]undoEntry) (Response, []WatchTrigger) {
	resp := Response{Op: req.Op, Zxid: t.zxid}
	if req.Path == "" || req.Path == "/" || req.Path[0] != '/' {
		resp.Err = ErrZBadArguments
		return resp, nil
	}
	// Preserve trailing slash only when sequential (e.g. "/dir/" -> "/dir/0000000000").
	rawPath := req.Path
	var par, namePrefix string
	if req.IsSequential() && strings.HasSuffix(rawPath, "/") {
		parClean, ok := normalizePath(strings.TrimSuffix(rawPath, "/"))
		if !ok {
			resp.Err = ErrZBadArguments
			return resp, nil
		}
		par = parClean
		namePrefix = ""
	} else {
		clean, ok := normalizePath(rawPath)
		if !ok || clean == "/" {
			resp.Err = ErrZBadArguments
			return resp, nil
		}
		rawPath = clean
		par = parentPath(clean)
		namePrefix = baseName(clean)
	}

	if req.Op == OpCreateIfNotExists && req.IsSequential() {
		resp.Err = ErrZBadArguments
		return resp, nil
	}

	parentNode, ok := t.nodes[par]
	if !ok {
		resp.Err = ErrZNoNode
		return resp, nil
	}
	if parentNode.Stat.EphemeralOwner != 0 {
		resp.Err = ErrZNoChildrenForEphemerals
		return resp, nil
	}

	finalPath := rawPath
	finalName := namePrefix
	if req.IsSequential() {
		seq := parentNode.SeqCounter
		finalName = fmt.Sprintf("%s%010d", namePrefix, seq)
		finalPath = joinPath(par, finalName)
	}

	if existing, exists := t.nodes[finalPath]; exists {
		if req.Op == OpCreateIfNotExists {
			resp.Err = ErrZOK
			resp.PathCreated = finalPath
			resp.Stat = existing.Stat
			return resp, nil
		}
		resp.Err = ErrZNodeExists
		return resp, nil
	}

	if req.IsEphemeral() {
		if sessionID == 0 {
			resp.Err = ErrZSessionExpired
			return resp, nil
		}
		if _, ok := t.sessions[sessionID]; !ok {
			resp.Err = ErrZSessionExpired
			return resp, nil
		}
	}

	t.recordUndo(undo, par)
	t.recordUndo(undo, finalPath)

	xorHash(&t.stateHash, hashZNode(parentNode))
	parentNode.SeqCounter++
	if parentNode.Children == nil {
		parentNode.Children = make(map[string]struct{})
	}
	parentNode.Children[finalName] = struct{}{}
	parentNode.Stat.NumChildren = int32(len(parentNode.Children))
	parentNode.Stat.Cversion++
	parentNode.Stat.Pzxid = zxid
	xorHash(&t.stateHash, hashZNode(parentNode))

	acls := req.ACLs
	if len(acls) == 0 {
		acls = DefaultACLs()
	} else {
		acls = append([]ACL(nil), acls...)
	}
	var ephOwner int64
	if req.IsEphemeral() {
		ephOwner = sessionID
	}
	dataCopy := append([]byte(nil), req.Data...)
	st := Stat{
		Czxid:          zxid,
		Mzxid:          zxid,
		Ctime:          tsMs,
		Mtime:          tsMs,
		Version:        0,
		Cversion:       0,
		Aversion:       0,
		EphemeralOwner: ephOwner,
		DataLength:     int32(len(dataCopy)),
		NumChildren:    0,
		Pzxid:          zxid,
	}
	newNode := &ZNode{
		Path:     finalPath,
		Data:     dataCopy,
		ACLs:     acls,
		Stat:     st,
		Children: make(map[string]struct{}),
	}
	t.nodes[finalPath] = newNode
	xorHash(&t.stateHash, hashZNode(newNode))
	t.approxBytes += int64(len(finalPath) + len(dataCopy))
	if ephOwner != 0 {
		t.ephemerals++
		if sess, ok := t.sessions[ephOwner]; ok {
			sess.Ephemerals[finalPath] = struct{}{}
			if undo != nil && len(*undo) > 0 {
				(*undo)[len(*undo)-1].ephSessionID = ephOwner
				(*undo)[len(*undo)-1].ephAdded = true
			}
		}
	}

	resp.Err = ErrZOK
	resp.PathCreated = finalPath
	resp.Stat = st
	return resp, []WatchTrigger{
		{Path: finalPath, Type: EventCreated},
		{Path: par, Type: EventChild},
	}
}

func (t *Tree) applyRemoveLocked(zxid int64, req Request, undo *[]undoEntry) (Response, []WatchTrigger) {
	resp := Response{Op: req.Op, Zxid: t.zxid}
	path, ok := normalizePath(req.Path)
	if !ok || path == "/" {
		resp.Err = ErrZBadArguments
		return resp, nil
	}
	n, exists := t.nodes[path]
	if !exists {
		if req.Op == OpTryRemove {
			resp.Err = ErrZOK
			return resp, nil
		}
		resp.Err = ErrZNoNode
		return resp, nil
	}
	if req.Version != -1 && req.Version != n.Stat.Version {
		resp.Err = ErrZBadVersion
		return resp, nil
	}
	if len(n.Children) > 0 {
		resp.Err = ErrZNotEmpty
		return resp, nil
	}

	par := parentPath(path)
	t.recordUndo(undo, par)
	t.recordUndo(undo, path)

	if pn, ok := t.nodes[par]; ok {
		xorHash(&t.stateHash, hashZNode(pn))
		delete(pn.Children, baseName(path))
		pn.Stat.NumChildren = int32(len(pn.Children))
		pn.Stat.Cversion++
		pn.Stat.Pzxid = zxid
		xorHash(&t.stateHash, hashZNode(pn))
	}
	t.approxBytes -= int64(len(path) + len(n.Data))
	if n.Stat.EphemeralOwner != 0 {
		t.ephemerals--
		if sess, ok := t.sessions[n.Stat.EphemeralOwner]; ok {
			delete(sess.Ephemerals, path)
			if undo != nil && len(*undo) > 0 {
				(*undo)[len(*undo)-1].ephSessionID = n.Stat.EphemeralOwner
				(*undo)[len(*undo)-1].ephRemoved = true
			}
		}
	}
	xorHash(&t.stateHash, hashZNode(n))
	delete(t.nodes, path)

	resp.Err = ErrZOK
	return resp, []WatchTrigger{
		{Path: path, Type: EventDeleted},
		{Path: par, Type: EventChild},
	}
}

func (t *Tree) applyRemoveRecursiveLocked(zxid int64, req Request, undo *[]undoEntry) (Response, []WatchTrigger) {
	resp := Response{Op: req.Op, Zxid: t.zxid}
	path, ok := normalizePath(req.Path)
	if !ok || path == "/" {
		resp.Err = ErrZBadArguments
		return resp, nil
	}
	if _, exists := t.nodes[path]; !exists {
		resp.Err = ErrZOK
		return resp, nil
	}

	// Collect subtree in post-order (children before parents).
	var order []string
	var walk func(p string)
	walk = func(p string) {
		n := t.nodes[p]
		if n == nil {
			return
		}
		children := make([]string, 0, len(n.Children))
		for c := range n.Children {
			children = append(children, c)
		}
		sort.Strings(children)
		for _, c := range children {
			walk(joinPath(p, c))
		}
		order = append(order, p)
	}
	walk(path)

	if req.RemoveLimit > 0 && uint32(len(order)) > req.RemoveLimit {
		resp.Err = ErrZBadArguments
		return resp, nil
	}

	var triggers []WatchTrigger
	for _, p := range order {
		sr, wt := t.applyRemoveLocked(zxid, Request{Op: OpRemove, Path: p, Version: -1}, undo)
		if sr.Err != ErrZOK {
			resp.Err = sr.Err
			return resp, nil
		}
		triggers = append(triggers, wt...)
	}
	resp.Err = ErrZOK
	return resp, triggers
}

func (t *Tree) applySetLocked(zxid, tsMs int64, req Request, undo *[]undoEntry) (Response, []WatchTrigger) {
	resp := Response{Op: req.Op, Zxid: t.zxid}
	path, ok := normalizePath(req.Path)
	if !ok {
		resp.Err = ErrZBadArguments
		return resp, nil
	}
	n, exists := t.nodes[path]
	if !exists {
		resp.Err = ErrZNoNode
		return resp, nil
	}
	if req.Version != -1 && req.Version != n.Stat.Version {
		resp.Err = ErrZBadVersion
		return resp, nil
	}

	t.recordUndo(undo, path)
	xorHash(&t.stateHash, hashZNode(n))
	t.approxBytes += int64(len(req.Data)) - int64(len(n.Data))
	n.Data = append([]byte(nil), req.Data...)
	n.Stat.Mzxid = zxid
	n.Stat.Mtime = tsMs
	n.Stat.Version++
	n.Stat.DataLength = int32(len(n.Data))
	xorHash(&t.stateHash, hashZNode(n))

	resp.Err = ErrZOK
	resp.Stat = n.Stat
	return resp, []WatchTrigger{{Path: path, Type: EventChanged}}
}

func (t *Tree) applySetACLLocked(zxid int64, req Request, undo *[]undoEntry) (Response, []WatchTrigger) {
	resp := Response{Op: req.Op, Zxid: t.zxid}
	path, ok := normalizePath(req.Path)
	if !ok {
		resp.Err = ErrZBadArguments
		return resp, nil
	}
	n, exists := t.nodes[path]
	if !exists {
		resp.Err = ErrZNoNode
		return resp, nil
	}
	if req.Version != -1 && req.Version != n.Stat.Aversion {
		resp.Err = ErrZBadVersion
		return resp, nil
	}
	t.recordUndo(undo, path)
	xorHash(&t.stateHash, hashZNode(n))
	if len(req.ACLs) > 0 {
		n.ACLs = append([]ACL(nil), req.ACLs...)
	}
	n.Stat.Aversion++
	xorHash(&t.stateHash, hashZNode(n))
	resp.Err = ErrZOK
	resp.Stat = n.Stat
	return resp, nil
}

// MarshalSnapshotJSON encodes snap deterministically for export/import tooling.
func MarshalSnapshotJSON(snap TreeSnapshot) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(snap); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// UnmarshalSnapshotJSON decodes a TreeSnapshot produced by MarshalSnapshotJSON.
func UnmarshalSnapshotJSON(raw []byte) (TreeSnapshot, error) {
	var snap TreeSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return snap, err
	}
	return snap, nil
}

func normalizePath(p string) (string, bool) {
	if p == "" || p[0] != '/' {
		return "", false
	}
	if p == "/" {
		return "/", true
	}
	if strings.HasSuffix(p, "/") {
		p = strings.TrimRight(p, "/")
		if p == "" {
			return "/", true
		}
	}
	if strings.Contains(p, "//") {
		return "", false
	}
	return p, true
}

func parentPath(p string) string {
	if p == "/" || p == "" {
		return "/"
	}
	idx := strings.LastIndexByte(p, '/')
	if idx <= 0 {
		return "/"
	}
	return p[:idx]
}

func baseName(p string) string {
	if p == "/" || p == "" {
		return ""
	}
	idx := strings.LastIndexByte(p, '/')
	if idx < 0 {
		return p
	}
	return p[idx+1:]
}

func joinPath(parent, child string) string {
	if parent == "/" {
		return "/" + child
	}
	return parent + "/" + child
}
