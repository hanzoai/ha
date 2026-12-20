// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasarkeeper

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"log/slog"
	"sync"
	"time"

	"hanzo.ai/ha/quasar"
	"hanzo.ai/ha/quasarha"
)

// Quasar ZAP auxiliary opcode for follower -> proposer session liveness touch.
const (
	ZAPOpPropose      uint16 = quasar.ZAPOpPropose
	ZAPOpFinalized    uint16 = quasar.ZAPOpFinalized
	ZAPOpSyncReq      uint16 = quasar.ZAPOpSyncReq
	ZAPOpForward      uint16 = quasar.ZAPOpForward
	ZAPOpViewChange   uint16 = quasar.ZAPOpViewChange
	ZAPOpHeartbeat    uint16 = quasar.ZAPOpHeartbeat
	ZAPOpSessionTouch uint16 = 0x36
	ZAPOpForwardReply uint16 = quasar.ZAPOpForwardReply
	ZAPOpReadIndex    uint16 = quasar.ZAPOpReadIndex
)

var (
	ErrQuorumLost  = quasar.ErrQuorumLost
	ErrCertInvalid = quasar.ErrCertInvalid
	ErrNotLeader   = quasar.ErrNotLeader
	ErrClosed      = quasar.ErrClosed
)

// Type aliases projecting unified engine types onto quasarkeeper's public API.
type (
	ValidatorIdentity = quasar.ValidatorIdentity
	ValidatorKeyPair  = quasar.ValidatorKeyPair
	QuasarCert        = quasar.QuasarCert
	CommittedEntry    = quasar.CommittedEntry
)

// DeriveValidatorKeyPair delegates deterministic BLS+ML-DSA-65 key derivation to quasar.
func DeriveValidatorKeyPair(memberSeed []byte, nodeID, zapAddr string) (*ValidatorKeyPair, error) {
	return quasar.DeriveValidatorKeyPair(memberSeed, nodeID, zapAddr)
}

// GenerateValidatorKeyPair delegates fresh BLS+ML-DSA-65 key generation to quasar.
func GenerateValidatorKeyPair(nodeID, zapAddr string) (*ValidatorKeyPair, error) {
	return quasar.GenerateValidatorKeyPair(nodeID, zapAddr)
}

// EngineConfig configures one ZooKeeper/ClickHouse Keeper frontend backed by
// Hanzo HA's unified quasar.Quasar core.
type EngineConfig struct {
	NodeID            string
	ZAPAddr           string
	Keys              *ValidatorKeyPair
	Validators        []ValidatorIdentity
	TLSConfig         *tls.Config
	PurePQ            bool
	DataDir           string
	HeartbeatInterval time.Duration
	ElectionTimeout   time.Duration
	SnapshotInterval  uint64
	MaxBatchSize      int
	BatchWindow       time.Duration
	AnchorObserver    quasar.AnchorObserver
	Logger            *slog.Logger
}

// StatusSnapshot reports live Quasar consensus health and ZooKeeper state metrics.
type StatusSnapshot struct {
	NodeID        string
	LeaderID      string
	IsLeader      bool
	Epoch         uint64
	Height        uint64
	Zxid          int64
	StateHash     string
	Validators    int
	Threshold     int
	QuorumHealthy bool
	Lag           uint64
	Ready         bool
	Halted        bool
	Empty         bool
	LegacyPeers   []string
	PurePQ        bool
	Crypto        string
}

// treeStateMachine adapts ZooKeeper's deterministic Tree onto quasar.StateMachine
// and quasar.BatchStateMachine so quasarkeeper shares ONE verified consensus core
// with Raft and Lease/Fence adaptors.
type treeStateMachine struct {
	tree    *Tree
	watches *watchManager

	sessMu           sync.Mutex
	sessionLastTouch map[int64]time.Time

	trigMu          sync.Mutex
	pendingTriggers []WatchTrigger
}

func newTreeStateMachine(tree *Tree, watches *watchManager) *treeStateMachine {
	return &treeStateMachine{
		tree:             tree,
		watches:          watches,
		sessionLastTouch: make(map[int64]time.Time),
	}
}

func (m *treeStateMachine) StateHash() [32]byte {
	return m.tree.StateHash()
}

func (m *treeStateMachine) Apply(entry quasar.Entry) (quasar.Result, [32]byte) {
	res, triggers := m.applyPayload(entry.Height, entry.TimestampMs, entry.Payload)
	if len(triggers) > 0 {
		m.trigMu.Lock()
		m.pendingTriggers = append(m.pendingTriggers, triggers...)
		m.trigMu.Unlock()
	}
	return res, m.tree.StateHash()
}

func (m *treeStateMachine) ApplyBatch(entries []quasar.Entry) ([]quasar.Result, [32]byte) {
	results := make([]quasar.Result, len(entries))
	var allTriggers []WatchTrigger
	for i, entry := range entries {
		res, triggers := m.applyPayload(entry.Height, entry.TimestampMs, entry.Payload)
		results[i] = res
		if len(triggers) > 0 {
			allTriggers = append(allTriggers, triggers...)
		}
	}
	if len(allTriggers) > 0 {
		m.trigMu.Lock()
		m.pendingTriggers = append(m.pendingTriggers, allTriggers...)
		m.trigMu.Unlock()
	}
	return results, m.tree.StateHash()
}

func (m *treeStateMachine) drainAndFireWatches() {
	m.trigMu.Lock()
	if len(m.pendingTriggers) == 0 {
		m.trigMu.Unlock()
		return
	}
	triggers := m.pendingTriggers
	m.pendingTriggers = nil
	m.trigMu.Unlock()
	m.watches.fire(triggers)
}

func (m *treeStateMachine) applyPayload(height uint64, tsMs int64, payload []byte) (quasar.Result, []WatchTrigger) {
	var mut Mutation
	if err := json.Unmarshal(payload, &mut); err != nil {
		return quasar.Result{Err: err.Error()}, nil
	}
	zxid := int64(height)
	if cur := m.tree.Zxid(); cur >= zxid {
		zxid = cur + 1
	}
	resp, triggers := m.tree.Apply(zxid, tsMs, mut)

	now := time.Now()
	m.sessMu.Lock()
	switch mut.Kind {
	case MutSessionCreate:
		m.sessionLastTouch[mut.SessionID] = now
	case MutSessionExpire:
		delete(m.sessionLastTouch, mut.SessionID)
	case MutRequest:
		if mut.SessionID != 0 {
			if mut.Request != nil && mut.Request.Op == OpClose {
				delete(m.sessionLastTouch, mut.SessionID)
			} else {
				m.sessionLastTouch[mut.SessionID] = now
			}
		}
	}
	m.sessMu.Unlock()

	rawResp, err := json.Marshal(resp)
	if err != nil {
		return quasar.Result{Err: err.Error()}, triggers
	}
	return quasar.Result{Data: rawResp}, triggers
}

// Capture copies the tree under the apply lock; sorting and JSON encoding of
// the copy run in the returned encoder, outside any lock.
func (m *treeStateMachine) Capture() (func() []byte, [32]byte) {
	snap, sh := m.tree.captureSnapshot()
	return func() []byte {
		snap.sortDeterministic()
		raw, _ := MarshalSnapshotJSON(snap)
		return raw
	}, sh
}

func (m *treeStateMachine) Restore(data []byte) ([32]byte, error) {
	snap, err := UnmarshalSnapshotJSON(data)
	if err != nil {
		return [32]byte{}, err
	}
	m.tree.ImportSnapshot(snap)
	now := time.Now()
	m.sessMu.Lock()
	m.sessionLastTouch = make(map[int64]time.Time, len(snap.Sessions))
	for _, sr := range snap.Sessions {
		m.sessionLastTouch[sr.ID] = now
	}
	m.sessMu.Unlock()
	return m.tree.StateHash(), nil
}

// Engine is a thin stateless ZooKeeper/ClickHouse Keeper consensus frontend
// delegating 100% of Quasar PQ consensus, WAL, snapshots, ReadIndex, and ZAP
// transport to Hanzo HA's unified quasar.Quasar core.
type Engine struct {
	core    *quasar.Quasar
	sm      *treeStateMachine
	tree    *Tree
	watches *watchManager
	nodeID  string

	// touches are session touches waiting to be sent to the leader, one batch
	// per flush instead of one call per client request.
	touchMu sync.Mutex
	touches map[int64]struct{}

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewEngine constructs a thin ZooKeeper consensus Engine backed by Quasar.
func NewEngine(cfg EngineConfig) (*Engine, error) {
	if cfg.DataDir != "" {
		if err := upgradeLegacy(cfg.DataDir, cfg.Logger); err != nil {
			return nil, err
		}
	}
	tree := NewTree()
	watches := newWatchManager()
	sm := newTreeStateMachine(tree, watches)

	core, err := quasar.New(quasar.Config{
		NodeID:            cfg.NodeID,
		ZAPAddr:           cfg.ZAPAddr,
		Domain:            quasarha.DomainDataDatastore,
		Keys:              cfg.Keys,
		Validators:        cfg.Validators,
		StateMachine:      sm,
		TLSConfig:         cfg.TLSConfig,
		PurePQ:            cfg.PurePQ,
		DataDir:           cfg.DataDir,
		HeartbeatInterval: cfg.HeartbeatInterval,
		ElectionTimeout:   cfg.ElectionTimeout,
		SnapshotInterval:  cfg.SnapshotInterval,
		MaxBatchSize:      cfg.MaxBatchSize,
		BatchWindow:       cfg.BatchWindow,
		AnchorObserver:    cfg.AnchorObserver,
		Logger:            cfg.Logger,
		ServiceType:       "_hanzo-qkeeper._tcp",
	})
	if err != nil {
		return nil, err
	}

	// Seed session touch timestamps for any sessions recovered from WAL/snapshot.
	now := time.Now()
	sm.sessMu.Lock()
	for _, sr := range tree.ActiveSessions() {
		sm.sessionLastTouch[sr.ID] = now
	}
	sm.sessMu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	e := &Engine{
		core:    core,
		sm:      sm,
		tree:    tree,
		watches: watches,
		nodeID:  cfg.NodeID,
		touches: make(map[int64]struct{}),
		ctx:     ctx,
		cancel:  cancel,
	}

	// Fire ZooKeeper watches right after Quasar commits & persists each entry.
	core.SetOnApply(func(_ quasar.CommittedEntry) {
		sm.drainAndFireWatches()
	})

	// Reuse the shared Pure-PQ ZAP mesh for lightweight follower session touches.
	core.RegisterCustomZAPHandler(ZAPOpSessionTouch, func(_ context.Context, _ string, payload []byte) ([]byte, error) {
		if len(payload) >= 8 {
			t := time.Now()
			sm.sessMu.Lock()
			for off := 0; off+8 <= len(payload); off += 8 {
				sid := int64(binary.BigEndian.Uint64(payload[off : off+8]))
				sm.sessionLastTouch[sid] = t
			}
			sm.sessMu.Unlock()
		}
		return []byte{1}, nil
	})

	return e, nil
}

// Start starts the unified Quasar and the ZooKeeper session reaper loop.
func (e *Engine) Start() error {
	if err := e.core.Start(); err != nil {
		return err
	}
	e.wg.Add(2)
	go e.sessionReaperLoop()
	go e.touchFlushLoop()
	return nil
}

// Stop gracefully stops the session reaper and unified Quasar.
func (e *Engine) Stop() {
	e.cancel()
	e.core.Stop()
	e.wg.Wait()
}

// Core exposes the shared underlying unified quasar.Quasar.
func (e *Engine) Core() *quasar.Quasar { return e.core }

// Tree returns the deterministic ZooKeeper znode state machine.
func (e *Engine) Tree() *Tree { return e.tree }

// ValOrder returns the sorted validator node IDs.
func (e *Engine) ValOrder() []string { return e.core.ValOrder() }

// Status returns a consistent point-in-time snapshot of engine health.
func (e *Engine) Status() StatusSnapshot {
	st := e.core.Status()
	return StatusSnapshot{
		NodeID:        st.NodeID,
		LeaderID:      st.LeaderID,
		IsLeader:      st.IsLeader,
		Epoch:         st.Epoch,
		Height:        st.Height,
		Zxid:          e.tree.Zxid(),
		StateHash:     st.StateHash,
		Validators:    st.Validators,
		Threshold:     st.Threshold,
		QuorumHealthy: st.QuorumHealthy,
		Lag:           st.Lag,
		Ready:         st.Ready,
		Halted:        st.Halted,
		Empty:         st.Empty,
		LegacyPeers:   st.LegacyPeers,
		PurePQ:        st.PurePQ,
		Crypto:        st.Crypto,
	}
}

// WaitForLeader blocks until a Quasar proposer is elected or ctx expires.
func (e *Engine) WaitForLeader(ctx context.Context) (string, error) {
	return e.core.WaitForLeader(ctx)
}

// Submit submits a ZooKeeper Mutation through the unified Quasar.
func (e *Engine) Submit(ctx context.Context, mut Mutation) (Response, error) {
	raw, err := json.Marshal(mut)
	if err != nil {
		return Response{}, err
	}
	res, err := e.core.Submit(ctx, raw)
	if err != nil {
		return Response{}, err
	}
	var resp Response
	if len(res.Data) > 0 {
		if uerr := json.Unmarshal(res.Data, &resp); uerr != nil {
			return Response{}, uerr
		}
	}
	if mut.Kind == MutImportBatch && mut.ImportBatch != nil && mut.ImportBatch.Compact {
		_ = e.core.ForceCompact()
	}
	return resp, nil
}

// EnsureLinearizableRead delegates linearizable ReadIndex enforcement to Quasar.
func (e *Engine) EnsureLinearizableRead(ctx context.Context) error {
	return e.core.EnsureLinearizableRead(ctx)
}

// VerifyCert delegates dual-layer BLS-12-381 + ML-DSA-65 certificate verification to Quasar.
func (e *Engine) VerifyCert(entry CommittedEntry) error {
	return e.core.VerifyCert(entry)
}

// LastCommittedEntry returns the latest Quasar-certified entry in memory.
func (e *Engine) LastCommittedEntry() (CommittedEntry, bool) {
	return e.core.LastCommittedEntry()
}

func (e *Engine) syncFromPeer(ctx context.Context, peerID string) error {
	return e.core.SyncFromPeer(ctx, peerID)
}

func (e *Engine) touchSession(sessionID int64) {
	e.sm.sessMu.Lock()
	e.sm.sessionLastTouch[sessionID] = time.Now()
	e.sm.sessMu.Unlock()

	e.touchMu.Lock()
	e.touches[sessionID] = struct{}{}
	e.touchMu.Unlock()
}

// touchFlushLoop sends the pending session touches to the leader in one call.
func (e *Engine) touchFlushLoop() {
	defer e.wg.Done()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-e.ctx.Done():
			return
		case <-ticker.C:
		}
		e.touchMu.Lock()
		if len(e.touches) == 0 {
			e.touchMu.Unlock()
			continue
		}
		buf := make([]byte, 0, 8*len(e.touches))
		for sid := range e.touches {
			buf = binary.BigEndian.AppendUint64(buf, uint64(sid))
		}
		e.touches = make(map[int64]struct{})
		e.touchMu.Unlock()

		if lid := e.core.Status().LeaderID; lid != "" && lid != e.nodeID {
			rctx, cancel := context.WithTimeout(e.ctx, time.Second)
			_, _ = e.core.CallPeerRaw(rctx, lid, ZAPOpSessionTouch, buf)
			cancel()
		}
	}
}

func (e *Engine) sessionReaperLoop() {
	defer e.wg.Done()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()

	var wasLeader bool
	for {
		select {
		case <-e.ctx.Done():
			return
		case <-ticker.C:
			st := e.core.Status()
			if !st.IsLeader {
				wasLeader = false
				continue
			}
			now := time.Now()
			sessions := e.tree.ActiveSessions()
			if !wasLeader {
				// Refresh session touch timestamps upon assuming leadership so active
				// sessions have a full timeout window to re-heartbeat.
				wasLeader = true
				e.sm.sessMu.Lock()
				for _, sr := range sessions {
					e.sm.sessionLastTouch[sr.ID] = now
				}
				e.sm.sessMu.Unlock()
				continue
			}

			var expired []int64
			e.sm.sessMu.Lock()
			for _, sr := range sessions {
				timeout := time.Duration(sr.TimeoutMs) * time.Millisecond
				if timeout <= 0 {
					timeout = 30 * time.Second
				}
				last, ok := e.sm.sessionLastTouch[sr.ID]
				if !ok {
					last = time.UnixMilli(sr.CreatedMs)
				}
				if now.Sub(last) > timeout {
					expired = append(expired, sr.ID)
				}
			}
			e.sm.sessMu.Unlock()

			for _, sid := range expired {
				rctx, cancel := context.WithTimeout(e.ctx, 2*time.Second)
				_, _ = e.Submit(rctx, Mutation{Kind: MutSessionExpire, SessionID: sid})
				cancel()
			}
		}
	}
}
