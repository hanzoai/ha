// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Package raft provides a thin, stateless drop-in Raft API adaptor backed 100%
// by Hanzo HA's unified native Quasar PQ consensus core (hanzo.ai/ha/quasar).
//
// Services migrating off classical Raft (hashicorp/raft, etcd/raft, NuRaft)
// keep familiar FSM/Apply/Barrier/Snapshot semantics while inheriting dual-layer
// post-quantum finality (BLS-12-381 + FIPS 204 ML-DSA-65), Pure-PQ mTLS 1.3 ZAP
// transport (ML-KEM-1024 + ML-DSA-65), group-commit batching, lossless WAL
// rotation, linearizable ReadIndex, and O(1) incremental StateHash verification
// with zero duplicated consensus or storage logic.
package raft

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"hanzo.ai/ha/quasar"
)

// NodeState mirrors standard Raft role states projected from Quasar.
type NodeState uint8

const (
	Follower NodeState = iota
	Candidate
	Leader
	Shutdown
)

func (s NodeState) String() string {
	switch s {
	case Follower:
		return "Follower"
	case Candidate:
		return "Candidate"
	case Leader:
		return "Leader"
	case Shutdown:
		return "Shutdown"
	default:
		return "Unknown"
	}
}

// Log represents a committed command delivered to an FSM, mirroring classical
// Raft log metadata.
type Log struct {
	Index uint64
	Term  uint64
	Data  []byte
}

// SnapshotSink receives serialized bytes from an FSMSnapshot.
type SnapshotSink interface {
	io.WriteCloser
	ID() string
	Cancel() error
}

// FSMSnapshot persists a point-in-time FSM snapshot into a SnapshotSink.
type FSMSnapshot interface {
	Persist(sink SnapshotSink) error
	Release()
}

// FSM is the drop-in finite state machine interface matching Go Raft semantics.
// Implementations remain completely unaware that consensus is native Quasar PQ.
type FSM interface {
	Apply(log *Log) any
	Snapshot() (FSMSnapshot, error)
	Restore(snapshot io.ReadCloser) error
}

// Future represents an asynchronous Raft-style operation outcome.
type Future interface {
	Error() error
}

// ApplyFuture extends Future with the committed index and FSM response.
type ApplyFuture interface {
	Future
	Index() uint64
	Response() any
}

type simpleFuture struct {
	err error
}

func (f simpleFuture) Error() error { return f.err }

type applyFuture struct {
	err   error
	index uint64
	resp  any
}

func (f applyFuture) Error() error  { return f.err }
func (f applyFuture) Index() uint64 { return f.index }
func (f applyFuture) Response() any { return f.resp }

type memSnapshotSink struct {
	id  string
	buf bytes.Buffer
}

func (s *memSnapshotSink) Write(p []byte) (int, error) { return s.buf.Write(p) }
func (s *memSnapshotSink) Close() error                { return nil }
func (s *memSnapshotSink) ID() string                  { return s.id }
func (s *memSnapshotSink) Cancel() error               { s.buf.Reset(); return nil }

// fsmStateMachine bridges any Raft FSM onto quasar.StateMachine using a rolling
// O(1) incremental SHA-256 chain hash over applied log commands.
type fsmStateMachine struct {
	fsm       FSM
	mu        sync.RWMutex
	lastIndex uint64
	stateHash [32]byte

	// Side-table returning native Go FSM responses (arbitrary `any` values)
	// for local Apply calls without requiring JSON serialization on hot paths.
	respMu   sync.Mutex
	lastResp map[uint64][]any
}

func newFSMStateMachine(fsm FSM) *fsmStateMachine {
	return &fsmStateMachine{
		fsm:      fsm,
		lastResp: make(map[uint64][]any, 64),
	}
}

func (m *fsmStateMachine) StateHash() [32]byte {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.stateHash
}

func (m *fsmStateMachine) Apply(entry quasar.Entry) (quasar.Result, [32]byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	idx := m.lastIndex + 1
	m.lastIndex = idx
	resp := m.fsm.Apply(&Log{
		Index: idx,
		Term:  entry.Epoch,
		Data:  entry.Payload,
	})
	m.stateHash = advanceFSMHash(m.stateHash, idx, entry.Payload)
	m.recordResp(entry.Height, 0, resp)

	var idxBuf [8]byte
	binary.BigEndian.PutUint64(idxBuf[:], idx)
	return quasar.Result{Data: idxBuf[:]}, m.stateHash
}

func (m *fsmStateMachine) ApplyBatch(entries []quasar.Entry) ([]quasar.Result, [32]byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	results := make([]quasar.Result, len(entries))
	resps := make([]any, len(entries))
	for i, entry := range entries {
		idx := m.lastIndex + 1
		m.lastIndex = idx
		resps[i] = m.fsm.Apply(&Log{
			Index: idx,
			Term:  entry.Epoch,
			Data:  entry.Payload,
		})
		m.stateHash = advanceFSMHash(m.stateHash, idx, entry.Payload)
		var idxBuf [8]byte
		binary.BigEndian.PutUint64(idxBuf[:], idx)
		results[i] = quasar.Result{Data: idxBuf[:]}
	}
	if len(entries) > 0 {
		m.respMu.Lock()
		m.lastResp[entries[0].Height] = resps
		if len(m.lastResp) > 256 {
			for k := range m.lastResp {
				if k+128 < entries[0].Height {
					delete(m.lastResp, k)
				}
			}
		}
		m.respMu.Unlock()
	}
	return results, m.stateHash
}

func (m *fsmStateMachine) recordResp(height uint64, slot int, resp any) {
	m.respMu.Lock()
	s := m.lastResp[height]
	if len(s) <= slot {
		grown := make([]any, slot+1)
		copy(grown, s)
		s = grown
	}
	s[slot] = resp
	m.lastResp[height] = s
	if len(m.lastResp) > 256 {
		for k := range m.lastResp {
			if k+128 < height {
				delete(m.lastResp, k)
			}
		}
	}
	m.respMu.Unlock()
}

// Capture takes the FSM snapshot under the engine's apply lock and persists it
// from the returned encoder, outside any lock.
func (m *fsmStateMachine) Capture() (func() []byte, [32]byte) {
	m.mu.RLock()
	lastIdx := m.lastIndex
	sh := m.stateHash
	m.mu.RUnlock()

	snap, err := m.fsm.Snapshot()
	if err != nil {
		return func() []byte { return nil }, sh
	}
	return func() []byte {
		defer snap.Release()
		sink := &memSnapshotSink{id: fmt.Sprintf("quasar-raft-%d", lastIdx)}
		if err := snap.Persist(sink); err != nil {
			return nil
		}
		body := sink.buf.Bytes()
		out := make([]byte, 40+len(body))
		binary.BigEndian.PutUint64(out[0:8], lastIdx)
		copy(out[8:40], sh[:])
		copy(out[40:], body)
		return out
	}, sh
}

func (m *fsmStateMachine) Restore(data []byte) ([32]byte, error) {
	if len(data) < 40 {
		return [32]byte{}, errors.New("raft: truncated snapshot header")
	}
	lastIdx := binary.BigEndian.Uint64(data[0:8])
	var sh [32]byte
	copy(sh[:], data[8:40])
	rc := io.NopCloser(bytes.NewReader(data[40:]))
	if err := m.fsm.Restore(rc); err != nil {
		return [32]byte{}, err
	}
	m.mu.Lock()
	m.lastIndex = lastIdx
	m.stateHash = sh
	m.mu.Unlock()
	return sh, nil
}

func advanceFSMHash(prev [32]byte, idx uint64, payload []byte) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte("hanzo/ha/raft-fsm/v1:"))
	_, _ = h.Write(prev[:])
	var hdr [12]byte
	binary.BigEndian.PutUint64(hdr[0:8], idx)
	binary.BigEndian.PutUint32(hdr[8:12], uint32(len(payload)))
	_, _ = h.Write(hdr[:])
	_, _ = h.Write(payload)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// Config configures a thin Raft drop-in Node backed by quasar.Quasar.
type Config struct {
	Engine quasar.Config
	FSM    FSM
}

// Node is a thin stateless Raft drop-in adaptor delegating 100% of consensus,
// post-quantum finality, WAL persistence, snapshot sync, and ReadIndex to one
// unified quasar.Quasar.
type Node struct {
	core *quasar.Quasar
	sm   *fsmStateMachine
}

// NewNode constructs and initializes a Raft-compatible Node over Quasar.
func NewNode(cfg Config) (*Node, error) {
	if cfg.FSM == nil {
		return nil, errors.New("raft: FSM is required")
	}
	sm := newFSMStateMachine(cfg.FSM)
	ecfg := cfg.Engine
	ecfg.StateMachine = sm
	if ecfg.ServiceType == "" {
		ecfg.ServiceType = "_hanzo-qraft._tcp"
	}
	core, err := quasar.New(ecfg)
	if err != nil {
		return nil, err
	}
	return &Node{core: core, sm: sm}, nil
}

// Start starts the underlying Quasar.
func (n *Node) Start() error { return n.core.Start() }

// Shutdown stops the underlying Quasar gracefully.
func (n *Node) Shutdown() Future {
	n.core.Stop()
	return simpleFuture{}
}

// Engine exposes the shared underlying Quasar.
func (n *Node) Engine() *quasar.Quasar { return n.core }

// WaitForLeader blocks until a Quasar proposer is elected.
func (n *Node) WaitForLeader(ctx context.Context) (string, error) {
	return n.core.WaitForLeader(ctx)
}

// Apply submits cmd through unified Quasar PQ consensus and returns an ApplyFuture.
func (n *Node) Apply(cmd []byte, timeout time.Duration) ApplyFuture {
	ctx := context.Background()
	var cancel context.CancelFunc
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	res, err := n.core.Submit(ctx, cmd)
	if err != nil {
		return applyFuture{err: err}
	}
	var idx uint64
	if len(res.Data) >= 8 {
		idx = binary.BigEndian.Uint64(res.Data[:8])
	}
	return applyFuture{index: idx, resp: res.Data}
}

// ApplyBatch submits a batch of commands in ONE Quasar PQ consensus round.
func (n *Node) ApplyBatch(cmds [][]byte, timeout time.Duration) ([]ApplyFuture, error) {
	ctx := context.Background()
	var cancel context.CancelFunc
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	results, err := n.core.SubmitBatch(ctx, cmds)
	if err != nil {
		return nil, err
	}
	out := make([]ApplyFuture, len(results))
	for i, res := range results {
		var idx uint64
		if len(res.Data) >= 8 {
			idx = binary.BigEndian.Uint64(res.Data[:8])
		}
		out[i] = applyFuture{index: idx, resp: res.Data}
	}
	return out, nil
}

// Barrier executes a linearizable Quasar ReadIndex barrier guaranteeing all
// prior committed entries have been applied locally.
func (n *Node) Barrier(timeout time.Duration) Future {
	ctx := context.Background()
	var cancel context.CancelFunc
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	return simpleFuture{err: n.core.EnsureLinearizableRead(ctx)}
}

// Snapshot triggers a lossless WAL rotation + gzipped snapshot compaction.
func (n *Node) Snapshot() Future {
	return simpleFuture{err: n.core.ForceCompact()}
}

// Leader returns the current active Quasar proposer node ID.
func (n *Node) Leader() string { return n.core.Status().LeaderID }

// State returns the node's current Raft-equivalent role.
func (n *Node) State() NodeState {
	st := n.core.Status()
	if !st.QuorumHealthy && st.LeaderID == "" {
		return Candidate
	}
	if st.IsLeader {
		return Leader
	}
	return Follower
}

// Stats returns diagnostic key-value telemetry matching standard Raft Stats().
func (n *Node) Stats() map[string]string {
	st := n.core.Status()
	return map[string]string{
		"state":           n.State().String(),
		"term":            fmt.Sprintf("%d", st.Epoch),
		"last_log_index":  fmt.Sprintf("%d", st.Height),
		"commit_index":    fmt.Sprintf("%d", st.Height),
		"applied_index":   fmt.Sprintf("%d", st.Height),
		"leader_id":       st.LeaderID,
		"state_hash":      st.StateHash,
		"consensus":       "quasar",
		"crypto":          st.Crypto,
		"anchor_chain_id": fmt.Sprintf("%d", st.AnchorChainID),
	}
}
