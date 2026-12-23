// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasar

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"sort"
	"sync"
	"unicode/utf8"

	"hanzo.ai/ha/lease"
)

type leaseOpKind uint8

const (
	// Distinct operation numbers prevent earlier servers from applying v4 requests.
	leaseOpCreate leaseOpKind = 0x41
	leaseOpCAS    leaseOpKind = 0x42
)

type leaseMutation struct {
	Op             leaseOpKind       `json:"op"`
	Key            string            `json:"key"`
	ExpectedModRev int64             `json:"expected_mod_rev,omitempty"`
	Next           lease.WriterLease `json:"next"`
}

type leaseReply struct {
	Version uint8        `json:"version"`
	OK      bool         `json:"ok"`
	Record  lease.Record `json:"record"`
	ErrCode string       `json:"err_code,omitempty"`
	ErrMsg  string       `json:"err_msg,omitempty"`
}

type leaseSnapshot struct {
	Rev     int64                   `json:"rev"`
	Records map[string]lease.Record `json:"records"`
}

// LeaseStateMachine is a deterministic StateMachine enforcing Hanzo HA's strict
// monotonic writer-lease CAS invariants with an O(1) incremental SHA-256
// multiset StateHash. Backed by Quasar, it lets sql, kv, s3, pubsub,
// git, datastore, zt, cd, and bridge share one unified Quasar consensus core
// with zero etcd or kine dependency.
type LeaseStateMachine struct {
	mu        sync.RWMutex
	rev       int64
	records   map[string]lease.Record
	stateHash [32]byte
}

// NewLeaseStateMachine constructs an initialized LeaseStateMachine.
func NewLeaseStateMachine() *LeaseStateMachine {
	return &LeaseStateMachine{
		records: make(map[string]lease.Record, 32),
	}
}

// StateHash returns the O(1) incrementally maintained 32-byte digest.
func (m *LeaseStateMachine) StateHash() [32]byte {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.stateHash
}

// GetLocal reads key directly from local state (call EnsureLinearizableRead first
// for linearizable reads).
func (m *LeaseStateMachine) GetLocal(key string) lease.Record {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.records[key]
	if !ok {
		return lease.Record{Exists: false}
	}
	return rec
}

type leaseRead struct {
	Version uint8        `json:"version"`
	Key     string       `json:"key"`
	Record  lease.Record `json:"record"`
}

// Read runs behind the same quorum barrier as a local lease read.
func (m *LeaseStateMachine) Read(key []byte) ([]byte, error) {
	if len(key) == 0 || !utf8.Valid(key) || key[0] == 0 {
		return nil, errors.New("quasar: invalid lease key")
	}
	return json.Marshal(leaseRead{certificateVersion, string(key), m.GetLocal(string(key))})
}

// Apply executes one deterministic lease mutation and updates StateHash in O(1).
func (m *LeaseStateMachine) Apply(entry Entry) (Result, [32]byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.applyOneLocked(entry.Payload), m.stateHash
}

// ApplyBatch executes a group-committed batch under a single lock acquisition.
func (m *LeaseStateMachine) ApplyBatch(entries []Entry) ([]Result, [32]byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Result, len(entries))
	for i, ent := range entries {
		out[i] = m.applyOneLocked(ent.Payload)
	}
	return out, m.stateHash
}

func (m *LeaseStateMachine) applyOneLocked(payload []byte) Result {
	var mut leaseMutation
	if err := json.Unmarshal(payload, &mut); err != nil {
		return encodeLeaseReply(leaseReply{ErrCode: "invalid", ErrMsg: err.Error()})
	}
	if mut.Key == "" || !utf8.ValidString(mut.Key) || mut.Key[0] == 0 || (mut.Next.Key != "" && mut.Next.Key != mut.Key) {
		return encodeLeaseReply(leaseReply{ErrCode: "invalid", ErrMsg: "lease key mismatch"})
	}
	if mut.Next.Epoch == 0 || mut.Next.Node == "" {
		return encodeLeaseReply(leaseReply{ErrCode: "stale_epoch", ErrMsg: "positive epoch and node required"})
	}

	cur, exists := m.records[mut.Key]
	switch mut.Op {
	case leaseOpCreate:
		if exists {
			return encodeLeaseReply(leaseReply{OK: false, Record: cur})
		}
		m.rev++
		mut.Next.Key = mut.Key
		rec := lease.Record{Lease: mut.Next, ModRev: m.rev, Exists: true}
		m.records[mut.Key] = rec
		xorHash32(&m.stateHash, hashLeaseRecord(rec))
		return encodeLeaseReply(leaseReply{OK: true, Record: rec})

	case leaseOpCAS:
		if !exists {
			if mut.ExpectedModRev != 0 {
				return encodeLeaseReply(leaseReply{OK: false, Record: lease.Record{Exists: false}})
			}
			m.rev++
			mut.Next.Key = mut.Key
			rec := lease.Record{Lease: mut.Next, ModRev: m.rev, Exists: true}
			m.records[mut.Key] = rec
			xorHash32(&m.stateHash, hashLeaseRecord(rec))
			return encodeLeaseReply(leaseReply{OK: true, Record: rec})
		}
		if mut.Next.Epoch < cur.Lease.Epoch {
			return encodeLeaseReply(leaseReply{
				OK:      false,
				Record:  cur,
				ErrCode: "stale_epoch",
				ErrMsg:  fmt.Sprintf("regressive epoch %d < %d", mut.Next.Epoch, cur.Lease.Epoch),
			})
		}
		if mut.Next.Epoch == cur.Lease.Epoch && mut.Next.Node != cur.Lease.Node {
			return encodeLeaseReply(leaseReply{
				OK:      false,
				Record:  cur,
				ErrCode: "not_holder",
				ErrMsg:  fmt.Sprintf("owner change (%s -> %s) without epoch increment", cur.Lease.Node, mut.Next.Node),
			})
		}
		if cur.ModRev != mut.ExpectedModRev {
			return encodeLeaseReply(leaseReply{OK: false, Record: cur})
		}
		xorHash32(&m.stateHash, hashLeaseRecord(cur))
		m.rev++
		mut.Next.Key = mut.Key
		rec := lease.Record{Lease: mut.Next, ModRev: m.rev, Exists: true}
		m.records[mut.Key] = rec
		xorHash32(&m.stateHash, hashLeaseRecord(rec))
		return encodeLeaseReply(leaseReply{OK: true, Record: rec})

	default:
		return encodeLeaseReply(leaseReply{ErrCode: "invalid", ErrMsg: "unknown lease op"})
	}
}

// Snapshot returns a deterministic canonical JSON snapshot of all leases.
func (m *LeaseStateMachine) Snapshot() ([]byte, [32]byte) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	snap := leaseSnapshot{
		Rev:     m.rev,
		Records: make(map[string]lease.Record, len(m.records)),
	}
	for k, v := range m.records {
		snap.Records[k] = v
	}
	raw, _ := json.Marshal(snap)
	return raw, m.stateHash
}

// Restore deterministically replaces all leases from data and recomputes StateHash.
func (m *LeaseStateMachine) Restore(data []byte) ([32]byte, error) {
	var snap leaseSnapshot
	if len(data) > 0 {
		if err := json.Unmarshal(data, &snap); err != nil {
			return [32]byte{}, err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rev = snap.Rev
	m.records = make(map[string]lease.Record, len(snap.Records))
	var acc [32]byte
	keys := make([]string, 0, len(snap.Records))
	for k := range snap.Records {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		rec := snap.Records[k]
		m.records[k] = rec
		xorHash32(&acc, hashLeaseRecord(rec))
	}
	m.stateHash = acc
	return acc, nil
}

func encodeLeaseReply(rep leaseReply) Result {
	rep.Version = certificateVersion
	raw, _ := json.Marshal(rep)
	return Result{Data: raw}
}

func xorHash32(dst *[32]byte, h [32]byte) {
	for i := range dst {
		dst[i] ^= h[i]
	}
}

func hashLeaseRecord(rec lease.Record) [32]byte {
	h := sha256Pool.Get().(hash.Hash)
	h.Reset()
	defer sha256Pool.Put(h)

	_, _ = h.Write([]byte("hanzo/ha/lease-sm/v1:"))
	var hdr [24]byte
	binary.BigEndian.PutUint64(hdr[0:8], uint64(rec.ModRev))
	binary.BigEndian.PutUint64(hdr[8:16], rec.Lease.Epoch)
	binary.BigEndian.PutUint64(hdr[16:24], uint64(rec.Lease.ExpiresAt.UTC().UnixNano()))
	_, _ = h.Write(hdr[:])
	_, _ = h.Write([]byte(rec.Lease.Key))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(rec.Lease.Node))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(rec.Lease.Addr))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(rec.Lease.Payload))
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// LeaseStore is a thin stateless lease.Store frontend backed directly by one
// unified Quasar and LeaseStateMachine.
type LeaseStore struct {
	engine *Quasar
	sm     *LeaseStateMachine
	client *ZAPClient
}

// NewLeaseStore wraps eng and sm as a linearizable, PQ-certified lease.Store.
func NewLeaseStore(eng *Quasar, sm *LeaseStateMachine) *LeaseStore {
	return &LeaseStore{engine: eng, sm: sm}
}

// Leases uses the connected Quasar state machine. The caller owns the
// client's lifetime. No side database or local election is involved.
func (c *ZAPClient) Leases() *LeaseStore {
	return &LeaseStore{client: c}
}

// Get performs a linearizable Quasar ReadIndex barrier and returns the current lease record.
func (s *LeaseStore) Get(ctx context.Context, key string) (lease.Record, error) {
	if key == "" || !utf8.ValidString(key) || key[0] == 0 {
		return lease.Record{}, errors.New("quasar: invalid lease key")
	}
	if s.client != nil {
		out, err := s.client.ReadLinearizable(ctx, []byte(key))
		if err != nil {
			return lease.Record{}, fmt.Errorf("%w: read: %w", lease.ErrQuorumLost, err)
		}
		var result leaseRead
		if !decodeLease(out.Data, &result) || result.Version != certificateVersion ||
			result.Key != key || !validRecord(key, result.Record) {
			return lease.Record{}, fmt.Errorf("%w: invalid lease response", lease.ErrQuorumLost)
		}
		return result.Record, nil
	}
	if err := s.engine.EnsureLinearizableRead(ctx); err != nil {
		if errors.Is(err, ErrQuorumLost) {
			return lease.Record{}, lease.ErrQuorumLost
		}
		return lease.Record{}, err
	}
	return s.sm.GetLocal(key), nil
}

// Create atomically creates key via Quasar consensus iff it does not yet exist.
func (s *LeaseStore) Create(ctx context.Context, key string, next lease.WriterLease) (bool, lease.Record, error) {
	return s.submit(ctx, leaseMutation{Op: leaseOpCreate, Key: key, Next: next})
}

// CompareAndSwap atomically updates key via Quasar consensus iff ModRev matches
// and epoch transitions obey strict monotonicity.
func (s *LeaseStore) CompareAndSwap(ctx context.Context, key string, expectedModRev int64, next lease.WriterLease) (bool, lease.Record, error) {
	return s.submit(ctx, leaseMutation{Op: leaseOpCAS, Key: key, ExpectedModRev: expectedModRev, Next: next})
}

func (s *LeaseStore) submit(ctx context.Context, mut leaseMutation) (bool, lease.Record, error) {
	if !utf8.ValidString(mut.Key) || !utf8.ValidString(mut.Next.Key) || !utf8.ValidString(mut.Next.Addr) || !utf8.ValidString(mut.Next.Node) || !utf8.ValidString(mut.Next.Payload) {
		return false, lease.Record{}, errors.New("quasar: invalid lease encoding")
	}
	raw, err := json.Marshal(mut)
	if err != nil {
		return false, lease.Record{}, err
	}
	res, err := s.apply(ctx, raw)
	if err != nil {
		if errors.Is(err, ErrQuorumLost) {
			return false, lease.Record{}, lease.ErrQuorumLost
		}
		return false, lease.Record{}, err
	}
	var rep leaseReply
	if res.Err != "" || !decodeLease(res.Data, &rep) || rep.Version != certificateVersion || !validRecord(mut.Key, rep.Record) {
		return false, lease.Record{}, fmt.Errorf("%w: invalid lease update", lease.ErrQuorumLost)
	}
	if rep.OK && (!rep.Record.Exists || rep.Record.ModRev <= mut.ExpectedModRev || rep.ErrCode != "" ||
		!sameLease(mut, rep.Record.Lease)) {
		return false, lease.Record{}, fmt.Errorf("%w: lease acknowledgement mismatch", lease.ErrQuorumLost)
	}
	switch rep.ErrCode {
	case "":
		return rep.OK, rep.Record, nil
	case "stale_epoch":
		return false, rep.Record, fmt.Errorf("%w: %s", lease.ErrStaleEpoch, rep.ErrMsg)
	case "not_holder":
		return false, rep.Record, fmt.Errorf("%w: %s", lease.ErrNotLeaseHolder, rep.ErrMsg)
	default:
		return false, rep.Record, errors.New(rep.ErrMsg)
	}
}

// Empty records require an explicit negative reply. A missing field must
// never trigger creation of a second writer after an incompatible upgrade.
func decodeLease(data []byte, reply any) bool {
	if err := json.Unmarshal(data, reply); err != nil {
		return false
	}
	full, err := json.Marshal(reply)
	return err == nil && bytes.Equal(data, full)
}

func sameLease(mut leaseMutation, got lease.WriterLease) bool {
	mut.Next.Key = mut.Key
	want, err := json.Marshal(mut.Next)
	actual, other := json.Marshal(got)
	return err == nil && other == nil && bytes.Equal(want, actual)
}

func validRecord(key string, r lease.Record) bool {
	if !r.Exists {
		return r == (lease.Record{})
	}
	return r.ModRev > 0 && r.Lease.Key == key && r.Lease.Epoch > 0 && r.Lease.Node != ""
}

func (s *LeaseStore) apply(ctx context.Context, raw []byte) (Result, error) {
	if s.client == nil {
		return s.engine.Submit(ctx, raw)
	}
	// An interrupted CAS can have committed. The supervisor must read back
	// its epoch before it may try again or authorize a writer.
	resp, err := s.client.Apply(ctx, raw, false)
	if err != nil {
		return Result{}, fmt.Errorf("%w: update: %w", lease.ErrQuorumLost, err)
	}
	if len(resp.Results) != 1 {
		return Result{}, fmt.Errorf("%w: missing lease update", lease.ErrQuorumLost)
	}
	return resp.Results[0], nil
}

var _ lease.Store = (*LeaseStore)(nil)
var _ ReadableStateMachine = (*LeaseStateMachine)(nil)
