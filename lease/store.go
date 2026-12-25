// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Package lease implements Hanzo HA v1's shared fenced writer-lease engine:
// atomic CAS election, strict monotonic fencing epochs, TTL-checked renewal,
// quorum-loss fail-closed safety, split-brain prevention, and optional native
// Lux Quasar post-quantum certification.
package lease

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"hanzo.ai/ha"
	"hanzo.ai/ha/quasarha"
	"hanzo.ai/ha/topology"
)

var (
	// ErrQuorumLost indicates fewer than the required CFT or BFT quorum of peers
	// responded or acknowledged the lease operation (fail-closed).
	ErrQuorumLost = errors.New("lease: quorum lost (fail-closed)")
	// ErrStaleEpoch indicates a write or renewal attempted a regressive or stale epoch.
	ErrStaleEpoch = errors.New("lease: stale or non-monotonic writer epoch")
	// ErrNotLeaseHolder indicates a non-owner attempted to renew without advancing epoch,
	// or Acquire was called by a node that does not hold the active writer lease.
	ErrNotLeaseHolder = errors.New("lease: caller is not the active writer lease holder")
	// ErrInvalidConfig indicates an invalid store, peer, or elector configuration.
	ErrInvalidConfig = errors.New("lease: invalid configuration")
)

// WriterLease is the authoritative, monotonically fenced single-writer lease
// persisted across the coordination store and optionally certified by Quasar PQ
// consensus.
type WriterLease struct {
	Key              string                     `json:"key"`
	Node             string                     `json:"node"`
	Addr             string                     `json:"addr"`
	Epoch            uint64                     `json:"epoch"`
	TTLSec           int                        `json:"ttl_seconds,omitempty"`
	ExpiresAt        time.Time                  `json:"expires_at"`
	UpdatedAt        time.Time                  `json:"updated_at"`
	FencingProofHash string                     `json:"fencing_proof_hash,omitempty"`
	QuasarCert       *quasarha.LeaseCertificate `json:"quasar_cert,omitempty"`
	Payload          string                     `json:"payload,omitempty"`
}

// ToHaLease projects this WriterLease onto root package ha's minimal fenced value.
func (l WriterLease) ToHaLease() ha.Lease {
	return ha.Lease{
		Key:   l.Key,
		Owner: ha.Member{ID: l.Node, Addr: l.Addr},
		Round: ha.Round(l.Epoch),
	}
}

// Record pairs a WriterLease with its store ModRevision for atomic CAS updates.
type Record struct {
	Lease  WriterLease
	ModRev int64
	Exists bool
}

// Store abstracts linearizable/quorum CAS storage for writer leases.
// Implemented by QuorumStore (multi-peer CFT/BFT), kine.Store (native ZAP
// ModRevision CAS adapter), quasar.LeaseStore, hanzodlease.Store, and MemoryStore.
type Store interface {
	Get(ctx context.Context, key string) (Record, error)
	Create(ctx context.Context, key string, next WriterLease) (bool, Record, error)
	CompareAndSwap(ctx context.Context, key string, expectedModRev int64, next WriterLease) (bool, Record, error)
}

// MemoryStore is a concurrency-safe in-memory Store with strict monotonic epoch
// invariants and fault-injection controls for deterministic partition testing.
type MemoryStore struct {
	id        string
	mu        sync.RWMutex
	available bool
	rev       int64
	records   map[string]Record
}

// NewMemoryStore constructs an available MemoryStore peer.
func NewMemoryStore(id string) *MemoryStore {
	if id == "" {
		id = "memory"
	}
	return &MemoryStore{
		id:        id,
		available: true,
		records:   make(map[string]Record),
	}
}

// ID returns this peer's identifier.
func (s *MemoryStore) ID() string { return s.id }

// SetAvailable toggles whether this store peer responds to RPCs (simulates partitions).
func (s *MemoryStore) SetAvailable(avail bool) {
	s.mu.Lock()
	s.available = avail
	s.mu.Unlock()
}

// Get returns the current lease record for key.
func (s *MemoryStore) Get(ctx context.Context, key string) (Record, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.available {
		return Record{}, fmt.Errorf("%w: peer %s unavailable", ErrQuorumLost, s.id)
	}
	rec, ok := s.records[key]
	if !ok {
		return Record{Exists: false}, nil
	}
	return rec, nil
}

// Create atomically creates key if it does not yet exist (ModRevision == 0).
func (s *MemoryStore) Create(ctx context.Context, key string, next WriterLease) (bool, Record, error) {
	if err := ctx.Err(); err != nil {
		return false, Record{}, err
	}
	if next.Epoch == 0 || next.Node == "" {
		return false, Record{}, fmt.Errorf("%w: positive epoch and node required", ErrStaleEpoch)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.available {
		return false, Record{}, fmt.Errorf("%w: peer %s unavailable", ErrQuorumLost, s.id)
	}
	if cur, exists := s.records[key]; exists {
		return false, cur, nil
	}
	s.rev++
	next.Key = key
	rec := Record{Lease: next, ModRev: s.rev, Exists: true}
	s.records[key] = rec
	return true, rec, nil
}

// CompareAndSwap atomically updates key iff ModRev == expectedModRev and epoch
// transitions obey strict monotonicity (no regression; owner change requires
// strict epoch increase).
func (s *MemoryStore) CompareAndSwap(ctx context.Context, key string, expectedModRev int64, next WriterLease) (bool, Record, error) {
	if err := ctx.Err(); err != nil {
		return false, Record{}, err
	}
	if next.Epoch == 0 || next.Node == "" {
		return false, Record{}, fmt.Errorf("%w: positive epoch and node required", ErrStaleEpoch)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.available {
		return false, Record{}, fmt.Errorf("%w: peer %s unavailable", ErrQuorumLost, s.id)
	}
	cur, exists := s.records[key]
	if !exists {
		if expectedModRev != 0 {
			return false, Record{Exists: false}, nil
		}
		s.rev++
		next.Key = key
		rec := Record{Lease: next, ModRev: s.rev, Exists: true}
		s.records[key] = rec
		return true, rec, nil
	}
	if next.Epoch < cur.Lease.Epoch {
		return false, cur, fmt.Errorf("%w: peer %s rejects regressive epoch %d < %d", ErrStaleEpoch, s.id, next.Epoch, cur.Lease.Epoch)
	}
	if next.Epoch == cur.Lease.Epoch && next.Node != cur.Lease.Node {
		return false, cur, fmt.Errorf("%w: peer %s rejects owner change (%s -> %s) without epoch increment", ErrNotLeaseHolder, s.id, cur.Lease.Node, next.Node)
	}
	if cur.ModRev != expectedModRev {
		// Allow catching up a lagging peer ONLY if next.Epoch strictly exceeds cur.Lease.Epoch
		// and expectedModRev >= cur.ModRev.
		if !(next.Epoch > cur.Lease.Epoch && expectedModRev > cur.ModRev) {
			return false, cur, nil
		}
	}
	s.rev++
	if expectedModRev >= s.rev {
		s.rev = expectedModRev + 1
	}
	next.Key = key
	rec := Record{Lease: next, ModRev: s.rev, Exists: true}
	s.records[key] = rec
	return true, rec, nil
}

// Peer represents one independent replica in a QuorumStore.
type Peer interface {
	ID() string
	Store
}

// QuorumStore executes quorum-replicated Get, Create, and CompareAndSwap
// operations across independent peers governed by an explicit topology.QuorumProfile
// (e.g. 2/3 CFT or 5/7 HIP-0125 BFT), failing closed whenever quorum is lost.
type QuorumStore struct {
	profile topology.QuorumProfile
	peers   []Peer
	writeMu sync.Mutex
}

// NewQuorumStore constructs a QuorumStore enforcing profile's exact voter count
// and quorum threshold.
func NewQuorumStore(profile topology.QuorumProfile, peers ...Peer) (*QuorumStore, error) {
	if err := profile.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	if len(peers) != profile.Voters {
		return nil, fmt.Errorf("%w: profile %q requires %d peers, got %d", ErrInvalidConfig, profile.Name, profile.Voters, len(peers))
	}
	seen := make(map[string]struct{}, len(peers))
	for _, p := range peers {
		if p == nil || p.ID() == "" {
			return nil, fmt.Errorf("%w: quorum peer must be non-nil with non-empty ID", ErrInvalidConfig)
		}
		if _, dup := seen[p.ID()]; dup {
			return nil, fmt.Errorf("%w: duplicate quorum peer ID %q", ErrInvalidConfig, p.ID())
		}
		seen[p.ID()] = struct{}{}
	}
	copied := make([]Peer, len(peers))
	copy(copied, peers)
	return &QuorumStore{profile: profile, peers: copied}, nil
}

// Profile returns the quorum profile enforced by this QuorumStore.
func (q *QuorumStore) Profile() topology.QuorumProfile { return q.profile }

// Get reads from all peers and returns the highest-epoch record observed across
// at least Profile.Quorum responding peers, or ErrQuorumLost (fail-closed).
func (q *QuorumStore) Get(ctx context.Context, key string) (Record, error) {
	type res struct {
		rec Record
		err error
	}
	results := make([]res, len(q.peers))
	var wg sync.WaitGroup
	for i := 1; i < len(q.peers); i++ {
		wg.Add(1)
		go func(idx int, peer Peer) {
			defer wg.Done()
			r, err := peer.Get(ctx, key)
			results[idx] = res{rec: r, err: err}
		}(i, q.peers[i])
	}
	if len(q.peers) > 0 {
		r, err := q.peers[0].Get(ctx, key)
		results[0] = res{rec: r, err: err}
	}
	wg.Wait()

	var (
		responders int
		best       Record
	)
	for _, r := range results {
		if r.err != nil {
			continue
		}
		responders++
		if r.rec.Exists && (!best.Exists ||
			r.rec.Lease.Epoch > best.Lease.Epoch ||
			(r.rec.Lease.Epoch == best.Lease.Epoch && r.rec.ModRev > best.ModRev) ||
			(r.rec.Lease.Epoch == best.Lease.Epoch && r.rec.ModRev == best.ModRev && r.rec.Lease.UpdatedAt.After(best.Lease.UpdatedAt))) {
			best = r.rec
		}
	}
	if responders < q.profile.Quorum {
		return Record{}, fmt.Errorf("%w: quorum read %d/%d peers (need %d for %s)",
			ErrQuorumLost, responders, len(q.peers), q.profile.Quorum, q.profile.Name)
	}
	return best, nil
}

// Create commits an initial lease across at least Profile.Quorum peers.
func (q *QuorumStore) Create(ctx context.Context, key string, next WriterLease) (bool, Record, error) {
	q.writeMu.Lock()
	defer q.writeMu.Unlock()

	type res struct {
		ok  bool
		rec Record
		err error
	}
	results := make([]res, len(q.peers))
	var wg sync.WaitGroup
	for i := 1; i < len(q.peers); i++ {
		wg.Add(1)
		go func(idx int, peer Peer) {
			defer wg.Done()
			ok, r, err := peer.Create(ctx, key, next)
			results[idx] = res{ok: ok, rec: r, err: err}
		}(i, q.peers[i])
	}
	if len(q.peers) > 0 {
		ok, r, err := q.peers[0].Create(ctx, key, next)
		results[0] = res{ok: ok, rec: r, err: err}
	}
	wg.Wait()

	var (
		acked      int
		responders int
		best       Record
	)
	for _, r := range results {
		if r.err != nil {
			continue
		}
		responders++
		if r.ok {
			acked++
		}
		if r.rec.Exists && (!best.Exists || r.rec.Lease.Epoch > best.Lease.Epoch ||
			(r.rec.Lease.Epoch == best.Lease.Epoch && r.rec.ModRev > best.ModRev)) {
			best = r.rec
		}
	}
	if acked >= q.profile.Quorum {
		return true, best, nil
	}
	if responders < q.profile.Quorum {
		return false, Record{}, fmt.Errorf("%w: quorum create %d/%d peers (need %d for %s)",
			ErrQuorumLost, responders, len(q.peers), q.profile.Quorum, q.profile.Name)
	}
	return false, best, nil
}

// CompareAndSwap commits a CAS lease update across at least Profile.Quorum peers.
func (q *QuorumStore) CompareAndSwap(ctx context.Context, key string, expectedModRev int64, next WriterLease) (bool, Record, error) {
	q.writeMu.Lock()
	defer q.writeMu.Unlock()

	type res struct {
		ok  bool
		rec Record
		err error
	}
	results := make([]res, len(q.peers))
	var wg sync.WaitGroup
	for i := 1; i < len(q.peers); i++ {
		wg.Add(1)
		go func(idx int, peer Peer) {
			defer wg.Done()
			ok, r, err := peer.CompareAndSwap(ctx, key, expectedModRev, next)
			results[idx] = res{ok: ok, rec: r, err: err}
		}(i, q.peers[i])
	}
	if len(q.peers) > 0 {
		ok, r, err := q.peers[0].CompareAndSwap(ctx, key, expectedModRev, next)
		results[0] = res{ok: ok, rec: r, err: err}
	}
	wg.Wait()

	var (
		acked      int
		responders int
		staleErr   error
		holderErr  error
		best       Record
	)
	for _, r := range results {
		if r.err != nil {
			if errors.Is(r.err, ErrStaleEpoch) {
				staleErr = r.err
				responders++
			} else if errors.Is(r.err, ErrNotLeaseHolder) {
				holderErr = r.err
				responders++
			}
			continue
		}
		responders++
		if r.ok {
			acked++
		}
		if r.rec.Exists && (!best.Exists || r.rec.Lease.Epoch > best.Lease.Epoch ||
			(r.rec.Lease.Epoch == best.Lease.Epoch && r.rec.ModRev > best.ModRev)) {
			best = r.rec
		}
	}
	if acked >= q.profile.Quorum {
		return true, best, nil
	}
	if staleErr != nil {
		return false, best, staleErr
	}
	if holderErr != nil {
		return false, best, holderErr
	}
	if responders < q.profile.Quorum {
		return false, Record{}, fmt.Errorf("%w: quorum CAS %d/%d peers (need %d for %s)",
			ErrQuorumLost, responders, len(q.peers), q.profile.Quorum, q.profile.Name)
	}
	return false, best, nil
}
