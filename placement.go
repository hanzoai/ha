// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package ha

import (
	"errors"
	"fmt"
	"sync"
)

var (
	// ErrInvalidLease indicates a Lease is missing a key, owner ID, or positive Round.
	ErrInvalidLease = errors.New("ha: invalid fenced lease (key, owner, and positive round required)")
	// ErrStaleRound indicates a write or takeover attempted to use a Round below
	// the highest admitted epoch for the key, or a conflicting owner at the same Round.
	ErrStaleRound = errors.New("ha: stale fencing round rejected")
	// ErrUnfencedPlacement indicates a caller attempted to assert write authority
	// using a non-authoritative Rendezvous placement preference without a fenced Lease.
	ErrUnfencedPlacement = errors.New("ha: rendezvous placement preference is non-authoritative during partitions; fenced lease required")
)

// PlacementPreference is the deterministic Rendezvous (HRW) ranking of preferred
// owners and failover standbys for a key.
//
// Authoritative is ALWAYS false: Rendezvous hashing is strictly advisory for
// placement locality, tie-breaking, and standby pre-warming. It MUST NEVER be
// treated as write authority during a network partition.
type PlacementPreference struct {
	Key           string
	Preferred     Member
	Ordered       []Member
	Authoritative bool
}

// RequireWriteAuthority always returns ErrUnfencedPlacement, enforcing at call
// sites that raw Rendezvous placement preferences cannot authorize mutations
// without a quorum-fenced Lease.
func (p PlacementPreference) RequireWriteAuthority() error {
	return fmt.Errorf("%w: key=%q preferred=%q", ErrUnfencedPlacement, p.Key, p.Preferred.ID)
}

// RankPreferences computes the deterministic, view-independent Rendezvous
// preference order for key across members. Returns ok=false when members is
// empty (fail-closed). If limit <= 0 or limit > len(members), all members are
// returned in descending HRW preference order.
func RankPreferences(key string, members []Member, limit int) (PlacementPreference, bool) {
	if len(members) == 0 {
		return PlacementPreference{}, false
	}
	if limit <= 0 || limit > len(members) {
		limit = len(members)
	}
	ordered := Replicas(key, members, limit)
	return PlacementPreference{
		Key:           key,
		Preferred:     ordered[0],
		Ordered:       ordered,
		Authoritative: false,
	}, true
}

// EpochFence enforces monotonic per-key fencing epochs at storage, routing, or
// mutation boundaries. Once Round R is observed for owner O on key K:
//   - any lower round (< R) is rejected with ErrStaleRound;
//   - the same round (== R) is admitted ONLY for the exact same owner O
//     (preventing split-brain reuse of an epoch by a second writer);
//   - a strictly higher round (> R) advances the fence to the new owner and
//     permanently invalidates all prior holders.
type EpochFence struct {
	mu    sync.RWMutex
	state map[string]Lease
}

// NewEpochFence returns an empty monotonic EpochFence.
func NewEpochFence() *EpochFence {
	return &EpochFence{state: make(map[string]Lease)}
}

// Validate checks whether lease is valid and current without advancing the
// stored high-water mark.
func (f *EpochFence) Validate(lease Lease) error {
	if err := validateLeaseShape(lease); err != nil {
		return err
	}
	f.mu.RLock()
	curr, exists := f.state[lease.Key]
	f.mu.RUnlock()
	if !exists {
		return nil
	}
	return compareLeaseAgainstCurrent(curr, lease)
}

// Admit verifies lease against the high-water mark and atomically advances the
// fence if lease.Round >= current.Round (for the same owner on equality, or any
// owner on strict increase).
func (f *EpochFence) Admit(lease Lease) error {
	if err := validateLeaseShape(lease); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if curr, exists := f.state[lease.Key]; exists {
		if err := compareLeaseAgainstCurrent(curr, lease); err != nil {
			return err
		}
	}
	f.state[lease.Key] = lease
	return nil
}

// HighWater returns the highest admitted Lease for key.
func (f *EpochFence) HighWater(key string) (Lease, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	l, ok := f.state[key]
	return l, ok
}

func validateLeaseShape(l Lease) error {
	if l.Key == "" || l.Owner.ID == "" || l.Round == 0 {
		return fmt.Errorf("%w: got key=%q owner=%q round=%d", ErrInvalidLease, l.Key, l.Owner.ID, l.Round)
	}
	return nil
}

func compareLeaseAgainstCurrent(curr, next Lease) error {
	if next.Round < curr.Round {
		return fmt.Errorf("%w: key=%q round=%d < high_water=%d (owner=%q current_owner=%q)",
			ErrStaleRound, next.Key, next.Round, curr.Round, next.Owner.ID, curr.Owner.ID)
	}
	if next.Round == curr.Round && next.Owner.ID != curr.Owner.ID {
		return fmt.Errorf("%w: key=%q conflicting owner %q at round=%d (current_owner=%q)",
			ErrStaleRound, next.Key, next.Owner.ID, next.Round, curr.Owner.ID)
	}
	return nil
}
