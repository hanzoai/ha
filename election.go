// Copyright 2025 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package ha

// Deterministic Rendezvous (Highest-Random-Weight) placement preference ranking
// over a membership set.
//
// IMPORTANT: Owner, IsOwner, and Replicas are strictly for PLACEMENT PREFERENCES
// (preferred-owner ordering, shard locality, and standby pre-warming). Because
// Rendezvous hashing is coordination-free, two partitioned replicas with
// divergent membership views can each select themselves — HRW is therefore
// NON-AUTHORITATIVE during partitions. Authoritative single-writer safety MUST
// pair placement preferences with a quorum-backed, monotonically fenced Lease
// (see Leases, EpochFence, package lease, and package quasarha).

import (
	"crypto/sha256"
	"encoding/binary"
)

// Member is one replica in the live membership set. ID must be stable for the
// life of the replica (e.g. its pod name / a persistent node id): HRW weights
// derive from it. Addr is the reachable address for write-forwarding (host:port).
type Member struct {
	ID   string
	Addr string
}

// Owner returns the replica that owns the writer for key, or ok=false when members
// is empty (fail-closed — never a wrong writer). Deterministic: the same
// (key, members) yields the same Owner on every replica, independent of order.
func Owner(key string, members []Member) (Member, bool) {
	if len(members) == 0 {
		return Member{}, false
	}
	best := members[0]
	bestScore := weight(key, best.ID)
	for _, m := range members[1:] {
		s := weight(key, m.ID)
		// Tie-break on ID so the result is order-independent.
		if s > bestScore || (s == bestScore && m.ID < best.ID) {
			best, bestScore = m, s
		}
	}
	return best, true
}

// IsOwner reports whether selfID owns the writer for key under members — the
// per-write hot-path check every replica runs.
func IsOwner(key, selfID string, members []Member) bool {
	o, ok := Owner(key, members)
	return ok && o.ID == selfID
}

// Replicas returns key's owner first, then ordered failover successors. On owner
// loss the next replica becomes owner with no recomputation, so a reader can
// pre-warm the state for the keys it is next-in-line to own.
func Replicas(key string, members []Member, n int) []Member {
	if n <= 0 || len(members) == 0 {
		return nil
	}
	type scored struct {
		m Member
		s uint64
	}
	var stackScored [16]scored
	var all []scored
	if len(members) <= len(stackScored) {
		all = stackScored[:len(members)]
	} else {
		all = make([]scored, len(members))
	}
	for i, m := range members {
		all[i] = scored{m, weight(key, m.ID)}
	}
	for i := 1; i < len(all); i++ {
		for j := i; j > 0; j-- {
			a, b := all[j], all[j-1]
			less := a.s > b.s || (a.s == b.s && a.m.ID < b.m.ID)
			if !less {
				break
			}
			all[j], all[j-1] = all[j-1], all[j]
		}
	}
	if n > len(all) {
		n = len(all)
	}
	out := make([]Member, n)
	for i := 0; i < n; i++ {
		out[i] = all[i].m
	}
	return out
}

// weight is the HRW score for (key, member): the first 8 bytes of
// SHA-256(key || 0x00 || memberID) as a big-endian uint64. The NUL separator
// stops ("ab","c") and ("a","bc") from colliding.
func weight(key, memberID string) uint64 {
	var stackBuf [128]byte
	total := len(key) + 1 + len(memberID)
	var buf []byte
	if total <= len(stackBuf) {
		buf = stackBuf[:0]
	} else {
		buf = make([]byte, 0, total)
	}
	buf = append(buf, key...)
	buf = append(buf, 0)
	buf = append(buf, memberID...)
	sum := sha256.Sum256(buf)
	return binary.BigEndian.Uint64(sum[:8])
}
