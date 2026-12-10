// Copyright 2025 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Package ha is Hanzo HA v1 — Hanzo's unified high-availability coordination
// module backed by native Lux Quasar post-quantum consensus
// (github.com/luxfi/consensus/protocol/quasar), with hanzoai/kine retained as
// the Kubernetes compatibility adapter.
//
// Core architectural separation:
//
//   - Placement preferences (Owner, IsOwner, Replicas, RankPreferences):
//     Deterministic Rendezvous (Highest-Random-Weight) hashing over a live
//     membership set. Strictly for placement preferences, preferred-owner
//     ordering, and failover pre-warming. Rendezvous hashing is coordination-
//     free and NON-AUTHORITATIVE during network partitions — it MUST NEVER be
//     used alone as a split-brain write lock.
//
//   - Fenced write authority (Round, Lease, Leases, EpochFence):
//     Monotonic fencing epochs backed by a linearizable quorum / Quasar
//     post-quantum weighted quorum certificate. Every write boundary validates
//     the caller's Lease.Round against the highest admitted epoch and fails
//     closed on quorum loss or epoch regression.
//
// Subpackages compose on top of these zero-dependency core primitives:
//
//   - github.com/hanzoai/ha/topology  — node admission, liveness, fault domains,
//     and explicit CFT (2/3, 3/5) vs BFT (3/4, 4/5, HIP-0125 5/7) quorum profiles.
//   - github.com/hanzoai/ha/quasarha  — native Lux Quasar PQ consensus
//     (ML-DSA-65 WeightedQuorumCert & QuasarFinalityMessage) across all domains.
//   - github.com/hanzoai/ha/lease     — shared fenced writer leases with atomic
//     CAS election, TTL renewal, quorum-loss fail-closed, and epoch fencing.
//   - github.com/hanzoai/ha/kine      — Kubernetes / hanzoai/kine KV.Txn CAS
//     compatibility adapter.
//   - github.com/hanzoai/ha/ingress   — dynamic L4/L7 routing provider so
//     hanzo-ingress absorbs and replaces hanzo-ha-proxy.
//   - github.com/hanzoai/ha/adapters  — domain coordinators for SQL (PG18),
//     Hanzo KV, S3, Datastore, Base, Cloud, and Blockchain chains
//     (hanzod/luxd/zood).
package ha
