# Hanzo HA (`github.com/hanzoai/ha`)

[![Open in Hanzo](https://hanzo.app/badges/open-in-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/ha&ref=main&action=open) [![Edit with Hanzo](https://hanzo.app/badges/edit-with-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/ha&ref=main&action=edit) [![Deploy with Hanzo](https://hanzo.app/badges/deploy-with-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/ha&ref=main&action=deploy)

**Hanzo HA v1** is Hanzo's canonical high-availability coordination module backed by **native Lux Quasar post-quantum consensus** (`github.com/luxfi/consensus/protocol/quasar`), with **`hanzoai/kine`** retained as the Kubernetes compatibility adapter.

It secures **Cloud**, **Ingress / Network** (providing a dynamic Quasar-fenced L4/L7 routing provider so `hanzo-ingress` absorbs and replaces `hanzo-ha-proxy`), **Data Planes** (**SQL**, **Hanzo KV**, **S3**, **Datastore**, **Base**), and **Blockchain Chains** (`hanzod`, `luxd`, `zood`).

---

## Core Architectural Invariants

1. **Rendezvous hashing is strictly for placement preferences — NEVER write authority during partitions.**
   `ha.Owner`, `ha.IsOwner`, `ha.Replicas`, and `ha.RankPreferences` are deterministic, view-independent Highest-Random-Weight (HRW) placement preference primitives (`PlacementPreference.Authoritative == false`). Authoritative single-writer safety ALWAYS requires a quorum-backed, monotonically fenced `ha.Lease` (`Round` / `WriterEpoch`) verified at the storage/routing boundary (`ha.EpochFence`).
2. **Explicit CFT vs BFT quorum math (never conflated, never weakened).**
   - **CFT control-plane profiles:** `topology.ProfileCFT3` (`2/3` CFT, `f=1`), `topology.ProfileCFT5` (`3/5` CFT, `f=2`).
   - **BFT finality profiles:** `topology.ProfileBFT4` (`3/4` BFT, `f=1`), `topology.ProfileBFT5` (`4/5` BFT, `f=1`), and **`topology.ProfileBFT7HIP0125`** (HIP-0125 7-voter `5/7` BFT finality, `f=2`).
   - Strict fault-domain enforcement blocks broken placements such as `2-2-1` across 3 hosts for 5-voter BFT.
3. **Native Lux Quasar Post-Quantum Consensus (`github.com/luxfi/consensus/protocol/quasar`).**
   Every writer lease grant, failover epoch transition, ingress route update, and chain checkpoint can be certified by a real FIPS 204 **ML-DSA-65** `quasar.WeightedQuorumCert` verified against a committed `quasar.WeightedValidatorSet` Merkle root, pinned `MinThreshold` floor, and domain-separated `quasar.QuorumMessageEnvelope` + `quasar.QuasarFinalityMessage`.
4. **Fail-Closed Safety Everywhere.**
   Quorum loss (`ErrQuorumLost`), stale/regressive epochs (`ErrStaleRound` / `ErrStaleEpoch`), invalid Quasar certs (`ErrCertInvalid`), missing SQL `FinancialSyncStrict` sync standbys (without an audited time-bounded override), or unverified outgoing-primary fencing abort immediately rather than risking split-brain writes.

---

## Package Map

| Package | Responsibility |
|---|---|
| `github.com/hanzoai/ha` | Zero-dependency core primitives: `Member`, `Membership`, `Static`, `Owner`/`IsOwner`/`Replicas`, `PlacementPreference`/`RankPreferences` (non-authoritative), `Round`, `Lease`, `Leases`, `StaticLeases`, `EpochFence`. |
| `github.com/hanzoai/ha/topology` | Node admission, liveness TTL tracking, fault-domain validation (`ValidatePlacement`), explicit CFT (`ProfileCFT3`, `ProfileCFT5`) vs BFT (`ProfileBFT4`, `ProfileBFT5`, `ProfileBFT7HIP0125`) profiles, fail-closed `Cluster` implementing `ha.Membership`. |
| `github.com/hanzoai/ha/quasarha` | Native Lux Quasar PQ consensus (`github.com/luxfi/consensus/protocol/quasar`): domain-separated `Authority` (`DomainCloud`, `DomainIngress`, `DomainDataSQL`, `DomainDataKV`, `DomainDataS3`, `DomainDataDatastore`, `DomainDataBase`, `DomainChain`), ML-DSA-65 `WeightedQuorumCert` + `QuasarFinalityMessage`, `LeaseProvider` implementing `ha.Leases`. |
| `github.com/hanzoai/ha/lease` | Shared fenced writer-lease engine: `Store`, `MemoryStore`, `QuorumStore` (CFT/BFT multi-peer CAS), `Elector` (atomic CAS bootstrap/renewal/takeover, monotonic epochs, fail-closed on quorum loss, optional Quasar PQ cert binding, implements `ha.Leases`). |
| `github.com/hanzoai/ha/kine` | Kubernetes / `hanzoai/kine` compatibility adapter (`etcd/client/v3` `KV.Txn` `ModRevision` CAS implementing `lease.Store`). |
| `github.com/hanzoai/ha/ingress` | Quasar-fenced dynamic L4/L7 routing provider (`DynamicProvider`, `Snapshot`, `EpochConnectionTracker`, PG/Hanzo KV/HTTP/TCP probes) so `hanzo-ingress` absorbs and replaces `hanzo-ha-proxy`. |
| `github.com/hanzoai/ha/adapters` | Domain coordinators: `SQLCoordinator` (PG18 `PostgresFencer` + `FinancialSyncStrict`), `KVCoordinator` (Hanzo KV `hanzoai/kv` Sentinel quorum + fenced master handoff), `S3Coordinator`, `DatastoreCoordinator`, `BaseCoordinator`, `CloudCoordinator`, and `ChainCoordinator` (`hanzod`/`luxd`/`zood` BFT validator lifecycle, placement, and Quasar PQ checkpoints). |

---

## Quick Start

```go
import (
    "github.com/hanzoai/ha"
    "github.com/hanzoai/ha/lease"
    "github.com/hanzoai/ha/quasarha"
    "github.com/hanzoai/ha/topology"
)

// 1. Advisory Rendezvous placement preference (NEVER authoritative alone).
pref, _ := ha.RankPreferences("/hanzo/ha/pg/writer", members, 0)

// 2. Native Quasar PQ Authority (explicitly select 2/3 CFT vs 5/7 HIP-0125 BFT).
auth, _ := quasarha.NewAuthority(quasarha.AuthorityConfig{
    Domain:  quasarha.DomainDataSQL,
    Profile: topology.ProfileCFT3,
    Voters:  voters,
})

// 3. Fenced writer-lease Elector backed by QuorumStore or kine.Store + Quasar PQ certs.
elector, _ := lease.NewElector(lease.ElectorConfig{
    Store:     quorumStore, // or kine.NewStore(...)
    Key:       "/hanzo/ha/pg/writer",
    Self:      selfMember,
    Peers:     members,
    Authority: auth,
})
fencedLease, err := elector.Acquire(ctx, "/hanzo/ha/pg/writer")
```

## Verification

```bash
go build ./...
go vet ./...
go test -race -count=1 ./...
```

Apache-2.0.
