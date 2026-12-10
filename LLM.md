# LLM.md — Hanzo HA (`github.com/hanzoai/ha`)

`github.com/hanzoai/ha` is the canonical **Hanzo HA v1** coordination repository backed by **native Lux Quasar post-quantum consensus** (`github.com/luxfi/consensus/protocol/quasar`), with **`hanzoai/kine`** retained as the Kubernetes compatibility adapter.

`LLM.md` is the canonical AI instruction file; `AGENTS.md`, `CLAUDE.md`, and `GEMINI.md` are local symlinks to `LLM.md` (gitignored per repo convention).

## Non-Negotiable Architecture Rules

1. **Naming:** Always use **Hanzo KV** (`hanzoai/kv`). Never use third-party cache fork names.
2. **Quorum Honesty:** NEVER conflate 3-node `2/3` CFT control-plane quorum (`topology.ProfileCFT3`) with HIP-0125's 7-voter `5/7` BFT finality (`topology.ProfileBFT7HIP0125`). Reject weakened thresholds (`2Q - N <= f` for BFT) and reject broken fault-domain placements such as `2-2-1` across 3 hosts for 5-voter BFT.
3. **Rendezvous Placement vs Write Authority:** `ha.Owner`, `ha.IsOwner`, `ha.Replicas`, and `ha.RankPreferences` are STRICTLY for advisory placement preferences / pre-warm ordering (`PlacementPreference.Authoritative == false`). They are coordination-free and non-authoritative during partitions. Write authority MUST come from a quorum-fenced `ha.Lease` (`lease.Elector` / `quasarha.Authority`) validated by `ha.EpochFence`.
4. **Kill `hanzo-ha-proxy` via `hanzo-ingress`:** Dynamic L4/L7 routing lives in `github.com/hanzoai/ha/ingress` (`DynamicProvider`, `Snapshot`, `EpochConnectionTracker`, PG/Hanzo KV/HTTP/TCP probes) so `hanzo-ingress` absorbs all TCP/HTTP HA failover and connection epoch fencing natively.
5. **Fail-Closed Everywhere:** On quorum loss (`ErrQuorumLost`), stale/regressive epoch (`ErrStaleRound` / `ErrStaleEpoch`), invalid Quasar PQ cert (`ErrCertInvalid`), missing SQL `FinancialSyncStrict` standby without an audited override, or unverified outgoing primary fencing, ALWAYS fail closed.

## Package Layout & Import DAG

```
ha (root, zero external deps)
  └── topology       (node admission, liveness, fault domains, CFT vs BFT profiles)
        └── quasarha (github.com/luxfi/consensus/protocol/quasar ML-DSA-65 WeightedQuorumCert)
              └── lease   (QuorumStore, MemoryStore, Elector CAS + monotonic epochs + Quasar certs)
                    ├── kine     (hanzoai/kine etcd v3 KV.Txn ModRevision CAS adapter)
                    ├── ingress  (DynamicProvider + EpochConnectionTracker for hanzo-ingress)
                    └── adapters (SQL PG18, Hanzo KV, S3, Datastore, Base, Cloud, Chain hanzod/luxd/zood)
```

## Domains Secured by Quasar (`quasarha.Domain`)

- `DomainCloud` (`0x48410001`) — Cloud API/gateway singletons, billing sweep, KMS rotation
- `DomainIngress` (`0x48410002`) — `hanzo-ingress` dynamic pinned-writer routes & connection epoch fencing
- `DomainDataSQL` (`0x48410003`) — PostgreSQL 18 primary failover, `PostgresFencer`, `FinancialSyncStrict`
- `DomainDataKV` (`0x48410004`) — Hanzo KV (`hanzoai/kv`) Sentinel quorum & fenced master handoff
- `DomainDataS3` (`0x48410005`) — Hanzo S3 filer/master metadata & erasure placement preferences
- `DomainDataDatastore` (`0x48410006`) — Hanzo Datastore shard leader & DDL epoch fencing
- `DomainDataBase` (`0x48410007`) — Hanzo Base per-org VFS writer leases & locality
- `DomainChain` (`0x48410008`) — `hanzod` / `luxd` / `zood` BFT validator lifecycle, placement & Quasar PQ checkpoints

## Testing Gate (`hanzo.yml`)

```bash
go build ./...
go vet ./...
go test -race -count=1 ./...
```

Update THIS file for notes; do not add scratch summary files.
