# LLM.md — Hanzo HA (`github.com/hanzoai/ha`)

`github.com/hanzoai/ha` is the canonical **Hanzo HA v1** coordination repository backed by **native Lux Quasar post-quantum consensus** (`lux.network/consensus/protocol/quasar`), with **`hanzoai/kine`** retained as the Kubernetes compatibility adapter.

`LLM.md` is the canonical AI instruction file; `AGENTS.md`, `CLAUDE.md`, and `GEMINI.md` are local symlinks to `LLM.md` (gitignored per repo convention).

## Non-Negotiable Architecture Rules

1. **Naming:** Always use **Hanzo KV** (`hanzoai/kv`). Never use third-party cache fork names.
2. **Quorum Honesty:** NEVER conflate 3-node `2/3` CFT control-plane quorum (`topology.ProfileCFT3`) with HIP-0125's 7-voter `5/7` BFT finality (`topology.ProfileBFT7HIP0125`). Reject weakened thresholds (`2Q - N <= f` for BFT) and reject broken fault-domain placements such as `2-2-1` across 3 hosts for 5-voter BFT.
3. **Rendezvous Placement vs Write Authority:** `ha.Owner`, `ha.IsOwner`, `ha.Replicas`, and `ha.RankPreferences` are STRICTLY for advisory placement preferences / pre-warm ordering (`PlacementPreference.Authoritative == false`). They are coordination-free and non-authoritative during partitions. Write authority MUST come from a quorum-fenced `ha.Lease` (`lease.Elector` / `quasarha.Authority`) validated by `ha.EpochFence`.
4. **Kill `hanzo-ha-proxy` via `hanzo-ingress`:** Dynamic L4/L7 routing lives in `github.com/hanzoai/ha/ingress` (`DynamicProvider`, `Snapshot`, `EpochConnectionTracker`, PG/Hanzo KV/HTTP/TCP probes) so `hanzo-ingress` absorbs all TCP/HTTP HA failover and connection epoch fencing natively.
5. **Fail-Closed Everywhere:** On quorum loss (`ErrQuorumLost`), stale/regressive epoch (`ErrStaleRound` / `ErrStaleEpoch`), invalid Quasar PQ cert (`ErrCertInvalid`), ledger tampering (`ledger.ErrIntegrityFailure`), missing SQL `FinancialSyncStrict` standby without an audited override, or unverified outgoing primary fencing, ALWAYS fail closed.
6. **Immutable Quasar State Ledger (`ledger/`):** Every certified writer lease grant, failover, fencing proof, demotion, and membership transition can be appended to the hash-chained Quasar blockchain state ledger (`hanzo.ai/ha/ledger`) backed by create-only CAS (`ModRevision == 0` at `/hanzo/ha/ledger/blocks/<20-digit-height>`) and a CAS head pointer (`/hanzo/ha/ledger/head`). `Ledger.Verify` walks `1..head` fail-closed over contiguous heights, `PrevHash`, deterministic `StateRoot`, `BlockHash`, and ML-DSA-65 `QuasarCert` signatures, and `Ledger.StateAt` replays exact historical state at any height.
7. **Sentinel-Free Native Quasar KV (`adapters/kv.go`):** `KVCoordinator` defaults to `NativeQuasar=true` whenever `Sentinels` is empty, and supports `StrictQuasar: true` (rejecting any legacy Redis Sentinel address or `QuerySentinel` callback fail-closed with `ErrLegacyConsensusForbidden`), executing master discovery (`DiscoverNativeMaster`), election/failover (`ElectMaster`), epoch fencing (`VerifyMasterEpoch`), and optional immutable `ledger.Ledger` recording strictly via Quasar consensus without Redis Sentinel.
8. **Canonical 9-Plane Network Registry & Pure PQ-TLS Kine (`adapters/dataplane.go`, `kine/kine.go`, `adapters/services.go`):** The 4 core data planes (`sql`, `kv`, `s3`, `datastore` via `CanonicalDataPlanes()`) and all 9 unified Quasar HA network planes (`sql`, `kv`, `s3`, `datastore`, `pubsub`, `git`, `zt`, `cd`, `bridge` via `CanonicalNetworkPlanes()`, `NetworkPlaneByName`, `NetworkPlaneByDomain`) share the same `lease.Elector` + `ha.EpochFence` + `quasarha.Authority` (ML-DSA-65) contract. `kine.PQTLSConfig` pins TLS 1.3 with `[]tls.CurveID{tls.MLKEM1024, tls.X25519MLKEM768}` and fail-closed `VerifyConnection` curve enforcement; `kine.PurePQTLSConfig` (`Config.PurePQ: true`) pins `[]tls.CurveID{tls.MLKEM1024}` AND enforces FIPS 204 `x509.MLDSA` (`ML-DSA-44/65/87`) on all peer certificates (zero classical curves/certs); `RequirePQ: true` / `PurePQ: true` fail closed with `kine.ErrPQConfigRequired` if `TLSConfig == nil`. `DatastoreCoordinator` enforces replication-lag gated promotion (`VerifyPromotionReady`, `PromoteWriter`) and fail-closed read-only fencing (`DemoteWriter`, `DatastoreFenceHook`); `S3Coordinator` provides `DemoteOnQuorumLoss()` and `CurrentEpoch()`.

## Package Layout & Import DAG

```
ha (root, zero external deps)
  └── topology       (node admission, liveness, fault domains, CFT vs BFT profiles)
        └── quasarha (lux.network/consensus/protocol/quasar ML-DSA-65 WeightedQuorumCert)
              └── lease    (QuorumStore, MemoryStore, Elector CAS + monotonic epochs + Quasar certs)
                    ├── ledger   (immutable hash-chained Quasar state ledger, StateRoot, Verify, StateAt)
                    ├── kine     (hanzoai/kine etcd v3 KV.Txn ModRevision CAS adapter)
                    ├── quasar   (Unified Quasar + StateMachine + AnchorObserver(36963) + LeaseStore; BLS-12-381+ML-DSA-65 over Pure-PQ ZAP v1.2.14, group-commit batching, lossless WAL rotation, ReadIndex, O(1) StateHash)
                    │     ├── raft         (Thin stateless Raft drop-in FSM/Node adaptor over quasar.Quasar)
                    │     └── keeper       (Thin stateless ZooKeeper/ClickHouse Keeper :9181 wire + TreeStateMachine over quasar.Quasar; ZERO Raft/NuRaft; served by `cmd/quasar`)
                    ├── ingress  (DynamicProvider + EpochConnectionTracker for hanzo-ingress)
                    └── adapters (SQL PG18 + Ledger, Hanzo KV Native Quasar & Sentinel + Ledger, S3, Datastore, Base, Cloud, Chain hanzod/luxd/zood)
```

## Domains Secured by Quasar (`quasarha.Domain`)

- `DomainCloud` (`0x48410001`) — Cloud API/gateway singletons, billing sweep, KMS rotation
- `DomainIngress` (`0x48410002`) — `hanzo-ingress` dynamic pinned-writer routes & connection epoch fencing
- `DomainDataSQL` (`0x48410003`) — PostgreSQL 18 primary failover, `PostgresFencer`, `FinancialSyncStrict`
- `DomainDataKV` (`0x48410004`) — Hanzo KV (`hanzoai/kv`) Sentinel-free native Quasar election/failover, legacy Sentinel quorum, fenced master handoff & ledger recording
- `DomainDataS3` (`0x48410005`) — Hanzo S3 filer/master metadata & erasure placement preferences
- `DomainDataDatastore` (`0x48410006`) — Hanzo Datastore shard leader & DDL epoch fencing
- `DomainDataBase` (`0x48410007`) — Hanzo Base per-org VFS writer leases & locality
- `DomainChain` (`0x48410008`) — `hanzod` / `luxd` / `zood` BFT validator lifecycle, placement & Quasar PQ checkpoints
- `DomainGit` (`0x48410009`) — Hanzo Git active writer lease (`/hanzo/ha/git/writer`, ZAP 3030)
- `DomainZT` (`0x4841000A`) — Hanzo Zero-Trust controller leader (`/hanzo/ha/zt/controller`, ZAP 1280)
- `DomainPubSub` (`0x4841000B`) — Hanzo PubSub JetStream/broker leader (`/hanzo/ha/pubsub/leader`, ZAP 4222)
- `DomainCD` (`0x4841000C`) — Hanzo CD continuous delivery controller (`/hanzo/ha/cd/controller`, ZAP 8081)
- `DomainBridge` (`0x4841000D`) — Hanzo Bridge cross-chain writer lease (`/hanzo/ha/bridge/writer`, ZAP 9658)

## Quasar durability and identity (`quasar/`, `keeper/`, `cmd/quasar/`)

- **Acceptor.** A member fsyncs a proposal (`quasar.wal` record type 2) before it signs; one accepted proposal per height; the leader returns success only on a threshold of signatures, so every success is on a quorum's disks. Any failure after a proposal is sent returns `ErrOutcomeUnknown` (callers must not retry it as a new write). A new leader commits the proposal it inherited before it serves a read. Replay keeps the proposal of the highest epoch for the next height; compaction re-records it under the promise lock.
- **Forward.** A follower sends a client write to the leader once. The leader starts the proposal before it acknowledges, so once the frame may be on the wire every failure is `ErrOutcomeUnknown`; only a call that never left (`errNotSent`: busy peer, no connection) is retried against the next leader.
- **Vote.** `(epoch, votedFor)` lives in `quasar.state`, fsynced before a vote is granted, a leader is followed, or an epoch is adopted. A member signs a proposal only from the leader it voted for in that epoch. A leader's heartbeat at the member's own epoch moves any vote to that leader (a member that voted for a candidate that lost still signs for the winner); the winner's quorum is complete before its first heartbeat, so the moved vote was never in it. A candidate must be at least as current as the voter, by (accepted height, epoch of the last entry). A node leads only the epoch it won in `tryElect`: `leaderID` names this node only there (and in a one-member cluster), a leader hint from a peer (read or forward answer) never names the asker as its own leader, and `setTerm` ends the leadership of any change to `(epoch, votedFor)`, so a node never heartbeats an epoch it did not win.
- **Identity.** A peer is the ZAP sender, never a name in a payload, and the TLS leaf CN must name a validator. The ZAP handshake id is self-declared and not bound to the CN in the transport; a compromised member can still claim leadership as itself, and a vote proof on the heartbeat would close that.
- **Empty members.** A node with no log and no word from a peer that has one does not vote or lead; it syncs from any peer with height above zero, and a fresh cluster bootstraps only when every member answers empty.
- **Storage failure.** A WAL write or sync failure is sticky and halts the node (`/healthz` 503, `ErrHalted`). Replay fails on a gap in heights or a broken `PrevHash` chain. A snapshot can never replace a newer one (`walTicket`), and an install writes its snapshot before the new height is visible. A state-hash mismatch marks the member `diverged`: it applies no entry (so its height holds still for the snapshot to reach), answers no linearizable read, reports not Ready and stands for no election until a snapshot replaces its state. The resync never installs a snapshot below the member's own height: the sync handler serves a cached snapshot only at or above the requester's `FromHeight` (else it builds a fresh one), and the installer re-checks under `applyMu`. A durable write slower than a heartbeat is logged (`quasar durable write is slow`); the follower's connection answers nothing while it waits.
- **Upgrade.** `keeper.upgradeLegacy` converts a v1.2.4 data directory at open and keeps the old files in `legacy/` (snapshot moved first and its directory entry synced before any log moves; a retry after an interrupted move replays the old files from `legacy/` and the directory, checks the new snapshot is exactly their state and finishes the moves, and refuses if it is not; `quasar upgrade --data-dir <copy>` runs the conversion on a copy and prints the height and state hash); the wire has a magic prefix, so v1.2.4 and this build never form a quorum, and the roll is a stop and start (runbook `lan-ha.md`).
- **Keys.** `cmd/quasar` reads each member's seed, certificate and key from Hanzo KMS as the pod's IAM workload identity: `workload.Pod` exchanges the projected token at `/var/run/secrets/hanzo/iam/token` (`HANZO_SA_TOKEN`, `HANZO_IAM_URL`), then `GET /v1/kms/secrets/<path>/<name>?env=prod` (`/quasar/members/<id>/{seed,tls.crt,tls.key}`, `/quasar/shared/{ca.crt,validators}`; the org comes from the token, and a KMS grant must name the holder); `quasar pki` and `quasar identity` produce what goes there. Writes outside the client protocol (`/admin/import-batch`) are on `127.0.0.1:8081` only.
- **Image.** `Dockerfile` builds `cmd/quasar` statically into a `scratch` image (uid 65532, entrypoint `/quasar`, ports 9181 client, 9234 peer, 8080 admin); `hanzo.yml` `images:` publishes `ghcr.io/hanzoai/quasar` for `linux/amd64` and `linux/arm64` from a `v*` tag, and universe pins the digest.
- **Tests.** `quasar/safety_test.go` and `durable_test.go` hold the interleavings; `keeper/testdata/v1.2.4` was written by the v1.2.4 engine itself; its `quasarkeeper.snap` and `quasarkeeper.wal` are the file names that release used, and `keeper.upgradeLegacy` reads them by those names.

## Testing Gate (`hanzo.yml`)

```bash
go build ./...
go vet ./...
go test -race -count=1 ./...
```

Update THIS file for notes; do not add scratch summary files.
