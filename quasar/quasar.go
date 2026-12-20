// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasar

import (
	"bytes"
	"context"
	stdmldsa "crypto/mldsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	luxquasar "lux.network/consensus/protocol/quasar"
	"lux.network/crypto/bls"
	"lux.network/zap"

	"hanzo.ai/ha/kine"
	"hanzo.ai/ha/quasarha"
)

// Quasar ZAP message opcodes (0x30 range, domain-isolated to unified Quasar).
const (
	ZAPOpPropose      uint16 = 0x30 // proposer -> validator: propose entry/batch for BLS+ML-DSA-65 vote
	ZAPOpFinalized    uint16 = 0x31 // proposer -> validator: broadcast finalized entry + QuasarCert
	ZAPOpSyncReq      uint16 = 0x32 // peer -> peer: catch-up request for entries or chunked snapshot
	ZAPOpForward      uint16 = 0x33 // follower -> proposer: async forward client mutation/batch
	ZAPOpViewChange   uint16 = 0x34 // candidate -> validator: Quasar epoch view-change vote
	ZAPOpHeartbeat    uint16 = 0x35 // proposer -> validator: liveness + height + StateHash
	ZAPOpForwardReply uint16 = 0x37 // proposer -> follower: correlated reply for ZAPOpForward
	ZAPOpReadIndex    uint16 = 0x38 // follower -> proposer: linearizable ReadIndex barrier
	ZAPOpPreVote      uint16 = 0x3E // candidate -> validator: non-binding election probe, changes no state
)

const (
	quasarFIPSContext       = "Hanzo/HA/Quasar/v1"
	defaultRPCTimeout       = 5 * time.Second
	defaultSnapshotInterval = 25000
	defaultMaxBatchSize     = 64
	syncSnapChunkBytes      = 512 * 1024 // 512 KiB binary snapshot pages per ZAP RPC
	syncMaxEntriesPerRPC    = 500
	syncMaxBytesPerRPC      = 8 << 20
	maxCachedSnapshots      = 2
	// finalizeQueueDepth bounds Finalized entries waiting for the applier; a
	// follower further behind than this catches up through sync instead.
	finalizeQueueDepth = 1024
	// finalizeWaitDivisor sets the longest a handler waits for the applier, as a
	// fraction of the heartbeat interval.
	finalizeWaitDivisor = 4
	// readyLagBound is the largest number of entries a follower may trail the
	// leader by and still report Ready.
	readyLagBound = 256
	// peerInflightMax bounds the calls outstanding to one peer per traffic
	// class. A peer that stops reading holds its connection's write lock and
	// every further call queues behind it without honouring its context; the
	// bound turns that queue into an immediate error, so a stalled peer costs
	// the sender a fixed number of goroutines.
	peerInflightMax = 32
)

// errNotSent marks a call that failed before any byte of its request could
// have reached the peer.
var errNotSent = errors.New("quasar: request not sent")

var errPeerBusy = fmt.Errorf("%w: peer has too many calls in flight", errNotSent)

// errSnapshotBehind marks a snapshot the node refused to install because it is
// below the node's own height.
var errSnapshotBehind = errors.New("quasar: snapshot is below this node's height")

// errDiverged marks an entry the node did not apply because its state differs
// from its leader's and a snapshot is on the way.
var errDiverged = errors.New("quasar: state diverged from the leader; resyncing")

// peerSlots holds the in-flight budgets for one peer: data for log replication
// (Propose, Finalized), control for everything else, so a replication backlog
// never starves heartbeats and votes.
type peerSlots struct {
	data    chan struct{}
	control chan struct{}
}

type parsedValidator struct {
	nodeID   string
	zapAddr  string
	blsPub   *bls.PublicKey
	mldsaPub *stdmldsa.PublicKey
}

type proposeReq struct {
	Epoch       uint64
	Height      uint64
	TimestampMs int64
	PrevHash    [32]byte
	Payload     []byte
	Batch       [][]byte
}

type proposeResp struct {
	OK       bool
	Err      string
	NodeID   string
	Epoch    uint64
	Height   uint64
	SigBLS   []byte
	SigMLDSA []byte
}

type finalizedAck struct {
	OK     bool
	Height uint64
	Err    string
}

type syncReq struct {
	FromHeight    uint64
	SnapOffset    int
	SnapHeight    uint64
	ForceSnapshot bool
}

type syncResp struct {
	NeedSnapshot bool
	// Building tells the requester the snapshot is being encoded and to ask again.
	Building      bool
	SnapHeight    uint64
	SnapEpoch     uint64
	SnapLastHash  [32]byte
	SnapStateHash [32]byte
	SnapOffset    int
	SnapTotal     int
	SnapChunk     []byte
	HasMore       bool
	Entries       []CommittedEntry
}

type forwardReq struct {
	ForwardID uint64
	Payload   []byte
	Batch     [][]byte
}

type forwardResp struct {
	ForwardID uint64
	OK        bool
	LeaderID  string
	Err       string
	Results   []Result
	Entry     *CommittedEntry
}

type viewChangeReq struct {
	Epoch uint64
	// Height and LastEpoch place the candidate's durable log: the height of its
	// last committed entry or accepted proposal and the epoch that wrote it.
	Height    uint64
	LastEpoch uint64
}

type viewChangeResp struct {
	Granted   bool
	NodeID    string
	Epoch     uint64
	Height    uint64
	LastEpoch uint64
	SigBLS    []byte
	SigMLDSA  []byte
}

type heartbeatReq struct {
	Epoch     uint64
	Height    uint64
	StateHash [32]byte
}

type heartbeatResp struct {
	OK        bool
	Epoch     uint64
	Height    uint64
	StateHash [32]byte
}

type readIndexResp struct {
	OK        bool
	LeaderID  string
	Epoch     uint64
	Height    uint64
	StateHash [32]byte
}

type cachedSnapEntry struct {
	meta      SnapshotMeta
	createdAt time.Time
}

type batchWaiter struct {
	payload []byte
	done    chan batchWaiterResult
}

type batchWaiterResult struct {
	res   Result
	entry CommittedEntry // the round that committed the payload
	err   error
}

// Quasar executes unified native Lux Quasar dual-layer PQ consensus
// (BLS-12-381 + FIPS 204 ML-DSA-65) over Pure-PQ mTLS ZAP for any deterministic
// StateMachine. Zero Raft, zero duplicated consensus logic across adaptors.
type Quasar struct {
	cfg           Config
	domain        quasarha.Domain
	chainID       uint32
	anchorChainID uint64
	keys          *ValidatorKeyPair
	validators    map[string]*parsedValidator
	valOrder      []string
	valRoot       [48]byte
	threshold     int
	maxBatchSize  int
	logger        *slog.Logger

	aggPKMu    sync.RWMutex
	aggPKCache map[string]*bls.PublicKey

	sm      StateMachine
	batchSM BatchStateMachine
	readSM  ReadableStateMachine
	wal     *walStore
	zapNode *zap.Node
	anchor  AnchorObserver

	watchMu   sync.RWMutex
	watchSubs map[string]struct{}

	proposeMu sync.Mutex // serializes leader proposals
	applyMu   sync.Mutex // serializes ALL state-machine transitions (apply, snapshot capture, snapshot install)
	// promiseMu serializes every decision over (epoch, votedFor, pending); see term.go.
	promiseMu sync.Mutex

	// Adaptive group-commit coalescing queue for concurrent Submit() callers.
	batchMu      sync.Mutex
	batchPending []*batchWaiter
	batchNotify  chan struct{}

	fwdMu       sync.Mutex
	nextFwdID   uint64
	pendingFwds map[uint64]chan forwardResp

	mu     sync.RWMutex
	epoch  uint64
	height uint64
	// votedFor is the candidate this node voted for in epoch ("" if none).
	votedFor string
	// lastEntryEpoch is the epoch of the last committed entry.
	lastEntryEpoch uint64
	// pending is the one proposal this node has durably accepted for height+1.
	pending *CommittedEntry
	// boot is set once every peer has answered and none holds any log.
	boot          bool
	lastHash      [32]byte
	lastStateHash [32]byte
	leaderID      string
	// legacyPeers are peers that sent the previous wire format, with the time.
	legacyPeers map[string]time.Time
	// lastLeaderPing is the latest evidence that a leader is alive: a message
	// from the leader on a follower, the send time of the latest heartbeat
	// round acknowledged by a quorum on the leader.
	lastLeaderPing   time.Time
	lastLeaderHeight uint64
	nextElection     time.Time // earliest time this node may start another election
	heightWaitCh     chan struct{}
	log              retainedLog
	walSinceCompact  uint64
	compactInFlight  atomic.Bool
	syncInFlight     atomic.Bool
	cachedSnapMu     sync.Mutex
	cachedSnaps      map[uint64]*cachedSnapEntry
	latestSnapHeight uint64
	closed           atomic.Bool
	haltedFlag       atomic.Bool
	snapBuilding     atomic.Bool

	// diverged is set when this node's state hash differs from its leader's at
	// the same height. Until a snapshot replaces the state the node applies no
	// entry, so its height stays put for the snapshot to reach, serves no read
	// and stands for no election.
	diverged atomic.Bool

	// slots is built once in New and read-only afterwards.
	slots map[string]*peerSlots

	// finCh carries Finalized entries to the applier goroutine, which verifies
	// and applies them in order; finTail is the height of the last entry queued.
	finCh   chan CommittedEntry
	finTail atomic.Uint64
	// finMu makes "check the tail, then queue" and "drain, then reset the tail"
	// atomic with respect to each other.
	finMu sync.Mutex

	onApply func(CommittedEntry)

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// New validates cfg, opens the segmented WAL/snapshot if DataDir is set,
// replays persisted state deterministically into cfg.StateMachine, and builds
// the Pure-PQ ZAP P2P transport.
func New(cfg Config) (*Quasar, error) {
	if cfg.NodeID == "" {
		return nil, errors.New("quasar: NodeID is required")
	}
	if cfg.Keys == nil {
		return nil, errors.New("quasar: ValidatorKeyPair is required")
	}
	if cfg.StateMachine == nil {
		return nil, errors.New("quasar: StateMachine is required")
	}
	if len(cfg.Validators) == 0 {
		cfg.Validators = []ValidatorIdentity{cfg.Keys.Identity()}
	}
	if cfg.PurePQ && cfg.TLSConfig == nil {
		return nil, kine.ErrPQConfigRequired
	}
	if cfg.Domain == "" {
		cfg.Domain = quasarha.DomainDataDatastore
	}
	if cfg.AnchorChainID == 0 {
		cfg.AnchorChainID = HanzoNetworkChainID
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = 150 * time.Millisecond
	}
	if cfg.ElectionTimeout <= 0 {
		cfg.ElectionTimeout = 900 * time.Millisecond
	}
	if cfg.SnapshotInterval == 0 {
		cfg.SnapshotInterval = defaultSnapshotInterval
	}
	if cfg.MaxBatchSize <= 0 {
		cfg.MaxBatchSize = defaultMaxBatchSize
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.ServiceType == "" {
		cfg.ServiceType = "_hanzo-quasar._tcp"
	}

	vals := make(map[string]*parsedValidator, len(cfg.Validators))
	order := make([]string, 0, len(cfg.Validators))
	for _, vi := range cfg.Validators {
		bpk, err := bls.PublicKeyFromCompressedBytes(vi.BLSPubKey)
		if err != nil {
			return nil, fmt.Errorf("quasar: parse BLS pubkey for %s: %w", vi.NodeID, err)
		}
		mpk, err := parseMLDSAPublic(vi.MLDSAPubKey)
		if err != nil {
			return nil, fmt.Errorf("quasar: parse ML-DSA-65 pubkey for %s: %w", vi.NodeID, err)
		}
		vals[vi.NodeID] = &parsedValidator{
			nodeID:   vi.NodeID,
			zapAddr:  vi.ZAPAddr,
			blsPub:   bpk,
			mldsaPub: mpk,
		}
		order = append(order, vi.NodeID)
	}
	sort.Strings(order)
	if _, ok := vals[cfg.NodeID]; !ok {
		return nil, fmt.Errorf("quasar: local NodeID %q missing from validator set", cfg.NodeID)
	}

	threshold := len(order)/2 + 1
	valRoot := computeValidatorSetRoot(order, vals)

	wal, err := openWAL(cfg.DataDir, cfg.WALSyncInterval)
	if err != nil {
		return nil, err
	}

	var (
		height         uint64
		epoch          uint64
		votedFor       string
		lastEntryEpoch uint64
		lastHash       [32]byte
		replayed       retainedLog
		pending        *CommittedEntry
	)
	batchSM, _ := cfg.StateMachine.(BatchStateMachine)
	readSM, _ := cfg.StateMachine.(ReadableStateMachine)
	if wal != nil {
		hs, herr := loadHardState(cfg.DataDir)
		if herr != nil {
			_ = wal.close()
			return nil, herr
		}
		snap, recs, lerr := wal.load()
		if lerr != nil {
			_ = wal.close()
			return nil, lerr
		}
		if snap != nil {
			if _, rerr := cfg.StateMachine.Restore(snap.Data); rerr != nil {
				_ = wal.close()
				return nil, fmt.Errorf("quasar: restore snapshot: %w", rerr)
			}
			height = snap.LastHeight
			lastEntryEpoch = snap.LastEpoch
			lastHash = snap.LastHash
			replayed.reset(snap.LastHeight)
		}
		now := time.Now()
		for _, rec := range recs {
			ent := rec.entry
			if ent.Height <= height {
				continue
			}
			if ent.Height != height+1 {
				_ = wal.close()
				return nil, fmt.Errorf("quasar: wal gap: record for height %d after height %d", ent.Height, height)
			}
			if rec.proposal {
				if pending == nil || ent.Epoch >= pending.Epoch {
					p := ent
					pending = &p
				}
				continue
			}
			if lastHash != ([32]byte{}) && ent.Cert.PrevHash != lastHash {
				_ = wal.close()
				return nil, fmt.Errorf("quasar: wal chain break at height %d", ent.Height)
			}
			applyEntryToSM(cfg.StateMachine, batchSM, ent)
			height = ent.Height
			lastEntryEpoch = ent.Epoch
			lastHash = ent.Cert.ValueHash
			replayed.push(ent, now)
			pending = nil
		}
		epoch, votedFor = hs.epoch, hs.votedFor
		if lastEntryEpoch > epoch {
			epoch, votedFor = lastEntryEpoch, ""
		}
		if pending != nil && pending.Epoch > epoch {
			epoch, votedFor = pending.Epoch, ""
		}
		if votedFor != "" {
			if _, ok := vals[votedFor]; !ok {
				_ = wal.close()
				return nil, fmt.Errorf("quasar: persisted vote for unknown validator %q", votedFor)
			}
		}
	}

	var tlsCfg *tls.Config
	if cfg.TLSConfig != nil {
		if cfg.PurePQ {
			tlsCfg = kine.PurePQTLSConfig(cfg.TLSConfig)
		} else {
			tlsCfg = kine.PQTLSConfig(cfg.TLSConfig)
		}
		if !cfg.ClientDoor {
			// Only validators may speak on the consensus port: the peer's
			// certificate must name a member of the validator set.
			prev := tlsCfg.VerifyConnection
			tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return errors.New("quasar: peer presented no certificate")
				}
				if _, ok := vals[cs.PeerCertificates[0].Subject.CommonName]; !ok {
					return fmt.Errorf("quasar: peer certificate %q is not a validator", cs.PeerCertificates[0].Subject.CommonName)
				}
				if prev != nil {
					return prev(cs)
				}
				return nil
			}
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	e := &Quasar{
		cfg:            cfg,
		domain:         cfg.Domain,
		chainID:        cfg.Domain.ChainID(),
		anchorChainID:  cfg.AnchorChainID,
		keys:           cfg.Keys,
		validators:     vals,
		valOrder:       order,
		valRoot:        valRoot,
		threshold:      threshold,
		maxBatchSize:   cfg.MaxBatchSize,
		logger:         cfg.Logger,
		aggPKCache:     make(map[string]*bls.PublicKey, 8),
		sm:             cfg.StateMachine,
		batchSM:        batchSM,
		readSM:         readSM,
		wal:            wal,
		anchor:         cfg.AnchorObserver,
		watchSubs:      make(map[string]struct{}),
		batchNotify:    make(chan struct{}, 1),
		epoch:          epoch,
		votedFor:       votedFor,
		lastEntryEpoch: lastEntryEpoch,
		pending:        pending,
		height:         height,
		lastHash:       lastHash,
		lastStateHash:  cfg.StateMachine.StateHash(),
		heightWaitCh:   make(chan struct{}),
		log:            replayed,
		finCh:          make(chan CommittedEntry, finalizeQueueDepth),
		slots:          make(map[string]*peerSlots, len(order)),
		cachedSnaps:    make(map[uint64]*cachedSnapEntry),
		pendingFwds:    make(map[uint64]chan forwardResp),
		ctx:            ctx,
		cancel:         cancel,
	}

	for _, id := range order {
		if id != cfg.NodeID {
			e.slots[id] = &peerSlots{
				data:    make(chan struct{}, peerInflightMax),
				control: make(chan struct{}, peerInflightMax),
			}
		}
	}

	if len(order) > 1 || cfg.ZAPAddr != "" {
		e.zapNode = zap.NewNode(zap.NodeConfig{
			NodeID:      cfg.NodeID,
			ServiceType: cfg.ServiceType,
			Address:     cfg.ZAPAddr,
			NoDiscovery: true,
			TLS:         tlsCfg,
			Logger:      cfg.Logger,
		})
		e.registerZAPHandlers()
	}

	return e, nil
}

// Start launches the Pure-PQ ZAP P2P transport, adaptive batch coalescer, and
// Quasar consensus loops.
func (e *Quasar) Start() error {
	if e.zapNode != nil {
		if err := e.zapNode.Start(); err != nil {
			return fmt.Errorf("quasar: start ZAP node: %w", err)
		}
	}

	if len(e.valOrder) == 1 {
		e.mu.Lock()
		if e.epoch == 0 {
			e.epoch = 1
		}
		e.leaderID = e.cfg.NodeID
		e.lastLeaderPing = time.Now()
		e.mu.Unlock()
	} else {
		e.mu.Lock()
		e.lastLeaderPing = time.Now()
		e.mu.Unlock()
		e.wg.Add(2)
		go e.consensusLoop()
		go e.finalizeLoop()
	}

	if e.maxBatchSize > 1 {
		e.wg.Add(1)
		go e.batchLoop()
	}
	return nil
}

// Stop gracefully shuts down the engine, ZAP transport, background workers, and WAL.
func (e *Quasar) Stop() {
	if !e.closed.CompareAndSwap(false, true) {
		return
	}
	e.cancel()
	if e.zapNode != nil {
		e.zapNode.Stop()
	}
	e.wg.Wait()
	// Drain any pending batch waiters fail-closed.
	e.batchMu.Lock()
	for _, w := range e.batchPending {
		w.done <- batchWaiterResult{err: ErrClosed}
	}
	e.batchPending = nil
	e.batchMu.Unlock()

	if e.wal != nil {
		_ = e.wal.close()
	}
}

// SetOnApply registers an optional callback invoked after each committed entry is applied.
func (e *Quasar) SetOnApply(fn func(CommittedEntry)) {
	e.applyMu.Lock()
	e.onApply = fn
	e.applyMu.Unlock()
}

// ValOrder returns a copy of the sorted validator node IDs.
func (e *Quasar) ValOrder() []string {
	out := make([]string, len(e.valOrder))
	copy(out, e.valOrder)
	return out
}

// StateMachine returns the engine's deterministic state machine.
func (e *Quasar) StateMachine() StateMachine { return e.sm }

// LastCommittedEntry returns the most recently committed entry in memory, if any.
func (e *Quasar) LastCommittedEntry() (CommittedEntry, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.log.last()
}

// RefreshStateHash atomically syncs the published StateHash from the underlying
// StateMachine under applyMu and mu (used by fault-injection tests and manual
// cold-start snapshot imports).
func (e *Quasar) RefreshStateHash() [32]byte {
	e.applyMu.Lock()
	sh := e.sm.StateHash()
	e.mu.Lock()
	e.lastStateHash = sh
	e.mu.Unlock()
	e.applyMu.Unlock()
	return sh
}

// Status returns a consistent point-in-time snapshot of node health and crypto posture.
func (e *Quasar) Status() StatusSnapshot {
	e.mu.RLock()
	defer e.mu.RUnlock()
	sh := e.lastStateHash
	healthy := e.healthyLocked()
	lag := e.lagLocked()
	boot := e.bootstrappedLocked()
	halted := e.halted()
	var legacy []string
	for p, at := range e.legacyPeers {
		if time.Since(at) <= legacyPeerTTL {
			legacy = append(legacy, p)
		}
	}
	sort.Strings(legacy)
	undriven := e.leaderID == e.cfg.NodeID && e.inheritedLocked()
	return StatusSnapshot{
		NodeID:        e.cfg.NodeID,
		LeaderID:      e.leaderID,
		IsLeader:      e.leaderID == e.cfg.NodeID,
		Epoch:         e.epoch,
		Height:        e.height,
		StateHash:     hex.EncodeToString(sh[:]),
		Validators:    len(e.valOrder),
		Threshold:     e.threshold,
		QuorumHealthy: healthy,
		Lag:           lag,
		Ready:         healthy && lag <= readyLagBound && boot && !halted && len(legacy) == 0 && !undriven && !e.diverged.Load(),
		Halted:        halted,
		Empty:         !boot,
		LegacyPeers:   legacy,
		PurePQ:        e.cfg.PurePQ,
		Crypto:        "Quasar(BLS-12-381+ML-DSA-65)/ZAP-MLKEM1024",
		Domain:        e.domain,
		AnchorChainID: e.anchorChainID,
	}
}

// healthyLocked reports whether this node holds evidence of a live leader
// within one election timeout. The window is time-based, so a single failed
// RPC never flips it. e.mu must be held.
func (e *Quasar) healthyLocked() bool {
	if e.closed.Load() || e.halted() {
		return false
	}
	if len(e.valOrder) == 1 {
		return true
	}
	return e.leaderID != "" && time.Since(e.lastLeaderPing) <= e.cfg.ElectionTimeout
}

// lagLocked is how many entries this follower trails the leader by, zero on
// the leader. e.mu must be held.
func (e *Quasar) lagLocked() uint64 {
	if e.leaderID == e.cfg.NodeID || e.lastLeaderHeight <= e.height {
		return 0
	}
	return e.lastLeaderHeight - e.height
}

// leaderLiveLocked reports whether a leader, possibly this node, has been
// heard from within one election timeout. Voters refuse to depose it. e.mu
// must be held.
func (e *Quasar) leaderLiveLocked() bool {
	return e.leaderID != "" && time.Since(e.lastLeaderPing) < e.cfg.ElectionTimeout
}

// noteQuorum records quorum evidence observed for a round that started at at.
func (e *Quasar) noteQuorum(at time.Time) {
	e.mu.Lock()
	if at.After(e.lastLeaderPing) {
		e.lastLeaderPing = at
	}
	e.mu.Unlock()
}

// waitApplied blocks until height h is applied or d elapses and returns the
// applied height.
func (e *Quasar) waitApplied(h uint64, d time.Duration) uint64 {
	timer := time.NewTimer(d)
	defer timer.Stop()
	for {
		e.mu.RLock()
		cur, ch := e.height, e.heightWaitCh
		e.mu.RUnlock()
		if cur >= h {
			return cur
		}
		select {
		case <-ch:
		case <-timer.C:
			return cur
		case <-e.ctx.Done():
			return cur
		}
	}
}

// WaitForLeader blocks until a Quasar proposer is elected or ctx expires.
func (e *Quasar) WaitForLeader(ctx context.Context) (string, error) {
	ticker := time.NewTicker(15 * time.Millisecond)
	defer ticker.Stop()
	for {
		e.mu.RLock()
		lid := e.leaderID
		healthy := e.healthyLocked()
		e.mu.RUnlock()
		if lid != "" && healthy {
			return lid, nil
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-e.ctx.Done():
			return "", ErrClosed
		case <-ticker.C:
		}
	}
}

// Submit submits a single opaque mutation payload through unified Quasar PQ
// consensus. When multiple goroutines submit concurrently on the leader,
// Submit opportunistically coalesces them into a single group-commit Quasar
// round (amortizing BLS-12-381 + ML-DSA-65 signing and ZAP RPCs).
func (e *Quasar) Submit(ctx context.Context, payload []byte) (Result, error) {
	if e.closed.Load() {
		return Result{}, ErrClosed
	}
	if e.halted() {
		return Result{}, ErrHalted
	}

	// Fast path on leader with adaptive group-commit coalescing.
	if e.coalesces() {
		w := e.enqueue(payload)
		select {
		case out := <-w.done:
			if out.err == nil || !errors.Is(out.err, ErrNotLeader) {
				return out.res, out.err
			}
			// Leader stepped down mid-batch; fall through to standard retry/forward loop.
		case <-ctx.Done():
			return Result{}, ctx.Err()
		case <-e.ctx.Done():
			return Result{}, ErrClosed
		}
	}

	results, err := e.SubmitBatch(ctx, [][]byte{payload})
	if err != nil {
		return Result{}, err
	}
	if len(results) == 0 {
		return Result{}, nil
	}
	return results[0], nil
}

// coalesces reports whether a single-payload write on this node joins the
// group commit: only the leader batches, and only when batching is enabled.
func (e *Quasar) coalesces() bool {
	return e.maxBatchSize > 1 && e.currentLeader() == e.cfg.NodeID
}

// enqueue queues payload for the next group-commit round and wakes batchLoop.
func (e *Quasar) enqueue(payload []byte) *batchWaiter {
	w := &batchWaiter{
		payload: payload,
		done:    make(chan batchWaiterResult, 1),
	}
	e.batchMu.Lock()
	e.batchPending = append(e.batchPending, w)
	e.batchMu.Unlock()
	select {
	case e.batchNotify <- struct{}{}:
	default:
	}
	return w
}

// dequeue removes w if batchLoop has not taken it yet, reporting whether it did.
func (e *Quasar) dequeue(w *batchWaiter) bool {
	e.batchMu.Lock()
	defer e.batchMu.Unlock()
	for i, q := range e.batchPending {
		if q == w {
			e.batchPending = append(e.batchPending[:i], e.batchPending[i+1:]...)
			return true
		}
	}
	return false
}

// proposeForwarded commits a forwarded request on the leader. A single payload
// joins the same group commit as local writes; a multi-payload batch keeps its
// own round so its payloads commit together and in order. A write still queued
// at the bound was never proposed, so it is withdrawn and reported as quorum
// lost (the follower may retry it); one already taken is awaited, since its
// round is bounded by batchLoop and may have been sent.
func (e *Quasar) proposeForwarded(payloads [][]byte) ([]Result, CommittedEntry, error) {
	const bound = 4 * time.Second
	if len(payloads) != 1 || e.maxBatchSize <= 1 {
		pctx, pcancel := context.WithTimeout(e.ctx, bound)
		defer pcancel()
		return e.proposeAsLeader(pctx, payloads)
	}
	w := e.enqueue(payloads[0])
	timer := time.NewTimer(bound)
	defer timer.Stop()
	select {
	case out := <-w.done:
		if out.err != nil {
			return nil, CommittedEntry{}, out.err
		}
		return []Result{out.res}, out.entry, nil
	case <-timer.C:
		if e.dequeue(w) {
			return nil, CommittedEntry{}, ErrQuorumLost
		}
	case <-e.ctx.Done():
		if e.dequeue(w) {
			return nil, CommittedEntry{}, ErrClosed
		}
	}
	out := <-w.done
	if out.err != nil {
		return nil, CommittedEntry{}, out.err
	}
	return []Result{out.res}, out.entry, nil
}

// SubmitBatch commits payloads atomically in ONE Quasar PQ consensus round
// (single BLS-12-381 + ML-DSA-65 quorum certificate, single ZAP Propose/Finalized
// exchange, single binary WAL record).
func (e *Quasar) SubmitBatch(ctx context.Context, payloads [][]byte) ([]Result, error) {
	if e.closed.Load() {
		return nil, ErrClosed
	}
	if len(payloads) == 0 {
		return nil, nil
	}

	deadline := time.Now().Add(5 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}

	for {
		if e.closed.Load() {
			return nil, ErrClosed
		}
		if e.halted() {
			return nil, ErrHalted
		}
		e.mu.RLock()
		lid := e.leaderID
		e.mu.RUnlock()

		if lid == e.cfg.NodeID {
			results, _, err := e.proposeAsLeader(ctx, payloads)
			if err == nil {
				return results, nil
			}
			if !errors.Is(err, ErrNotLeader) {
				return nil, err
			}
		} else if lid != "" {
			results, newLeader, err := e.forwardToLeader(ctx, lid, payloads)
			if err == nil {
				return results, nil
			}
			if errors.Is(err, ErrOutcomeUnknown) || errors.Is(err, ErrHalted) {
				return nil, err
			}
			if newLeader != "" && newLeader != lid && newLeader != e.cfg.NodeID {
				e.mu.Lock()
				if e.leaderID == lid {
					e.leaderID = newLeader
				}
				e.mu.Unlock()
			}
		}
		// With no known leader the consensus loop runs the election; wait for it.

		if time.Now().After(deadline) || ctx.Err() != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, ErrQuorumLost
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func (e *Quasar) batchLoop() {
	defer e.wg.Done()
	for {
		select {
		case <-e.ctx.Done():
			return
		case <-e.batchNotify:
		}

		for {
			if e.cfg.BatchWindow > 0 {
				e.batchMu.Lock()
				n := len(e.batchPending)
				e.batchMu.Unlock()
				if n > 0 && n < e.maxBatchSize {
					select {
					case <-time.After(e.cfg.BatchWindow):
					case <-e.ctx.Done():
						return
					}
				}
			}

			e.batchMu.Lock()
			if len(e.batchPending) == 0 {
				e.batchMu.Unlock()
				break
			}
			take := len(e.batchPending)
			if take > e.maxBatchSize {
				take = e.maxBatchSize
			}
			waiters := make([]*batchWaiter, take)
			copy(waiters, e.batchPending[:take])
			e.batchPending = e.batchPending[take:]
			e.batchMu.Unlock()

			payloads := make([][]byte, take)
			for i, w := range waiters {
				payloads[i] = w.payload
			}

			pctx, pcancel := context.WithTimeout(e.ctx, defaultRPCTimeout)
			results, entry, err := e.proposeAsLeader(pctx, payloads)
			pcancel()

			for i, w := range waiters {
				if err != nil {
					w.done <- batchWaiterResult{err: err}
				} else if i < len(results) {
					w.done <- batchWaiterResult{res: results[i], entry: entry}
				} else {
					w.done <- batchWaiterResult{entry: entry}
				}
			}
		}
	}
}

// proposeAsLeader commits payloads in one Quasar round. The proposal this node
// already accepted for the next height owns that slot, so it is driven to
// commit first and no new value is proposed over one that may have been chosen.
//
// A value is chosen when a threshold of validators has durably accepted it;
// each signature in the certificate is released only after its signer's fsync,
// so a returned success means the entry survives the loss of any minority. Once
// a proposal has been sent, every failure is ErrOutcomeUnknown: it may still
// commit, and the caller must not retry it as a fresh write.
func (e *Quasar) proposeAsLeader(ctx context.Context, payloads [][]byte) ([]Result, CommittedEntry, error) {
	e.proposeMu.Lock()
	defer e.proposeMu.Unlock()

	if e.halted() {
		return nil, CommittedEntry{}, ErrHalted
	}
	if err := e.drive(ctx); err != nil {
		return nil, CommittedEntry{}, err
	}
	var (
		single []byte
		batch  [][]byte
	)
	if len(payloads) == 1 {
		single = payloads[0]
	} else {
		batch = payloads
	}
	return e.round(ctx, time.Now().UnixMilli(), single, batch)
}

// drive commits the pending proposal, if any, under the current epoch.
// proposeMu must be held. A failure means nothing of the caller's was proposed.
func (e *Quasar) drive(ctx context.Context) error {
	e.mu.RLock()
	p := e.pending
	leader := e.leaderID == e.cfg.NodeID
	e.mu.RUnlock()
	if !leader {
		return ErrNotLeader
	}
	if p == nil {
		return nil
	}
	if _, _, err := e.round(ctx, p.TimestampMs, p.Payload, p.Batch); err != nil {
		if errors.Is(err, ErrOutcomeUnknown) {
			return fmt.Errorf("%w: earlier proposal unresolved: %v", ErrQuorumLost, err)
		}
		return err
	}
	return nil
}

// driveInherited commits a proposal left by a previous leader without waiting
// for a client write, so a new leader's reads are not stale.
func (e *Quasar) driveInherited() {
	if !e.proposeMu.TryLock() {
		return
	}
	defer e.proposeMu.Unlock()
	ctx, cancel := context.WithTimeout(e.ctx, defaultRPCTimeout)
	defer cancel()
	_ = e.drive(ctx)
}

// acceptOwn makes the leader's own proposal durable; its self vote counts only
// once this returns nil.
func (e *Quasar) acceptOwn(p *CommittedEntry) error {
	e.promiseMu.Lock()
	defer e.promiseMu.Unlock()
	e.mu.RLock()
	ok := e.epoch == p.Epoch && e.votedFor == e.cfg.NodeID && e.leaderID == e.cfg.NodeID && e.height+1 == p.Height
	cur := e.pending
	e.mu.RUnlock()
	if !ok {
		return ErrNotLeader
	}
	if cur != nil && cur.Epoch == p.Epoch && cur.Cert.ValueHash == p.Cert.ValueHash {
		return nil
	}
	return e.persistPending(p)
}

// round runs one proposal at height+1 under the current epoch and returns once
// it is applied locally.
func (e *Quasar) round(ctx context.Context, tsMs int64, single []byte, batch [][]byte) ([]Result, CommittedEntry, error) {
	multi := len(e.valOrder) > 1
	e.mu.RLock()
	if e.leaderID != e.cfg.NodeID || (multi && e.votedFor != e.cfg.NodeID) {
		e.mu.RUnlock()
		return nil, CommittedEntry{}, ErrNotLeader
	}
	epoch := e.epoch
	height := e.height + 1
	prevHash := e.lastHash
	e.mu.RUnlock()

	roundStart := time.Now()
	valHash := computeEntryHash(prevHash, height, tsMs, single, batch)
	digest := e.finalityDigest(epoch, height, valHash)
	selfBLS, selfMLDSA, err := e.signDigest(digest)
	if err != nil {
		return nil, CommittedEntry{}, err
	}

	blsSigs := make([]*bls.Signature, 0, len(e.valOrder))
	mlSigs := make(map[string][]byte, len(e.valOrder))
	addSelf := func() {
		blsSigs = append(blsSigs, selfBLS)
		mlSigs[e.cfg.NodeID] = selfMLDSA
	}

	if !multi {
		addSelf()
	} else {
		proposal := CommittedEntry{
			Height:      height,
			Epoch:       epoch,
			TimestampMs: tsMs,
			Payload:     single,
			Batch:       batch,
			Cert:        QuasarCert{ChainID: e.chainID, Epoch: epoch, Height: height, PrevHash: prevHash, ValueHash: valHash},
		}
		reqBytes := encodeProposeReq(&proposeReq{
			Epoch:       epoch,
			Height:      height,
			TimestampMs: tsMs,
			PrevHash:    prevHash,
			Payload:     single,
			Batch:       batch,
		})

		type voteOut struct {
			nodeID   string
			sigBLS   *bls.Signature
			sigMLDSA []byte
			higherEp uint64
		}
		targets := make([]string, 0, len(e.valOrder)-1)
		for _, peerID := range e.valOrder {
			if peerID != e.cfg.NodeID {
				targets = append(targets, peerID)
			}
		}

		voteCh := make(chan voteOut, len(targets))
		rctx, cancel := context.WithTimeout(ctx, defaultRPCTimeout)
		defer cancel()
		for _, peerID := range targets {
			go func(pid string) {
				rawResp, err := e.callPeerBin(rctx, pid, ZAPOpPropose, reqBytes)
				if err != nil {
					voteCh <- voteOut{nodeID: pid}
					return
				}
				vr, err := decodeProposeResp(rawResp)
				if err != nil {
					voteCh <- voteOut{nodeID: pid}
					return
				}
				if vr.Epoch > epoch {
					voteCh <- voteOut{nodeID: pid, higherEp: vr.Epoch}
					return
				}
				if !vr.OK || vr.NodeID != pid {
					voteCh <- voteOut{nodeID: pid}
					return
				}
				pv := e.validators[pid]
				if pv == nil {
					voteCh <- voteOut{nodeID: pid}
					return
				}
				bsig, err := bls.SignatureFromBytes(vr.SigBLS)
				if err != nil || !bls.Verify(pv.blsPub, bsig, digest) {
					voteCh <- voteOut{nodeID: pid}
					return
				}
				if !mldsaVerify(pv.mldsaPub, digest, vr.SigMLDSA) {
					voteCh <- voteOut{nodeID: pid}
					return
				}
				voteCh <- voteOut{nodeID: pid, sigBLS: bsig, sigMLDSA: vr.SigMLDSA}
			}(peerID)
		}
		selfCh := make(chan error, 1)
		go func() { selfCh <- e.acceptOwn(&proposal) }()

		// From here the proposal is on the wire: every failure is "unknown".
		for waiting := len(targets) + 1; len(mlSigs) < e.threshold && waiting > 0; waiting-- {
			select {
			case v := <-voteCh:
				if v.higherEp > epoch {
					e.learnEpoch(v.higherEp)
					return nil, CommittedEntry{}, unknownOutcome(ErrNotLeader)
				}
				if v.sigBLS != nil && len(v.sigMLDSA) > 0 {
					if _, dup := mlSigs[v.nodeID]; !dup {
						blsSigs = append(blsSigs, v.sigBLS)
						mlSigs[v.nodeID] = v.sigMLDSA
					}
				}
			case serr := <-selfCh:
				if serr != nil {
					return nil, CommittedEntry{}, unknownOutcome(serr)
				}
				addSelf()
			case <-rctx.Done():
				return nil, CommittedEntry{}, unknownOutcome(fmt.Errorf("%w: collected %d/%d Quasar PQ votes", ErrQuorumLost, len(mlSigs), e.threshold))
			}
		}
		cancel()
		if len(mlSigs) < e.threshold {
			return nil, CommittedEntry{}, unknownOutcome(fmt.Errorf("%w: collected %d/%d Quasar PQ votes", ErrQuorumLost, len(mlSigs), e.threshold))
		}
	}
	e.noteQuorum(roundStart)

	aggBLS, err := bls.AggregateSignatures(blsSigs)
	if err != nil {
		return nil, CommittedEntry{}, unknownOutcome(fmt.Errorf("quasar: aggregate BLS signatures: %w", err))
	}
	entry := CommittedEntry{
		Height:      height,
		Epoch:       epoch,
		TimestampMs: tsMs,
		Payload:     single,
		Batch:       batch,
		Cert: QuasarCert{
			ChainID:        e.chainID,
			Epoch:          epoch,
			Height:         height,
			PrevHash:       prevHash,
			ValueHash:      valHash,
			FinalityDigest: digest,
			AggregateBLS:   bls.SignatureToBytes(aggBLS),
			MLDSASigs:      mlSigs,
		},
	}

	// Self-verify aggregated BLS-12-381 signature fail-closed before applying
	// (every peer's individual BLS and ML-DSA-65 vote was already verified above).
	if err := e.verifyAggregateBLS(mlSigs, aggBLS, digest); err != nil {
		return nil, CommittedEntry{}, unknownOutcome(err)
	}

	results, appliedEntry, _, err := e.applyCommitted(entry, true)
	if err != nil {
		return nil, CommittedEntry{}, unknownOutcome(err)
	}
	entry = appliedEntry

	// Replicate the finalized entry. Success never depends on these acks (the
	// certificate already proves a durable quorum); waiting for them only lets
	// followers apply before the caller proceeds.
	if multi {
		bp := getFrameBuf(4096)
		*bp = appendCommittedEntry((*bp)[:0], &entry)
		finBytes := append([]byte(nil), (*bp)...)
		putFrameBuf(bp)

		needAcks := e.threshold - 1
		otherPeers := make([]string, 0, len(e.valOrder)-1)
		for _, peerID := range e.valOrder {
			if peerID != e.cfg.NodeID {
				otherPeers = append(otherPeers, peerID)
			}
		}
		ackCh := make(chan bool, len(otherPeers))
		for _, peerID := range otherPeers {
			e.wg.Add(1)
			go func(pid string) {
				defer e.wg.Done()
				rctx, cancel := context.WithTimeout(e.ctx, defaultRPCTimeout)
				defer cancel()
				rawAck, err := e.callPeerBin(rctx, pid, ZAPOpFinalized, finBytes)
				if err != nil {
					ackCh <- false
					return
				}
				ack, err := decodeFinalizedAck(rawAck)
				ackCh <- (err == nil && ack.OK)
			}(peerID)
		}
		if needAcks > 0 && len(otherPeers) > 0 {
			got := 0
			wait := time.NewTimer(e.cfg.HeartbeatInterval * 2)
			defer wait.Stop()
		acks:
			for range otherPeers {
				select {
				case ok := <-ackCh:
					if ok {
						got++
						if got >= needAcks {
							break acks
						}
					}
				case <-wait.C:
					break acks
				}
			}
		}
	}

	return results, entry, nil
}

func applyEntryToSM(sm StateMachine, batchSM BatchStateMachine, entry CommittedEntry) ([]Result, [32]byte) {
	if len(entry.Batch) > 0 {
		entries := make([]Entry, len(entry.Batch))
		for i, p := range entry.Batch {
			entries[i] = Entry{
				Height:      entry.Height,
				Epoch:       entry.Epoch,
				TimestampMs: entry.TimestampMs,
				Payload:     p,
			}
		}
		if batchSM != nil {
			return batchSM.ApplyBatch(entries)
		}
		results := make([]Result, len(entries))
		var sh [32]byte
		for i, ent := range entries {
			results[i], sh = sm.Apply(ent)
		}
		return results, sh
	}
	res, sh := sm.Apply(Entry{
		Height:      entry.Height,
		Epoch:       entry.Epoch,
		TimestampMs: entry.TimestampMs,
		Payload:     entry.Payload,
	})
	return []Result{res}, sh
}

func (e *Quasar) notifyHeightLocked() {
	if e.heightWaitCh != nil {
		close(e.heightWaitCh)
	}
	e.heightWaitCh = make(chan struct{})
}

func (e *Quasar) applyCommitted(entry CommittedEntry, isLeader bool) ([]Result, CommittedEntry, bool, error) {
	e.applyMu.Lock()
	defer e.applyMu.Unlock()

	if e.halted() {
		return nil, entry, false, ErrHalted
	}
	if !isLeader && e.diverged.Load() {
		return nil, entry, false, errDiverged
	}
	e.mu.RLock()
	curH := e.height
	curHash := e.lastHash
	curEpoch := e.epoch
	lid := e.leaderID
	e.mu.RUnlock()

	if entry.Height <= curH {
		return nil, entry, false, nil
	}
	if entry.Height != curH+1 {
		return nil, entry, false, fmt.Errorf("quasar: non-contiguous apply height %d after %d", entry.Height, curH)
	}
	if curHash != ([32]byte{}) && entry.Cert.PrevHash != curHash {
		return nil, entry, false, fmt.Errorf("%w: entry %d does not extend the local log", ErrCertInvalid, entry.Height)
	}

	// A certificate from a later epoch is proof that the epoch exists.
	if entry.Epoch > curEpoch {
		e.promiseMu.Lock()
		e.mu.RLock()
		lower := entry.Epoch > e.epoch
		e.mu.RUnlock()
		var err error
		if lower {
			err = e.setTerm(entry.Epoch, "")
		}
		e.promiseMu.Unlock()
		if err != nil {
			return nil, entry, false, err
		}
	}

	// The record is durable before the state machine sees it, and a failed
	// write stops the node: memory must never run ahead of what a restart can
	// reproduce.
	if e.wal != nil {
		if err := e.wal.append(&entry); err != nil {
			e.halt(err)
			return nil, entry, false, err
		}
	}
	results, postHash := applyEntryToSM(e.sm, e.batchSM, entry)
	if isLeader {
		entry.StateHash = postHash
	}

	var stateMismatch bool
	if !isLeader && entry.StateHash != ([32]byte{}) && entry.StateHash != postHash {
		stateMismatch = true
		e.diverged.Store(true)
		e.logger.Error("quasar node state hash divergence detected on apply; triggering fail-closed resync",
			"node_id", e.cfg.NodeID,
			"height", entry.Height,
			"want_state_hash", hex.EncodeToString(entry.StateHash[:]),
			"got_state_hash", hex.EncodeToString(postHash[:]),
		)
	}

	e.promiseMu.Lock()
	e.mu.Lock()
	e.height = entry.Height
	e.lastHash = entry.Cert.ValueHash
	e.lastStateHash = postHash
	e.lastEntryEpoch = entry.Epoch
	if e.pending != nil && e.pending.Height <= entry.Height {
		e.pending = nil
	}
	e.log.push(entry, time.Now())
	e.walSinceCompact++
	shouldCompact := e.wal != nil && e.cfg.SnapshotInterval > 0 && e.walSinceCompact >= e.cfg.SnapshotInterval
	curHeight := e.height
	curEntryEpoch := e.lastEntryEpoch
	curLastHash := e.lastHash
	if shouldCompact {
		e.walSinceCompact = 0
	}
	e.notifyHeightLocked()
	e.mu.Unlock()
	e.promiseMu.Unlock()

	if shouldCompact && e.compactInFlight.CompareAndSwap(false, true) {
		// Only the copy runs under applyMu; encoding and writing happen after it.
		encode, snapHash := e.sm.Capture()
		meta := SnapshotMeta{
			LastHeight: curHeight,
			LastEpoch:  curEntryEpoch,
			LastHash:   curLastHash,
			StateHash:  snapHash,
		}
		ticket, rerr := e.wal.rotate(false)
		if rerr != nil {
			e.compactInFlight.Store(false)
			e.logger.Warn("quasar wal rotate failed; compaction skipped", "node_id", e.cfg.NodeID, "err", rerr)
		} else {
			e.wg.Add(1)
			go func(s SnapshotMeta, t walTicket) {
				defer e.wg.Done()
				defer e.compactInFlight.Store(false)
				s.Data = encode()
				if err := e.wal.saveSnapshot(s, t, e.carryPending); err != nil && !errors.Is(err, errStaleSnapshot) {
					e.logger.Warn("quasar snapshot save failed", "node_id", e.cfg.NodeID, "err", err)
				}
			}(meta, ticket)
		}
	}

	if e.onApply != nil {
		e.onApply(entry)
	}
	if e.anchor != nil {
		e.anchor.OnFinalized(AnchorEvent{
			TargetChainID: e.anchorChainID,
			Domain:        e.domain,
			Epoch:         entry.Epoch,
			Height:        entry.Height,
			StateHash:     postHash,
			Cert:          entry.Cert,
		})
	}
	e.broadcastWatchEvent(entry, postHash)
	if stateMismatch && lid != "" && lid != e.cfg.NodeID {
		go func(pid string) { _ = e.syncFromPeerForce(e.ctx, pid) }(lid)
	}
	return results, entry, true, nil
}

// carryPending re-records the accepted proposal in the live segment before the
// segments that held it are removed. Under promiseMu the read and the append are
// one step with respect to persistPending, so a proposal accepted in the same
// moment is never overwritten in the log by the one it replaced.
func (e *Quasar) carryPending() error {
	e.promiseMu.Lock()
	defer e.promiseMu.Unlock()
	e.mu.RLock()
	p := e.pending
	e.mu.RUnlock()
	if p == nil {
		return nil
	}
	return e.wal.appendProposal(p)
}

// ForceCompact synchronously captures a lossless snapshot and rotates the WAL.
func (e *Quasar) ForceCompact() error {
	if e.wal == nil {
		return nil
	}
	e.applyMu.Lock()
	e.mu.RLock()
	curH := e.height
	curEp := e.lastEntryEpoch
	curHash := e.lastHash
	e.mu.RUnlock()
	encode, snapHash := e.sm.Capture()
	ticket, err := e.wal.rotate(false)
	e.applyMu.Unlock()
	if err != nil {
		return err
	}
	err = e.wal.saveSnapshot(SnapshotMeta{
		LastHeight: curH,
		LastEpoch:  curEp,
		LastHash:   curHash,
		StateHash:  snapHash,
		Data:       encode(),
	}, ticket, e.carryPending)
	if errors.Is(err, errStaleSnapshot) {
		return nil
	}
	return err
}

// VerifyCert cryptographically verifies both the aggregated BLS-12-381 signature
// and every FIPS 204 ML-DSA-65 validator signature in entry.Cert fail-closed.
// Verification of BLS-12-381 pairing and ML-DSA-65 lattice signatures overlaps
// concurrently across cores, and aggregated BLS public keys are cached per
// sorted signer set.
func (e *Quasar) VerifyCert(entry CommittedEntry) error {
	if entry.Cert.Height != entry.Height || entry.Cert.Epoch != entry.Epoch {
		return fmt.Errorf("%w: certificate is for height %d epoch %d, entry is height %d epoch %d",
			ErrCertInvalid, entry.Cert.Height, entry.Cert.Epoch, entry.Height, entry.Epoch)
	}
	valHash := computeEntryHash(entry.Cert.PrevHash, entry.Height, entry.TimestampMs, entry.Payload, entry.Batch)
	if entry.Cert.ValueHash != valHash {
		return fmt.Errorf("%w: value hash mismatch", ErrCertInvalid)
	}
	if entry.Cert.ChainID != e.chainID {
		return fmt.Errorf("%w: chain ID %#x != %#x", ErrCertInvalid, entry.Cert.ChainID, e.chainID)
	}
	wantDigest := e.finalityDigest(entry.Cert.Epoch, entry.Height, valHash)
	if !bytes.Equal(entry.Cert.FinalityDigest, wantDigest) {
		return fmt.Errorf("%w: finality digest mismatch", ErrCertInvalid)
	}
	if len(entry.Cert.MLDSASigs) < e.threshold {
		return fmt.Errorf("%w: insufficient signers %d < %d", ErrCertInvalid, len(entry.Cert.MLDSASigs), e.threshold)
	}

	signerIDs := make([]string, 0, len(entry.Cert.MLDSASigs))
	for nid := range entry.Cert.MLDSASigs {
		if _, ok := e.validators[nid]; !ok {
			return fmt.Errorf("%w: unknown validator %q", ErrCertInvalid, nid)
		}
		signerIDs = append(signerIDs, nid)
	}
	sort.Strings(signerIDs)

	aggPK, err := e.getAggregatedBLSPubKey(signerIDs)
	if err != nil {
		return err
	}
	aggSig, err := bls.SignatureFromBytes(entry.Cert.AggregateBLS)
	if err != nil {
		return fmt.Errorf("%w: parse aggregate BLS sig: %v", ErrCertInvalid, err)
	}

	// Overlap BLS-12-381 pairing verification with FIPS 204 ML-DSA-65 verifications.
	blsErrCh := make(chan error, 1)
	go func() {
		if !bls.Verify(aggPK, aggSig, wantDigest) {
			blsErrCh <- fmt.Errorf("%w: aggregate BLS-12-381 signature verification failed", ErrCertInvalid)
			return
		}
		blsErrCh <- nil
	}()

	var mlErr error
	for _, nid := range signerIDs {
		pv := e.validators[nid]
		sig := entry.Cert.MLDSASigs[nid]
		if !mldsaVerify(pv.mldsaPub, wantDigest, sig) {
			mlErr = fmt.Errorf("%w: invalid ML-DSA-65 signature from %q", ErrCertInvalid, nid)
			break
		}
	}
	blsErr := <-blsErrCh
	if mlErr != nil {
		return mlErr
	}
	return blsErr
}

func (e *Quasar) verifyAggregateBLS(mlSigs map[string][]byte, aggSig *bls.Signature, digest []byte) error {
	signerIDs := make([]string, 0, len(mlSigs))
	for nid := range mlSigs {
		signerIDs = append(signerIDs, nid)
	}
	sort.Strings(signerIDs)
	aggPK, err := e.getAggregatedBLSPubKey(signerIDs)
	if err != nil {
		return err
	}
	if !bls.Verify(aggPK, aggSig, digest) {
		return fmt.Errorf("%w: aggregate BLS-12-381 signature verification failed", ErrCertInvalid)
	}
	return nil
}

func (e *Quasar) getAggregatedBLSPubKey(sortedSignerIDs []string) (*bls.PublicKey, error) {
	var keyBuf [128]byte
	kb := keyBuf[:0]
	for i, id := range sortedSignerIDs {
		if i > 0 {
			kb = append(kb, ',')
		}
		kb = append(kb, id...)
	}
	cacheKey := string(kb)

	e.aggPKMu.RLock()
	cached, ok := e.aggPKCache[cacheKey]
	e.aggPKMu.RUnlock()
	if ok {
		return cached, nil
	}

	pks := make([]*bls.PublicKey, 0, len(sortedSignerIDs))
	for _, nid := range sortedSignerIDs {
		pv, exists := e.validators[nid]
		if !exists {
			return nil, fmt.Errorf("%w: unknown validator %q", ErrCertInvalid, nid)
		}
		pks = append(pks, pv.blsPub)
	}
	aggPK, err := bls.AggregatePublicKeys(pks)
	if err != nil {
		return nil, fmt.Errorf("%w: aggregate BLS pubkeys: %v", ErrCertInvalid, err)
	}
	e.aggPKMu.Lock()
	e.aggPKCache[cacheKey] = aggPK
	e.aggPKMu.Unlock()
	return aggPK, nil
}

func (e *Quasar) finalityDigest(epoch, height uint64, valHash [32]byte) []byte {
	return luxquasar.QuasarFinalityMessage(luxquasar.QuasarFinalityParams{
		ChainID:          e.chainID,
		Epoch:            epoch,
		Height:           height,
		Round:            uint32(epoch),
		BlockID:          valHash,
		StateRoot:        valHash,
		SignerSetID:      e.valRoot,
		KeyEraID:         epoch,
		EvidencePolicyID: 1,
		Profile:          uint8(quasarha.DefaultProfileID & 0xFF),
	})
}

func (e *Quasar) viewChangeDigest(epoch uint64, candidateID string) []byte {
	var stack [128]byte
	buf := append(stack[:0], "hanzo/ha/quasar/viewchange/v1:"...)
	buf = binary.BigEndian.AppendUint32(buf, e.chainID)
	buf = binary.BigEndian.AppendUint64(buf, epoch)
	buf = append(buf, candidateID...)
	sum := sha256.Sum256(buf)
	return sum[:]
}

func (e *Quasar) signDigest(digest []byte) (*bls.Signature, []byte, error) {
	type mlRes struct {
		sig []byte
		err error
	}
	mlCh := make(chan mlRes, 1)
	go func() {
		msig, err := mldsaSign(e.keys.MLDSAPriv, digest)
		mlCh <- mlRes{sig: msig, err: err}
	}()
	bsig, berr := e.keys.BLSSec.Sign(digest)
	mr := <-mlCh
	if berr != nil {
		return nil, nil, fmt.Errorf("quasar: BLS sign: %w", berr)
	}
	if mr.err != nil {
		return nil, nil, fmt.Errorf("quasar: ML-DSA-65 sign: %w", mr.err)
	}
	return bsig, mr.sig, nil
}

// --- Pure-PQ ZAP P2P handlers & custom frontend extension hooks ---

// RegisterCustomZAPHandler lets thin protocol frontends (e.g. ZooKeeper session
// touch) register auxiliary opcodes on the shared Pure-PQ ZAP transport.
func (e *Quasar) RegisterCustomZAPHandler(op uint16, fn func(context.Context, string, []byte) ([]byte, error)) {
	if e.zapNode == nil || fn == nil {
		return
	}
	e.zapNode.Handle(op, func(ctx context.Context, from string, msg *zap.Message) (*zap.Message, error) {
		raw, err := e.decodeFrom(from, msg)
		if err != nil {
			return nil, err
		}
		out, err := fn(ctx, from, raw)
		if err != nil {
			return nil, err
		}
		return encodeZAPRaw(op, out)
	})
}

// CallPeerRaw sends an auxiliary binary RPC over the shared Pure-PQ ZAP mesh.
func (e *Quasar) CallPeerRaw(ctx context.Context, peerID string, op uint16, payload []byte) ([]byte, error) {
	return e.callPeerBin(ctx, peerID, op, payload)
}

// decodeFrom unwraps a ZAP message and records a peer that spoke the previous
// wire format.
func (e *Quasar) decodeFrom(from string, msg *zap.Message) ([]byte, error) {
	raw, err := decodeZAPRaw(msg)
	if errors.Is(err, errLegacyWire) {
		e.noteLegacy(from)
	}
	return raw, err
}

func (e *Quasar) registerZAPHandlers() {
	e.zapNode.Handle(ZAPOpPropose, e.handleZAPPropose)
	e.zapNode.Handle(ZAPOpFinalized, e.handleZAPFinalized)
	e.zapNode.Handle(ZAPOpSyncReq, e.handleZAPSyncReq)
	e.zapNode.Handle(ZAPOpForward, e.handleZAPForward)
	e.zapNode.Handle(ZAPOpForwardReply, e.handleZAPForwardReply)
	e.zapNode.Handle(ZAPOpViewChange, e.handleZAPViewChange)
	e.zapNode.Handle(ZAPOpPreVote, e.handleZAPPreVote)
	e.zapNode.Handle(ZAPOpHeartbeat, e.handleZAPHeartbeat)
	e.zapNode.Handle(ZAPOpReadIndex, e.handleZAPReadIndex)
	if e.cfg.ClientDoor {
		e.zapNode.Handle(ZAPOpClientApplyBatch, e.handleZAPClientApplyBatch)
		e.zapNode.Handle(ZAPOpClientReadLinearizable, e.handleZAPClientReadLinearizable)
		e.zapNode.Handle(ZAPOpClientWatchSubscribe, e.handleZAPClientWatchSubscribe)
	}
}

// handleZAPPropose durably accepts a proposal and only then signs it. The
// proposer is the ZAP peer the message arrived from (a member, by the TLS
// membership check), never a name in the payload; the node signs for no one
// but the leader it voted for in this epoch, and holds one accepted proposal
// per height: a later epoch replaces it, the same epoch with different content
// is refused.
func (e *Quasar) handleZAPPropose(_ context.Context, from string, msg *zap.Message) (*zap.Message, error) {
	reply := func(r proposeResp) (*zap.Message, error) {
		r.NodeID = e.cfg.NodeID
		return encodeZAPRaw(ZAPOpPropose, encodeProposeResp(&r))
	}
	raw, err := e.decodeFrom(from, msg)
	if err != nil {
		return reply(proposeResp{Err: err.Error()})
	}
	req, err := decodeProposeReq(raw)
	if err != nil {
		return reply(proposeResp{Err: err.Error()})
	}
	if e.halted() {
		return reply(proposeResp{Err: ErrHalted.Error()})
	}
	if e.validators[from] == nil || from == e.cfg.NodeID {
		return reply(proposeResp{Err: "not a validator"})
	}
	valHash := computeEntryHash(req.PrevHash, req.Height, req.TimestampMs, req.Payload, req.Batch)
	digest := e.finalityDigest(req.Epoch, req.Height, valHash)

	// A single predecessor already queued for apply lands almost at once; wait
	// for it instead of refusing the vote.
	e.mu.RLock()
	localH := e.height
	e.mu.RUnlock()
	if req.Height == localH+2 && e.finTail.Load()+1 >= req.Height {
		e.waitApplied(req.Height-1, e.cfg.HeartbeatInterval/finalizeWaitDivisor)
	}

	if rej := e.acceptProposal(&req, from, valHash); rej != nil {
		return reply(*rej)
	}
	bsig, msig, err := e.signDigest(digest)
	if err != nil {
		return reply(proposeResp{Err: err.Error()})
	}
	return reply(proposeResp{
		OK:       true,
		Epoch:    req.Epoch,
		Height:   req.Height,
		SigBLS:   bls.SignatureToBytes(bsig),
		SigMLDSA: msig,
	})
}

// acceptProposal runs the acceptor's checks and makes the proposal durable. It
// returns nil when the node may sign.
func (e *Quasar) acceptProposal(req *proposeReq, proposer string, valHash [32]byte) *proposeResp {
	e.promiseMu.Lock()
	defer e.promiseMu.Unlock()
	e.mu.RLock()
	epoch, votedFor, h, lastHash, pending := e.epoch, e.votedFor, e.height, e.lastHash, e.pending
	// The first entry of an empty cluster, proposed by the leader this node
	// follows, proves the cluster is empty just as an empty heartbeat does.
	boot := e.bootstrappedLocked() || req.Height == 1
	e.mu.RUnlock()

	deny := func(why string) *proposeResp {
		return &proposeResp{Err: why, Epoch: epoch, Height: h}
	}
	switch {
	case !boot:
		return deny("not bootstrapped")
	case req.Epoch < epoch:
		return deny("stale epoch")
	case req.Epoch > epoch || votedFor != proposer:
		return deny("not the leader this node voted for")
	case req.Height > h+1:
		go func(pid string) { _ = e.SyncFromPeer(e.ctx, pid) }(proposer)
		return deny(fmt.Sprintf("catching up local=%d want=%d", h, req.Height))
	case req.Height != h+1 || (lastHash != ([32]byte{}) && req.PrevHash != lastHash):
		return deny(fmt.Sprintf("height/hash mismatch local=%d want=%d", h, req.Height))
	}
	record := true
	if pending != nil {
		switch {
		case pending.Epoch > req.Epoch:
			return deny("proposal from a later epoch already accepted")
		case pending.Epoch == req.Epoch && pending.Cert.ValueHash != valHash:
			return deny("conflicting proposal in epoch")
		case pending.Epoch == req.Epoch:
			record = false
		}
	}
	if record {
		p := &CommittedEntry{
			Height:      req.Height,
			Epoch:       req.Epoch,
			TimestampMs: req.TimestampMs,
			Payload:     req.Payload,
			Batch:       req.Batch,
			Cert: QuasarCert{
				ChainID:   e.chainID,
				Epoch:     req.Epoch,
				Height:    req.Height,
				PrevHash:  req.PrevHash,
				ValueHash: valHash,
			},
		}
		if err := e.persistPending(p); err != nil {
			return deny("storage failure")
		}
	}
	e.mu.Lock()
	e.leaderID = proposer
	e.lastLeaderPing = time.Now()
	e.mu.Unlock()
	return nil
}

// handleZAPFinalized decodes the entry and compares its height with the local
// log before any signature work. Only the next contiguous entry is queued for
// the applier, which verifies and applies it off the connection's dispatch
// loop. When the applier is idle the handler waits briefly for the apply and
// acknowledges it; when it is busy, or the apply is slow, the handler answers at
// once, so a slow apply never delays the heartbeats and votes that share the
// connection.
func (e *Quasar) handleZAPFinalized(_ context.Context, from string, msg *zap.Message) (*zap.Message, error) {
	raw, err := e.decodeFrom(from, msg)
	if err != nil {
		return encodeZAPRaw(ZAPOpFinalized, encodeFinalizedAck(&finalizedAck{OK: false, Err: err.Error()}))
	}
	r := binReader{b: raw}
	entry, err := readCommittedEntry(&r)
	if err != nil {
		return encodeZAPRaw(ZAPOpFinalized, encodeFinalizedAck(&finalizedAck{OK: false, Err: err.Error()}))
	}

	e.mu.Lock()
	curH := e.height
	if from == e.leaderID && entry.Height > e.lastLeaderHeight {
		e.lastLeaderHeight = entry.Height
	}
	e.mu.Unlock()

	// The tail check and the enqueue are one step with respect to a queue reset.
	e.finMu.Lock()
	tail := e.finTail.Load()
	idle := tail <= curH
	switch {
	case entry.Height <= curH:
		e.finMu.Unlock()
		return encodeZAPRaw(ZAPOpFinalized, encodeFinalizedAck(&finalizedAck{OK: true, Height: curH}))
	case e.diverged.Load():
		e.finMu.Unlock()
		go func(pid string) { _ = e.SyncFromPeer(e.ctx, pid) }(from)
		return encodeZAPRaw(ZAPOpFinalized, encodeFinalizedAck(&finalizedAck{OK: false, Height: curH, Err: "resyncing"}))
	case entry.Height > max(curH, tail)+1:
		e.finMu.Unlock()
		go func(pid string) { _ = e.SyncFromPeer(e.ctx, pid) }(from)
		return encodeZAPRaw(ZAPOpFinalized, encodeFinalizedAck(&finalizedAck{OK: false, Height: curH, Err: "catching up"}))
	case entry.Height > tail:
		select {
		case e.finCh <- entry:
			e.finTail.Store(entry.Height)
		default:
			e.finMu.Unlock()
			go func(pid string) { _ = e.SyncFromPeer(e.ctx, pid) }(from)
			return encodeZAPRaw(ZAPOpFinalized, encodeFinalizedAck(&finalizedAck{OK: false, Height: curH, Err: "catching up"}))
		}
	}
	e.finMu.Unlock()

	h := curH
	if idle {
		h = e.waitApplied(entry.Height, e.cfg.HeartbeatInterval/finalizeWaitDivisor)
	}
	if h < entry.Height {
		return encodeZAPRaw(ZAPOpFinalized, encodeFinalizedAck(&finalizedAck{OK: false, Height: h, Err: "applying"}))
	}
	return encodeZAPRaw(ZAPOpFinalized, encodeFinalizedAck(&finalizedAck{OK: true, Height: entry.Height}))
}

// finalizeLoop verifies and applies queued Finalized entries in order. A bad
// certificate or a gap empties the queue and resynchronizes from the leader.
func (e *Quasar) finalizeLoop() {
	defer e.wg.Done()
	for {
		select {
		case <-e.ctx.Done():
			return
		case ent := <-e.finCh:
			e.mu.RLock()
			curH := e.height
			e.mu.RUnlock()
			if ent.Height <= curH {
				continue
			}
			err := e.VerifyCert(ent)
			if err == nil {
				_, _, _, err = e.applyCommitted(ent, false)
			}
			if err != nil {
				e.logger.Warn("quasar finalized entry rejected; resyncing from leader",
					"node_id", e.cfg.NodeID, "height", ent.Height, "err", err)
				e.resetFinalizeQueue()
			}
		}
	}
}

// resetFinalizeQueue drops queued entries and resynchronizes from the leader.
func (e *Quasar) resetFinalizeQueue() {
	e.finMu.Lock()
	for len(e.finCh) > 0 {
		<-e.finCh
	}
	e.mu.RLock()
	e.finTail.Store(e.height)
	lid := e.leaderID
	e.mu.RUnlock()
	e.finMu.Unlock()
	go func() { _ = e.SyncFromPeer(e.ctx, lid) }()
}

func (e *Quasar) handleZAPSyncReq(_ context.Context, from string, msg *zap.Message) (*zap.Message, error) {
	raw, err := e.decodeFrom(from, msg)
	if err != nil {
		return encodeZAPRaw(ZAPOpSyncReq, encodeSyncResp(&syncResp{}))
	}
	req, err := decodeSyncReq(raw)
	if err != nil {
		return encodeZAPRaw(ZAPOpSyncReq, encodeSyncResp(&syncResp{}))
	}

	if req.SnapOffset == 0 && !req.ForceSnapshot {
		e.mu.RLock()
		out, hasMore, ok := e.log.after(req.FromHeight)
		e.mu.RUnlock()
		if ok {
			return encodeZAPRaw(ZAPOpSyncReq, encodeSyncResp(&syncResp{Entries: out, HasMore: hasMore}))
		}
	}

	// Immutable height-pinned chunked snapshot. Encoding a large state takes
	// seconds, so it runs off this connection's dispatch loop (which also
	// carries heartbeats and votes); the requester asks again until it is built.
	var meta *SnapshotMeta
	e.mu.RLock()
	behind := e.height < req.FromHeight
	e.mu.RUnlock()
	e.cachedSnapMu.Lock()
	if req.SnapOffset > 0 && req.SnapHeight > 0 {
		if ce, ok := e.cachedSnaps[req.SnapHeight]; ok {
			meta = &ce.meta
		}
	} else if req.SnapOffset == 0 && e.latestSnapHeight > 0 {
		// A snapshot below the requester's own height would take it backwards,
		// so a cached one is served only at or above that height; below it, a
		// fresh one is built. When this node is itself below the requester no
		// fresh one can do better, and the requester decides.
		if ce, ok := e.cachedSnaps[e.latestSnapHeight]; ok && time.Since(ce.createdAt) <= 15*time.Second && (ce.meta.LastHeight >= req.FromHeight || behind) {
			meta = &ce.meta
		}
	}
	e.cachedSnapMu.Unlock()

	if meta == nil {
		if req.SnapOffset > 0 && req.SnapHeight > 0 {
			return encodeZAPRaw(ZAPOpSyncReq, encodeSyncResp(&syncResp{NeedSnapshot: true, SnapHeight: 0}))
		}
		e.buildSnapshotAsync()
		return encodeZAPRaw(ZAPOpSyncReq, encodeSyncResp(&syncResp{NeedSnapshot: true, Building: true}))
	}

	total := len(meta.Data)
	off := req.SnapOffset
	if off < 0 {
		off = 0
	}
	if off > total {
		off = total
	}
	end := off + syncSnapChunkBytes
	if end > total {
		end = total
	}
	return encodeZAPRaw(ZAPOpSyncReq, encodeSyncResp(&syncResp{
		NeedSnapshot:  true,
		SnapHeight:    meta.LastHeight,
		SnapEpoch:     meta.LastEpoch,
		SnapLastHash:  meta.LastHash,
		SnapStateHash: meta.StateHash,
		SnapOffset:    off,
		SnapTotal:     total,
		SnapChunk:     meta.Data[off:end],
		HasMore:       end < total,
	}))
}

// buildSnapshotAsync captures and encodes a snapshot in the background, one at
// a time, and caches it for the sync handler.
func (e *Quasar) buildSnapshotAsync() {
	if !e.snapBuilding.CompareAndSwap(false, true) {
		return
	}
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		defer e.snapBuilding.Store(false)
		e.applyMu.Lock()
		e.mu.RLock()
		curH := e.height
		curEp := e.lastEntryEpoch
		curHash := e.lastHash
		e.mu.RUnlock()
		encode, snapSH := e.sm.Capture()
		e.applyMu.Unlock()

		captured := SnapshotMeta{
			LastHeight: curH,
			LastEpoch:  curEp,
			LastHash:   curHash,
			StateHash:  snapSH,
			Data:       encode(),
		}
		e.cachedSnapMu.Lock()
		defer e.cachedSnapMu.Unlock()
		e.cachedSnaps[curH] = &cachedSnapEntry{meta: captured, createdAt: time.Now()}
		if curH >= e.latestSnapHeight {
			e.latestSnapHeight = curH
		}
		for len(e.cachedSnaps) > maxCachedSnapshots {
			var oldestH uint64
			var oldestAt time.Time
			for h, ce := range e.cachedSnaps {
				if h == e.latestSnapHeight {
					continue
				}
				if oldestH == 0 || ce.createdAt.Before(oldestAt) {
					oldestH = h
					oldestAt = ce.createdAt
				}
			}
			if oldestH == 0 {
				break
			}
			delete(e.cachedSnaps, oldestH)
		}
	}()
}

func (e *Quasar) handleZAPForward(_ context.Context, from string, msg *zap.Message) (*zap.Message, error) {
	raw, err := e.decodeFrom(from, msg)
	if err != nil {
		return encodeZAPRaw(ZAPOpForward, encodeFinalizedAck(&finalizedAck{OK: false, Err: err.Error()}))
	}
	req, err := decodeForwardReq(raw)
	if err != nil {
		return encodeZAPRaw(ZAPOpForward, encodeFinalizedAck(&finalizedAck{OK: false, Err: err.Error()}))
	}

	e.wg.Add(1)
	go func(peerID string, fReq forwardReq) {
		defer e.wg.Done()
		out := forwardResp{ForwardID: fReq.ForwardID}
		e.mu.RLock()
		lid := e.leaderID
		e.mu.RUnlock()
		if lid != e.cfg.NodeID {
			out.OK = false
			out.LeaderID = lid
			out.Err = ErrNotLeader.Error()
		} else {
			payloads := fReq.Batch
			if len(payloads) == 0 {
				payloads = [][]byte{fReq.Payload}
			}
			results, entry, err := e.proposeForwarded(payloads)
			if err != nil {
				out.OK = false
				out.LeaderID = e.currentLeader()
				out.Err = err.Error()
			} else {
				out.OK = true
				out.LeaderID = e.cfg.NodeID
				out.Results = results
				out.Entry = &entry
			}
		}
		rctx, rcancel := context.WithTimeout(e.ctx, defaultRPCTimeout)
		defer rcancel()
		_, _ = e.callPeerBin(rctx, peerID, ZAPOpForwardReply, encodeForwardResp(&out))
	}(from, req)
	return encodeZAPRaw(ZAPOpForward, encodeFinalizedAck(&finalizedAck{OK: true}))
}

func (e *Quasar) handleZAPForwardReply(_ context.Context, from string, msg *zap.Message) (*zap.Message, error) {
	raw, err := e.decodeFrom(from, msg)
	if err != nil {
		return encodeZAPRaw(ZAPOpForwardReply, encodeFinalizedAck(&finalizedAck{OK: false}))
	}
	resp, err := decodeForwardResp(raw)
	if err != nil {
		return encodeZAPRaw(ZAPOpForwardReply, encodeFinalizedAck(&finalizedAck{OK: false}))
	}
	e.fwdMu.Lock()
	ch, ok := e.pendingFwds[resp.ForwardID]
	if ok {
		delete(e.pendingFwds, resp.ForwardID)
	}
	e.fwdMu.Unlock()
	if ok {
		select {
		case ch <- resp:
		default:
		}
	}
	return encodeZAPRaw(ZAPOpForwardReply, encodeFinalizedAck(&finalizedAck{OK: true}))
}

// handleZAPViewChange answers a vote request. A vote is granted at most once
// per epoch, to a candidate (the ZAP peer the request came from) whose log is
// not behind this node's durable log, and only when no live leader is known.
// The vote is on disk before the reply leaves.
func (e *Quasar) handleZAPViewChange(_ context.Context, from string, msg *zap.Message) (*zap.Message, error) {
	reply := func(r viewChangeResp) (*zap.Message, error) {
		r.NodeID = e.cfg.NodeID
		return encodeZAPRaw(ZAPOpViewChange, encodeViewChangeResp(&r))
	}
	raw, err := e.decodeFrom(from, msg)
	if err != nil {
		return reply(viewChangeResp{})
	}
	req, err := decodeViewChangeReq(raw)
	if err != nil {
		return reply(viewChangeResp{})
	}
	if e.validators[from] == nil || from == e.cfg.NodeID || e.halted() {
		return reply(viewChangeResp{})
	}

	e.promiseMu.Lock()
	e.mu.RLock()
	epoch, votedFor := e.epoch, e.votedFor
	h, le := e.acceptedLocked()
	boot := e.bootstrappedLocked()
	live := e.leaderLiveLocked()
	current := e.atLeastAsCurrentLocked(req.Height, req.LastEpoch)
	e.mu.RUnlock()
	repeat := req.Epoch == epoch && votedFor == from
	fresh := req.Epoch > epoch || (req.Epoch == epoch && votedFor == "")
	if !boot || !current || !(repeat || (fresh && !live)) {
		e.promiseMu.Unlock()
		return reply(viewChangeResp{Epoch: epoch, Height: h, LastEpoch: le})
	}
	if !repeat {
		if err := e.setTerm(req.Epoch, from); err != nil {
			e.promiseMu.Unlock()
			return reply(viewChangeResp{Epoch: epoch, Height: h, LastEpoch: le})
		}
	}
	e.mu.Lock()
	e.leaderID = from
	e.lastLeaderPing = time.Now()
	e.mu.Unlock()
	e.promiseMu.Unlock()

	bsig, msig, err := e.signDigest(e.viewChangeDigest(req.Epoch, from))
	if err != nil {
		return reply(viewChangeResp{Epoch: req.Epoch, Height: h, LastEpoch: le})
	}
	return reply(viewChangeResp{
		Granted:   true,
		Epoch:     req.Epoch,
		Height:    h,
		LastEpoch: le,
		SigBLS:    bls.SignatureToBytes(bsig),
		SigMLDSA:  msig,
	})
}

// handleZAPPreVote answers a candidate's election probe. It grants when the
// candidate's next epoch is ahead, its log is not behind, and no live leader is
// known, and it never changes local state: an isolated or lagging candidate
// cannot raise anyone's epoch or disturb a healthy leader.
func (e *Quasar) handleZAPPreVote(_ context.Context, from string, msg *zap.Message) (*zap.Message, error) {
	deny := encodeViewChangeResp(&viewChangeResp{NodeID: e.cfg.NodeID})
	raw, err := e.decodeFrom(from, msg)
	if err != nil {
		return encodeZAPRaw(ZAPOpPreVote, deny)
	}
	req, err := decodeViewChangeReq(raw)
	if err != nil {
		return encodeZAPRaw(ZAPOpPreVote, deny)
	}
	e.mu.RLock()
	h, le := e.acceptedLocked()
	resp := viewChangeResp{
		Granted:   !e.halted() && e.bootstrappedLocked() && req.Epoch > e.epoch && e.atLeastAsCurrentLocked(req.Height, req.LastEpoch) && !e.leaderLiveLocked(),
		NodeID:    e.cfg.NodeID,
		Epoch:     e.epoch,
		Height:    h,
		LastEpoch: le,
	}
	e.mu.RUnlock()
	return encodeZAPRaw(ZAPOpPreVote, encodeViewChangeResp(&resp))
}

// handleZAPHeartbeat accepts a heartbeat from the ZAP peer it arrived from,
// which must be a validator. The payload names no leader, so a heartbeat can
// only refresh the stickiness of, or move this node's leader to, the member
// that sent it.
func (e *Quasar) handleZAPHeartbeat(_ context.Context, from string, msg *zap.Message) (*zap.Message, error) {
	no := func(epoch, h uint64) (*zap.Message, error) {
		return encodeZAPRaw(ZAPOpHeartbeat, encodeHeartbeatResp(&heartbeatResp{OK: false, Epoch: epoch, Height: h}))
	}
	raw, err := e.decodeFrom(from, msg)
	if err != nil {
		return no(0, 0)
	}
	req, err := decodeHeartbeatReq(raw)
	if err != nil {
		return no(0, 0)
	}
	if e.halted() || e.validators[from] == nil || from == e.cfg.NodeID {
		return no(0, 0)
	}

	e.promiseMu.Lock()
	e.mu.RLock()
	epoch, votedFor, lid := e.epoch, e.votedFor, e.leaderID
	curH := e.height
	e.mu.RUnlock()
	// One leader per epoch: the winner of this epoch takes no heartbeat from
	// anyone else in it. A candidate that lost follows the member that won.
	if req.Epoch < epoch || (req.Epoch == epoch && lid == e.cfg.NodeID) {
		e.promiseMu.Unlock()
		return no(epoch, curH)
	}
	// Following the leader of an epoch is voting for it: record it, so a node
	// that missed the election, or voted for a candidate that lost it, still
	// signs this leader's proposals and no other. At an equal epoch the sender
	// is the winner, whose quorum was complete before its first heartbeat, so
	// the vote moved here was never in it. A losing candidate's quorum would
	// have to intersect the winner's in a member that voted for both, so it
	// cannot form either.
	if req.Epoch > epoch || votedFor != from {
		if err := e.setTerm(req.Epoch, from); err != nil {
			e.promiseMu.Unlock()
			return no(epoch, curH)
		}
	}
	e.mu.Lock()
	e.leaderID = from
	e.lastLeaderPing = time.Now()
	if req.Height == 0 {
		// A leader only leads once it knows the cluster holds no log (see
		// bootstrap), so its empty heartbeat settles the question here too.
		e.boot = true
	}
	if req.Height > e.lastLeaderHeight {
		e.lastLeaderHeight = req.Height
	}
	curH = e.height
	curEp := e.epoch
	localSH := e.lastStateHash
	queued := e.finTail.Load()
	e.mu.Unlock()
	e.promiseMu.Unlock()

	if req.Height > max(curH, queued) || e.diverged.Load() {
		go func(pid string) { _ = e.SyncFromPeer(e.ctx, pid) }(from)
	} else if req.Height == curH && req.StateHash != ([32]byte{}) && req.StateHash != localSH {
		e.logger.Error("quasar node heartbeat state hash mismatch; triggering fail-closed snapshot resync",
			"node_id", e.cfg.NodeID,
			"height", curH,
			"leader_state_hash", hex.EncodeToString(req.StateHash[:]),
			"local_state_hash", hex.EncodeToString(localSH[:]),
		)
		e.diverged.Store(true)
		go func(pid string) { _ = e.syncFromPeerForce(e.ctx, pid) }(from)
	}
	return encodeZAPRaw(ZAPOpHeartbeat, encodeHeartbeatResp(&heartbeatResp{
		OK:        true,
		Epoch:     curEp,
		Height:    curH,
		StateHash: localSH,
	}))
}

func (e *Quasar) handleZAPReadIndex(_ context.Context, _ string, _ *zap.Message) (*zap.Message, error) {
	e.mu.RLock()
	lid := e.leaderID
	// A new leader serves reads only after the proposal it inherited has
	// committed; until then an acknowledged write may be missing from its state.
	isLeader := lid == e.cfg.NodeID && !e.inheritedLocked()
	curEp := e.epoch
	curH := e.height
	curSH := e.lastStateHash
	e.mu.RUnlock()
	if !isLeader {
		return encodeZAPRaw(ZAPOpReadIndex, encodeReadIndexResp(&readIndexResp{
			OK:       false,
			LeaderID: lid,
			Epoch:    curEp,
			Height:   curH,
		}))
	}
	return encodeZAPRaw(ZAPOpReadIndex, encodeReadIndexResp(&readIndexResp{
		OK:        true,
		LeaderID:  e.cfg.NodeID,
		Epoch:     curEp,
		Height:    curH,
		StateHash: curSH,
	}))
}

// EnsureLinearizableRead guarantees the local StateMachine reflects at least
// the active proposer's latest committed height (and identical StateHash when
// equal), failing closed if quorum is lost and self-healing any divergence.
func (e *Quasar) EnsureLinearizableRead(ctx context.Context) error {
	if e.closed.Load() {
		return ErrClosed
	}
	// A member whose state differs from its leader's serves no read until a
	// snapshot has replaced it.
	if e.diverged.Load() {
		return ErrQuorumLost
	}
	e.mu.RLock()
	lid := e.leaderID
	if lid == e.cfg.NodeID {
		healthy := e.healthyLocked() && !e.inheritedLocked()
		e.mu.RUnlock()
		if !healthy {
			return ErrQuorumLost
		}
		return nil
	}
	e.mu.RUnlock()

	if lid == "" {
		return ErrQuorumLost
	}

	rctx, rcancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	rawRI, err := e.callPeerBin(rctx, lid, ZAPOpReadIndex, []byte{1})
	rcancel()
	if err != nil {
		// No cached height stands in for the leader's answer: a read that cannot
		// reach the leader cannot prove it is current.
		return ErrQuorumLost
	}
	ri, derr := decodeReadIndexResp(rawRI)
	if derr != nil {
		return ErrQuorumLost
	}
	if !ri.OK {
		// A hint names the leader a peer follows. It never makes this node its
		// own leader: only winning an election does.
		if ri.LeaderID == "" || ri.LeaderID == lid || ri.LeaderID == e.cfg.NodeID {
			return ErrQuorumLost
		}
		e.mu.Lock()
		if e.leaderID == lid {
			e.leaderID = ri.LeaderID
		}
		e.mu.Unlock()
		lid = ri.LeaderID
		rctx2, rcancel2 := context.WithTimeout(ctx, 1500*time.Millisecond)
		rawRI2, err2 := e.callPeerBin(rctx2, lid, ZAPOpReadIndex, []byte{1})
		rcancel2()
		if err2 != nil {
			return ErrQuorumLost
		}
		ri, derr = decodeReadIndexResp(rawRI2)
		if derr != nil || !ri.OK {
			return ErrQuorumLost
		}
	}
	targetH, targetSH := ri.Height, ri.StateHash

	for {
		e.mu.RLock()
		curH := e.height
		curSH := e.lastStateHash
		waitCh := e.heightWaitCh
		e.mu.RUnlock()

		if curH >= targetH {
			if curH == targetH && targetSH != ([32]byte{}) && curSH != targetSH {
				if serr := e.syncFromPeerForce(ctx, lid); serr != nil {
					return serr
				}
				if e.diverged.Load() {
					return ErrQuorumLost
				}
				continue
			}
			return nil
		}

		go func(pid string) { _ = e.SyncFromPeer(e.ctx, pid) }(lid)

		select {
		case <-waitCh:
		case <-ctx.Done():
			return ctx.Err()
		case <-e.ctx.Done():
			return ErrClosed
		}
	}
}

func (e *Quasar) consensusLoop() {
	defer e.wg.Done()

	rank := 0
	for i, id := range e.valOrder {
		if id == e.cfg.NodeID {
			rank = i
			break
		}
	}
	initialDelay := time.Duration(rank) * 180 * time.Millisecond
	if initialDelay > 0 {
		select {
		case <-e.ctx.Done():
			return
		case <-time.After(initialDelay):
		}
	}

	if rank == 0 {
		_ = e.tryElect(e.ctx)
	}

	ticker := time.NewTicker(e.cfg.HeartbeatInterval)
	defer ticker.Stop()

	for {
		select {
		case <-e.ctx.Done():
			return
		case <-ticker.C:
			if e.halted() {
				continue
			}
			e.mu.RLock()
			isLeader := e.leaderID == e.cfg.NodeID
			lastPing := e.lastLeaderPing
			nextElection := e.nextElection
			inherited := isLeader && e.pending != nil
			boot := e.bootstrappedLocked()
			e.mu.RUnlock()

			if isLeader {
				e.sendHeartbeats()
				if inherited {
					e.wg.Add(1)
					go func() {
						defer e.wg.Done()
						e.driveInherited()
					}()
				}
			} else if !e.syncInFlight.Load() && !time.Now().Before(nextElection) &&
				(!boot || time.Since(lastPing) > e.cfg.ElectionTimeout+time.Duration(rank)*120*time.Millisecond) {
				_ = e.tryElect(e.ctx)
			}
		}
	}
}

func (e *Quasar) sendHeartbeats() {
	e.mu.RLock()
	if e.leaderID != e.cfg.NodeID {
		e.mu.RUnlock()
		return
	}
	req := heartbeatReq{
		Epoch:     e.epoch,
		Height:    e.height,
		StateHash: e.lastStateHash,
	}
	e.mu.RUnlock()

	reqBytes := encodeHeartbeatReq(&req)

	// A peer that stops reading can block a send past its context, so the round
	// waits for replies only until its deadline and never on a stalled peer.
	type reply struct {
		resp heartbeatResp
		ok   bool
	}
	roundStart := time.Now()
	replies := make(chan reply, len(e.valOrder))
	peers := 0
	for _, pid := range e.valOrder {
		if pid == e.cfg.NodeID {
			continue
		}
		peers++
		go func(peerID string) {
			rctx, cancel := context.WithTimeout(e.ctx, e.cfg.HeartbeatInterval*2)
			defer cancel()
			rawResp, err := e.callPeerBin(rctx, peerID, ZAPOpHeartbeat, reqBytes)
			if err != nil {
				replies <- reply{}
				return
			}
			resp, err := decodeHeartbeatResp(rawResp)
			replies <- reply{resp: resp, ok: err == nil}
		}(pid)
	}

	acks := 1
	var higher uint64
	deadline := time.NewTimer(e.cfg.HeartbeatInterval * 2)
	defer deadline.Stop()
collect:
	for i := 0; i < peers; i++ {
		select {
		case r := <-replies:
			switch {
			case !r.ok:
			case r.resp.Epoch > req.Epoch:
				higher = max(higher, r.resp.Epoch)
			case r.resp.OK:
				acks++
			}
		case <-deadline.C:
			break collect
		case <-e.ctx.Done():
			return
		}
	}

	if higher > 0 {
		e.learnEpoch(higher)
		return
	}
	if acks >= e.threshold {
		e.noteQuorum(roundStart)
		return
	}
	// Check-quorum: a leader steps down only after a full election timeout
	// without a quorum of acknowledgements, never on a single missed round.
	e.mu.Lock()
	if e.leaderID == e.cfg.NodeID && time.Since(e.lastLeaderPing) > e.cfg.ElectionTimeout {
		e.leaderID = ""
	}
	e.mu.Unlock()
}

// pollPeers sends req on op to every other validator in parallel and returns
// the decoded replies of those that answered within one election timeout. vet,
// when set, runs on each reply in its own goroutine and may rewrite it; done,
// when set, ends the poll as soon as it reports a decision.
func (e *Quasar) pollPeers(ctx context.Context, op uint16, req *viewChangeReq,
	vet func(peer string, r *viewChangeResp), done func(replies map[string]viewChangeResp) bool,
) map[string]viewChangeResp {
	reqBytes := encodeViewChangeReq(req)
	rctx, cancel := context.WithTimeout(ctx, e.cfg.ElectionTimeout)
	defer cancel()

	type reply struct {
		peer string
		resp viewChangeResp
		ok   bool
	}
	replies := make(chan reply, len(e.valOrder))
	peers := 0
	for _, pid := range e.valOrder {
		if pid == e.cfg.NodeID {
			continue
		}
		peers++
		go func(peerID string) {
			raw, err := e.callPeerBin(rctx, peerID, op, reqBytes)
			if err != nil {
				replies <- reply{}
				return
			}
			vr, err := decodeViewChangeResp(raw)
			if err != nil || vr.NodeID != peerID {
				replies <- reply{}
				return
			}
			if vet != nil {
				vet(peerID, &vr)
			}
			replies <- reply{peer: peerID, resp: vr, ok: true}
		}(pid)
	}

	out := make(map[string]viewChangeResp, peers)
	for i := 0; i < peers; i++ {
		select {
		case r := <-replies:
			if r.ok {
				out[r.peer] = r.resp
				if done != nil && done(out) {
					return out
				}
			}
		case <-rctx.Done():
			return out
		}
	}
	return out
}

// tryElect runs an election in two phases. The pre-vote probe changes no state
// anywhere: the epoch only advances once a quorum of peers, none hearing from a
// live leader, confirms this node's log is not behind theirs. A node that is
// behind, or that cannot reach a quorum, backs off without raising the epoch or
// disturbing the leader; a node behind a peer syncs from it instead. A node
// with no log first learns whether the cluster has one (bootstrap).
func (e *Quasar) tryElect(ctx context.Context) error {
	if e.halted() {
		return ErrHalted
	}
	if e.diverged.Load() {
		return ErrQuorumLost
	}
	e.mu.Lock()
	e.nextElection = time.Now().Add(e.cfg.ElectionTimeout)
	boot := e.bootstrappedLocked()
	if !boot {
		e.nextElection = time.Now().Add(e.cfg.HeartbeatInterval)
	}
	nextEpoch := e.epoch + 1
	localH, localEp := e.acceptedLocked()
	e.mu.Unlock()
	if !boot {
		if err := e.bootstrap(ctx); err != nil {
			return err
		}
		e.mu.RLock()
		nextEpoch = e.epoch + 1
		localH, localEp = e.acceptedLocked()
		e.mu.RUnlock()
	}

	grantedEnough := func(m map[string]viewChangeResp) bool {
		g := 1
		for _, r := range m {
			if r.Granted {
				g++
			}
			if r.Height > localH || r.Epoch >= nextEpoch {
				return true
			}
		}
		return g >= e.threshold
	}
	votes := 1
	var ahead string
	aheadH := localH
	var learned uint64
	for pid, pr := range e.pollPeers(ctx, ZAPOpPreVote, &viewChangeReq{Epoch: nextEpoch, Height: localH, LastEpoch: localEp}, nil, grantedEnough) {
		if pr.Granted {
			votes++
		}
		if pr.Epoch >= nextEpoch {
			learned = max(learned, pr.Epoch)
		}
		if pr.Height > aheadH {
			aheadH = pr.Height
			ahead = pid
		}
	}
	if learned > 0 {
		e.learnEpoch(learned)
		return ErrQuorumLost
	}
	if ahead != "" {
		go func() { _ = e.SyncFromPeer(e.ctx, ahead) }()
		return ErrQuorumLost
	}
	if votes < e.threshold {
		return ErrQuorumLost
	}

	// Vote for ourselves, durably, then ask for the others.
	voteStart := time.Now()
	e.promiseMu.Lock()
	e.mu.RLock()
	ok := e.epoch+1 == nextEpoch && !e.leaderLiveLocked() && e.bootstrappedLocked()
	e.mu.RUnlock()
	if !ok {
		e.promiseMu.Unlock()
		return ErrQuorumLost
	}
	if err := e.setTerm(nextEpoch, e.cfg.NodeID); err != nil {
		e.promiseMu.Unlock()
		return err
	}
	e.mu.RLock()
	localH, localEp = e.acceptedLocked()
	e.mu.RUnlock()
	e.promiseMu.Unlock()

	vreq := viewChangeReq{Epoch: nextEpoch, Height: localH, LastEpoch: localEp}

	digest := e.viewChangeDigest(nextEpoch, e.cfg.NodeID)
	vet := func(pid string, vr *viewChangeResp) {
		if !vr.Granted {
			return
		}
		pv := e.validators[pid]
		bsig, err := bls.SignatureFromBytes(vr.SigBLS)
		if pv == nil || err != nil || !bls.Verify(pv.blsPub, bsig, digest) || !mldsaVerify(pv.mldsaPub, digest, vr.SigMLDSA) {
			vr.Granted = false
		}
	}
	decided := func(m map[string]viewChangeResp) bool {
		g := 1
		for _, r := range m {
			if r.Granted {
				g++
			}
			if r.Epoch > nextEpoch {
				return true
			}
		}
		return g >= e.threshold
	}
	grants := 1
	var higherEp uint64
	for _, vr := range e.pollPeers(ctx, ZAPOpViewChange, &vreq, vet, decided) {
		if vr.Epoch > nextEpoch && vr.Epoch > higherEp {
			higherEp = vr.Epoch
		}
		if vr.Granted {
			grants++
		}
	}
	if higherEp > nextEpoch {
		e.learnEpoch(higherEp)
		return ErrQuorumLost
	}
	if grants < e.threshold {
		return ErrQuorumLost
	}

	// Queued entries belong to the previous leader's log; lead only once they are applied.
	if tail := e.finTail.Load(); e.waitApplied(tail, e.cfg.ElectionTimeout) < tail {
		return ErrQuorumLost
	}
	e.mu.Lock()
	won := e.epoch == nextEpoch && e.votedFor == e.cfg.NodeID
	if won {
		e.leaderID = e.cfg.NodeID
		// The lease runs from the start of the vote round, the latest moment
		// the voters can be known to have been loyal, not from now.
		e.lastLeaderPing = voteStart
	}
	e.mu.Unlock()
	if !won {
		return ErrQuorumLost
	}
	e.sendHeartbeats()
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.driveInherited()
	}()
	return nil
}

// bootstrap decides how a node with no log may start. If any peer holds a
// log, sync it. Only when every peer has answered, and all of them are empty
// too, is the cluster known to be new; a lone empty node never forms a quorum
// over an empty tree.
func (e *Quasar) bootstrap(ctx context.Context) error {
	e.mu.RLock()
	epoch := e.epoch
	e.mu.RUnlock()
	replies := e.pollPeers(ctx, ZAPOpPreVote, &viewChangeReq{Epoch: epoch + 1}, nil, nil)
	var best string
	var bestH uint64
	for pid, r := range replies {
		if r.Height > bestH {
			best, bestH = pid, r.Height
		}
	}
	if bestH > 0 {
		return e.SyncFromPeer(ctx, best)
	}
	if len(replies) == len(e.valOrder)-1 {
		e.mu.Lock()
		e.boot = true
		e.mu.Unlock()
		return nil
	}
	return ErrQuorumLost
}

// SyncFromPeer catches up missing committed entries (or a height-pinned snapshot)
// from peerID.
func (e *Quasar) SyncFromPeer(ctx context.Context, peerID string) error {
	return e.syncFromPeerInternal(ctx, peerID, false)
}

// syncFromPeerForce replaces this node's state with a snapshot from peerID. It
// is for a node whose state hash differs from the peer's at the same height.
func (e *Quasar) syncFromPeerForce(ctx context.Context, peerID string) error {
	e.diverged.Store(true)
	return e.syncFromPeerInternal(ctx, peerID, true)
}

func (e *Quasar) syncFromPeerInternal(ctx context.Context, peerID string, forceSnapshot bool) error {
	if peerID == "" || peerID == e.cfg.NodeID {
		return nil
	}
	if !e.syncInFlight.CompareAndSwap(false, true) {
		return nil
	}
	defer e.syncInFlight.Store(false)

	start := time.Now()
	// A diverged node applies nothing, so only a snapshot can heal it.
	forceSnapshot = forceSnapshot || e.diverged.Load()
	for {
		e.mu.RLock()
		fromH := e.height
		e.mu.RUnlock()

		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		rawResp, err := e.callPeerBin(rctx, peerID, ZAPOpSyncReq, encodeSyncReq(&syncReq{
			FromHeight:    fromH,
			ForceSnapshot: forceSnapshot,
		}))
		cancel()
		if err != nil {
			return err
		}
		resp, err := decodeSyncResp(rawResp)
		if err != nil {
			return err
		}
		if resp.Building {
			if time.Since(start) > 2*time.Minute {
				return errors.New("quasar: peer did not finish building its snapshot")
			}
			select {
			case <-time.After(250 * time.Millisecond):
			case <-ctx.Done():
				return ctx.Err()
			case <-e.ctx.Done():
				return ErrClosed
			}
			continue
		}

		if resp.NeedSnapshot && forceSnapshot && resp.SnapHeight > 0 && resp.SnapHeight < fromH {
			return fmt.Errorf("%w: %s offers height %d, this node is at %d", errSnapshotBehind, peerID, resp.SnapHeight, fromH)
		}
		if resp.NeedSnapshot && (resp.SnapHeight > fromH || (forceSnapshot && resp.SnapHeight > 0)) {
			pinnedHeight := resp.SnapHeight
			buf := make([]byte, 0, resp.SnapTotal)
			buf = append(buf, resp.SnapChunk...)
			nextOff := resp.SnapOffset + len(resp.SnapChunk)
			restarted := false
			for resp.HasMore && nextOff < resp.SnapTotal {
				cctx, ccancel := context.WithTimeout(ctx, 10*time.Second)
				rawPage, perr := e.callPeerBin(cctx, peerID, ZAPOpSyncReq, encodeSyncReq(&syncReq{
					FromHeight: fromH,
					SnapOffset: nextOff,
					SnapHeight: pinnedHeight,
				}))
				ccancel()
				if perr != nil {
					return perr
				}
				page, derr := decodeSyncResp(rawPage)
				if derr != nil {
					return derr
				}
				if page.SnapHeight != pinnedHeight {
					restarted = true
					break
				}
				buf = append(buf, page.SnapChunk...)
				nextOff = page.SnapOffset + len(page.SnapChunk)
				resp.HasMore = page.HasMore
			}
			if restarted {
				continue
			}

			e.applyMu.Lock()
			// Installing a snapshot below this node's height would drop entries
			// it has signed, and a member that dropped entries it signed can lose
			// a committed write. A diverged node applies nothing while it
			// resyncs, so its height cannot pass the snapshot it asked for; any
			// other node may have passed one while it downloaded, and asks again.
			e.mu.RLock()
			ownH := e.height
			e.mu.RUnlock()
			if forceSnapshot && resp.SnapHeight < ownH {
				e.applyMu.Unlock()
				return fmt.Errorf("%w: %s offers height %d, this node is at %d", errSnapshotBehind, peerID, resp.SnapHeight, ownH)
			}
			if !forceSnapshot && resp.SnapHeight <= ownH {
				e.applyMu.Unlock()
				continue
			}
			restoredSH, rerr := e.sm.Restore(buf)
			if rerr != nil {
				e.applyMu.Unlock()
				return rerr
			}
			if resp.SnapStateHash != ([32]byte{}) && restoredSH != resp.SnapStateHash {
				// The state machine now holds data that does not match what the
				// peer said it sent; stop rather than serve it. A restart
				// recovers the last good state from disk.
				e.applyMu.Unlock()
				err := fmt.Errorf("quasar: snapshot from %s does not match its state hash", peerID)
				e.halt(err)
				return err
			}
			// The snapshot reaches the disk before the new height is visible, so no
			// proposal or entry above it can be logged ahead of the snapshot that
			// anchors it. A crash in between replays the old state and syncs again.
			if e.wal != nil {
				ticket, terr := e.wal.rotate(true)
				if terr != nil {
					e.applyMu.Unlock()
					e.halt(terr)
					return terr
				}
				if serr := e.wal.saveSnapshot(SnapshotMeta{
					LastHeight: resp.SnapHeight,
					LastEpoch:  resp.SnapEpoch,
					LastHash:   resp.SnapLastHash,
					StateHash:  restoredSH,
					Data:       buf,
				}, ticket, e.carryPending); serr != nil && !errors.Is(serr, errStaleSnapshot) {
					e.applyMu.Unlock()
					e.halt(serr)
					return serr
				}
			}
			e.promiseMu.Lock()
			e.mu.RLock()
			lower := resp.SnapEpoch > e.epoch
			e.mu.RUnlock()
			if lower {
				if terr := e.setTerm(resp.SnapEpoch, ""); terr != nil {
					e.promiseMu.Unlock()
					e.applyMu.Unlock()
					return terr
				}
			}
			e.mu.Lock()
			e.height = resp.SnapHeight
			e.lastEntryEpoch = resp.SnapEpoch
			e.lastHash = resp.SnapLastHash
			e.lastStateHash = restoredSH
			if e.pending != nil && e.pending.Height <= resp.SnapHeight {
				e.pending = nil
			}
			e.log.reset(resp.SnapHeight)
			e.walSinceCompact = 0
			e.notifyHeightLocked()
			e.mu.Unlock()
			e.promiseMu.Unlock()
			e.diverged.Store(false)
			e.applyMu.Unlock()

			forceSnapshot = false
			continue
		}

		// Skip entries applied while the request was in flight, then verify the
		// rest in parallel on at most half the cores so heartbeats keep running.
		received := len(resp.Entries)
		e.mu.RLock()
		curH := e.height
		e.mu.RUnlock()
		for len(resp.Entries) > 0 && resp.Entries[0].Height <= curH {
			resp.Entries = resp.Entries[1:]
		}
		if len(resp.Entries) > 0 {
			verErrs := make([]error, len(resp.Entries))
			var vwg sync.WaitGroup
			sem := make(chan struct{}, max(1, runtime.GOMAXPROCS(0)/2))
			for idx := range resp.Entries {
				vwg.Add(1)
				sem <- struct{}{}
				go func(i int) {
					defer vwg.Done()
					defer func() { <-sem }()
					verErrs[i] = e.VerifyCert(resp.Entries[i])
				}(idx)
			}
			vwg.Wait()
			for _, verr := range verErrs {
				if verr != nil {
					return verr
				}
			}
		}

		for _, ent := range resp.Entries {
			if _, _, _, err := e.applyCommitted(ent, false); err != nil {
				return err
			}
		}

		if !resp.HasMore || received == 0 {
			return nil
		}
	}
}

func (e *Quasar) forwardToLeader(ctx context.Context, leaderID string, payloads [][]byte) ([]Result, string, error) {
	e.fwdMu.Lock()
	e.nextFwdID++
	fwdID := e.nextFwdID
	ch := make(chan forwardResp, 1)
	e.pendingFwds[fwdID] = ch
	e.fwdMu.Unlock()

	defer func() {
		e.fwdMu.Lock()
		delete(e.pendingFwds, fwdID)
		e.fwdMu.Unlock()
	}()

	req := forwardReq{ForwardID: fwdID}
	if len(payloads) == 1 {
		req.Payload = payloads[0]
	} else {
		req.Batch = payloads
	}

	fwdTimeout := e.cfg.ElectionTimeout * 2
	if fwdTimeout < 1200*time.Millisecond {
		fwdTimeout = 1200 * time.Millisecond
	}
	if fwdTimeout > 4*time.Second {
		fwdTimeout = 4 * time.Second
	}
	rctx, cancel := context.WithTimeout(ctx, fwdTimeout)
	defer cancel()
	// The leader starts the proposal before it acknowledges the request, so
	// once the frame may be on the wire every failure leaves the write possibly
	// committed.
	rawAck, err := e.callPeerBin(rctx, leaderID, ZAPOpForward, encodeForwardReq(&req))
	if err != nil {
		if errors.Is(err, errNotSent) {
			return nil, "", err
		}
		return nil, "", unknownOutcome(err)
	}
	ack, err := decodeFinalizedAck(rawAck)
	if err != nil {
		return nil, "", unknownOutcome(err)
	}
	if !ack.OK {
		return nil, "", errors.New(ack.Err)
	}

	// The leader accepted the request: from here a lost reply means the write
	// may have committed, and it must not be forwarded again. The leader
	// answers when the write commits, however long its round takes, so the
	// wait is the caller's, not the one that bounded finding the leader.
	var resp forwardResp
	wait := time.NewTimer(2 * defaultRPCTimeout)
	defer wait.Stop()
	select {
	case resp = <-ch:
	case <-ctx.Done():
		return nil, "", unknownOutcome(ctx.Err())
	case <-wait.C:
		return nil, "", unknownOutcome(errors.New("no reply from the leader"))
	case <-e.ctx.Done():
		return nil, "", ErrClosed
	}

	if !resp.OK {
		if strings.HasPrefix(resp.Err, ErrOutcomeUnknown.Error()) {
			return nil, resp.LeaderID, unknownOutcome(errors.New(resp.Err))
		}
		return nil, resp.LeaderID, errors.New(resp.Err)
	}
	if resp.Entry != nil {
		e.mu.RLock()
		curH := e.height
		e.mu.RUnlock()
		if resp.Entry.Height > curH && e.VerifyCert(*resp.Entry) == nil {
			if resp.Entry.Height > curH+1 {
				_ = e.SyncFromPeer(ctx, leaderID)
			}
			_, _, _, _ = e.applyCommitted(*resp.Entry, false)
		}
	}
	return resp.Results, resp.LeaderID, nil
}

func (e *Quasar) currentLeader() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.leaderID
}

func (e *Quasar) callPeerBin(ctx context.Context, peerID string, op uint16, payload []byte) ([]byte, error) {
	if e.zapNode == nil {
		return nil, errors.New("quasar: ZAP node not initialized")
	}
	pv, ok := e.validators[peerID]
	if !ok {
		return nil, fmt.Errorf("quasar: unknown peer %q", peerID)
	}
	ps := e.slots[peerID]
	if ps == nil {
		return nil, fmt.Errorf("quasar: unknown peer %q", peerID)
	}
	slot := ps.control
	if op == ZAPOpPropose || op == ZAPOpFinalized {
		slot = ps.data
	}
	select {
	case slot <- struct{}{}:
		defer func() { <-slot }()
	default:
		return nil, errPeerBusy
	}
	msg, err := encodeZAPRaw(op, payload)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errNotSent, err)
	}

	// A Forward is sent once. The leader commits it as soon as it reads it, so a
	// resend would commit it twice; the caller decides what a failure means.
	if op == ZAPOpForward && !slices.Contains(e.zapNode.Peers(), peerID) {
		got, cerr := e.zapNode.ConnectDirectID(pv.zapAddr)
		if cerr != nil || got != peerID {
			return nil, fmt.Errorf("%w: no connection to %s", errNotSent, peerID)
		}
	}

	resp, err := e.zapNode.Call(ctx, peerID, msg)
	if err != nil {
		// Never tear down / redial a healthy peer's Pure-PQ mTLS connection when
		// the caller simply cancelled ctx early after reaching quorum!
		if ctx.Err() != nil || op == ZAPOpForward {
			return nil, err
		}
		got, cerr := e.zapNode.ConnectDirectID(pv.zapAddr)
		if cerr != nil {
			return nil, cerr
		}
		if got != peerID {
			return nil, fmt.Errorf("quasar: %s answered as %q, want %q", pv.zapAddr, got, peerID)
		}
		resp, err = e.zapNode.Call(ctx, peerID, msg)
		if err != nil {
			return nil, err
		}
	}
	defer resp.Release()
	raw, err := e.decodeFrom(peerID, resp)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(raw))
	copy(out, raw)
	return out, nil
}

func computeValidatorSetRoot(order []string, vals map[string]*parsedValidator) [48]byte {
	h1 := sha256.New()
	h2 := sha256.New()
	_, _ = h1.Write([]byte("hanzo/ha/quasar/valset/v1/hi:"))
	_, _ = h2.Write([]byte("hanzo/ha/quasar/valset/v1/lo:"))
	for _, id := range order {
		pv := vals[id]
		_, _ = h1.Write([]byte(id))
		_, _ = h1.Write(bls.PublicKeyToCompressedBytes(pv.blsPub))
		_, _ = h2.Write([]byte(id))
		_, _ = h2.Write(pv.mldsaPub.Bytes())
	}
	var root [48]byte
	s1 := h1.Sum(nil)
	s2 := h2.Sum(nil)
	copy(root[:32], s1[:32])
	copy(root[32:], s2[:16])
	return root
}
