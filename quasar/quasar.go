// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasar

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	luxquasar "lux.network/consensus/protocol/quasar"
	"lux.network/crypto/bls"
	"lux.network/crypto/mldsa"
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
)

const (
	quasarFIPSContext       = "Hanzo/HA/Quasar/v1"
	defaultRPCTimeout       = 5 * time.Second
	defaultSnapshotInterval = 25000
	defaultMaxBatchSize     = 64
	maxRetainedLogEntries   = 5000
	syncSnapChunkBytes      = 512 * 1024 // 512 KiB binary snapshot pages per ZAP RPC
	syncMaxEntriesPerRPC    = 500
	maxCachedSnapshots      = 2
)

type parsedValidator struct {
	nodeID   string
	zapAddr  string
	blsPub   *bls.PublicKey
	mldsaPub *mldsa.PublicKey
}

type proposeReq struct {
	Epoch       uint64
	Height      uint64
	TimestampMs int64
	PrevHash    [32]byte
	ProposerID  string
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
	NeedSnapshot  bool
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
	CandidateID string
	Epoch       uint64
	Height      uint64
}

type viewChangeResp struct {
	Granted  bool
	NodeID   string
	Epoch    uint64
	Height   uint64
	SigBLS   []byte
	SigMLDSA []byte
}

type heartbeatReq struct {
	LeaderID  string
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
	res Result
	err error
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

	sm                  StateMachine
	batchSM             BatchStateMachine
	readSM              ReadableStateMachine
	wal                 *walStore
	zapNode             *zap.Node
	anchor              AnchorObserver
	pendingAnchorReplay []CommittedEntry
	anchorReplayOnce    sync.Once

	watchMu   sync.RWMutex
	watchSubs map[string]struct{}

	proposeMu sync.Mutex // serializes leader proposals
	applyMu   sync.Mutex // serializes ALL state-machine transitions (apply, snapshot capture, snapshot install)

	// Adaptive group-commit coalescing queue for concurrent Submit() callers.
	batchMu      sync.Mutex
	batchPending []*batchWaiter
	batchNotify  chan struct{}

	fwdMu       sync.Mutex
	nextFwdID   uint64
	pendingFwds map[uint64]chan forwardResp

	mu               sync.RWMutex
	epoch            uint64
	height           uint64
	lastHash         [32]byte
	lastStateHash    [32]byte
	leaderID         string
	lastLeaderPing   time.Time
	lastLeaderHeight uint64
	heightWaitCh     chan struct{}
	logBaseHeight    uint64
	logEntries       []CommittedEntry
	walSinceCompact  uint64
	compactInFlight  atomic.Bool
	syncInFlight     atomic.Bool
	cachedSnapMu     sync.Mutex
	cachedSnaps      map[uint64]*cachedSnapEntry
	latestSnapHeight uint64
	quorumHealthy    atomic.Bool
	closed           atomic.Bool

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
		mpk, err := mldsa.PublicKeyFromBytes(vi.MLDSAPubKey, mldsa.MLDSA65)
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
		height              uint64
		epoch               uint64
		lastHash            [32]byte
		logBaseHeight       uint64
		replayed            []CommittedEntry
		pendingAnchorReplay []CommittedEntry
	)
	batchSM, _ := cfg.StateMachine.(BatchStateMachine)
	readSM, _ := cfg.StateMachine.(ReadableStateMachine)
	if wal != nil {
		snap, entries, lerr := wal.load()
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
			epoch = snap.LastEpoch
			lastHash = snap.LastHash
			logBaseHeight = snap.LastHeight
		}
		tracker, hasAnchorBarrier := cfg.AnchorObserver.(AnchorAckTracker)
		var ackedAnchorH, lastAnchorReplayH uint64
		if hasAnchorBarrier {
			ackedAnchorH = tracker.AcknowledgedAnchorHeight()
		}
		for _, ent := range entries {
			if ent.Height > height {
				_, postHash := applyEntryToSM(cfg.StateMachine, batchSM, ent)
				if ent.StateHash == ([32]byte{}) {
					ent.StateHash = postHash
				}
				height = ent.Height
				if ent.Epoch > epoch {
					epoch = ent.Epoch
				}
				lastHash = ent.Cert.ValueHash
				replayed = append(replayed, ent)
			}
			if hasAnchorBarrier && ent.Height > ackedAnchorH && ent.Height > lastAnchorReplayH {
				pendingAnchorReplay = append(pendingAnchorReplay, ent)
				lastAnchorReplayH = ent.Height
			}
		}
		if len(replayed) > maxRetainedLogEntries {
			drop := len(replayed) - maxRetainedLogEntries
			logBaseHeight = replayed[drop-1].Height
			replayed = append([]CommittedEntry(nil), replayed[drop:]...)
		}
	}

	var tlsCfg *tls.Config
	if cfg.TLSConfig != nil {
		if cfg.PurePQ {
			tlsCfg = kine.PurePQTLSConfig(cfg.TLSConfig)
		} else {
			tlsCfg = kine.PQTLSConfig(cfg.TLSConfig)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	e := &Quasar{
		cfg:           cfg,
		domain:        cfg.Domain,
		chainID:       cfg.Domain.ChainID(),
		anchorChainID: cfg.AnchorChainID,
		keys:          cfg.Keys,
		validators:    vals,
		valOrder:      order,
		valRoot:       valRoot,
		threshold:     threshold,
		maxBatchSize:  cfg.MaxBatchSize,
		logger:        cfg.Logger,
		aggPKCache:    make(map[string]*bls.PublicKey, 8),
		sm:            cfg.StateMachine,
		batchSM:       batchSM,
		readSM:              readSM,
		wal:                 wal,
		anchor:              cfg.AnchorObserver,
		pendingAnchorReplay: pendingAnchorReplay,
		watchSubs:           make(map[string]struct{}),
		batchNotify:   make(chan struct{}, 1),
		epoch:         epoch,
		height:        height,
		lastHash:      lastHash,
		lastStateHash: cfg.StateMachine.StateHash(),
		heightWaitCh:  make(chan struct{}),
		logBaseHeight: logBaseHeight,
		logEntries:    replayed,
		cachedSnaps:   make(map[uint64]*cachedSnapEntry),
		pendingFwds:   make(map[uint64]chan forwardResp),
		ctx:           ctx,
		cancel:        cancel,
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
		e.quorumHealthy.Store(true)
	} else {
		e.mu.Lock()
		e.lastLeaderPing = time.Now()
		e.mu.Unlock()
		e.wg.Add(1)
		go e.consensusLoop()
	}

	if e.maxBatchSize > 1 {
		e.wg.Add(1)
		go e.batchLoop()
	}
	if e.anchor != nil && len(e.pendingAnchorReplay) > 0 {
		e.anchorReplayOnce.Do(func() {
			for _, ent := range e.pendingAnchorReplay {
				e.anchor.OnFinalized(AnchorEvent{
					TargetChainID: e.anchorChainID,
					Domain:        e.domain,
					Epoch:         ent.Epoch,
					Height:        ent.Height,
					StateHash:     ent.StateHash,
					Cert:          ent.Cert,
				})
			}
			e.pendingAnchorReplay = nil
		})
	}
	return nil
}

func (e *Quasar) anchorBarrierHeight() (uint64, bool) {
	if e.anchor == nil {
		return 0, false
	}
	tracker, ok := e.anchor.(AnchorAckTracker)
	if !ok {
		return 0, false
	}
	return tracker.AcknowledgedAnchorHeight(), true
}

// AcknowledgedAnchorHeight reports the lowest durably acknowledged contiguous
// anchor height used as the WAL compaction barrier when the configured
// AnchorObserver implements AnchorAckTracker.
func (e *Quasar) AcknowledgedAnchorHeight() (uint64, bool) {
	return e.anchorBarrierHeight()
}

// Stop gracefully shuts down the engine, ZAP transport, background workers, and WAL.
func (e *Quasar) Stop() {
	if !e.closed.CompareAndSwap(false, true) {
		return
	}
	e.quorumHealthy.Store(false)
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
	if len(e.logEntries) == 0 {
		return CommittedEntry{}, false
	}
	return e.logEntries[len(e.logEntries)-1], true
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
	return StatusSnapshot{
		NodeID:        e.cfg.NodeID,
		LeaderID:      e.leaderID,
		IsLeader:      e.leaderID == e.cfg.NodeID,
		Epoch:         e.epoch,
		Height:        e.height,
		StateHash:     hex.EncodeToString(sh[:]),
		Validators:    len(e.valOrder),
		Threshold:     e.threshold,
		QuorumHealthy: e.quorumHealthy.Load(),
		PurePQ:        e.cfg.PurePQ,
		Crypto:        "Quasar(BLS-12-381+ML-DSA-65)/ZAP-MLKEM1024",
		Domain:        e.domain,
		AnchorChainID: e.anchorChainID,
	}
}

// WaitForLeader blocks until a Quasar proposer is elected or ctx expires.
func (e *Quasar) WaitForLeader(ctx context.Context) (string, error) {
	ticker := time.NewTicker(15 * time.Millisecond)
	defer ticker.Stop()
	for {
		e.mu.RLock()
		lid := e.leaderID
		e.mu.RUnlock()
		if lid != "" && e.quorumHealthy.Load() {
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

	// Fast path on leader with adaptive group-commit coalescing.
	if e.maxBatchSize > 1 && e.currentLeader() == e.cfg.NodeID {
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
			if newLeader != "" && newLeader != lid {
				e.mu.Lock()
				e.leaderID = newLeader
				e.mu.Unlock()
			}
		} else {
			_ = e.tryElect(ctx)
		}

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
			results, _, err := e.proposeAsLeader(pctx, payloads)
			pcancel()

			for i, w := range waiters {
				if err != nil {
					w.done <- batchWaiterResult{err: err}
				} else if i < len(results) {
					w.done <- batchWaiterResult{res: results[i]}
				} else {
					w.done <- batchWaiterResult{}
				}
			}
		}
	}
}

func (e *Quasar) proposeAsLeader(ctx context.Context, payloads [][]byte) ([]Result, CommittedEntry, error) {
	e.proposeMu.Lock()
	defer e.proposeMu.Unlock()

	e.mu.RLock()
	if e.leaderID != e.cfg.NodeID {
		e.mu.RUnlock()
		return nil, CommittedEntry{}, ErrNotLeader
	}
	epoch := e.epoch
	nextHeight := e.height + 1
	prevHash := e.lastHash
	e.mu.RUnlock()

	tsMs := time.Now().UnixMilli()
	var (
		single []byte
		batch  [][]byte
	)
	if len(payloads) == 1 {
		single = payloads[0]
	} else {
		batch = payloads
	}

	valHash := computeEntryHash(nextHeight, tsMs, single, batch)
	digest := e.finalityDigest(epoch, nextHeight, valHash)

	selfBLS, selfMLDSA, err := e.signDigest(digest)
	if err != nil {
		return nil, CommittedEntry{}, err
	}

	blsSigs := []*bls.Signature{selfBLS}
	mlSigs := map[string][]byte{e.cfg.NodeID: selfMLDSA}

	if len(e.valOrder) > 1 {
		req := proposeReq{
			Epoch:       epoch,
			Height:      nextHeight,
			TimestampMs: tsMs,
			PrevHash:    prevHash,
			ProposerID:  e.cfg.NodeID,
			Payload:     single,
			Batch:       batch,
		}
		reqBytes := encodeProposeReq(&req)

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
				if !pv.mldsaPub.VerifySignatureCtx(digest, vr.SigMLDSA, []byte(quasarFIPSContext)) {
					voteCh <- voteOut{nodeID: pid}
					return
				}
				voteCh <- voteOut{nodeID: pid, sigBLS: bsig, sigMLDSA: vr.SigMLDSA}
			}(peerID)
		}

		for range targets {
			v := <-voteCh
			if v.higherEp > epoch {
				cancel()
				e.mu.Lock()
				if v.higherEp > e.epoch {
					e.epoch = v.higherEp
					e.leaderID = ""
				}
				e.mu.Unlock()
				return nil, CommittedEntry{}, ErrNotLeader
			}
			if v.sigBLS != nil && len(v.sigMLDSA) > 0 {
				if _, dup := mlSigs[v.nodeID]; !dup {
					blsSigs = append(blsSigs, v.sigBLS)
					mlSigs[v.nodeID] = v.sigMLDSA
				}
			}
			if len(mlSigs) >= e.threshold {
				break
			}
		}
		cancel()
	}

	if len(mlSigs) < e.threshold {
		e.quorumHealthy.Store(false)
		return nil, CommittedEntry{}, fmt.Errorf("%w: collected %d/%d Quasar PQ votes", ErrQuorumLost, len(mlSigs), e.threshold)
	}
	e.quorumHealthy.Store(true)

	aggBLS, err := bls.AggregateSignatures(blsSigs)
	if err != nil {
		return nil, CommittedEntry{}, fmt.Errorf("quasar: aggregate BLS signatures: %w", err)
	}
	cert := QuasarCert{
		ChainID:        e.chainID,
		Epoch:          epoch,
		Height:         nextHeight,
		PrevHash:       prevHash,
		ValueHash:      valHash,
		FinalityDigest: digest,
		AggregateBLS:   bls.SignatureToBytes(aggBLS),
		MLDSASigs:      mlSigs,
	}
	entry := CommittedEntry{
		Height:      nextHeight,
		Epoch:       epoch,
		TimestampMs: tsMs,
		Payload:     single,
		Batch:       batch,
		Cert:        cert,
	}

	// Self-verify aggregated BLS-12-381 signature fail-closed before applying
	// (every peer's individual BLS and ML-DSA-65 vote was already verified above).
	if err := e.verifyAggregateBLS(mlSigs, aggBLS, digest); err != nil {
		return nil, CommittedEntry{}, err
	}

	results, appliedEntry, _, err := e.applyCommitted(entry, true)
	if err != nil {
		return nil, CommittedEntry{}, err
	}
	entry = appliedEntry

	// Replicate finalized entry to followers and wait for quorum-1 acks.
	if len(e.valOrder) > 1 {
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
			for range otherPeers {
				if <-ackCh {
					got++
					if got >= needAcks {
						break
					}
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

	e.mu.RLock()
	curH := e.height
	lid := e.leaderID
	e.mu.RUnlock()

	if entry.Height <= curH {
		return nil, entry, false, nil
	}
	if entry.Height != curH+1 {
		return nil, entry, false, fmt.Errorf("quasar: non-contiguous apply height %d after %d", entry.Height, curH)
	}

	results, postHash := applyEntryToSM(e.sm, e.batchSM, entry)
	if isLeader {
		entry.StateHash = postHash
	}

	if e.wal != nil {
		if err := e.wal.append(&entry); err != nil {
			return nil, entry, false, err
		}
	}

	var stateMismatch bool
	if !isLeader && entry.StateHash != ([32]byte{}) && entry.StateHash != postHash {
		stateMismatch = true
		e.logger.Error("quasar node state hash divergence detected on apply; triggering fail-closed resync",
			"node_id", e.cfg.NodeID,
			"height", entry.Height,
			"want_state_hash", hex.EncodeToString(entry.StateHash[:]),
			"got_state_hash", hex.EncodeToString(postHash[:]),
		)
	}

	e.mu.Lock()
	e.height = entry.Height
	e.lastHash = entry.Cert.ValueHash
	e.lastStateHash = postHash
	e.logEntries = append(e.logEntries, entry)
	e.walSinceCompact++
	if len(e.logEntries) > maxRetainedLogEntries {
		drop := len(e.logEntries) - maxRetainedLogEntries
		e.logBaseHeight = e.logEntries[drop-1].Height
		e.logEntries = append([]CommittedEntry(nil), e.logEntries[drop:]...)
	}
	if entry.Epoch > e.epoch {
		e.epoch = entry.Epoch
	}
	shouldCompact := e.wal != nil && e.cfg.SnapshotInterval > 0 && e.walSinceCompact >= e.cfg.SnapshotInterval
	curHeight := e.height
	curEpoch := e.epoch
	curLastHash := e.lastHash
	e.notifyHeightLocked()
	e.mu.Unlock()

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

	barrier, hasBarrier := e.anchorBarrierHeight()
	if shouldCompact && hasBarrier && curHeight > barrier {
		shouldCompact = false
	}
	if shouldCompact && e.compactInFlight.CompareAndSwap(false, true) {
		e.mu.Lock()
		e.walSinceCompact = 0
		e.mu.Unlock()
		snapBytes, snapHash := e.sm.Snapshot()
		meta := SnapshotMeta{
			LastHeight: curHeight,
			LastEpoch:  curEpoch,
			LastHash:   curLastHash,
			StateHash:  snapHash,
			Data:       snapBytes,
		}
		sealedSeq, rerr := e.wal.rotate()
		if rerr != nil {
			e.compactInFlight.Store(false)
		} else {
			e.wg.Add(1)
			go func(s SnapshotMeta, seq uint64, hb bool, bh uint64) {
				defer e.wg.Done()
				defer e.compactInFlight.Store(false)
				_ = e.wal.saveSnapshotWithBarrier(s, seq, hb, bh)
			}(meta, sealedSeq, hasBarrier, barrier)
		}
	}

	if e.onApply != nil {
		e.onApply(entry)
	}
	e.broadcastWatchEvent(entry, postHash)
	if stateMismatch && lid != "" && lid != e.cfg.NodeID {
		go func(pid string) { _ = e.syncFromPeerForce(e.ctx, pid) }(lid)
	}
	return results, entry, true, nil
}

// ForceCompact synchronously captures a lossless snapshot and rotates the WAL.
// When an AnchorAckTracker is configured, ForceCompact fails closed with
// ErrAnchorCompactionBarrier if current height exceeds the lowest durably
// acknowledged anchor height so unacknowledged WAL segments are never pruned.
func (e *Quasar) ForceCompact() error {
	if e.wal == nil {
		return nil
	}
	e.applyMu.Lock()
	e.mu.RLock()
	curH := e.height
	curEp := e.epoch
	curHash := e.lastHash
	e.mu.RUnlock()

	barrier, hasBarrier := e.anchorBarrierHeight()
	if hasBarrier && curH > barrier {
		e.applyMu.Unlock()
		return fmt.Errorf("%w: height=%d acked_anchor_height=%d", ErrAnchorCompactionBarrier, curH, barrier)
	}

	snapBytes, snapHash := e.sm.Snapshot()
	sealedSeq, err := e.wal.rotate()
	if err == nil {
		e.mu.Lock()
		e.walSinceCompact = 0
		e.mu.Unlock()
	}
	e.applyMu.Unlock()
	if err != nil {
		return err
	}
	return e.wal.saveSnapshotWithBarrier(SnapshotMeta{
		LastHeight: curH,
		LastEpoch:  curEp,
		LastHash:   curHash,
		StateHash:  snapHash,
		Data:       snapBytes,
	}, sealedSeq, hasBarrier, barrier)
}

// VerifyCert cryptographically verifies both the aggregated BLS-12-381 signature
// and every FIPS 204 ML-DSA-65 validator signature in entry.Cert fail-closed.
// Verification of BLS-12-381 pairing and ML-DSA-65 lattice signatures overlaps
// concurrently across cores, and aggregated BLS public keys are cached per
// sorted signer set.
func (e *Quasar) VerifyCert(entry CommittedEntry) error {
	valHash := computeEntryHash(entry.Height, entry.TimestampMs, entry.Payload, entry.Batch)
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

	fipsCtx := []byte(quasarFIPSContext)
	var mlErr error
	for _, nid := range signerIDs {
		pv := e.validators[nid]
		sig := entry.Cert.MLDSASigs[nid]
		if !pv.mldsaPub.VerifySignatureCtx(wantDigest, sig, fipsCtx) {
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
		msig, err := e.keys.MLDSAPriv.SignCtx(rand.Reader, digest, []byte(quasarFIPSContext))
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
		raw, err := decodeZAPRaw(msg)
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

func (e *Quasar) registerZAPHandlers() {
	e.zapNode.Handle(ZAPOpPropose, e.handleZAPPropose)
	e.zapNode.Handle(ZAPOpFinalized, e.handleZAPFinalized)
	e.zapNode.Handle(ZAPOpSyncReq, e.handleZAPSyncReq)
	e.zapNode.Handle(ZAPOpForward, e.handleZAPForward)
	e.zapNode.Handle(ZAPOpForwardReply, e.handleZAPForwardReply)
	e.zapNode.Handle(ZAPOpViewChange, e.handleZAPViewChange)
	e.zapNode.Handle(ZAPOpHeartbeat, e.handleZAPHeartbeat)
	e.zapNode.Handle(ZAPOpReadIndex, e.handleZAPReadIndex)
	e.zapNode.Handle(ZAPOpClientApplyBatch, e.handleZAPClientApplyBatch)
	e.zapNode.Handle(ZAPOpClientReadLinearizable, e.handleZAPClientReadLinearizable)
	e.zapNode.Handle(ZAPOpClientWatchSubscribe, e.handleZAPClientWatchSubscribe)
}

func (e *Quasar) handleZAPPropose(_ context.Context, _ string, msg *zap.Message) (*zap.Message, error) {
	raw, err := decodeZAPRaw(msg)
	if err != nil {
		return encodeZAPRaw(ZAPOpPropose, encodeProposeResp(&proposeResp{OK: false, Err: err.Error()}))
	}
	req, err := decodeProposeReq(raw)
	if err != nil {
		return encodeZAPRaw(ZAPOpPropose, encodeProposeResp(&proposeResp{OK: false, Err: err.Error()}))
	}

	e.mu.Lock()
	if req.Epoch < e.epoch {
		curEp, curH := e.epoch, e.height
		e.mu.Unlock()
		return encodeZAPRaw(ZAPOpPropose, encodeProposeResp(&proposeResp{
			OK:     false,
			Err:    "stale epoch",
			NodeID: e.cfg.NodeID,
			Epoch:  curEp,
			Height: curH,
		}))
	}
	if req.Epoch > e.epoch {
		e.epoch = req.Epoch
		e.leaderID = req.ProposerID
	}
	e.lastLeaderPing = time.Now()
	localH := e.height
	localHash := e.lastHash
	e.mu.Unlock()

	if req.Height > localH+1 {
		go func(pid string) { _ = e.SyncFromPeer(e.ctx, pid) }(req.ProposerID)
		return encodeZAPRaw(ZAPOpPropose, encodeProposeResp(&proposeResp{
			OK:     false,
			Err:    fmt.Sprintf("catching up local=%d want=%d", localH, req.Height),
			NodeID: e.cfg.NodeID,
			Epoch:  req.Epoch,
			Height: localH,
		}))
	}

	if req.Height != localH+1 || (localH > 0 && localHash != ([32]byte{}) && req.PrevHash != localHash) {
		return encodeZAPRaw(ZAPOpPropose, encodeProposeResp(&proposeResp{
			OK:     false,
			Err:    fmt.Sprintf("height/hash mismatch local=%d want=%d", localH, req.Height),
			NodeID: e.cfg.NodeID,
			Epoch:  req.Epoch,
			Height: localH,
		}))
	}

	valHash := computeEntryHash(req.Height, req.TimestampMs, req.Payload, req.Batch)
	digest := e.finalityDigest(req.Epoch, req.Height, valHash)
	bsig, msig, err := e.signDigest(digest)
	if err != nil {
		return encodeZAPRaw(ZAPOpPropose, encodeProposeResp(&proposeResp{OK: false, Err: err.Error(), NodeID: e.cfg.NodeID}))
	}
	return encodeZAPRaw(ZAPOpPropose, encodeProposeResp(&proposeResp{
		OK:       true,
		NodeID:   e.cfg.NodeID,
		Epoch:    req.Epoch,
		Height:   req.Height,
		SigBLS:   bls.SignatureToBytes(bsig),
		SigMLDSA: msig,
	}))
}

func (e *Quasar) handleZAPFinalized(_ context.Context, from string, msg *zap.Message) (*zap.Message, error) {
	raw, err := decodeZAPRaw(msg)
	if err != nil {
		return encodeZAPRaw(ZAPOpFinalized, encodeFinalizedAck(&finalizedAck{OK: false, Err: err.Error()}))
	}
	r := binReader{b: raw}
	entry, err := readCommittedEntry(&r)
	if err != nil {
		return encodeZAPRaw(ZAPOpFinalized, encodeFinalizedAck(&finalizedAck{OK: false, Err: err.Error()}))
	}
	if err := e.VerifyCert(entry); err != nil {
		return encodeZAPRaw(ZAPOpFinalized, encodeFinalizedAck(&finalizedAck{OK: false, Err: err.Error()}))
	}

	e.mu.Lock()
	e.lastLeaderPing = time.Now()
	curH := e.height
	e.mu.Unlock()

	if entry.Height <= curH {
		return encodeZAPRaw(ZAPOpFinalized, encodeFinalizedAck(&finalizedAck{OK: true, Height: curH}))
	}
	if entry.Height > curH+1 {
		go func(pid string) { _ = e.SyncFromPeer(e.ctx, pid) }(from)
		return encodeZAPRaw(ZAPOpFinalized, encodeFinalizedAck(&finalizedAck{OK: false, Height: curH, Err: "catching up"}))
	}

	if _, _, _, err := e.applyCommitted(entry, false); err != nil {
		return encodeZAPRaw(ZAPOpFinalized, encodeFinalizedAck(&finalizedAck{OK: false, Err: err.Error()}))
	}
	return encodeZAPRaw(ZAPOpFinalized, encodeFinalizedAck(&finalizedAck{OK: true, Height: entry.Height}))
}

func (e *Quasar) handleZAPSyncReq(_ context.Context, _ string, msg *zap.Message) (*zap.Message, error) {
	raw, err := decodeZAPRaw(msg)
	if err != nil {
		return encodeZAPRaw(ZAPOpSyncReq, encodeSyncResp(&syncResp{}))
	}
	req, err := decodeSyncReq(raw)
	if err != nil {
		return encodeZAPRaw(ZAPOpSyncReq, encodeSyncResp(&syncResp{}))
	}

	if req.SnapOffset == 0 && !req.ForceSnapshot {
		e.mu.RLock()
		baseH := e.logBaseHeight
		if req.FromHeight >= baseH {
			var out []CommittedEntry
			hasMore := false
			for _, ent := range e.logEntries {
				if ent.Height > req.FromHeight {
					if len(out) >= syncMaxEntriesPerRPC {
						hasMore = true
						break
					}
					out = append(out, ent)
				}
			}
			e.mu.RUnlock()
			return encodeZAPRaw(ZAPOpSyncReq, encodeSyncResp(&syncResp{Entries: out, HasMore: hasMore}))
		}
		e.mu.RUnlock()
	}

	// Immutable height-pinned chunked snapshot sync captured atomically under applyMu.
	var meta *SnapshotMeta
	e.cachedSnapMu.Lock()
	if req.SnapOffset > 0 && req.SnapHeight > 0 {
		if ce, ok := e.cachedSnaps[req.SnapHeight]; ok {
			meta = &ce.meta
		}
	} else if req.SnapOffset == 0 && !req.ForceSnapshot && e.latestSnapHeight > 0 {
		if ce, ok := e.cachedSnaps[e.latestSnapHeight]; ok && time.Since(ce.createdAt) <= 15*time.Second {
			meta = &ce.meta
		}
	}
	e.cachedSnapMu.Unlock()

	if meta == nil {
		if req.SnapOffset > 0 && req.SnapHeight > 0 {
			return encodeZAPRaw(ZAPOpSyncReq, encodeSyncResp(&syncResp{NeedSnapshot: true, SnapHeight: 0}))
		}
		e.applyMu.Lock()
		e.mu.RLock()
		curH := e.height
		curEp := e.epoch
		curHash := e.lastHash
		e.mu.RUnlock()
		snapBytes, snapSH := e.sm.Snapshot()
		e.applyMu.Unlock()

		captured := SnapshotMeta{
			LastHeight: curH,
			LastEpoch:  curEp,
			LastHash:   curHash,
			StateHash:  snapSH,
			Data:       snapBytes,
		}
		meta = &captured
		now := time.Now()
		e.cachedSnapMu.Lock()
		e.cachedSnaps[curH] = &cachedSnapEntry{meta: captured, createdAt: now}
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
		e.cachedSnapMu.Unlock()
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

func (e *Quasar) handleZAPForward(_ context.Context, from string, msg *zap.Message) (*zap.Message, error) {
	raw, err := decodeZAPRaw(msg)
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
			pctx, pcancel := context.WithTimeout(e.ctx, 4*time.Second)
			results, entry, err := e.proposeAsLeader(pctx, payloads)
			pcancel()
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

func (e *Quasar) handleZAPForwardReply(_ context.Context, _ string, msg *zap.Message) (*zap.Message, error) {
	raw, err := decodeZAPRaw(msg)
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

func (e *Quasar) handleZAPViewChange(_ context.Context, _ string, msg *zap.Message) (*zap.Message, error) {
	raw, err := decodeZAPRaw(msg)
	if err != nil {
		return encodeZAPRaw(ZAPOpViewChange, encodeViewChangeResp(&viewChangeResp{Granted: false, NodeID: e.cfg.NodeID}))
	}
	req, err := decodeViewChangeReq(raw)
	if err != nil {
		return encodeZAPRaw(ZAPOpViewChange, encodeViewChangeResp(&viewChangeResp{Granted: false, NodeID: e.cfg.NodeID}))
	}
	e.mu.Lock()
	if req.Epoch <= e.epoch || req.Height < e.height {
		curEp, curH := e.epoch, e.height
		e.mu.Unlock()
		return encodeZAPRaw(ZAPOpViewChange, encodeViewChangeResp(&viewChangeResp{
			Granted: false,
			NodeID:  e.cfg.NodeID,
			Epoch:   curEp,
			Height:  curH,
		}))
	}
	e.epoch = req.Epoch
	e.leaderID = req.CandidateID
	e.lastLeaderPing = time.Now()
	curH := e.height
	e.mu.Unlock()

	digest := e.viewChangeDigest(req.Epoch, req.CandidateID)
	bsig, msig, err := e.signDigest(digest)
	if err != nil {
		return encodeZAPRaw(ZAPOpViewChange, encodeViewChangeResp(&viewChangeResp{Granted: false, NodeID: e.cfg.NodeID}))
	}
	return encodeZAPRaw(ZAPOpViewChange, encodeViewChangeResp(&viewChangeResp{
		Granted:  true,
		NodeID:   e.cfg.NodeID,
		Epoch:    req.Epoch,
		Height:   curH,
		SigBLS:   bls.SignatureToBytes(bsig),
		SigMLDSA: msig,
	}))
}

func (e *Quasar) handleZAPHeartbeat(_ context.Context, _ string, msg *zap.Message) (*zap.Message, error) {
	raw, err := decodeZAPRaw(msg)
	if err != nil {
		return encodeZAPRaw(ZAPOpHeartbeat, encodeHeartbeatResp(&heartbeatResp{OK: false}))
	}
	req, err := decodeHeartbeatReq(raw)
	if err != nil {
		return encodeZAPRaw(ZAPOpHeartbeat, encodeHeartbeatResp(&heartbeatResp{OK: false}))
	}
	e.mu.Lock()
	if req.Epoch < e.epoch && req.Height <= e.height {
		curEp, curH := e.epoch, e.height
		e.mu.Unlock()
		return encodeZAPRaw(ZAPOpHeartbeat, encodeHeartbeatResp(&heartbeatResp{OK: false, Epoch: curEp, Height: curH}))
	}
	if req.Epoch > e.epoch {
		e.epoch = req.Epoch
	}
	e.leaderID = req.LeaderID
	e.lastLeaderPing = time.Now()
	if req.Height > e.lastLeaderHeight {
		e.lastLeaderHeight = req.Height
	}
	curH := e.height
	curEp := e.epoch
	localSH := e.lastStateHash
	e.mu.Unlock()
	e.quorumHealthy.Store(true)

	if req.Height > curH {
		go func(pid string) { _ = e.SyncFromPeer(e.ctx, pid) }(req.LeaderID)
	} else if req.Height == curH && req.StateHash != ([32]byte{}) && req.StateHash != localSH {
		e.logger.Error("quasar node heartbeat state hash mismatch; triggering fail-closed snapshot resync",
			"node_id", e.cfg.NodeID,
			"height", curH,
			"leader_state_hash", hex.EncodeToString(req.StateHash[:]),
			"local_state_hash", hex.EncodeToString(localSH[:]),
		)
		go func(pid string) { _ = e.syncFromPeerForce(e.ctx, pid) }(req.LeaderID)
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
	isLeader := lid == e.cfg.NodeID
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
	e.mu.RLock()
	lid := e.leaderID
	if lid == e.cfg.NodeID {
		healthy := e.quorumHealthy.Load()
		e.mu.RUnlock()
		if !healthy {
			return ErrQuorumLost
		}
		return nil
	}
	lastPing := e.lastLeaderPing
	lastLH := e.lastLeaderHeight
	e.mu.RUnlock()

	if lid == "" {
		return ErrQuorumLost
	}

	var (
		targetH  uint64
		targetSH [32]byte
	)
	rctx, rcancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	rawRI, err := e.callPeerBin(rctx, lid, ZAPOpReadIndex, []byte{1})
	rcancel()
	if err == nil {
		ri, derr := decodeReadIndexResp(rawRI)
		if derr != nil {
			return ErrQuorumLost
		}
		if !ri.OK {
			if ri.LeaderID != "" && ri.LeaderID != lid {
				e.mu.Lock()
				e.leaderID = ri.LeaderID
				e.mu.Unlock()
				lid = ri.LeaderID
				if lid == e.cfg.NodeID {
					if !e.quorumHealthy.Load() {
						return ErrQuorumLost
					}
					return nil
				}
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
			} else {
				return ErrQuorumLost
			}
		}
		targetH = ri.Height
		targetSH = ri.StateHash
	} else {
		if time.Since(lastPing) > e.cfg.ElectionTimeout {
			return ErrQuorumLost
		}
		targetH = lastLH
	}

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
			e.mu.RLock()
			isLeader := e.leaderID == e.cfg.NodeID
			lastPing := e.lastLeaderPing
			e.mu.RUnlock()

			if isLeader {
				e.sendHeartbeats()
			} else if !e.syncInFlight.Load() && time.Since(lastPing) > e.cfg.ElectionTimeout+time.Duration(rank)*120*time.Millisecond {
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
		LeaderID:  e.cfg.NodeID,
		Epoch:     e.epoch,
		Height:    e.height,
		StateHash: e.lastStateHash,
	}
	e.mu.RUnlock()

	reqBytes := encodeHeartbeatReq(&req)

	var (
		wg      sync.WaitGroup
		acks    atomic.Int32
		stepped atomic.Bool
	)
	acks.Store(1)
	for _, pid := range e.valOrder {
		if pid == e.cfg.NodeID {
			continue
		}
		wg.Add(1)
		go func(peerID string) {
			defer wg.Done()
			rctx, cancel := context.WithTimeout(e.ctx, e.cfg.HeartbeatInterval*2)
			defer cancel()
			rawResp, err := e.callPeerBin(rctx, peerID, ZAPOpHeartbeat, reqBytes)
			if err != nil {
				return
			}
			resp, err := decodeHeartbeatResp(rawResp)
			if err != nil {
				return
			}
			if resp.Epoch > req.Epoch {
				e.mu.Lock()
				if resp.Epoch > e.epoch {
					e.epoch = resp.Epoch
					e.leaderID = ""
				}
				e.mu.Unlock()
				stepped.Store(true)
				return
			}
			if resp.OK {
				acks.Add(1)
			}
		}(pid)
	}
	wg.Wait()

	if stepped.Load() {
		e.quorumHealthy.Store(false)
		return
	}
	if int(acks.Load()) >= e.threshold {
		e.mu.Lock()
		e.lastLeaderPing = time.Now()
		e.mu.Unlock()
		e.quorumHealthy.Store(true)
	} else {
		e.quorumHealthy.Store(false)
	}
}

func (e *Quasar) tryElect(ctx context.Context) error {
	e.mu.Lock()
	nextEpoch := e.epoch + 1
	localH := e.height
	e.epoch = nextEpoch
	e.lastLeaderPing = time.Now()
	e.mu.Unlock()

	reqBytes := encodeViewChangeReq(&viewChangeReq{
		CandidateID: e.cfg.NodeID,
		Epoch:       nextEpoch,
		Height:      localH,
	})
	digest := e.viewChangeDigest(nextEpoch, e.cfg.NodeID)

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		grants   = 1
		maxPeerH = localH
		maxPeer  = ""
		higherEp uint64
	)
	for _, pid := range e.valOrder {
		if pid == e.cfg.NodeID {
			continue
		}
		wg.Add(1)
		go func(peerID string) {
			defer wg.Done()
			rctx, cancel := context.WithTimeout(ctx, defaultRPCTimeout)
			defer cancel()
			rawResp, err := e.callPeerBin(rctx, peerID, ZAPOpViewChange, reqBytes)
			if err != nil {
				return
			}
			vr, err := decodeViewChangeResp(rawResp)
			if err != nil {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if vr.Epoch > nextEpoch && vr.Epoch > higherEp {
				higherEp = vr.Epoch
			}
			if !vr.Granted {
				if vr.Height > maxPeerH {
					maxPeerH = vr.Height
					maxPeer = peerID
				}
				return
			}
			pv := e.validators[peerID]
			if pv == nil {
				return
			}
			bsig, err := bls.SignatureFromBytes(vr.SigBLS)
			if err != nil || !bls.Verify(pv.blsPub, bsig, digest) {
				return
			}
			if !pv.mldsaPub.VerifySignatureCtx(digest, vr.SigMLDSA, []byte(quasarFIPSContext)) {
				return
			}
			grants++
			if vr.Height > maxPeerH {
				maxPeerH = vr.Height
				maxPeer = peerID
			}
		}(pid)
	}
	wg.Wait()

	if higherEp > nextEpoch {
		e.mu.Lock()
		if higherEp > e.epoch {
			e.epoch = higherEp
			e.leaderID = ""
		}
		e.mu.Unlock()
		return ErrQuorumLost
	}
	if maxPeer != "" && maxPeerH > localH {
		_ = e.SyncFromPeer(ctx, maxPeer)
	}
	if grants < e.threshold {
		e.quorumHealthy.Store(false)
		return ErrQuorumLost
	}

	e.mu.Lock()
	if e.epoch == nextEpoch {
		e.leaderID = e.cfg.NodeID
		e.lastLeaderPing = time.Now()
	}
	e.mu.Unlock()
	e.quorumHealthy.Store(true)
	e.sendHeartbeats()
	return nil
}

// SyncFromPeer catches up missing committed entries (or a height-pinned snapshot)
// from peerID.
func (e *Quasar) SyncFromPeer(ctx context.Context, peerID string) error {
	return e.syncFromPeerInternal(ctx, peerID, false)
}

func (e *Quasar) syncFromPeerForce(ctx context.Context, peerID string) error {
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
			restoredSH, rerr := e.sm.Restore(buf)
			if rerr != nil {
				e.applyMu.Unlock()
				return rerr
			}
			barrier, hasBarrier := e.anchorBarrierHeight()
			canCompactWAL := !hasBarrier || resp.SnapHeight <= barrier
			var sealedSeq uint64
			if e.wal != nil && canCompactWAL {
				sealedSeq, _ = e.wal.rotate()
			}
			e.mu.Lock()
			e.height = resp.SnapHeight
			if resp.SnapEpoch > e.epoch {
				e.epoch = resp.SnapEpoch
			}
			e.lastHash = resp.SnapLastHash
			e.lastStateHash = restoredSH
			e.logBaseHeight = resp.SnapHeight
			e.logEntries = nil
			if canCompactWAL {
				e.walSinceCompact = 0
			}
			e.notifyHeightLocked()
			e.mu.Unlock()
			e.applyMu.Unlock()

			if e.wal != nil && canCompactWAL {
				_ = e.wal.saveSnapshotWithBarrier(SnapshotMeta{
					LastHeight: resp.SnapHeight,
					LastEpoch:  resp.SnapEpoch,
					LastHash:   resp.SnapLastHash,
					StateHash:  restoredSH,
					Data:       buf,
				}, sealedSeq, hasBarrier, barrier)
			}
			forceSnapshot = false
			continue
		}

		// Verify all Quasar PQ certificates in the sync batch in parallel across CPU cores.
		if len(resp.Entries) > 0 {
			verErrs := make([]error, len(resp.Entries))
			var vwg sync.WaitGroup
			sem := make(chan struct{}, 8)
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

		if !resp.HasMore || len(resp.Entries) == 0 {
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
	rawAck, err := e.callPeerBin(rctx, leaderID, ZAPOpForward, encodeForwardReq(&req))
	if err != nil {
		return nil, "", err
	}
	ack, err := decodeFinalizedAck(rawAck)
	if err != nil {
		return nil, "", err
	}
	if !ack.OK {
		return nil, "", errors.New(ack.Err)
	}

	var resp forwardResp
	select {
	case resp = <-ch:
	case <-rctx.Done():
		return nil, "", rctx.Err()
	case <-e.ctx.Done():
		return nil, "", ErrClosed
	}

	if !resp.OK {
		return nil, resp.LeaderID, errors.New(resp.Err)
	}
	if resp.Entry != nil {
		if err := e.VerifyCert(*resp.Entry); err == nil {
			e.mu.RLock()
			curH := e.height
			e.mu.RUnlock()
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
	msg, err := encodeZAPRaw(op, payload)
	if err != nil {
		return nil, err
	}

	resp, err := e.zapNode.Call(ctx, peerID, msg)
	if err != nil {
		// Never tear down / redial a healthy peer's Pure-PQ mTLS connection when
		// the caller simply cancelled ctx early after reaching quorum!
		if ctx.Err() != nil {
			return nil, err
		}
		if _, cerr := e.zapNode.ConnectDirectID(pv.zapAddr); cerr != nil {
			return nil, cerr
		}
		resp, err = e.zapNode.Call(ctx, peerID, msg)
		if err != nil {
			return nil, err
		}
	}
	defer resp.Release()
	raw, err := decodeZAPRaw(resp)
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
