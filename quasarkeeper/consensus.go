// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasarkeeper

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"lux.network/consensus/protocol/quasar"
	"lux.network/crypto/bls"
	"lux.network/crypto/mldsa"
	"lux.network/zap"

	"hanzo.ai/ha/kine"
	"hanzo.ai/ha/quasarha"
)

// Quasar ZAP message opcodes (0x30 range, domain-isolated to Quasar Keeper).
const (
	ZAPOpPropose      uint16 = 0x30 // proposer -> validator: propose mutation for BLS+ML-DSA-65 vote
	ZAPOpFinalized    uint16 = 0x31 // proposer -> validator: broadcast finalized entry + QuasarCert
	ZAPOpSyncReq      uint16 = 0x32 // peer -> peer: catch-up request for finalized entries > height
	ZAPOpForward      uint16 = 0x33 // follower -> proposer: async forward client mutation
	ZAPOpViewChange   uint16 = 0x34 // candidate -> validator: Quasar epoch view-change vote
	ZAPOpHeartbeat    uint16 = 0x35 // proposer -> validator: liveness + current height + session touch
	ZAPOpSessionTouch uint16 = 0x36 // follower -> proposer: refresh follower-connected session liveness
	ZAPOpForwardReply uint16 = 0x37 // proposer -> follower: correlated reply for ZAPOpForward
	ZAPOpReadIndex    uint16 = 0x38 // follower -> proposer: linearizable ReadIndex barrier
)

// ZAP payload field offset (single bytes payload carrying canonical JSON inside a ZAP object).
const (
	zapPayloadField = 0
	zapObjectSize   = 8
)

var (
	// ErrQuorumLost is returned fail-closed whenever fewer than Threshold
	// validators confirm a Quasar commit or epoch transition.
	ErrQuorumLost = errors.New("quasarkeeper: quasar quorum lost (fail-closed)")
	// ErrCertInvalid is returned when a QuasarCert fails BLS-12-381 or
	// FIPS 204 ML-DSA-65 quorum verification.
	ErrCertInvalid = errors.New("quasarkeeper: invalid quasar PQ certificate")
	// ErrNotLeader is returned internally when a peer is not the active proposer.
	ErrNotLeader = errors.New("quasarkeeper: node is not active quasar proposer")
	// ErrClosed is returned when operations target a stopped Quasar Keeper node.
	ErrClosed = errors.New("quasarkeeper: engine closed")
)

const (
	quasarFIPSContext       = "Hanzo/HA/QuasarKeeper/v1"
	defaultRPCTimeout       = 5 * time.Second
	defaultSnapshotInterval = 25000
	maxRetainedLogEntries   = 5000
	syncSnapChunkSize       = 2000
	syncMaxEntriesPerRPC    = 500
	maxCachedSnapshots      = 2
)

// ValidatorIdentity holds a validator's public BLS-12-381 and FIPS 204 ML-DSA-65 keys.
type ValidatorIdentity struct {
	NodeID      string `json:"node_id"`
	ZAPAddr     string `json:"zap_addr"`
	BLSPubKey   []byte `json:"bls_pub_key"`
	MLDSAPubKey []byte `json:"mldsa_pub_key"`
}

// ValidatorKeyPair holds a validator's private+public BLS-12-381 and FIPS 204 ML-DSA-65 keys.
type ValidatorKeyPair struct {
	NodeID    string
	ZAPAddr   string
	BLSSec    *bls.SecretKey
	BLSPub    *bls.PublicKey
	MLDSAPriv *mldsa.PrivateKey
	MLDSAPub  *mldsa.PublicKey
}

// DeriveValidatorKeyPair deterministically derives a BLS-12-381 and FIPS 204
// ML-DSA-65 keypair for nodeID from a shared cluster seed so all StatefulSet
// peers independently compute the exact same committed validator set at boot
// and across restarts.
func DeriveValidatorKeyPair(clusterSeed []byte, nodeID, zapAddr string) (*ValidatorKeyPair, error) {
	if len(clusterSeed) == 0 || nodeID == "" {
		return nil, errors.New("quasarkeeper: clusterSeed and nodeID are required")
	}
	blsIn := append([]byte("hanzo/quasarkeeper/bls/v1:"+nodeID+":"), clusterSeed...)
	blsSeed := sha256.Sum256(blsIn)
	blsSec, err := bls.SecretKeyFromSeed(blsSeed[:])
	if err != nil {
		return nil, fmt.Errorf("quasarkeeper: derive BLS key: %w", err)
	}
	mlIn := append([]byte("hanzo/quasarkeeper/mldsa65/v1:"+nodeID+":"), clusterSeed...)
	mlSeed := sha256.Sum256(mlIn)
	mlPriv, err := mldsa.GenerateKey(bytes.NewReader(mlSeed[:]), mldsa.MLDSA65)
	if err != nil {
		return nil, fmt.Errorf("quasarkeeper: derive ML-DSA-65 key: %w", err)
	}
	mlPub := mlPriv.Public().(*mldsa.PublicKey)
	return &ValidatorKeyPair{
		NodeID:    nodeID,
		ZAPAddr:   zapAddr,
		BLSSec:    blsSec,
		BLSPub:    blsSec.PublicKey(),
		MLDSAPriv: mlPriv,
		MLDSAPub:  mlPub,
	}, nil
}

// GenerateValidatorKeyPair generates fresh BLS-12-381 and FIPS 204 ML-DSA-65
// keypairs for one Quasar Keeper validator.
func GenerateValidatorKeyPair(nodeID, zapAddr string) (*ValidatorKeyPair, error) {
	blsSec, err := bls.NewSecretKey()
	if err != nil {
		return nil, fmt.Errorf("quasarkeeper: generate BLS key: %w", err)
	}
	mlPriv, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	if err != nil {
		return nil, fmt.Errorf("quasarkeeper: generate ML-DSA-65 key: %w", err)
	}
	mlPub := mlPriv.Public().(*mldsa.PublicKey)
	return &ValidatorKeyPair{
		NodeID:    nodeID,
		ZAPAddr:   zapAddr,
		BLSSec:    blsSec,
		BLSPub:    blsSec.PublicKey(),
		MLDSAPriv: mlPriv,
		MLDSAPub:  mlPub,
	}, nil
}

// Identity projects a ValidatorKeyPair onto its public ValidatorIdentity.
func (k *ValidatorKeyPair) Identity() ValidatorIdentity {
	return ValidatorIdentity{
		NodeID:      k.NodeID,
		ZAPAddr:     k.ZAPAddr,
		BLSPubKey:   bls.PublicKeyToCompressedBytes(k.BLSPub),
		MLDSAPubKey: append([]byte(nil), k.MLDSAPub.Bytes()...),
	}
}

// QuasarCert is a verifiable dual-layer post-quantum finality certificate:
//   - Layer 1: Aggregated BLS-12-381 signature over quasar.QuasarFinalityMessage
//   - Layer 2: Independent FIPS 204 ML-DSA-65 signatures from >= Threshold validators
type QuasarCert struct {
	ChainID        uint32            `json:"chain_id"`
	Epoch          uint64            `json:"epoch"`
	Height         uint64            `json:"height"`
	PrevHash       [32]byte          `json:"prev_hash"`
	ValueHash      [32]byte          `json:"value_hash"`
	FinalityDigest []byte            `json:"finality_digest"`
	AggregateBLS   []byte            `json:"aggregate_bls"`
	MLDSASigs      map[string][]byte `json:"mldsa_sigs"`
}

// CommittedEntry is one Quasar-finalized state machine transition.
type CommittedEntry struct {
	Height      uint64     `json:"height"`
	Zxid        int64      `json:"zxid"`
	Epoch       uint64     `json:"epoch"`
	TimestampMs int64      `json:"timestamp_ms"`
	Mutation    Mutation   `json:"mutation"`
	Cert        QuasarCert `json:"cert"`
	StateHash   [32]byte   `json:"state_hash,omitempty"`
}

// EngineConfig configures one Native Go Quasar Keeper consensus engine.
type EngineConfig struct {
	NodeID            string
	ZAPAddr           string
	Keys              *ValidatorKeyPair
	Validators        []ValidatorIdentity
	TLSConfig         *tls.Config // wrapped with kine.PurePQTLSConfig when non-nil
	PurePQ            bool        // require Pure-PQ mTLS 1.3 (ML-KEM-1024 + ML-DSA-65)
	DataDir           string
	HeartbeatInterval time.Duration
	ElectionTimeout   time.Duration
	SnapshotInterval  uint64 // compact WAL every N commits (0 = default 5000)
	Logger            *slog.Logger
}

type parsedValidator struct {
	nodeID   string
	zapAddr  string
	blsPub   *bls.PublicKey
	mldsaPub *mldsa.PublicKey
}

type proposeReq struct {
	Epoch       uint64   `json:"epoch"`
	Height      uint64   `json:"height"`
	Zxid        int64    `json:"zxid"`
	TimestampMs int64    `json:"timestamp_ms"`
	PrevHash    [32]byte `json:"prev_hash"`
	Mutation    Mutation `json:"mutation"`
	ProposerID  string   `json:"proposer_id"`
}

type proposeResp struct {
	OK          bool   `json:"ok"`
	Err         string `json:"err,omitempty"`
	NodeID      string `json:"node_id"`
	Epoch       uint64 `json:"epoch"`
	Height      uint64 `json:"height"`
	SigBLS      []byte `json:"sig_bls,omitempty"`
	SigMLDSA    []byte `json:"sig_mldsa,omitempty"`
}

type finalizedAck struct {
	OK     bool   `json:"ok"`
	Height uint64 `json:"height"`
	Err    string `json:"err,omitempty"`
}

type syncReq struct {
	FromHeight    uint64 `json:"from_height"`
	SnapOffset    int    `json:"snap_offset,omitempty"`
	SnapHeight    uint64 `json:"snap_height,omitempty"`
	ForceSnapshot bool   `json:"force_snapshot,omitempty"`
}

type syncResp struct {
	NeedSnapshot bool             `json:"need_snapshot,omitempty"`
	SnapHeight   uint64           `json:"snap_height,omitempty"`
	SnapLastHash [32]byte         `json:"snap_last_hash,omitempty"`
	SnapZxid     int64            `json:"snap_zxid,omitempty"`
	SnapOffset   int              `json:"snap_offset,omitempty"`
	SnapTotal    int              `json:"snap_total,omitempty"`
	SnapNodes    []ZNode          `json:"snap_nodes,omitempty"`
	SnapSessions []SessionRecord  `json:"snap_sessions,omitempty"`
	Entries      []CommittedEntry `json:"entries,omitempty"`
	HasMore      bool             `json:"has_more,omitempty"`
}

type forwardReq struct {
	ForwardID uint64   `json:"forward_id"`
	Mutation  Mutation `json:"mutation"`
}

type forwardResp struct {
	ForwardID uint64          `json:"forward_id"`
	OK        bool            `json:"ok"`
	LeaderID  string          `json:"leader_id,omitempty"`
	Err       string          `json:"err,omitempty"`
	Response  Response        `json:"response"`
	Entry     *CommittedEntry `json:"entry,omitempty"`
}

type viewChangeReq struct {
	CandidateID string `json:"candidate_id"`
	Epoch       uint64 `json:"epoch"`
	Height      uint64 `json:"height"`
}

type viewChangeResp struct {
	Granted  bool   `json:"granted"`
	NodeID   string `json:"node_id"`
	Epoch    uint64 `json:"epoch"`
	Height   uint64 `json:"height"`
	SigBLS   []byte `json:"sig_bls,omitempty"`
	SigMLDSA []byte `json:"sig_mldsa,omitempty"`
}

type heartbeatReq struct {
	LeaderID  string   `json:"leader_id"`
	Epoch     uint64   `json:"epoch"`
	Height    uint64   `json:"height"`
	StateHash [32]byte `json:"state_hash,omitempty"`
}

type heartbeatResp struct {
	OK        bool     `json:"ok"`
	Epoch     uint64   `json:"epoch"`
	Height    uint64   `json:"height"`
	StateHash [32]byte `json:"state_hash,omitempty"`
}

type readIndexReq struct{}

type readIndexResp struct {
	OK        bool     `json:"ok"`
	LeaderID  string   `json:"leader_id,omitempty"`
	Epoch     uint64   `json:"epoch"`
	Height    uint64   `json:"height"`
	StateHash [32]byte `json:"state_hash,omitempty"`
}

type cachedSnapEntry struct {
	snap      *TreeSnapshot
	createdAt time.Time
}

type sessionTouchReq struct {
	SessionIDs []int64 `json:"session_ids"`
}

// Engine executes native Lux Quasar dual-layer PQ consensus (BLS-12-381 +
// FIPS 204 ML-DSA-65) over Pure-PQ mTLS ZAP for a Keeper cluster. Zero Raft.
type Engine struct {
	cfg        EngineConfig
	keys       *ValidatorKeyPair
	validators map[string]*parsedValidator
	valOrder   []string
	valRoot    [48]byte
	threshold  int
	chainID    uint32
	logger     *slog.Logger

	tree    *Tree
	watches *watchManager
	wal     *walStore
	zapNode *zap.Node

	proposeMu sync.Mutex // serializes proposals on the active proposer
	applyMu   sync.Mutex // serializes ALL state-machine transitions (apply, snapshot capture, snapshot install)

	fwdMu        sync.Mutex
	nextFwdID    uint64
	pendingFwds  map[uint64]chan forwardResp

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
	sessionLastTouch map[int64]time.Time
	quorumHealthy    atomic.Bool
	closed           atomic.Bool

	onApply func(CommittedEntry, []WatchTrigger)

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewEngine validates configuration, loads persisted snapshot/WAL if DataDir
// is set, and initializes the Quasar PQ consensus engine and ZAP transport.
func NewEngine(cfg EngineConfig) (*Engine, error) {
	if cfg.NodeID == "" {
		return nil, errors.New("quasarkeeper: NodeID is required")
	}
	if cfg.Keys == nil {
		return nil, errors.New("quasarkeeper: ValidatorKeyPair is required")
	}
	if len(cfg.Validators) == 0 {
		cfg.Validators = []ValidatorIdentity{cfg.Keys.Identity()}
	}
	if cfg.PurePQ && cfg.TLSConfig == nil {
		return nil, kine.ErrPQConfigRequired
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
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	vals := make(map[string]*parsedValidator, len(cfg.Validators))
	order := make([]string, 0, len(cfg.Validators))
	for _, vi := range cfg.Validators {
		bpk, err := bls.PublicKeyFromCompressedBytes(vi.BLSPubKey)
		if err != nil {
			return nil, fmt.Errorf("quasarkeeper: parse BLS pubkey for %s: %w", vi.NodeID, err)
		}
		mpk, err := mldsa.PublicKeyFromBytes(vi.MLDSAPubKey, mldsa.MLDSA65)
		if err != nil {
			return nil, fmt.Errorf("quasarkeeper: parse ML-DSA-65 pubkey for %s: %w", vi.NodeID, err)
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
		return nil, fmt.Errorf("quasarkeeper: local NodeID %q missing from validator set", cfg.NodeID)
	}

	threshold := len(order)/2 + 1
	valRoot := computeValidatorSetRoot(order, vals)

	wal, err := openWAL(cfg.DataDir)
	if err != nil {
		return nil, err
	}

	tree := NewTree()
	var (
		height        uint64
		epoch         uint64
		lastHash      [32]byte
		logBaseHeight uint64
		replayed      []CommittedEntry
	)
	if wal != nil {
		snap, entries, lerr := wal.load()
		if lerr != nil {
			_ = wal.close()
			return nil, lerr
		}
		if snap != nil {
			tree.ImportSnapshot(*snap)
			height = snap.LastHeight
			lastHash = snap.LastHash
			logBaseHeight = snap.LastHeight
		}
		for _, ent := range entries {
			if ent.Height <= height {
				continue
			}
			tree.Apply(ent.Zxid, ent.TimestampMs, ent.Mutation)
			height = ent.Height
			if ent.Epoch > epoch {
				epoch = ent.Epoch
			}
			lastHash = ent.Cert.ValueHash
			replayed = append(replayed, ent)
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
	e := &Engine{
		cfg:              cfg,
		keys:             cfg.Keys,
		validators:       vals,
		valOrder:         order,
		valRoot:          valRoot,
		threshold:        threshold,
		chainID:          quasarha.DomainDataDatastore.ChainID(),
		logger:           cfg.Logger,
		tree:             tree,
		watches:          newWatchManager(),
		wal:              wal,
		epoch:            epoch,
		height:           height,
		lastHash:         lastHash,
		lastStateHash:    tree.StateHash(),
		heightWaitCh:     make(chan struct{}),
		logBaseHeight:    logBaseHeight,
		logEntries:       replayed,
		cachedSnaps:      make(map[uint64]*cachedSnapEntry),
		pendingFwds:      make(map[uint64]chan forwardResp),
		sessionLastTouch: make(map[int64]time.Time),
		ctx:              ctx,
		cancel:           cancel,
	}

	if len(order) > 1 {
		e.zapNode = zap.NewNode(zap.NodeConfig{
			NodeID:      cfg.NodeID,
			ServiceType: "_hanzo-qkeeper._tcp",
			Address:     cfg.ZAPAddr,
			NoDiscovery: true,
			TLS:         tlsCfg,
			Logger:      cfg.Logger,
		})
		e.registerZAPHandlers()
	}

	// Seed session touch timestamps for any recovered sessions.
	now := time.Now()
	for _, sr := range tree.ActiveSessions() {
		e.sessionLastTouch[sr.ID] = now
	}

	return e, nil
}

// Start starts the Pure-PQ ZAP P2P transport and Quasar consensus background loops.
func (e *Engine) Start() error {
	if e.zapNode != nil {
		if err := e.zapNode.Start(); err != nil {
			return fmt.Errorf("quasarkeeper: start ZAP node: %w", err)
		}
	}

	// Single-node fast path: immediately active proposer with quorum=1.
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
		// Deterministically let the lowest nodeID initiate the first election rapidly
		// while other nodes wait slightly longer to avoid initial split votes.
		e.wg.Add(1)
		go e.consensusLoop()
	}

	e.wg.Add(1)
	go e.sessionReaperLoop()
	return nil
}

// Stop gracefully shuts down the Quasar engine, ZAP transport, and WAL.
func (e *Engine) Stop() {
	if !e.closed.CompareAndSwap(false, true) {
		return
	}
	e.quorumHealthy.Store(false)
	e.cancel()
	if e.zapNode != nil {
		e.zapNode.Stop()
	}
	e.wg.Wait()
	if e.wal != nil {
		_ = e.wal.close()
	}
}

// Tree returns the underlying deterministic znode state machine.
func (e *Engine) Tree() *Tree { return e.tree }

// StatusSnapshot reports live Quasar consensus health and metrics.
type StatusSnapshot struct {
	NodeID        string
	LeaderID      string
	IsLeader      bool
	Epoch         uint64
	Height        uint64
	Zxid          int64
	StateHash     string
	Validators    int
	Threshold     int
	QuorumHealthy bool
	PurePQ        bool
	Crypto        string
}

// Status returns a consistent point-in-time snapshot of engine state.
func (e *Engine) Status() StatusSnapshot {
	e.mu.RLock()
	defer e.mu.RUnlock()
	sh := e.lastStateHash
	return StatusSnapshot{
		NodeID:        e.cfg.NodeID,
		LeaderID:      e.leaderID,
		IsLeader:      e.leaderID == e.cfg.NodeID,
		Epoch:         e.epoch,
		Height:        e.height,
		Zxid:          e.tree.Zxid(),
		StateHash:     hex.EncodeToString(sh[:]),
		Validators:    len(e.valOrder),
		Threshold:     e.threshold,
		QuorumHealthy: e.quorumHealthy.Load(),
		PurePQ:        e.cfg.PurePQ,
		Crypto:        "Quasar(BLS-12-381+ML-DSA-65)/ZAP-MLKEM1024",
	}
}

// WaitForLeader blocks until a Quasar proposer is elected or ctx expires.
func (e *Engine) WaitForLeader(ctx context.Context) (string, error) {
	ticker := time.NewTicker(20 * time.Millisecond)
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

// Submit submits a state machine Mutation through Native Quasar consensus.
// If this node is a follower, it transparently forwards over Pure-PQ ZAP to the
// current Quasar proposer and waits until committed.
func (e *Engine) Submit(ctx context.Context, mut Mutation) (Response, error) {
	if e.closed.Load() {
		return Response{}, ErrClosed
	}

	// Retry loop handles brief leader transitions cleanly.
	deadline := time.Now().Add(5 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}

	for {
		if e.closed.Load() {
			return Response{}, ErrClosed
		}
		e.mu.RLock()
		lid := e.leaderID
		e.mu.RUnlock()

		if lid == e.cfg.NodeID {
			resp, _, err := e.proposeAsLeader(ctx, mut)
			if err == nil {
				return resp, nil
			}
			if !errors.Is(err, ErrNotLeader) {
				return Response{}, err
			}
		} else if lid != "" {
			resp, newLeader, err := e.forwardToLeader(ctx, lid, mut)
			if err == nil {
				return resp, nil
			}
			if newLeader != "" && newLeader != lid {
				e.mu.Lock()
				e.leaderID = newLeader
				e.mu.Unlock()
			}
		} else {
			// No leader yet: attempt fast election if we haven't heard from one.
			_ = e.tryElect(ctx)
		}

		if time.Now().After(deadline) || ctx.Err() != nil {
			if ctx.Err() != nil {
				return Response{}, ctx.Err()
			}
			return Response{}, ErrQuorumLost
		}
		select {
		case <-ctx.Done():
			return Response{}, ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func (e *Engine) proposeAsLeader(ctx context.Context, mut Mutation) (Response, CommittedEntry, error) {
	e.proposeMu.Lock()
	defer e.proposeMu.Unlock()

	e.mu.RLock()
	if e.leaderID != e.cfg.NodeID {
		e.mu.RUnlock()
		return Response{}, CommittedEntry{}, ErrNotLeader
	}
	epoch := e.epoch
	nextHeight := e.height + 1
	prevHash := e.lastHash
	e.mu.RUnlock()

	zxid := int64(nextHeight)
	if curZxid := e.tree.Zxid(); curZxid >= zxid {
		zxid = curZxid + 1
	}
	tsMs := time.Now().UnixMilli()
	valHash, err := computeMutationHash(nextHeight, zxid, tsMs, mut)
	if err != nil {
		return Response{}, CommittedEntry{}, err
	}
	digest := e.finalityDigest(epoch, nextHeight, valHash)

	// Sign locally with both BLS-12-381 and FIPS 204 ML-DSA-65.
	selfBLS, selfMLDSA, err := e.signDigest(digest)
	if err != nil {
		return Response{}, CommittedEntry{}, err
	}

	blsSigs := []*bls.Signature{selfBLS}
	mlSigs := map[string][]byte{e.cfg.NodeID: selfMLDSA}

	if len(e.valOrder) > 1 {
		req := proposeReq{
			Epoch:       epoch,
			Height:      nextHeight,
			Zxid:        zxid,
			TimestampMs: tsMs,
			PrevHash:    prevHash,
			Mutation:    mut,
			ProposerID:  e.cfg.NodeID,
		}
		type voteOut struct {
			nodeID   string
			sigBLS   *bls.Signature
			sigMLDSA []byte
			higherEp uint64
		}
		targets := make([]string, 0, len(e.valOrder)-1)
		for _, peerID := range e.valOrder {
			if peerID == e.cfg.NodeID {
				continue
			}
			targets = append(targets, peerID)
		}

		voteCh := make(chan voteOut, len(targets))
		rctx, cancel := context.WithTimeout(ctx, defaultRPCTimeout)
		for _, peerID := range targets {
			go func(pid string) {
				var vr proposeResp
				if err := e.callPeerJSON(rctx, pid, ZAPOpPropose, req, &vr); err != nil {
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
				return Response{}, CommittedEntry{}, ErrNotLeader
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
		return Response{}, CommittedEntry{}, fmt.Errorf("%w: collected %d/%d Quasar PQ votes", ErrQuorumLost, len(mlSigs), e.threshold)
	}
	e.quorumHealthy.Store(true)

	aggBLS, err := bls.AggregateSignatures(blsSigs)
	if err != nil {
		return Response{}, CommittedEntry{}, fmt.Errorf("quasarkeeper: aggregate BLS signatures: %w", err)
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
		Zxid:        zxid,
		Epoch:       epoch,
		TimestampMs: tsMs,
		Mutation:    mut,
		Cert:        cert,
	}

	// Self-verify the dual-layer Quasar PQ certificate fail-closed before applying!
	if err := e.VerifyCert(entry); err != nil {
		return Response{}, CommittedEntry{}, err
	}

	resp, triggers, appliedEntry, _, err := e.applyCommitted(entry, true)
	if err != nil {
		return Response{}, CommittedEntry{}, err
	}
	entry = appliedEntry

	// Replicate finalized entry to followers and wait for at least quorum-1
	// remote acks so quorum followers see committed state immediately without
	// stalling on dead peers.
	if len(e.valOrder) > 1 {
		needAcks := e.threshold - 1
		otherPeers := make([]string, 0, len(e.valOrder)-1)
		for _, peerID := range e.valOrder {
			if peerID == e.cfg.NodeID {
				continue
			}
			otherPeers = append(otherPeers, peerID)
		}
		ackCh := make(chan bool, len(otherPeers))
		for _, peerID := range otherPeers {
			e.wg.Add(1)
			go func(pid string) {
				defer e.wg.Done()
				rctx, cancel := context.WithTimeout(e.ctx, defaultRPCTimeout)
				defer cancel()
				var ack finalizedAck
				ok := e.callPeerJSON(rctx, pid, ZAPOpFinalized, entry, &ack) == nil && ack.OK
				ackCh <- ok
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

	// Dispatch local client watches AFTER commit.
	e.watches.fire(triggers)
	if e.onApply != nil {
		e.onApply(entry, triggers)
	}
	return resp, entry, nil
}

func (e *Engine) notifyHeightLocked() {
	if e.heightWaitCh != nil {
		close(e.heightWaitCh)
	}
	e.heightWaitCh = make(chan struct{})
}

func (e *Engine) applyCommitted(entry CommittedEntry, isLeader bool) (Response, []WatchTrigger, CommittedEntry, bool, error) {
	e.applyMu.Lock()
	defer e.applyMu.Unlock()

	e.mu.RLock()
	curH := e.height
	lid := e.leaderID
	e.mu.RUnlock()

	if entry.Height <= curH {
		// Idempotent: already applied by another delivery path (finalized vs forwardReply vs sync).
		return Response{}, nil, entry, false, nil
	}
	if entry.Height != curH+1 {
		return Response{}, nil, entry, false, fmt.Errorf("quasarkeeper: non-contiguous apply height %d after %d", entry.Height, curH)
	}

	resp, triggers := e.tree.Apply(entry.Zxid, entry.TimestampMs, entry.Mutation)
	postHash := e.tree.StateHash()
	if isLeader {
		entry.StateHash = postHash
	}

	if e.wal != nil {
		if err := e.wal.append(entry); err != nil {
			return Response{}, nil, entry, false, err
		}
	}

	var stateMismatch bool
	if !isLeader && entry.StateHash != ([32]byte{}) && entry.StateHash != postHash {
		stateMismatch = true
		e.logger.Error("quasarkeeper state hash divergence detected on apply; triggering fail-closed resync",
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
	switch entry.Mutation.Kind {
	case MutSessionCreate:
		e.sessionLastTouch[entry.Mutation.SessionID] = time.Now()
	case MutSessionExpire:
		delete(e.sessionLastTouch, entry.Mutation.SessionID)
	case MutRequest:
		if entry.Mutation.SessionID != 0 {
			if entry.Mutation.Request != nil && entry.Mutation.Request.Op == OpClose {
				delete(e.sessionLastTouch, entry.Mutation.SessionID)
			} else {
				e.sessionLastTouch[entry.Mutation.SessionID] = time.Now()
			}
		}
	}
	forceCompact := entry.Mutation.Kind == MutImportBatch &&
		entry.Mutation.ImportBatch != nil &&
		entry.Mutation.ImportBatch.Compact
	shouldCompact := e.wal != nil && (forceCompact || (e.cfg.SnapshotInterval > 0 && e.walSinceCompact >= e.cfg.SnapshotInterval))
	curHeight := e.height
	curLastHash := e.lastHash
	if shouldCompact {
		e.walSinceCompact = 0
	}
	e.notifyHeightLocked()
	e.mu.Unlock()

	if shouldCompact {
		if forceCompact {
			snap := e.tree.ExportSnapshot(curHeight)
			snap.LastHash = curLastHash
			if sealedSeq, rerr := e.wal.rotate(); rerr == nil {
				_ = e.wal.saveSnapshot(snap, sealedSeq)
			}
		} else if e.compactInFlight.CompareAndSwap(false, true) {
			// Capture snapshot and rotate WAL segment synchronously under applyMu
			// so snap.LastHeight matches the exact tree state AND post-snapshot
			// commits write into the new WAL segment (NEVER truncated!).
			snap := e.tree.ExportSnapshot(curHeight)
			snap.LastHash = curLastHash
			sealedSeq, rerr := e.wal.rotate()
			if rerr != nil {
				e.compactInFlight.Store(false)
			} else {
				e.wg.Add(1)
				go func(s TreeSnapshot, seq uint64) {
					defer e.wg.Done()
					defer e.compactInFlight.Store(false)
					_ = e.wal.saveSnapshot(s, seq)
				}(snap, sealedSeq)
			}
		}
	}
	if stateMismatch && lid != "" && lid != e.cfg.NodeID {
		go func(pid string) { _ = e.syncFromPeerForce(e.ctx, pid) }(lid)
	}
	return resp, triggers, entry, true, nil
}

// VerifyCert cryptographically verifies both the aggregated BLS-12-381 signature
// and every FIPS 204 ML-DSA-65 validator signature in entry.Cert fail-closed.
func (e *Engine) VerifyCert(entry CommittedEntry) error {
	valHash, err := computeMutationHash(entry.Height, entry.Zxid, entry.TimestampMs, entry.Mutation)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCertInvalid, err)
	}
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
		signerIDs = append(signerIDs, nid)
	}
	sort.Strings(signerIDs)

	pks := make([]*bls.PublicKey, 0, len(signerIDs))
	for _, nid := range signerIDs {
		pv, ok := e.validators[nid]
		if !ok {
			return fmt.Errorf("%w: unknown validator %q", ErrCertInvalid, nid)
		}
		sig := entry.Cert.MLDSASigs[nid]
		if !pv.mldsaPub.VerifySignatureCtx(wantDigest, sig, []byte(quasarFIPSContext)) {
			return fmt.Errorf("%w: invalid ML-DSA-65 signature from %q", ErrCertInvalid, nid)
		}
		pks = append(pks, pv.blsPub)
	}

	aggPK, err := bls.AggregatePublicKeys(pks)
	if err != nil {
		return fmt.Errorf("%w: aggregate BLS pubkeys: %v", ErrCertInvalid, err)
	}
	aggSig, err := bls.SignatureFromBytes(entry.Cert.AggregateBLS)
	if err != nil {
		return fmt.Errorf("%w: parse aggregate BLS sig: %v", ErrCertInvalid, err)
	}
	if !bls.Verify(aggPK, aggSig, wantDigest) {
		return fmt.Errorf("%w: aggregate BLS-12-381 signature verification failed", ErrCertInvalid)
	}
	return nil
}

func (e *Engine) finalityDigest(epoch, height uint64, valHash [32]byte) []byte {
	return quasar.QuasarFinalityMessage(quasar.QuasarFinalityParams{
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

func (e *Engine) viewChangeDigest(epoch uint64, candidateID string) []byte {
	var buf []byte
	buf = append(buf, "hanzo/quasarkeeper/viewchange/v1:"...)
	buf = binary.BigEndian.AppendUint32(buf, e.chainID)
	buf = binary.BigEndian.AppendUint64(buf, epoch)
	buf = append(buf, candidateID...)
	sum := sha256.Sum256(buf)
	return sum[:]
}

func (e *Engine) signDigest(digest []byte) (*bls.Signature, []byte, error) {
	bsig, err := e.keys.BLSSec.Sign(digest)
	if err != nil {
		return nil, nil, fmt.Errorf("quasarkeeper: BLS sign: %w", err)
	}
	msig, err := e.keys.MLDSAPriv.SignCtx(rand.Reader, digest, []byte(quasarFIPSContext))
	if err != nil {
		return nil, nil, fmt.Errorf("quasarkeeper: ML-DSA-65 sign: %w", err)
	}
	return bsig, msig, nil
}

// --- Pure-PQ ZAP P2P handlers & consensus loops ---

func (e *Engine) registerZAPHandlers() {
	e.zapNode.Handle(ZAPOpPropose, e.handleZAPPropose)
	e.zapNode.Handle(ZAPOpFinalized, e.handleZAPFinalized)
	e.zapNode.Handle(ZAPOpSyncReq, e.handleZAPSyncReq)
	e.zapNode.Handle(ZAPOpForward, e.handleZAPForward)
	e.zapNode.Handle(ZAPOpForwardReply, e.handleZAPForwardReply)
	e.zapNode.Handle(ZAPOpViewChange, e.handleZAPViewChange)
	e.zapNode.Handle(ZAPOpHeartbeat, e.handleZAPHeartbeat)
	e.zapNode.Handle(ZAPOpSessionTouch, e.handleZAPSessionTouch)
	e.zapNode.Handle(ZAPOpReadIndex, e.handleZAPReadIndex)
}

func (e *Engine) handleZAPPropose(_ context.Context, _ string, msg *zap.Message) (*zap.Message, error) {
	var req proposeReq
	if err := decodeZAPJSON(msg, &req); err != nil {
		return encodeZAPJSON(ZAPOpPropose, proposeResp{OK: false, Err: err.Error()})
	}
	e.mu.Lock()
	if req.Epoch < e.epoch {
		curEp := e.epoch
		curH := e.height
		e.mu.Unlock()
		return encodeZAPJSON(ZAPOpPropose, proposeResp{
			OK:     false,
			Err:    "stale epoch",
			NodeID: e.cfg.NodeID,
			Epoch:  curEp,
			Height: curH,
		})
	}
	if req.Epoch > e.epoch {
		e.epoch = req.Epoch
		e.leaderID = req.ProposerID
	}
	e.lastLeaderPing = time.Now()
	localH := e.height
	localHash := e.lastHash
	e.mu.Unlock()

	// Never block ZAP dispatchLoop on outgoing sync RPCs; trigger async catch-up
	// and ask proposer to rely on up-to-date peers until caught up.
	if req.Height > localH+1 {
		go func(pid string) { _ = e.syncFromPeer(e.ctx, pid) }(req.ProposerID)
		return encodeZAPJSON(ZAPOpPropose, proposeResp{
			OK:     false,
			Err:    fmt.Sprintf("catching up local=%d want=%d", localH, req.Height),
			NodeID: e.cfg.NodeID,
			Epoch:  req.Epoch,
			Height: localH,
		})
	}

	if req.Height != localH+1 || (localH > 0 && localHash != ([32]byte{}) && req.PrevHash != localHash) {
		return encodeZAPJSON(ZAPOpPropose, proposeResp{
			OK:     false,
			Err:    fmt.Sprintf("height/hash mismatch local=%d want=%d", localH, req.Height),
			NodeID: e.cfg.NodeID,
			Epoch:  req.Epoch,
			Height: localH,
		})
	}

	valHash, err := computeMutationHash(req.Height, req.Zxid, req.TimestampMs, req.Mutation)
	if err != nil {
		return encodeZAPJSON(ZAPOpPropose, proposeResp{OK: false, Err: err.Error(), NodeID: e.cfg.NodeID})
	}
	digest := e.finalityDigest(req.Epoch, req.Height, valHash)
	bsig, msig, err := e.signDigest(digest)
	if err != nil {
		return encodeZAPJSON(ZAPOpPropose, proposeResp{OK: false, Err: err.Error(), NodeID: e.cfg.NodeID})
	}
	return encodeZAPJSON(ZAPOpPropose, proposeResp{
		OK:       true,
		NodeID:   e.cfg.NodeID,
		Epoch:    req.Epoch,
		Height:   req.Height,
		SigBLS:   bls.SignatureToBytes(bsig),
		SigMLDSA: msig,
	})
}

func (e *Engine) handleZAPFinalized(_ context.Context, from string, msg *zap.Message) (*zap.Message, error) {
	var entry CommittedEntry
	if err := decodeZAPJSON(msg, &entry); err != nil {
		return encodeZAPJSON(ZAPOpFinalized, finalizedAck{OK: false, Err: err.Error()})
	}
	if err := e.VerifyCert(entry); err != nil {
		return encodeZAPJSON(ZAPOpFinalized, finalizedAck{OK: false, Err: err.Error()})
	}

	e.mu.Lock()
	e.lastLeaderPing = time.Now()
	curH := e.height
	e.mu.Unlock()

	if entry.Height <= curH {
		return encodeZAPJSON(ZAPOpFinalized, finalizedAck{OK: true, Height: curH})
	}
	if entry.Height > curH+1 {
		go func(pid string) { _ = e.syncFromPeer(e.ctx, pid) }(from)
		return encodeZAPJSON(ZAPOpFinalized, finalizedAck{OK: false, Height: curH, Err: "catching up"})
	}

	_, triggers, appliedEntry, applied, err := e.applyCommitted(entry, false)
	if err != nil {
		return encodeZAPJSON(ZAPOpFinalized, finalizedAck{OK: false, Err: err.Error()})
	}
	if applied {
		e.watches.fire(triggers)
		if e.onApply != nil {
			e.onApply(appliedEntry, triggers)
		}
	}
	return encodeZAPJSON(ZAPOpFinalized, finalizedAck{OK: true, Height: entry.Height})
}

func (e *Engine) handleZAPSyncReq(_ context.Context, _ string, msg *zap.Message) (*zap.Message, error) {
	var req syncReq
	if err := decodeZAPJSON(msg, &req); err != nil {
		return encodeZAPJSON(ZAPOpSyncReq, syncResp{})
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
			return encodeZAPJSON(ZAPOpSyncReq, syncResp{Entries: out, HasMore: hasMore})
		}
		e.mu.RUnlock()
	}

	// Far-behind or diverged peer: serve immutable height-pinned chunked snapshot
	// pages (syncSnapChunkSize znodes per ZAP RPC) captured atomically under
	// applyMu so concurrent syncs NEVER mix pages from two different heights.
	var snap *TreeSnapshot
	e.cachedSnapMu.Lock()
	if req.SnapOffset > 0 && req.SnapHeight > 0 {
		if ce, ok := e.cachedSnaps[req.SnapHeight]; ok {
			snap = ce.snap
		}
	} else if req.SnapOffset == 0 && !req.ForceSnapshot && e.latestSnapHeight > 0 {
		if ce, ok := e.cachedSnaps[e.latestSnapHeight]; ok && time.Since(ce.createdAt) <= 15*time.Second {
			snap = ce.snap
		}
	}
	e.cachedSnapMu.Unlock()

	if snap == nil {
		if req.SnapOffset > 0 && req.SnapHeight > 0 {
			// Pinned snapshot was evicted; tell caller to restart cleanly from offset 0.
			return encodeZAPJSON(ZAPOpSyncReq, syncResp{NeedSnapshot: true, SnapHeight: 0})
		}
		// Capture a consistent point-in-time snapshot atomically under applyMu.
		e.applyMu.Lock()
		e.mu.RLock()
		curH := e.height
		curHash := e.lastHash
		e.mu.RUnlock()
		captured := e.tree.ExportSnapshot(curH)
		captured.LastHash = curHash
		e.applyMu.Unlock()

		snap = &captured
		now := time.Now()
		e.cachedSnapMu.Lock()
		e.cachedSnaps[curH] = &cachedSnapEntry{snap: snap, createdAt: now}
		if curH >= e.latestSnapHeight {
			e.latestSnapHeight = curH
		}
		// Prune oldest snapshots beyond maxCachedSnapshots to bound memory.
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

	total := len(snap.Nodes)
	off := req.SnapOffset
	if off < 0 {
		off = 0
	}
	if off > total {
		off = total
	}
	end := off + syncSnapChunkSize
	if end > total {
		end = total
	}
	sr := syncResp{
		NeedSnapshot: true,
		SnapHeight:   snap.LastHeight,
		SnapLastHash: snap.LastHash,
		SnapZxid:     snap.Zxid,
		SnapOffset:   off,
		SnapTotal:    total,
		SnapNodes:    snap.Nodes[off:end],
		HasMore:      end < total,
	}
	if off == 0 {
		sr.SnapSessions = snap.Sessions
	}
	return encodeZAPJSON(ZAPOpSyncReq, sr)
}

func (e *Engine) handleZAPForward(_ context.Context, from string, msg *zap.Message) (*zap.Message, error) {
	var req forwardReq
	if err := decodeZAPJSON(msg, &req); err != nil {
		return encodeZAPJSON(ZAPOpForward, finalizedAck{OK: false, Err: err.Error()})
	}
	// Never block ZAP dispatchLoop on proposeMu or outgoing RPCs: spawn worker
	// goroutine and reply asynchronously via ZAPOpForwardReply.
	e.wg.Add(1)
	go func(peerID string, fReq forwardReq) {
		defer e.wg.Done()
		var out forwardResp
		out.ForwardID = fReq.ForwardID
		e.mu.RLock()
		lid := e.leaderID
		e.mu.RUnlock()
		if lid != e.cfg.NodeID {
			out.OK = false
			out.LeaderID = lid
			out.Err = ErrNotLeader.Error()
		} else {
			pctx, pcancel := context.WithTimeout(e.ctx, 4*time.Second)
			resp, entry, err := e.proposeAsLeader(pctx, fReq.Mutation)
			pcancel()
			if err != nil {
				out.OK = false
				out.LeaderID = e.currentLeader()
				out.Err = err.Error()
			} else {
				out.OK = true
				out.LeaderID = e.cfg.NodeID
				out.Response = resp
				out.Entry = &entry
			}
		}
		rctx, rcancel := context.WithTimeout(e.ctx, defaultRPCTimeout)
		defer rcancel()
		var ack finalizedAck
		_ = e.callPeerJSON(rctx, peerID, ZAPOpForwardReply, out, &ack)
	}(from, req)
	return encodeZAPJSON(ZAPOpForward, finalizedAck{OK: true})
}

func (e *Engine) handleZAPForwardReply(_ context.Context, _ string, msg *zap.Message) (*zap.Message, error) {
	var resp forwardResp
	if err := decodeZAPJSON(msg, &resp); err != nil {
		return encodeZAPJSON(ZAPOpForwardReply, finalizedAck{OK: false})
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
	return encodeZAPJSON(ZAPOpForwardReply, finalizedAck{OK: true})
}

func (e *Engine) handleZAPViewChange(_ context.Context, _ string, msg *zap.Message) (*zap.Message, error) {
	var req viewChangeReq
	if err := decodeZAPJSON(msg, &req); err != nil {
		return encodeZAPJSON(ZAPOpViewChange, viewChangeResp{Granted: false, NodeID: e.cfg.NodeID})
	}
	e.mu.Lock()
	if req.Epoch <= e.epoch || req.Height < e.height {
		curEp := e.epoch
		curH := e.height
		e.mu.Unlock()
		return encodeZAPJSON(ZAPOpViewChange, viewChangeResp{
			Granted: false,
			NodeID:  e.cfg.NodeID,
			Epoch:   curEp,
			Height:  curH,
		})
	}
	e.epoch = req.Epoch
	e.leaderID = req.CandidateID
	e.lastLeaderPing = time.Now()
	curH := e.height
	e.mu.Unlock()

	digest := e.viewChangeDigest(req.Epoch, req.CandidateID)
	bsig, msig, err := e.signDigest(digest)
	if err != nil {
		return encodeZAPJSON(ZAPOpViewChange, viewChangeResp{Granted: false, NodeID: e.cfg.NodeID})
	}
	return encodeZAPJSON(ZAPOpViewChange, viewChangeResp{
		Granted:  true,
		NodeID:   e.cfg.NodeID,
		Epoch:    req.Epoch,
		Height:   curH,
		SigBLS:   bls.SignatureToBytes(bsig),
		SigMLDSA: msig,
	})
}

func (e *Engine) handleZAPHeartbeat(_ context.Context, _ string, msg *zap.Message) (*zap.Message, error) {
	var req heartbeatReq
	if err := decodeZAPJSON(msg, &req); err != nil {
		return encodeZAPJSON(ZAPOpHeartbeat, heartbeatResp{OK: false})
	}
	e.mu.Lock()
	// Reject stale-epoch leaders ONLY if our local height is >= theirs; never
	// disrupt a strictly ahead leader due to a stale failed local election bump.
	if req.Epoch < e.epoch && req.Height <= e.height {
		curEp := e.epoch
		curH := e.height
		e.mu.Unlock()
		return encodeZAPJSON(ZAPOpHeartbeat, heartbeatResp{OK: false, Epoch: curEp, Height: curH})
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
		go func(pid string) { _ = e.syncFromPeer(e.ctx, pid) }(req.LeaderID)
	} else if req.Height == curH && req.StateHash != ([32]byte{}) && req.StateHash != localSH {
		e.logger.Error("quasarkeeper heartbeat state hash mismatch; triggering fail-closed snapshot resync",
			"node_id", e.cfg.NodeID,
			"height", curH,
			"leader_state_hash", hex.EncodeToString(req.StateHash[:]),
			"local_state_hash", hex.EncodeToString(localSH[:]),
		)
		go func(pid string) { _ = e.syncFromPeerForce(e.ctx, pid) }(req.LeaderID)
	}
	return encodeZAPJSON(ZAPOpHeartbeat, heartbeatResp{OK: true, Epoch: curEp, Height: curH, StateHash: localSH})
}

func (e *Engine) handleZAPReadIndex(_ context.Context, _ string, _ *zap.Message) (*zap.Message, error) {
	e.mu.RLock()
	lid := e.leaderID
	isLeader := lid == e.cfg.NodeID
	curEp := e.epoch
	curH := e.height
	curSH := e.lastStateHash
	e.mu.RUnlock()
	if !isLeader {
		return encodeZAPJSON(ZAPOpReadIndex, readIndexResp{OK: false, LeaderID: lid, Epoch: curEp, Height: curH})
	}
	return encodeZAPJSON(ZAPOpReadIndex, readIndexResp{
		OK:        true,
		LeaderID:  e.cfg.NodeID,
		Epoch:     curEp,
		Height:    curH,
		StateHash: curSH,
	})
}

// EnsureLinearizableRead guarantees that the local Tree reflects at least the
// leader's latest committed height (and matches the leader's StateHash when
// equal) before serving a read to a ZooKeeper / ClickHouse client.
func (e *Engine) EnsureLinearizableRead(ctx context.Context) error {
	if e.closed.Load() {
		return ErrClosed
	}
	e.mu.RLock()
	lid := e.leaderID
	if lid == e.cfg.NodeID {
		e.mu.RUnlock()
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
	var ri readIndexResp
	err := e.callPeerJSON(rctx, lid, ZAPOpReadIndex, readIndexReq{}, &ri)
	rcancel()
	if err == nil {
		if !ri.OK {
			if ri.LeaderID != "" && ri.LeaderID != lid {
				e.mu.Lock()
				e.leaderID = ri.LeaderID
				e.mu.Unlock()
				lid = ri.LeaderID
				if lid == e.cfg.NodeID {
					return nil
				}
				rctx2, rcancel2 := context.WithTimeout(ctx, 1500*time.Millisecond)
				err = e.callPeerJSON(rctx2, lid, ZAPOpReadIndex, readIndexReq{}, &ri)
				rcancel2()
				if err != nil || !ri.OK {
					return ErrQuorumLost
				}
			} else {
				return ErrQuorumLost
			}
		}
		targetH = ri.Height
		targetSH = ri.StateHash
	} else {
		// Rolling-upgrade fallback while leader is on v1.2.2 without ZAPOpReadIndex.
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

		go func(pid string) { _ = e.syncFromPeer(e.ctx, pid) }(lid)

		select {
		case <-waitCh:
		case <-ctx.Done():
			return ctx.Err()
		case <-e.ctx.Done():
			return ErrClosed
		}
	}
}

func (e *Engine) handleZAPSessionTouch(_ context.Context, _ string, msg *zap.Message) (*zap.Message, error) {
	var req sessionTouchReq
	if err := decodeZAPJSON(msg, &req); err != nil {
		return encodeZAPJSON(ZAPOpSessionTouch, finalizedAck{OK: false})
	}
	now := time.Now()
	e.mu.Lock()
	for _, sid := range req.SessionIDs {
		e.sessionLastTouch[sid] = now
	}
	e.mu.Unlock()
	return encodeZAPJSON(ZAPOpSessionTouch, finalizedAck{OK: true})
}

func (e *Engine) consensusLoop() {
	defer e.wg.Done()

	// Stagger initial election by deterministic node rank so the first election
	// converges in a single round-trip with zero contention.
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

	// Trigger immediate initial election on rank 0.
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

func (e *Engine) sendHeartbeats() {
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

	var (
		wg      sync.WaitGroup
		acks    atomic.Int32
		stepped atomic.Bool
	)
	acks.Store(1) // self
	for _, pid := range e.valOrder {
		if pid == e.cfg.NodeID {
			continue
		}
		wg.Add(1)
		go func(peerID string) {
			defer wg.Done()
			rctx, cancel := context.WithTimeout(e.ctx, e.cfg.HeartbeatInterval*2)
			defer cancel()
			var resp heartbeatResp
			if err := e.callPeerJSON(rctx, peerID, ZAPOpHeartbeat, req, &resp); err != nil {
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

func (e *Engine) tryElect(ctx context.Context) error {
	e.mu.Lock()
	nextEpoch := e.epoch + 1
	localH := e.height
	e.epoch = nextEpoch
	e.lastLeaderPing = time.Now()
	e.mu.Unlock()

	req := viewChangeReq{
		CandidateID: e.cfg.NodeID,
		Epoch:       nextEpoch,
		Height:      localH,
	}
	digest := e.viewChangeDigest(nextEpoch, e.cfg.NodeID)

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		grants   = 1 // self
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
			var vr viewChangeResp
			if err := e.callPeerJSON(rctx, peerID, ZAPOpViewChange, req, &vr); err != nil {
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
		_ = e.syncFromPeer(ctx, maxPeer)
	}
	if grants < e.threshold {
		e.quorumHealthy.Store(false)
		return ErrQuorumLost
	}

	e.mu.Lock()
	if e.epoch == nextEpoch {
		e.leaderID = e.cfg.NodeID
		e.lastLeaderPing = time.Now()
		// Refresh session touch timestamps on leader failover so active sessions
		// have a full timeout window to re-heartbeat against the new proposer.
		now := time.Now()
		for _, sr := range e.tree.ActiveSessions() {
			e.sessionLastTouch[sr.ID] = now
		}
	}
	e.mu.Unlock()
	e.quorumHealthy.Store(true)
	e.sendHeartbeats()
	return nil
}

func (e *Engine) syncFromPeer(ctx context.Context, peerID string) error {
	return e.syncFromPeerInternal(ctx, peerID, false)
}

func (e *Engine) syncFromPeerForce(ctx context.Context, peerID string) error {
	return e.syncFromPeerInternal(ctx, peerID, true)
}

func (e *Engine) syncFromPeerInternal(ctx context.Context, peerID string, forceSnapshot bool) error {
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
		var resp syncResp
		err := e.callPeerJSON(rctx, peerID, ZAPOpSyncReq, syncReq{
			FromHeight:    fromH,
			ForceSnapshot: forceSnapshot,
		}, &resp)
		cancel()
		if err != nil {
			return err
		}

		if resp.NeedSnapshot && (resp.SnapHeight > fromH || (forceSnapshot && resp.SnapHeight > 0)) {
			pinnedHeight := resp.SnapHeight
			fullSnap := TreeSnapshot{
				Zxid:       resp.SnapZxid,
				LastHeight: resp.SnapHeight,
				LastHash:   resp.SnapLastHash,
				ExactSeq:   true,
				Nodes:      make([]ZNode, 0, resp.SnapTotal),
				Sessions:   resp.SnapSessions,
			}
			fullSnap.Nodes = append(fullSnap.Nodes, resp.SnapNodes...)
			nextOff := resp.SnapOffset + len(resp.SnapNodes)
			restarted := false
			for resp.HasMore && nextOff < resp.SnapTotal {
				cctx, ccancel := context.WithTimeout(ctx, 10*time.Second)
				var page syncResp
				perr := e.callPeerJSON(cctx, peerID, ZAPOpSyncReq, syncReq{
					FromHeight: fromH,
					SnapOffset: nextOff,
					SnapHeight: pinnedHeight,
				}, &page)
				ccancel()
				if perr != nil {
					return perr
				}
				if page.SnapHeight != pinnedHeight {
					// Snapshot rotated/evicted on sender; restart pagination cleanly from offset 0.
					restarted = true
					break
				}
				fullSnap.Nodes = append(fullSnap.Nodes, page.SnapNodes...)
				nextOff = page.SnapOffset + len(page.SnapNodes)
				resp.HasMore = page.HasMore
			}
			if restarted {
				continue
			}

			e.applyMu.Lock()
			e.tree.ImportSnapshot(fullSnap)
			snapSH := e.tree.StateHash()
			var sealedSeq uint64
			if e.wal != nil {
				sealedSeq, _ = e.wal.rotate()
			}
			e.mu.Lock()
			e.height = fullSnap.LastHeight
			e.lastHash = fullSnap.LastHash
			e.lastStateHash = snapSH
			e.logBaseHeight = fullSnap.LastHeight
			e.logEntries = nil
			e.walSinceCompact = 0
			now := time.Now()
			for _, sr := range fullSnap.Sessions {
				e.sessionLastTouch[sr.ID] = now
			}
			e.notifyHeightLocked()
			e.mu.Unlock()
			e.applyMu.Unlock()

			if e.wal != nil {
				_ = e.wal.saveSnapshot(fullSnap, sealedSeq)
			}
			forceSnapshot = false
			// Loop to catch up any incremental entries committed during snapshot paging.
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
			_, triggers, appliedEntry, applied, err := e.applyCommitted(ent, false)
			if err != nil {
				return err
			}
			if applied {
				e.watches.fire(triggers)
				if e.onApply != nil {
					e.onApply(appliedEntry, triggers)
				}
			}
		}

		if !resp.HasMore || len(resp.Entries) == 0 {
			return nil
		}
	}
}

func (e *Engine) forwardToLeader(ctx context.Context, leaderID string, mut Mutation) (Response, string, error) {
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

	rctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	var ack finalizedAck
	if err := e.callPeerJSON(rctx, leaderID, ZAPOpForward, forwardReq{ForwardID: fwdID, Mutation: mut}, &ack); err != nil {
		return Response{}, "", err
	}
	if !ack.OK {
		return Response{}, "", errors.New(ack.Err)
	}

	var resp forwardResp
	select {
	case resp = <-ch:
	case <-rctx.Done():
		return Response{}, "", rctx.Err()
	case <-e.ctx.Done():
		return Response{}, "", ErrClosed
	}

	if !resp.OK {
		return Response{}, resp.LeaderID, errors.New(resp.Err)
	}
	// Ensure local tree has applied up to resp.Entry.Height for read-your-own-writes.
	if resp.Entry != nil {
		if err := e.VerifyCert(*resp.Entry); err == nil {
			e.mu.RLock()
			curH := e.height
			e.mu.RUnlock()
			if resp.Entry.Height > curH+1 {
				_ = e.syncFromPeer(ctx, leaderID)
			}
			if _, triggers, appliedEntry, applied, err := e.applyCommitted(*resp.Entry, false); err == nil && applied {
				e.watches.fire(triggers)
				if e.onApply != nil {
					e.onApply(appliedEntry, triggers)
				}
			}
		}
	}
	return resp.Response, resp.LeaderID, nil
}

func (e *Engine) touchSession(sessionID int64) {
	e.mu.Lock()
	e.sessionLastTouch[sessionID] = time.Now()
	lid := e.leaderID
	e.mu.Unlock()

	if lid != "" && lid != e.cfg.NodeID {
		go func() {
			rctx, cancel := context.WithTimeout(e.ctx, time.Second)
			defer cancel()
			var ack finalizedAck
			_ = e.callPeerJSON(rctx, lid, ZAPOpSessionTouch, sessionTouchReq{SessionIDs: []int64{sessionID}}, &ack)
		}()
	}
}

func (e *Engine) sessionReaperLoop() {
	defer e.wg.Done()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-e.ctx.Done():
			return
		case <-ticker.C:
			if e.currentLeader() != e.cfg.NodeID {
				continue
			}
			now := time.Now()
			var expired []int64
			sessions := e.tree.ActiveSessions()
			e.mu.RLock()
			for _, sr := range sessions {
				timeout := time.Duration(sr.TimeoutMs) * time.Millisecond
				if timeout <= 0 {
					timeout = 30 * time.Second
				}
				last, ok := e.sessionLastTouch[sr.ID]
				if !ok {
					last = time.UnixMilli(sr.CreatedMs)
				}
				if now.Sub(last) > timeout {
					expired = append(expired, sr.ID)
				}
			}
			e.mu.RUnlock()

			for _, sid := range expired {
				rctx, cancel := context.WithTimeout(e.ctx, 2*time.Second)
				_, _ = e.Submit(rctx, Mutation{Kind: MutSessionExpire, SessionID: sid})
				cancel()
			}
		}
	}
}

func (e *Engine) currentLeader() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.leaderID
}

func (e *Engine) callPeerJSON(ctx context.Context, peerID string, op uint16, req any, out any) error {
	if e.zapNode == nil {
		return errors.New("quasarkeeper: ZAP node not initialized")
	}
	pv, ok := e.validators[peerID]
	if !ok {
		return fmt.Errorf("quasarkeeper: unknown peer %q", peerID)
	}
	msg, err := encodeZAPJSON(op, req)
	if err != nil {
		return err
	}

	resp, err := e.zapNode.Call(ctx, peerID, msg)
	if err != nil {
		// Connect on demand over Pure-PQ mTLS ZAP and retry once.
		if _, cerr := e.zapNode.ConnectDirectID(pv.zapAddr); cerr != nil {
			return cerr
		}
		resp, err = e.zapNode.Call(ctx, peerID, msg)
		if err != nil {
			return err
		}
	}
	if out == nil {
		return nil
	}
	return decodeZAPJSON(resp, out)
}

func encodeZAPJSON(op uint16, v any) (*zap.Message, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	b := zap.NewBuilder(len(raw) + 64)
	ob := b.StartObject(zapObjectSize)
	ob.SetBytes(zapPayloadField, raw)
	ob.FinishAsRoot()
	frame := b.FinishWithFlags(op << 8)
	return zap.Parse(frame)
}

func decodeZAPJSON(msg *zap.Message, out any) error {
	if msg == nil {
		return errors.New("quasarkeeper: empty ZAP message")
	}
	raw := msg.Root().Bytes(zapPayloadField)
	if len(raw) == 0 {
		return errors.New("quasarkeeper: empty ZAP payload")
	}
	return json.Unmarshal(raw, out)
}

func computeValidatorSetRoot(order []string, vals map[string]*parsedValidator) [48]byte {
	h1 := sha256.New()
	h2 := sha256.New()
	_, _ = h1.Write([]byte("hanzo/quasarkeeper/valset/v1/hi:"))
	_, _ = h2.Write([]byte("hanzo/quasarkeeper/valset/v1/lo:"))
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

func computeMutationHash(height uint64, zxid, tsMs int64, mut Mutation) ([32]byte, error) {
	raw, err := json.Marshal(mut)
	if err != nil {
		return [32]byte{}, err
	}
	h := sha256.New()
	_, _ = h.Write([]byte("hanzo/quasarkeeper/entry/v1:"))
	var hdr [24]byte
	binary.BigEndian.PutUint64(hdr[0:8], height)
	binary.BigEndian.PutUint64(hdr[8:16], uint64(zxid))
	binary.BigEndian.PutUint64(hdr[16:24], uint64(tsMs))
	_, _ = h.Write(hdr[:])
	_, _ = h.Write(raw)
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}
