// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Package ledger implements an immutable, hash-chained Quasar state ledger
// backed by any linearizable/quorum lease.Store (QuorumStore, hanzoai/kine, or
// MemoryStore).
//
// Every committed block is persisted at a create-only key
// (/hanzo/ha/ledger/blocks/<20-digit-zero-padded-height>) with ModRevision == 0
// CAS so committed history can never be overwritten or mutated, linked by
// SHA-256 PrevHash and BlockHash, committed over deterministic active network
// state via StateRoot, and optionally certified by FIPS 204 ML-DSA-65 Quasar
// WeightedQuorumCerts per quasarha.Domain.
package ledger

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"hanzo.ai/ha"
	"hanzo.ai/ha/lease"
	"hanzo.ai/ha/quasarha"
)

const (
	// GenesisPrevHash is the 64-hex zero hash used for block height 1.
	GenesisPrevHash = "0000000000000000000000000000000000000000000000000000000000000000"

	// DefaultPrefix is the default key prefix in lease.Store.
	DefaultPrefix = "/hanzo/ha/ledger"

	// Valid state-transition actions recorded in the ledger.
	ActionGrant      = "grant"
	ActionRenew      = "renew"
	ActionReacquire  = "reacquire"
	ActionTakeover   = "takeover"
	ActionFailover   = "failover"
	ActionFence      = "fence"
	ActionDemote     = "demote"
	ActionMembership = "membership"

	ledgerStoreNode   = "quasar-ledger"
	maxAppendAttempts = 32
)

var (
	// ErrInvalidConfig indicates an invalid Ledger configuration.
	ErrInvalidConfig = errors.New("ledger: invalid configuration")
	// ErrInvalidEntry indicates a malformed or incomplete ledger entry.
	ErrInvalidEntry = errors.New("ledger: invalid ledger entry")
	// ErrEpochRegression indicates a non-monotonic epoch transition for a key.
	ErrEpochRegression = errors.New("ledger: non-monotonic epoch regression")
	// ErrIntegrityFailure indicates hash-chain, state-root, height, or head tampering.
	ErrIntegrityFailure = errors.New("ledger: blockchain integrity verification failed")
	// ErrMissingBlock indicates a missing block in the contiguous 1..head chain.
	ErrMissingBlock = errors.New("ledger: missing block in chain")
	// ErrInvalidHeight indicates an out-of-range or zero block height query.
	ErrInvalidHeight = errors.New("ledger: invalid block height")
	// ErrAppendConflict indicates concurrent writers exhausted CAS retry attempts.
	ErrAppendConflict = errors.New("ledger: concurrent append conflict")
	// ErrCertRequired indicates an authority is configured for the domain but no Quasar cert was supplied.
	ErrCertRequired = errors.New("ledger: quasar certificate required for configured authority")
)

// Block is an immutable, hash-chained state transition committed to the Quasar ledger.
type Block struct {
	Height     uint64                     `json:"height"`
	PrevHash   string                     `json:"prev_hash"`
	Timestamp  time.Time                  `json:"timestamp"`
	Domain     quasarha.Domain            `json:"domain"`
	Key        string                     `json:"key"`
	Action     string                     `json:"action"`
	Epoch      uint64                     `json:"epoch"`
	Owner      string                     `json:"owner"`
	Addr       string                     `json:"addr"`
	Metadata   map[string]string          `json:"metadata,omitempty"`
	QuasarCert *quasarha.LeaseCertificate `json:"quasar_cert,omitempty"`
	StateRoot  string                     `json:"state_root"`
	BlockHash  string                     `json:"block_hash"`
}

// Entry describes a state transition to append to the immutable ledger.
type Entry struct {
	Domain    quasarha.Domain   `json:"domain"`
	Key       string            `json:"key"`
	Action    string            `json:"action"`
	Epoch     uint64            `json:"epoch"`
	Owner     string            `json:"owner"`
	Addr      string            `json:"addr"`
	Metadata  map[string]string `json:"metadata,omitempty"`
	Timestamp time.Time         `json:"timestamp,omitempty"`
}

// CommittedState represents the active authoritative state for one key at a block height.
type CommittedState struct {
	Domain quasarha.Domain `json:"domain"`
	Epoch  uint64          `json:"epoch"`
	Owner  string          `json:"owner"`
	Addr   string          `json:"addr"`
}

// Head is the CAS-updated tip pointer stored at /hanzo/ha/ledger/head.
type Head struct {
	Height    uint64 `json:"height"`
	BlockHash string `json:"block_hash"`
	StateRoot string `json:"state_root"`
}

// VerifyReport summarizes a complete fail-closed verification of blocks 1..head.
type VerifyReport struct {
	Height          uint64                    `json:"height"`
	HeadHash        string                    `json:"head_hash"`
	StateRoot       string                    `json:"state_root"`
	BlocksVerified  uint64                    `json:"blocks_verified"`
	CertsVerified   uint64                    `json:"certs_verified"`
	ActiveKeys      int                       `json:"active_keys"`
	CommittedStates map[string]CommittedState `json:"committed_states"`
}

// Config configures a Quasar immutable state Ledger.
type Config struct {
	Store       lease.Store
	Prefix      string
	Authorities map[quasarha.Domain]*quasarha.Authority
	Now         func() time.Time
}

// Ledger manages an immutable, append-only Quasar state chain over lease.Store.
type Ledger struct {
	store       lease.Store
	prefix      string
	authorities map[quasarha.Domain]*quasarha.Authority
	now         func() time.Time

	mu              sync.Mutex
	cachedHeight    uint64
	cachedPrevHash  string
	cachedState     map[string]CommittedState
	cachedHighWater map[string]uint64
}

// New validates cfg and constructs a Ledger.
func New(cfg Config) (*Ledger, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("%w: store is required", ErrInvalidConfig)
	}
	prefix := strings.TrimSpace(cfg.Prefix)
	if prefix == "" {
		prefix = DefaultPrefix
	}
	prefix = strings.TrimRight(prefix, "/")
	if prefix == "" {
		prefix = DefaultPrefix
	}

	auths := make(map[quasarha.Domain]*quasarha.Authority, len(cfg.Authorities))
	for dom, auth := range cfg.Authorities {
		if auth == nil {
			continue
		}
		if dom == "" {
			return nil, fmt.Errorf("%w: authority domain key must be non-empty", ErrInvalidConfig)
		}
		if auth.Domain() != dom {
			return nil, fmt.Errorf("%w: authority domain %q does not match map key %q", ErrInvalidConfig, auth.Domain(), dom)
		}
		auths[dom] = auth
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Ledger{
		store:           cfg.Store,
		prefix:          prefix,
		authorities:     auths,
		now:             nowFn,
		cachedPrevHash:  GenesisPrevHash,
		cachedState:     make(map[string]CommittedState),
		cachedHighWater: make(map[string]uint64),
	}, nil
}

// BlockKey returns the immutable create-only store key for block height.
func (l *Ledger) BlockKey(height uint64) string {
	return fmt.Sprintf("%s/blocks/%020d", l.prefix, height)
}

// HeadKey returns the CAS-updated head pointer key in the store.
func (l *Ledger) HeadKey() string {
	return l.prefix + "/head"
}

// ComputeStateRoot computes the deterministic SHA-256 hex commitment over all
// active key -> {domain, epoch, owner, addr} entries sorted lexicographically by key.
func ComputeStateRoot(state map[string]CommittedState) string {
	keys := make([]string, 0, len(state))
	for k := range state {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	h := sha256.New()
	writeString(h, "hanzo/ha/ledger/state-root/v1")
	writeUint32(h, uint32(len(keys)))
	for _, k := range keys {
		st := state[k]
		writeString(h, k)
		writeString(h, string(st.Domain))
		writeUint64(h, st.Epoch)
		writeString(h, st.Owner)
		writeString(h, st.Addr)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ComputeBlockHash computes the canonical SHA-256 hex digest of b excluding BlockHash.
func ComputeBlockHash(b Block) string {
	h := sha256.New()
	writeString(h, "hanzo/ha/ledger/block/v1")
	writeUint64(h, b.Height)
	writeString(h, b.PrevHash)
	writeUint64(h, uint64(b.Timestamp.UTC().UnixNano()))
	writeString(h, string(b.Domain))
	writeString(h, b.Key)
	writeString(h, b.Action)
	writeUint64(h, b.Epoch)
	writeString(h, b.Owner)
	writeString(h, b.Addr)

	metaKeys := make([]string, 0, len(b.Metadata))
	for k := range b.Metadata {
		metaKeys = append(metaKeys, k)
	}
	sort.Strings(metaKeys)
	writeUint32(h, uint32(len(metaKeys)))
	for _, k := range metaKeys {
		writeString(h, k)
		writeString(h, b.Metadata[k])
	}

	if b.QuasarCert != nil {
		_, _ = h.Write([]byte{1})
		certBytes, _ := json.Marshal(b.QuasarCert)
		writeBytes(h, certBytes)
	} else {
		_, _ = h.Write([]byte{0})
	}

	writeString(h, b.StateRoot)
	return hex.EncodeToString(h.Sum(nil))
}

// Head returns the current CAS-committed head pointer of the ledger.
// For an empty ledger (no blocks appended), returns Height == 0 with GenesisPrevHash
// and the empty StateRoot.
func (l *Ledger) Head(ctx context.Context) (Head, error) {
	head, _, err := l.readHeadRecord(ctx)
	return head, err
}

// GetBlock retrieves and decodes the committed block at height (1-indexed).
func (l *Ledger) GetBlock(ctx context.Context, height uint64) (Block, error) {
	if height == 0 {
		return Block{}, fmt.Errorf("%w: height must be >= 1", ErrInvalidHeight)
	}
	rec, err := l.store.Get(ctx, l.BlockKey(height))
	if err != nil {
		return Block{}, err
	}
	if !rec.Exists {
		return Block{}, fmt.Errorf("%w: height %d", ErrMissingBlock, height)
	}
	return decodeBlock(rec)
}

// Append validates entry (and cert if an Authority is configured for entry.Domain),
// enforces monotonic height and non-regressive per-key epoch (unless fence/demote),
// computes deterministic StateRoot and BlockHash, atomically commits the block with
// create-only CAS (ModRevision == 0), and advances /hanzo/ha/ledger/head.
func (l *Ledger) Append(ctx context.Context, entry Entry, cert *quasarha.LeaseCertificate) (Block, error) {
	if err := validateEntry(entry); err != nil {
		return Block{}, err
	}
	if err := l.verifyCertForEntry(entry.Domain, entry.Key, entry.Action, entry.Epoch, entry.Owner, entry.Addr, cert); err != nil {
		return Block{}, err
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	for attempt := 0; attempt < maxAppendAttempts; attempt++ {
		head, headRec, err := l.readHeadRecord(ctx)
		if err != nil {
			return Block{}, err
		}
		if err := l.syncCacheLocked(ctx, head); err != nil {
			return Block{}, err
		}

		if err := checkEpochMonotonicity(entry.Key, entry.Action, entry.Epoch, entry.Owner, l.cachedState, l.cachedHighWater); err != nil {
			return Block{}, err
		}

		nextHeight := head.Height + 1
		prevHash := GenesisPrevHash
		if head.Height > 0 {
			prevHash = head.BlockHash
		}

		ts := entry.Timestamp
		if ts.IsZero() {
			ts = l.now()
		}
		ts = time.Unix(0, ts.UTC().UnixNano()).UTC()

		nextState := cloneStateMap(l.cachedState)
		nextHighWater := cloneHighWaterMap(l.cachedHighWater)

		block := Block{
			Height:     nextHeight,
			PrevHash:   prevHash,
			Timestamp:  ts,
			Domain:     entry.Domain,
			Key:        entry.Key,
			Action:     entry.Action,
			Epoch:      entry.Epoch,
			Owner:      entry.Owner,
			Addr:       entry.Addr,
			Metadata:   cloneMetadata(entry.Metadata),
			QuasarCert: cert,
		}
		applyBlockToState(nextState, nextHighWater, block)
		block.StateRoot = ComputeStateRoot(nextState)
		block.BlockHash = ComputeBlockHash(block)

		blockWL, err := encodeBlockRecord(l.BlockKey(nextHeight), block)
		if err != nil {
			return Block{}, err
		}

		created, existingRec, err := l.store.Create(ctx, l.BlockKey(nextHeight), blockWL)
		if err != nil {
			return Block{}, err
		}
		if !created {
			// Another writer already committed block nextHeight; advance head if lagging and retry.
			if existingRec.Exists {
				if existingBlk, decErr := decodeBlock(existingRec); decErr == nil && existingBlk.Height == nextHeight {
					_ = l.tryAdvanceHead(ctx, headRec, Head{
						Height:    existingBlk.Height,
						BlockHash: existingBlk.BlockHash,
						StateRoot: existingBlk.StateRoot,
					}, existingBlk.Timestamp)
				}
			}
			continue
		}

		nextHead := Head{
			Height:    block.Height,
			BlockHash: block.BlockHash,
			StateRoot: block.StateRoot,
		}
		if err := l.advanceHeadOrVerify(ctx, headRec, nextHead, block.Timestamp); err != nil {
			return Block{}, err
		}

		// Update local tip cache if head now sits at block.Height.
		curHead, _, headErr := l.readHeadRecord(ctx)
		if headErr == nil && curHead.Height == block.Height && curHead.BlockHash == block.BlockHash {
			l.cachedHeight = block.Height
			l.cachedPrevHash = block.BlockHash
			l.cachedState = nextState
			l.cachedHighWater = nextHighWater
		}

		return cloneBlock(block), nil
	}

	return Block{}, fmt.Errorf("%w: exceeded %d CAS attempts", ErrAppendConflict, maxAppendAttempts)
}

// Verify walks blocks 1..head, verifying contiguous heights, PrevHash linkage,
// monotonic per-key epochs, recomputed StateRoot, recomputed BlockHash, Head
// pointer integrity, and QuasarCert signatures whenever an Authority is registered.
// Returns a fail-closed error on ANY tampering, missing block, hash mismatch, or invalid cert.
func (l *Ledger) Verify(ctx context.Context) (VerifyReport, error) {
	head, headRec, err := l.readHeadRecord(ctx)
	if err != nil {
		return VerifyReport{}, err
	}
	if !headRec.Exists {
		// Fail closed if an orphaned block 1 exists with no head pointer.
		rec1, err := l.store.Get(ctx, l.BlockKey(1))
		if err != nil {
			return VerifyReport{}, err
		}
		if rec1.Exists {
			return VerifyReport{}, fmt.Errorf("%w: orphaned block 1 exists without ledger head", ErrIntegrityFailure)
		}
		return VerifyReport{
			Height:          0,
			HeadHash:        GenesisPrevHash,
			StateRoot:       ComputeStateRoot(nil),
			CommittedStates: make(map[string]CommittedState),
		}, nil
	}
	if head.Height == 0 {
		return VerifyReport{}, fmt.Errorf("%w: head record has zero height", ErrIntegrityFailure)
	}

	state := make(map[string]CommittedState)
	highWater := make(map[string]uint64)
	expectedPrevHash := GenesisPrevHash
	var certsVerified uint64
	var lastStateRoot string

	for h := uint64(1); h <= head.Height; h++ {
		b, err := l.GetBlock(ctx, h)
		if err != nil {
			return VerifyReport{}, err
		}
		certChecked, stateRoot, err := l.verifyBlockStep(b, h, expectedPrevHash, state, highWater)
		if err != nil {
			return VerifyReport{}, err
		}
		if certChecked {
			certsVerified++
		}
		expectedPrevHash = b.BlockHash
		lastStateRoot = stateRoot
	}

	if head.BlockHash != expectedPrevHash {
		return VerifyReport{}, fmt.Errorf("%w: head block_hash %s does not match block %d hash %s",
			ErrIntegrityFailure, head.BlockHash, head.Height, expectedPrevHash)
	}
	if head.StateRoot != lastStateRoot {
		return VerifyReport{}, fmt.Errorf("%w: head state_root %s does not match block %d state_root %s",
			ErrIntegrityFailure, head.StateRoot, head.Height, lastStateRoot)
	}

	return VerifyReport{
		Height:          head.Height,
		HeadHash:        head.BlockHash,
		StateRoot:       head.StateRoot,
		BlocksVerified:  head.Height,
		CertsVerified:   certsVerified,
		ActiveKeys:      len(state),
		CommittedStates: state,
	}, nil
}

// StateAt replays blocks 1..height to reconstruct exact committed network state
// and its deterministic StateRoot at any historical height (0 returns empty state).
// Fails closed if height exceeds head or any block in 1..height fails integrity checks.
func (l *Ledger) StateAt(ctx context.Context, height uint64) (map[string]CommittedState, string, error) {
	if height == 0 {
		empty := make(map[string]CommittedState)
		return empty, ComputeStateRoot(empty), nil
	}
	head, err := l.Head(ctx)
	if err != nil {
		return nil, "", err
	}
	if height > head.Height {
		return nil, "", fmt.Errorf("%w: requested height %d exceeds ledger head %d", ErrInvalidHeight, height, head.Height)
	}

	state := make(map[string]CommittedState)
	highWater := make(map[string]uint64)
	expectedPrevHash := GenesisPrevHash
	var lastStateRoot string

	for h := uint64(1); h <= height; h++ {
		b, err := l.GetBlock(ctx, h)
		if err != nil {
			return nil, "", err
		}
		_, stateRoot, err := l.verifyBlockStep(b, h, expectedPrevHash, state, highWater)
		if err != nil {
			return nil, "", err
		}
		expectedPrevHash = b.BlockHash
		lastStateRoot = stateRoot
	}

	return state, lastStateRoot, nil
}

// List returns committed blocks starting at fromHeight (1 if 0), up to limit
// blocks (all remaining blocks up to head if limit <= 0).
func (l *Ledger) List(ctx context.Context, fromHeight uint64, limit int) ([]Block, error) {
	head, err := l.Head(ctx)
	if err != nil {
		return nil, err
	}
	if head.Height == 0 {
		return nil, nil
	}
	if fromHeight == 0 {
		fromHeight = 1
	}
	if fromHeight > head.Height {
		return nil, nil
	}
	end := head.Height
	if limit > 0 {
		maxEnd := fromHeight + uint64(limit) - 1
		if maxEnd < end {
			end = maxEnd
		}
	}

	out := make([]Block, 0, int(end-fromHeight+1))
	for h := fromHeight; h <= end; h++ {
		b, err := l.GetBlock(ctx, h)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

func (l *Ledger) verifyBlockStep(
	b Block,
	expectedHeight uint64,
	expectedPrevHash string,
	state map[string]CommittedState,
	highWater map[string]uint64,
) (bool, string, error) {
	if b.Height != expectedHeight {
		return false, "", fmt.Errorf("%w: block at height %d reports height %d", ErrIntegrityFailure, expectedHeight, b.Height)
	}
	if b.PrevHash != expectedPrevHash {
		return false, "", fmt.Errorf("%w: block %d prev_hash %s != expected %s", ErrIntegrityFailure, expectedHeight, b.PrevHash, expectedPrevHash)
	}
	if err := validateEntry(Entry{
		Domain:    b.Domain,
		Key:       b.Key,
		Action:    b.Action,
		Epoch:     b.Epoch,
		Owner:     b.Owner,
		Addr:      b.Addr,
		Metadata:  b.Metadata,
		Timestamp: b.Timestamp,
	}); err != nil {
		return false, "", fmt.Errorf("%w: block %d invalid fields: %v", ErrIntegrityFailure, expectedHeight, err)
	}
	if err := checkEpochMonotonicity(b.Key, b.Action, b.Epoch, b.Owner, state, highWater); err != nil {
		return false, "", fmt.Errorf("%w: block %d: %v", ErrIntegrityFailure, expectedHeight, err)
	}

	certVerified := false
	if err := l.verifyCertForEntry(b.Domain, b.Key, b.Action, b.Epoch, b.Owner, b.Addr, b.QuasarCert); err != nil {
		return false, "", err
	}
	if _, ok := l.authorities[b.Domain]; ok && b.QuasarCert != nil {
		certVerified = true
	}

	applyBlockToState(state, highWater, b)
	wantStateRoot := ComputeStateRoot(state)
	if b.StateRoot != wantStateRoot {
		return false, "", fmt.Errorf("%w: block %d state_root %s != recomputed %s", ErrIntegrityFailure, expectedHeight, b.StateRoot, wantStateRoot)
	}
	wantBlockHash := ComputeBlockHash(b)
	if b.BlockHash != wantBlockHash {
		return false, "", fmt.Errorf("%w: block %d block_hash %s != recomputed %s", ErrIntegrityFailure, expectedHeight, b.BlockHash, wantBlockHash)
	}
	return certVerified, wantStateRoot, nil
}

func (l *Ledger) syncCacheLocked(ctx context.Context, head Head) error {
	if head.Height < l.cachedHeight {
		return fmt.Errorf("%w: head height regressed from %d to %d", ErrIntegrityFailure, l.cachedHeight, head.Height)
	}
	if head.Height == l.cachedHeight {
		if head.Height == 0 {
			return nil
		}
		if head.BlockHash != l.cachedPrevHash {
			return fmt.Errorf("%w: head hash mismatch at height %d (%s != %s)",
				ErrIntegrityFailure, head.Height, head.BlockHash, l.cachedPrevHash)
		}
		return nil
	}

	state := cloneStateMap(l.cachedState)
	highWater := cloneHighWaterMap(l.cachedHighWater)
	prevHash := l.cachedPrevHash
	var lastStateRoot string

	for h := l.cachedHeight + 1; h <= head.Height; h++ {
		b, err := l.GetBlock(ctx, h)
		if err != nil {
			return err
		}
		_, stateRoot, err := l.verifyBlockStep(b, h, prevHash, state, highWater)
		if err != nil {
			return err
		}
		prevHash = b.BlockHash
		lastStateRoot = stateRoot
	}
	if prevHash != head.BlockHash || lastStateRoot != head.StateRoot {
		return fmt.Errorf("%w: replayed tip at height %d does not match head", ErrIntegrityFailure, head.Height)
	}

	l.cachedHeight = head.Height
	l.cachedPrevHash = prevHash
	l.cachedState = state
	l.cachedHighWater = highWater
	return nil
}

func (l *Ledger) readHeadRecord(ctx context.Context) (Head, lease.Record, error) {
	rec, err := l.store.Get(ctx, l.HeadKey())
	if err != nil {
		return Head{}, lease.Record{}, err
	}
	if !rec.Exists {
		return Head{
			Height:    0,
			BlockHash: GenesisPrevHash,
			StateRoot: ComputeStateRoot(nil),
		}, rec, nil
	}
	var head Head
	if err := json.Unmarshal([]byte(rec.Lease.Payload), &head); err != nil {
		return Head{}, rec, fmt.Errorf("%w: decode head record: %v", ErrIntegrityFailure, err)
	}
	return head, rec, nil
}

func (l *Ledger) tryAdvanceHead(ctx context.Context, headRec lease.Record, nextHead Head, ts time.Time) error {
	headWL, err := encodeHeadRecord(l.HeadKey(), nextHead, ts)
	if err != nil {
		return err
	}
	if !headRec.Exists {
		_, _, err = l.store.Create(ctx, l.HeadKey(), headWL)
		return err
	}
	_, _, err = l.store.CompareAndSwap(ctx, l.HeadKey(), headRec.ModRev, headWL)
	return err
}

func (l *Ledger) advanceHeadOrVerify(ctx context.Context, headRec lease.Record, nextHead Head, ts time.Time) error {
	headWL, err := encodeHeadRecord(l.HeadKey(), nextHead, ts)
	if err != nil {
		return err
	}
	var ok bool
	if !headRec.Exists {
		ok, _, err = l.store.Create(ctx, l.HeadKey(), headWL)
	} else {
		ok, _, err = l.store.CompareAndSwap(ctx, l.HeadKey(), headRec.ModRev, headWL)
	}
	if err != nil && !errors.Is(err, lease.ErrStaleEpoch) {
		return err
	}
	if ok {
		return nil
	}
	// If CAS lost (including ErrStaleEpoch when another writer already moved
	// head past nextHead.Height), verify whether head >= nextHead.Height.
	for i := 0; i < 4; i++ {
		curHead, curRec, rerr := l.readHeadRecord(ctx)
		if rerr != nil {
			return rerr
		}
		if curHead.Height >= nextHead.Height {
			return nil
		}
		ok, _, err = l.store.CompareAndSwap(ctx, l.HeadKey(), curRec.ModRev, headWL)
		if err != nil && !errors.Is(err, lease.ErrStaleEpoch) {
			return err
		}
		if ok {
			return nil
		}
	}
	return fmt.Errorf("%w: failed to advance head to height %d", ErrAppendConflict, nextHead.Height)
}

func (l *Ledger) verifyCertForEntry(
	domain quasarha.Domain,
	key, action string,
	epoch uint64,
	owner, addr string,
	cert *quasarha.LeaseCertificate,
) error {
	auth, ok := l.authorities[domain]
	if !ok || auth == nil {
		return nil
	}
	if isLeaseAction(action) {
		if cert == nil {
			return fmt.Errorf("%w: domain=%s key=%s action=%s", ErrCertRequired, domain, key, action)
		}
		expected := ha.Lease{
			Key:   key,
			Owner: ha.Member{ID: owner, Addr: addr},
			Round: ha.Round(epoch),
		}
		return auth.VerifyBoundLeaseGrant(cert, expected)
	}
	// For fence, demote, and membership: if a cert is supplied, verify it cryptographically.
	if cert != nil {
		return auth.VerifyLeaseCert(cert)
	}
	return nil
}

func validateEntry(e Entry) error {
	if strings.TrimSpace(string(e.Domain)) == "" {
		return fmt.Errorf("%w: domain is required", ErrInvalidEntry)
	}
	if strings.TrimSpace(e.Key) == "" {
		return fmt.Errorf("%w: key is required", ErrInvalidEntry)
	}
	if !isValidAction(e.Action) {
		return fmt.Errorf("%w: unsupported action %q", ErrInvalidEntry, e.Action)
	}
	if isLeaseAction(e.Action) {
		if e.Epoch == 0 {
			return fmt.Errorf("%w: action %q requires epoch > 0", ErrInvalidEntry, e.Action)
		}
		if strings.TrimSpace(e.Owner) == "" {
			return fmt.Errorf("%w: action %q requires non-empty owner", ErrInvalidEntry, e.Action)
		}
	}
	return nil
}

func isValidAction(action string) bool {
	switch action {
	case ActionGrant, ActionRenew, ActionReacquire, ActionTakeover, ActionFailover, ActionFence, ActionDemote, ActionMembership:
		return true
	default:
		return false
	}
}

func isLeaseAction(action string) bool {
	switch action {
	case ActionGrant, ActionRenew, ActionReacquire, ActionTakeover, ActionFailover:
		return true
	default:
		return false
	}
}

func isFenceOrDemote(action string) bool {
	return action == ActionFence || action == ActionDemote
}

func checkEpochMonotonicity(
	key, action string,
	epoch uint64,
	owner string,
	state map[string]CommittedState,
	highWater map[string]uint64,
) error {
	if isFenceOrDemote(action) {
		return nil
	}
	if hw, exists := highWater[key]; exists && epoch < hw {
		return fmt.Errorf("%w: key %q epoch %d < high-water %d", ErrEpochRegression, key, epoch, hw)
	}
	if isLeaseAction(action) {
		if cur, exists := state[key]; exists && cur.Owner != "" && cur.Owner != owner && epoch <= cur.Epoch {
			return fmt.Errorf("%w: key %q owner change (%s -> %s) requires epoch > %d, got %d",
				ErrEpochRegression, key, cur.Owner, owner, cur.Epoch, epoch)
		}
	}
	return nil
}

func applyBlockToState(state map[string]CommittedState, highWater map[string]uint64, b Block) {
	if isFenceOrDemote(b.Action) {
		if cur, ok := state[b.Key]; ok {
			if b.Owner == "" || (cur.Owner == b.Owner && (b.Epoch == 0 || cur.Epoch <= b.Epoch)) {
				delete(state, b.Key)
			}
		}
		if b.Epoch > highWater[b.Key] {
			highWater[b.Key] = b.Epoch
		}
		return
	}
	state[b.Key] = CommittedState{
		Domain: b.Domain,
		Epoch:  b.Epoch,
		Owner:  b.Owner,
		Addr:   b.Addr,
	}
	if b.Epoch > highWater[b.Key] {
		highWater[b.Key] = b.Epoch
	}
}

func encodeBlockRecord(storeKey string, b Block) (lease.WriterLease, error) {
	payload, err := json.Marshal(b)
	if err != nil {
		return lease.WriterLease{}, fmt.Errorf("ledger: marshal block %d: %w", b.Height, err)
	}
	return lease.WriterLease{
		Key:              storeKey,
		Node:             ledgerStoreNode,
		Addr:             b.BlockHash,
		Epoch:            b.Height,
		UpdatedAt:        b.Timestamp,
		FencingProofHash: b.StateRoot,
		QuasarCert:       b.QuasarCert,
		Payload:          string(payload),
	}, nil
}

func decodeBlock(rec lease.Record) (Block, error) {
	if strings.TrimSpace(rec.Lease.Payload) == "" {
		return Block{}, fmt.Errorf("%w: empty block payload for key %s", ErrIntegrityFailure, rec.Lease.Key)
	}
	var b Block
	if err := json.Unmarshal([]byte(rec.Lease.Payload), &b); err != nil {
		return Block{}, fmt.Errorf("%w: unmarshal block %s: %v", ErrIntegrityFailure, rec.Lease.Key, err)
	}
	return b, nil
}

func encodeHeadRecord(storeKey string, head Head, ts time.Time) (lease.WriterLease, error) {
	payload, err := json.Marshal(head)
	if err != nil {
		return lease.WriterLease{}, fmt.Errorf("ledger: marshal head: %w", err)
	}
	return lease.WriterLease{
		Key:              storeKey,
		Node:             ledgerStoreNode,
		Addr:             head.BlockHash,
		Epoch:            head.Height,
		UpdatedAt:        ts.UTC(),
		FencingProofHash: head.StateRoot,
		Payload:          string(payload),
	}, nil
}

func writeUint32(h interface{ Write([]byte) (int, error) }, v uint32) {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], v)
	_, _ = h.Write(buf[:])
}

func writeUint64(h interface{ Write([]byte) (int, error) }, v uint64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	_, _ = h.Write(buf[:])
}

func writeString(h interface{ Write([]byte) (int, error) }, s string) {
	writeUint32(h, uint32(len(s)))
	_, _ = h.Write([]byte(s))
}

func writeBytes(h interface{ Write([]byte) (int, error) }, b []byte) {
	writeUint32(h, uint32(len(b)))
	_, _ = h.Write(b)
}

func cloneMetadata(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func cloneStateMap(m map[string]CommittedState) map[string]CommittedState {
	out := make(map[string]CommittedState, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func cloneHighWaterMap(m map[string]uint64) map[string]uint64 {
	out := make(map[string]uint64, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func cloneBlock(b Block) Block {
	b.Metadata = cloneMetadata(b.Metadata)
	return b
}
