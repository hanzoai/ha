// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Package quasar implements Hanzo HA's unified native Lux Quasar post-quantum
// consensus engine (Quasar) and StateMachine abstraction.
//
// All protocol frontends (ZooKeeper :9181 wire adaptor, Raft drop-in adaptor,
// and Lease/Fence coordinators for sql, kv, s3, pubsub, git, datastore, zt,
// cd, and bridge) share ONE verified consensus core:
//   - Dual-layer post-quantum finality (BLS-12-381 aggregate + FIPS 204 ML-DSA-65)
//   - Pure-PQ mTLS 1.3 ZAP transport (ML-KEM-1024 + ML-DSA-65, lux.network/zap v1.2.14)
//   - Adaptive group-commit batching with zero-copy binary framing and pooled buffers
//   - Serialized state transitions (applyMu) and lossless WAL segment rotation
//   - Immutable height-pinned chunked snapshot sync
//   - Linearizable ReadIndex with O(1) incremental StateHash verification
//   - Chain-native AnchorObserver hook targeting hanzo.network (ChainID 36963)
package quasar

import (
	"bytes"
	"context"
	stdmldsa "crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"time"

	"lux.network/crypto/bls"
	"lux.network/crypto/mldsa"

	"hanzo.ai/ha/kine"
	"hanzo.ai/ha/quasarha"
)

// HanzoNetworkChainID is the canonical EVM/Sovereign chain ID for hanzo.network
// (36963) used by chain-native AnchorObserver checkpoints.
const HanzoNetworkChainID uint64 = 36963

var (
	// ErrQuorumLost is returned fail-closed whenever fewer than Threshold
	// validators confirm a Quasar commit or epoch transition.
	ErrQuorumLost = errors.New("quasar: quasar quorum lost (fail-closed)")
	// ErrCertInvalid is returned when a QuasarCert fails BLS-12-381 or
	// FIPS 204 ML-DSA-65 quorum verification.
	ErrCertInvalid = errors.New("quasar: invalid quasar PQ certificate")
	// ErrNotLeader is returned internally when a peer is not the active proposer.
	ErrNotLeader = errors.New("quasar: node is not active quasar proposer")
	// ErrClosed is returned when operations target a stopped Quasar.
	ErrClosed = errors.New("quasar: engine closed")
	// ErrAnchorCompactionBarrier is returned fail-closed when WAL rotation or
	// snapshot compaction would advance past the lowest durably acknowledged
	// anchor height.
	ErrAnchorCompactionBarrier = errors.New("quasar: cannot compact WAL past unacknowledged anchor height")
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
		return nil, errors.New("quasar: clusterSeed and nodeID are required")
	}
	blsIn := append([]byte("hanzo/quasarkeeper/bls/v1:"+nodeID+":"), clusterSeed...)
	blsSeed := sha256.Sum256(blsIn)
	blsSec, err := bls.SecretKeyFromSeed(blsSeed[:])
	if err != nil {
		return nil, fmt.Errorf("quasar: derive BLS key: %w", err)
	}
	mlIn := append([]byte("hanzo/quasarkeeper/mldsa65/v1:"+nodeID+":"), clusterSeed...)
	mlSeed := sha256.Sum256(mlIn)
	mlPriv, err := mldsa.GenerateKey(bytes.NewReader(mlSeed[:]), mldsa.MLDSA65)
	if err != nil {
		return nil, fmt.Errorf("quasar: derive ML-DSA-65 key: %w", err)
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
// keypairs for one Quasar validator.
func GenerateValidatorKeyPair(nodeID, zapAddr string) (*ValidatorKeyPair, error) {
	blsSec, err := bls.NewSecretKey()
	if err != nil {
		return nil, fmt.Errorf("quasar: generate BLS key: %w", err)
	}
	mlPriv, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	if err != nil {
		return nil, fmt.Errorf("quasar: generate ML-DSA-65 key: %w", err)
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

// PurePQClusterPKI holds a 100% post-quantum FIPS 204 ML-DSA-65 CA and per-node
// leaf certificates for Pure-PQ mTLS 1.3 (ML-KEM-1024 + ML-DSA-65; zero classical
// curves or certificates).
type PurePQClusterPKI struct {
	CACert *x509.Certificate
	CAKey  *stdmldsa.PrivateKey
	CAPool *x509.CertPool
	Certs  map[string]tls.Certificate
}

// GeneratePurePQClusterPKI generates a FIPS 204 ML-DSA-65 CA and ML-DSA-65
// workload leaf certificates for nodeIDs.
func GeneratePurePQClusterPKI(nodeIDs []string, dnsSuffix string) (*PurePQClusterPKI, error) {
	caKey, err := stdmldsa.GenerateKey(stdmldsa.MLDSA65())
	if err != nil {
		return nil, fmt.Errorf("quasar: generate ML-DSA-65 CA key: %w", err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   "hanzo-quasar-ca",
			Organization: []string{"Hanzo AI"},
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		return nil, fmt.Errorf("quasar: create ML-DSA-65 CA cert: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, fmt.Errorf("quasar: parse ML-DSA-65 CA cert: %w", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	pki := &PurePQClusterPKI{
		CACert: caCert,
		CAKey:  caKey,
		CAPool: pool,
		Certs:  make(map[string]tls.Certificate, len(nodeIDs)),
	}
	for i, nid := range nodeIDs {
		leafKey, err := stdmldsa.GenerateKey(stdmldsa.MLDSA65())
		if err != nil {
			return nil, fmt.Errorf("quasar: generate ML-DSA-65 key for %s: %w", nid, err)
		}
		dnsNames := []string{nid, "localhost", "quasar.hanzo.internal", "quasarkeeper.hanzo.internal"}
		if dnsSuffix != "" {
			dnsNames = append(dnsNames, nid+"."+dnsSuffix)
		}
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 2)),
			Subject: pkix.Name{
				CommonName:   nid,
				Organization: []string{"Hanzo AI"},
			},
			DNSNames:    dnsNames,
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
			NotBefore:   now.Add(-time.Hour),
			NotAfter:    now.Add(365 * 24 * time.Hour),
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caKey)
		if err != nil {
			return nil, fmt.Errorf("quasar: sign ML-DSA-65 leaf for %s: %w", nid, err)
		}
		leafCert, err := x509.ParseCertificate(leafDER)
		if err != nil {
			return nil, fmt.Errorf("quasar: parse ML-DSA-65 leaf for %s: %w", nid, err)
		}
		pki.Certs[nid] = tls.Certificate{
			Certificate: [][]byte{leafDER, caDER},
			PrivateKey:  leafKey,
			Leaf:        leafCert,
		}
	}
	return pki, nil
}

// NodeTLSConfig builds a strict Pure-PQ mTLS 1.3 *tls.Config (ML-KEM-1024 +
// FIPS 204 ML-DSA-65) for nodeID backed by hanzo.ai/ha/kine.PurePQTLSConfig.
func (p *PurePQClusterPKI) NodeTLSConfig(nodeID string) (*tls.Config, error) {
	cert, ok := p.Certs[nodeID]
	if !ok {
		return nil, fmt.Errorf("quasar: unknown node %q in PKI", nodeID)
	}
	base := &tls.Config{
		ServerName:             "quasar.hanzo.internal",
		Certificates:           []tls.Certificate{cert},
		ClientCAs:              p.CAPool,
		RootCAs:                p.CAPool,
		ClientAuth:             tls.RequireAndVerifyClientCert,
		SessionTicketsDisabled: true,
	}
	return kine.PurePQTLSConfig(base), nil
}

// QuasarCert is a verifiable dual-layer post-quantum finality certificate:
//   - Layer 1: Aggregated BLS-12-381 signature over luxquasar.QuasarFinalityMessage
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

// Entry is a single deterministic transition applied to a StateMachine.
type Entry struct {
	Height      uint64 `json:"height"`
	Epoch       uint64 `json:"epoch"`
	TimestampMs int64  `json:"timestamp_ms"`
	Payload     []byte `json:"payload"`
}

// Result is the opaque deterministic output returned by StateMachine.Apply.
type Result struct {
	Data []byte `json:"data,omitempty"`
	Err  string `json:"err,omitempty"`
}

// CommittedEntry is one Quasar-finalized consensus entry (single or group-commit
// batched) persisted to the WAL and replicated across validators.
type CommittedEntry struct {
	Height      uint64     `json:"height"`
	Epoch       uint64     `json:"epoch"`
	TimestampMs int64      `json:"timestamp_ms"`
	Payload     []byte     `json:"payload,omitempty"`
	Batch       [][]byte   `json:"batch,omitempty"`
	Cert        QuasarCert `json:"cert"`
	StateHash   [32]byte   `json:"state_hash,omitempty"`
}

// StateMachine is the minimal deterministic interface implemented by every thin
// protocol frontend (ZooKeeper tree, Raft FSM adaptor, Lease/Fence store, etc.)
// running atop the single unified Quasar core.
//
// All invocations of Apply, Snapshot, and Restore are serialized by Quasar
// under applyMu so state machines never observe concurrent or out-of-order writes.
type StateMachine interface {
	// Apply deterministically executes entry and returns its Result and post-apply
	// O(1) incremental 32-byte StateHash.
	Apply(entry Entry) (Result, [32]byte)
	// Snapshot returns a deterministic portable byte encoding of the entire state
	// machine and its matching StateHash.
	Snapshot() ([]byte, [32]byte)
	// Restore deterministically replaces the entire state machine from data and
	// returns the resulting StateHash.
	Restore(data []byte) ([32]byte, error)
	// StateHash returns the current O(1) incremental 32-byte state digest.
	StateHash() [32]byte
}

// Node aliases Quasar so callers may refer to either quasar.Node or quasar.Quasar.
type Node = Quasar

// BatchStateMachine is an optional optimization interface a StateMachine may
// implement to execute a group-committed batch under a single state lock.
type BatchStateMachine interface {
	ApplyBatch(entries []Entry) ([]Result, [32]byte)
}

// ReadableStateMachine is an optional interface a StateMachine may implement
// so native pipelined Pure-PQ ZAP clients can issue single-RTT linearizable
// reads via ReadLinearizable(ctx, query).
type ReadableStateMachine interface {
	Read(query []byte) ([]byte, error)
}

// AnchorEvent is emitted to chain-native AnchorObservers on every Quasar-finalized
// height so coordination checkpoints can be anchored on hanzo.network (36963).
type AnchorEvent struct {
	TargetChainID uint64          `json:"target_chain_id"`
	Domain        quasarha.Domain `json:"domain"`
	Epoch         uint64          `json:"epoch"`
	Height        uint64          `json:"height"`
	StateHash     [32]byte        `json:"state_hash"`
	Cert          QuasarCert      `json:"cert"`
}

// AnchorObserver observes finalized Quasar commits for chain-native anchoring
// (e.g. anchoring (epoch, height, StateHash, QuasarCert) onto hanzo.network 36963).
type AnchorObserver interface {
	OnFinalized(event AnchorEvent)
}

// AnchorObserverFunc adapts a plain function into an AnchorObserver.
type AnchorObserverFunc func(event AnchorEvent)

func (f AnchorObserverFunc) OnFinalized(event AnchorEvent) {
	if f != nil {
		f(event)
	}
}

// AnchorAckTracker is an optional interface implemented by durable
// AnchorObservers (including DurableAnchorOutbox and AsyncAnchorDispatcher)
// to report their lowest durably acknowledged contiguous anchor height.
// Quasar enforces this watermark as a hard WAL compaction/rotation barrier so
// WAL segments containing unacknowledged anchors are never compacted or removed.
type AnchorAckTracker interface {
	AcknowledgedAnchorHeight() uint64
}

// AsyncAnchorDispatcher wraps an AnchorObserver with a non-dropping,
// idempotent replay outbox so slow chain RPCs never block Quasar consensus
// apply hot paths and economic/PoAI receipts are NEVER dropped on saturation.
type AsyncAnchorDispatcher struct {
	outbox *DurableAnchorOutbox
}

// NewAsyncAnchorDispatcher launches a non-dropping background replay worker
// forwarding finalized AnchorEvents to obs in order without stalling consensus
// apply. bufSize sets the soft backpressure watermark (never drops on saturation).
// For crash-durable disk persistence across process restarts, use
// NewDurableAsyncAnchorDispatcher or NewDurableAnchorOutbox with DurableOutboxConfig.Dir.
func NewAsyncAnchorDispatcher(obs AnchorObserver, bufSize int) *AsyncAnchorDispatcher {
	outbox, _ := NewDurableAnchorOutbox(DurableOutboxConfig{
		Observer:     obs,
		SoftCapacity: bufSize,
	})
	return &AsyncAnchorDispatcher{outbox: outbox}
}

// NewDurableAsyncAnchorDispatcher launches a disk-backed, non-dropping,
// idempotent background replay worker persisting finalized AnchorEvents to dir
// before delivery.
func NewDurableAsyncAnchorDispatcher(dir string, obs AnchorObserver, bufSize int) (*AsyncAnchorDispatcher, error) {
	outbox, err := NewDurableAnchorOutbox(DurableOutboxConfig{
		Dir:          dir,
		Observer:     obs,
		SoftCapacity: bufSize,
	})
	if err != nil {
		return nil, err
	}
	return &AsyncAnchorDispatcher{outbox: outbox}, nil
}

// AcknowledgedAnchorHeight reports the lowest durably acknowledged contiguous
// anchor height tracked by the underlying outbox.
func (d *AsyncAnchorDispatcher) AcknowledgedAnchorHeight() uint64 {
	if d.outbox == nil {
		return 0
	}
	return d.outbox.AcknowledgedAnchorHeight()
}

var _ AnchorAckTracker = (*AsyncAnchorDispatcher)(nil)

// OnFinalized enqueues event non-blockingly onto the zero-drop, idempotent
// replay outbox (never drops on saturation).
func (d *AsyncAnchorDispatcher) OnFinalized(event AnchorEvent) {
	if d.outbox != nil {
		d.outbox.OnFinalized(event)
	}
}

// TriggerFlush wakes the reactive replay worker immediately (e.g. on L1 reconnect).
func (d *AsyncAnchorDispatcher) TriggerFlush() {
	if d.outbox != nil {
		d.outbox.TriggerFlush()
	}
}

// NotifyReconnected triggers immediate FIFO replay after L1 partition recovery.
func (d *AsyncAnchorDispatcher) NotifyReconnected() {
	if d.outbox != nil {
		d.outbox.NotifyReconnected()
	}
}

// Ack durably marks receiptID acknowledged (idempotent on duplicate ACKs).
func (d *AsyncAnchorDispatcher) Ack(receiptID [32]byte) error {
	if d.outbox == nil {
		return nil
	}
	return d.outbox.Ack(receiptID)
}

// Saturated reports whether the outbox has reached its soft backpressure watermark.
func (d *AsyncAnchorDispatcher) Saturated() bool {
	if d.outbox == nil {
		return false
	}
	return d.outbox.Saturated()
}

// Stats returns delivery and deduplication metrics for the dispatcher.
func (d *AsyncAnchorDispatcher) Stats() OutboxStats {
	if d.outbox == nil {
		return OutboxStats{}
	}
	return d.outbox.Stats()
}

// Close drains pending buffered events (up to 5s) and stops the dispatcher worker.
func (d *AsyncAnchorDispatcher) Close() {
	if d.outbox == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = d.outbox.CloseAndDrain(ctx)
}

// Config configures one unified Quasar instance.
type Config struct {
	NodeID            string
	ZAPAddr           string
	Domain            quasarha.Domain // defaults to DomainDataDatastore when empty
	AnchorChainID     uint64          // defaults to HanzoNetworkChainID (36963)
	Keys              *ValidatorKeyPair
	Validators        []ValidatorIdentity
	StateMachine      StateMachine
	TLSConfig         *tls.Config // wrapped with kine.PurePQTLSConfig when PurePQ is true
	PurePQ            bool        // require Pure-PQ mTLS 1.3 (ML-KEM-1024 + ML-DSA-65)
	DataDir           string
	HeartbeatInterval time.Duration
	ElectionTimeout   time.Duration
	SnapshotInterval  uint64        // compact WAL every N commits (0 = default 25000)
	WALSyncInterval   time.Duration // group-commit fsync interval (0 = default 10ms)
	MaxBatchSize      int           // max proposals coalesced per Quasar round (0 = default 64)
	BatchWindow       time.Duration // optional coalescing delay (0 = zero-wait opportunistic coalescing)
	AnchorObserver    AnchorObserver
	Logger            *slog.Logger
	ServiceType       string // optional ZAP service type override
}

// StatusSnapshot reports live Quasar health and cryptographic posture.
type StatusSnapshot struct {
	NodeID        string
	LeaderID      string
	IsLeader      bool
	Epoch         uint64
	Height        uint64
	StateHash     string
	Validators    int
	Threshold     int
	QuorumHealthy bool
	PurePQ        bool
	Crypto        string
	Domain        quasarha.Domain
	AnchorChainID uint64
}

// SnapshotMeta is stored inside persisted snapshots alongside StateMachine bytes.
type SnapshotMeta struct {
	LastHeight uint64   `json:"last_height"`
	LastEpoch  uint64   `json:"last_epoch"`
	LastHash   [32]byte `json:"last_hash"`
	StateHash  [32]byte `json:"state_hash"`
	Data       []byte   `json:"data"`
}

// WaitForLeader helper uses context with polling fallback.
var _ context.Context = (context.Context)(nil)
