// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Package kine provides Hanzo HA v1's Pure-PQ TLS 1.3 helpers and native
// binary ZAP ModRevision-CAS lease.Store client (zero gRPC, zero protobuf,
// zero etcd client dependency).
//
// Canonical coordination lives in hanzo.ai/ha (backed by native Lux Quasar
// consensus over Pure-PQ ZAP in lux.network/zap). This package exposes
// Pure-PQ TLS 1.3 (ML-KEM-1024 + FIPS 204 ML-DSA) helpers and a native ZAP
// KV.Txn/CAS Store implementing lease.Store cleanly.
package kine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"hanzo.ai/ha/lease"
)

// ErrPQConfigRequired is returned fail-closed when RequirePQ or PurePQ is
// enabled without a TLSConfig (and without a custom Dial override), preventing
// silent fallback to plaintext transport.
var ErrPQConfigRequired = errors.New("kine: post-quantum TLS required (RequirePQ=true) but TLSConfig is nil (fail-closed)")

// ErrNonPQCurve is returned fail-closed when a TLS connection negotiates a
// classical or otherwise disallowed key exchange curve.
var ErrNonPQCurve = errors.New("kine: TLS connection negotiated non-post-quantum key exchange curve")

// ErrNonPQCertificate is returned fail-closed by PurePQTLSConfig when any peer
// certificate or verified chain certificate is not FIPS 204 ML-DSA (44/65/87).
var ErrNonPQCertificate = errors.New("kine: peer TLS certificate is not FIPS 204 ML-DSA")

func isMLDSASignatureAlgorithm(alg x509.SignatureAlgorithm) bool {
	switch alg {
	case x509.MLDSA44, x509.MLDSA65, x509.MLDSA87:
		return true
	default:
		return false
	}
}

func verifyMLDSACert(cert *x509.Certificate) error {
	if cert == nil {
		return fmt.Errorf("%w: nil certificate", ErrNonPQCertificate)
	}
	if cert.PublicKeyAlgorithm != x509.MLDSA {
		return fmt.Errorf("%w: subject %q uses public key algorithm %v, want ML-DSA",
			ErrNonPQCertificate, cert.Subject.CommonName, cert.PublicKeyAlgorithm)
	}
	if !isMLDSASignatureAlgorithm(cert.SignatureAlgorithm) {
		return fmt.Errorf("%w: subject %q uses signature algorithm %v, want ML-DSA-44/65/87",
			ErrNonPQCertificate, cert.Subject.CommonName, cert.SignatureAlgorithm)
	}
	return nil
}

func verifyPeerCertsMLDSA(cs tls.ConnectionState) error {
	for _, cert := range cs.PeerCertificates {
		if err := verifyMLDSACert(cert); err != nil {
			return err
		}
	}
	for _, chain := range cs.VerifiedChains {
		for _, cert := range chain {
			if err := verifyMLDSACert(cert); err != nil {
				return err
			}
		}
	}
	return nil
}

// PQTLSConfig returns a cloned *tls.Config pinned strictly to TLS 1.3 with
// ML-KEM-1024 as the only key exchange (no hybrid, no X25519, no NIST curve).
// It chains VerifyConnection to fail closed if any other curve is negotiated.
func PQTLSConfig(base *tls.Config) *tls.Config {
	var cfg *tls.Config
	if base != nil {
		cfg = base.Clone()
	} else {
		cfg = &tls.Config{}
	}
	cfg.MinVersion = tls.VersionTLS13
	cfg.CurvePreferences = []tls.CurveID{tls.MLKEM1024}
	prevVerify := cfg.VerifyConnection
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if cs.Version != tls.VersionTLS13 {
			return fmt.Errorf("%w: TLS version %#x is not TLS 1.3", ErrNonPQCurve, cs.Version)
		}
		if cs.CurveID != tls.MLKEM1024 {
			return fmt.Errorf("%w: got %v, want MLKEM1024", ErrNonPQCurve, cs.CurveID)
		}
		if prevVerify != nil {
			return prevVerify(cs)
		}
		return nil
	}
	return cfg
}

// PurePQTLSConfig returns a cloned *tls.Config enforcing 100% pure
// post-quantum TLS 1.3: PQTLSConfig (ML-KEM-1024 only) AND FIPS 204 ML-DSA
// (ML-DSA-44/65/87) on all peer and verified-chain certificates (zero P-256,
// zero ECDSA, zero RSA, zero Ed25519).
func PurePQTLSConfig(base *tls.Config) *tls.Config {
	var cfg *tls.Config
	if base != nil {
		cfg = base.Clone()
	} else {
		cfg = &tls.Config{}
	}
	prevVerify := cfg.VerifyConnection
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if err := verifyPeerCertsMLDSA(cs); err != nil {
			return err
		}
		if prevVerify != nil {
			return prevVerify(cs)
		}
		return nil
	}
	return PQTLSConfig(cfg)
}

const (
	defaultDialTimeout = 1500 * time.Millisecond
	defaultRPCTimeout  = 1500 * time.Millisecond
)

// Config configures a native ZAP KV Store.
type Config struct {
	Endpoints   []string
	DialTimeout time.Duration
	RPCTimeout  time.Duration
	// TLSConfig enables TLS for native ZAP KV connections. Whenever non-nil,
	// NewStore wraps it with PurePQTLSConfig (when PurePQ is true) or PQTLSConfig
	// (TLS 1.3, ML-KEM-1024 key exchange only).
	TLSConfig *tls.Config
	// RequirePQ enforces fail-closed post-quantum TLS transport: when true and
	// TLSConfig is nil (and Dial is nil), Store refuses to dial plaintext and
	// returns ErrPQConfigRequired.
	RequirePQ bool
	// PurePQ enforces 100% pure post-quantum TLS 1.3 (MLKEM1024 key exchange and
	// FIPS 204 ML-DSA-44/65/87 peer certificates; zero classical curves or certs).
	// When true, NewStore wraps TLSConfig with PurePQTLSConfig and fails closed
	// with ErrPQConfigRequired if TLSConfig is nil (and Dial is nil).
	PurePQ bool
	// Dial optionally overrides native ZAP KV client creation (useful for tests).
	Dial func(endpoints []string, dialTimeout time.Duration) (KVClient, error)
}

// Store implements lease.Store against a native binary ZAP KV endpoint set.
// Lease liveness is enforced via TTL-checked JSON timestamps committed
// atomically with ModRevision CAS over native ZAP framing (zero gRPC).
type Store struct {
	endpoints   []string
	dialTimeout time.Duration
	rpcTimeout  time.Duration
	tlsConfig   *tls.Config
	initErr     error
	dialFn      func(endpoints []string, dialTimeout time.Duration) (KVClient, error)

	mu     sync.Mutex
	client KVClient
}

// NewStore creates a native ZAP-backed lease.Store for the given endpoints.
func NewStore(cfg Config) *Store {
	clean := make([]string, 0, len(cfg.Endpoints))
	for _, ep := range cfg.Endpoints {
		ep = strings.TrimSpace(ep)
		if ep != "" {
			clean = append(clean, ep)
		}
	}
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}
	rpcTimeout := cfg.RPCTimeout
	if rpcTimeout <= 0 {
		rpcTimeout = defaultRPCTimeout
	}
	var (
		pqTLS   *tls.Config
		initErr error
	)
	if cfg.TLSConfig != nil {
		if cfg.PurePQ {
			pqTLS = PurePQTLSConfig(cfg.TLSConfig)
		} else {
			pqTLS = PQTLSConfig(cfg.TLSConfig)
		}
	}
	dialFn := cfg.Dial
	if dialFn == nil {
		if (cfg.RequirePQ || cfg.PurePQ) && pqTLS == nil {
			initErr = ErrPQConfigRequired
		} else {
			dialFn = func(endpoints []string, dt time.Duration) (KVClient, error) {
				if len(endpoints) == 0 {
					return nil, errors.New("kine: no endpoints configured")
				}
				return DialZAPKVClient(endpoints[0], dt, pqTLS)
			}
		}
	}
	return &Store{
		endpoints:   clean,
		dialTimeout: dialTimeout,
		rpcTimeout:  rpcTimeout,
		tlsConfig:   pqTLS,
		initErr:     initErr,
		dialFn:      dialFn,
	}
}

// TLSConfig returns a clone of the PQ-pinned TLS configuration active on this
// Store, or nil if no TLS configuration was supplied.
func (s *Store) TLSConfig() *tls.Config {
	if s.tlsConfig == nil {
		return nil
	}
	return s.tlsConfig.Clone()
}

func (s *Store) getClient() (KVClient, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.initErr != nil {
		return nil, s.initErr
	}
	if s.client != nil {
		return s.client, nil
	}
	if len(s.endpoints) == 0 {
		return nil, errors.New("kine: no endpoints configured")
	}
	// Dial only the leading endpoint so rotateAndReset pins a healthy peer
	// rather than balancing onto a stalled one.
	cli, err := s.dialFn([]string{s.endpoints[0]}, s.dialTimeout)
	if err != nil {
		return nil, err
	}
	s.client = cli
	return cli, nil
}

func (s *Store) resetClient() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client != nil {
		_ = s.client.Close()
		s.client = nil
	}
}

// rotateAndReset closes the current client and rotates the leading endpoint to
// the back of the list so the next dial prefers a healthy quorum peer rather
// than repeatedly timing out against a stalled local endpoint.
func (s *Store) rotateAndReset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client != nil {
		_ = s.client.Close()
		s.client = nil
	}
	if len(s.endpoints) > 1 {
		s.endpoints = append(s.endpoints[1:], s.endpoints[0])
	}
}

// Close shuts down the underlying native ZAP KV connection.
func (s *Store) Close() { s.resetClient() }

// Get reads the current lease record for key over native ZAP. When multiple
// quorum endpoints are configured and the leading endpoint fails or times out,
// Get rotates to the next endpoint and retries within the same call.
func (s *Store) Get(ctx context.Context, key string) (lease.Record, error) {
	s.mu.Lock()
	attempts := len(s.endpoints)
	s.mu.Unlock()
	if attempts < 1 {
		attempts = 1
	}
	var (
		kv  KVRecord
		err error
	)
	for i := 0; i < attempts; i++ {
		if ctx.Err() != nil {
			return lease.Record{}, ctx.Err()
		}
		cli, cerr := s.getClient()
		if cerr != nil {
			if errors.Is(cerr, ErrPQConfigRequired) {
				return lease.Record{}, cerr
			}
			err = cerr
			s.rotateAndReset()
			continue
		}
		rctx, cancel := context.WithTimeout(ctx, s.rpcTimeout)
		kv, err = cli.Get(rctx, key)
		cancel()
		if err == nil {
			break
		}
		s.rotateAndReset()
	}
	if err != nil {
		return lease.Record{}, err
	}
	if !kv.Exists || len(kv.Value) == 0 {
		return lease.Record{Exists: false}, nil
	}
	var wl lease.WriterLease
	if err := json.Unmarshal(kv.Value, &wl); err != nil {
		return lease.Record{}, fmt.Errorf("kine: unmarshal lease %q: %w", key, err)
	}
	if wl.Key == "" {
		wl.Key = key
	}
	return lease.Record{
		Lease:  wl,
		ModRev: kv.ModRevision,
		Exists: true,
	}, nil
}

func isSimpleJSONString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == '"' || c == '\\' || c == '<' || c == '>' || c == '&' || c >= 0x7f {
			return false
		}
	}
	return true
}

// marshalWriterLease encodes a WriterLease to standard RFC 8259 JSON.
// For the common plain-lease path (QuasarCert == nil with simple ASCII fields),
// it encodes directly into a single pre-sized buffer without reflection;
// certified leases or strings requiring JSON escaping fall back to encoding/json.
func marshalWriterLease(l lease.WriterLease) ([]byte, error) {
	if l.QuasarCert != nil ||
		!isSimpleJSONString(l.Key) ||
		!isSimpleJSONString(l.Node) ||
		!isSimpleJSONString(l.Addr) ||
		!isSimpleJSONString(l.FencingProofHash) ||
		!isSimpleJSONString(l.Payload) ||
		l.ExpiresAt.Year() < 0 || l.ExpiresAt.Year() > 9999 ||
		l.UpdatedAt.Year() < 0 || l.UpdatedAt.Year() > 9999 {
		return json.Marshal(l)
	}
	buf := make([]byte, 0, 192+len(l.Key)+len(l.Node)+len(l.Addr)+len(l.FencingProofHash)+len(l.Payload))
	buf = append(buf, `{"key":"`...)
	buf = append(buf, l.Key...)
	buf = append(buf, `","node":"`...)
	buf = append(buf, l.Node...)
	buf = append(buf, `","addr":"`...)
	buf = append(buf, l.Addr...)
	buf = append(buf, `","epoch":`...)
	buf = strconv.AppendUint(buf, l.Epoch, 10)
	if l.TTLSec != 0 {
		buf = append(buf, `,"ttl_seconds":`...)
		buf = strconv.AppendInt(buf, int64(l.TTLSec), 10)
	}
	buf = append(buf, `,"expires_at":"`...)
	buf = l.ExpiresAt.AppendFormat(buf, time.RFC3339Nano)
	buf = append(buf, `","updated_at":"`...)
	buf = l.UpdatedAt.AppendFormat(buf, time.RFC3339Nano)
	buf = append(buf, '"')
	if l.FencingProofHash != "" {
		buf = append(buf, `,"fencing_proof_hash":"`...)
		buf = append(buf, l.FencingProofHash...)
		buf = append(buf, '"')
	}
	if l.Payload != "" {
		buf = append(buf, `,"payload":"`...)
		buf = append(buf, l.Payload...)
		buf = append(buf, '"')
	}
	buf = append(buf, '}')
	return buf, nil
}

// Create executes a native ZAP create transaction (iff ModRevision == 0).
func (s *Store) Create(ctx context.Context, key string, next lease.WriterLease) (bool, lease.Record, error) {
	cli, err := s.getClient()
	if err != nil {
		return false, lease.Record{}, err
	}
	next.Key = key
	payload, err := marshalWriterLease(next)
	if err != nil {
		return false, lease.Record{}, err
	}
	rctx, cancel := context.WithTimeout(ctx, s.rpcTimeout)
	defer cancel()
	succeeded, curKV, err := cli.Create(rctx, key, payload)
	if err != nil {
		s.rotateAndReset()
		return false, lease.Record{}, err
	}
	if succeeded {
		modRev := curKV.ModRevision
		if modRev <= 0 {
			modRev = 1
		}
		return true, lease.Record{Lease: next, ModRev: modRev, Exists: true}, nil
	}
	if curKV.Exists && len(curKV.Value) > 0 {
		var cur lease.WriterLease
		if err := json.Unmarshal(curKV.Value, &cur); err == nil {
			if cur.Key == "" {
				cur.Key = key
			}
			return false, lease.Record{Lease: cur, ModRev: curKV.ModRevision, Exists: true}, nil
		}
	}
	cur, err := s.Get(ctx, key)
	if err != nil {
		return false, lease.Record{}, err
	}
	return false, cur, nil
}

// CompareAndSwap executes a native ZAP atomic ModRevision CAS transaction.
func (s *Store) CompareAndSwap(ctx context.Context, key string, expectedModRev int64, next lease.WriterLease) (bool, lease.Record, error) {
	cli, err := s.getClient()
	if err != nil {
		return false, lease.Record{}, err
	}
	next.Key = key
	payload, err := marshalWriterLease(next)
	if err != nil {
		return false, lease.Record{}, err
	}
	rctx, cancel := context.WithTimeout(ctx, s.rpcTimeout)
	defer cancel()
	succeeded, curKV, err := cli.CompareAndSwap(rctx, key, expectedModRev, payload)
	if err != nil {
		s.rotateAndReset()
		return false, lease.Record{}, err
	}
	if succeeded {
		modRev := curKV.ModRevision
		if modRev <= 0 {
			modRev = expectedModRev + 1
		}
		return true, lease.Record{Lease: next, ModRev: modRev, Exists: true}, nil
	}
	if curKV.Exists && len(curKV.Value) > 0 {
		var cur lease.WriterLease
		if err := json.Unmarshal(curKV.Value, &cur); err == nil {
			if cur.Key == "" {
				cur.Key = key
			}
			return false, lease.Record{Lease: cur, ModRev: curKV.ModRevision, Exists: true}, nil
		}
	}
	cur, err := s.Get(ctx, key)
	if err != nil {
		return false, lease.Record{}, err
	}
	return false, cur, nil
}

var _ lease.Store = (*Store)(nil)
