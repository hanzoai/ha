// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Package hanzodlease provides a fail-closed Pure-PQ mTLS 1.3 lease.Store
// backed exclusively by hanzod's native binary Pure-PQ ZAP writer-lease RPCs
// (`zap+pq://`, opcodes `0x40`–`0x45` on Quasar ZAP port 9182). Non-hostNetwork
// cluster pods (edge/quasarHA, git-lease, s3, zt) use this store with zero
// internal HTTP/JSON hops instead of host loopback :3690 or :2379.
package hanzodlease

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"hanzo.ai/ha/kine"
	"hanzo.ai/ha/lease"
)

const DefaultTimeout = 3 * time.Second

// ErrHTTPTransportForbidden is returned fail-closed when a caller passes an
// http:// or https:// endpoint. Internal pod-to-hanzod lease coordination uses
// native binary Pure-PQ ZAP (zap+pq://) exclusively.
var ErrHTTPTransportForbidden = errors.New("hanzodlease: http(s):// transport is forbidden; use native Pure-PQ ZAP (zap+pq://)")

// LeaseTransport is the low-level RPC transport used by Store to speak
// hanzod's native binary Pure-PQ ZAP writer-lease protocol (opcodes 0x40-0x45).
type LeaseTransport interface {
	Call(ctx context.Context, addr string, op uint16, payload []byte) (ZAPLeaseResponse, error)
	Close() error
}

// Config configures a hanzod native binary ZAP writer-lease client.
//
// Endpoint transport selection:
//   - `zap+pq://host:port` (recommended): native binary Pure-PQ ZAP (`0x40`–`0x45`)
//     over persistent mTLS 1.3 (`ML-KEM-1024` + FIPS 204 `ML-DSA`). Fails closed
//     with kine.ErrPQConfigRequired if TLSConfig is nil.
//   - bare `host:port`: native binary ZAP (`0x40`–`0x45`); enforces Pure-PQ mTLS
//     whenever PurePQ/RequirePQ is true or TLSConfig is provided.
//   - `zap://host:port`: plaintext native binary ZAP (forbidden fail-closed with
//     ErrPlainZAPForbidden whenever RequirePQ or PurePQ is true).
//   - `http://...` / `https://...`: forbidden fail-closed with ErrHTTPTransportForbidden.
type Config struct {
	Endpoints []string
	Service   string
	Token     string
	TokenFile string
	TLSConfig *tls.Config
	RequirePQ bool
	PurePQ    bool
	UseZAP    bool
	Timeout   time.Duration
	Transport LeaseTransport // optional custom transport for testing/wrapping
}

// Store implements lease.Store against hanzod over native binary Pure-PQ ZAP
// (`0x40`–`0x45`) with round-robin failover across cluster nodes.
type Store struct {
	endpoints []string
	service   string
	transport LeaseTransport

	mu  sync.Mutex
	idx int
}

var _ lease.Store = (*Store)(nil)

// NewStore builds a hanzod native binary ZAP lease.Store. When RequirePQ,
// PurePQ, or any `zap+pq://` endpoint is set and TLSConfig is nil (with no
// injected Transport), it fails closed with kine.ErrPQConfigRequired.
func NewStore(cfg Config) (*Store, error) {
	requirePQ := cfg.RequirePQ || cfg.PurePQ
	purePQ := cfg.PurePQ

	eps := make([]string, 0, len(cfg.Endpoints))
	for _, raw := range cfg.Endpoints {
		ep := strings.TrimSpace(raw)
		if ep == "" {
			continue
		}
		lower := strings.ToLower(ep)
		switch {
		case strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://"):
			return nil, ErrHTTPTransportForbidden
		case strings.HasPrefix(lower, "zap+pq://"):
			requirePQ = true
			purePQ = true
			host := strings.TrimRight(ep[len("zap+pq://"):], "/")
			if host == "" {
				return nil, errors.New("hanzodlease: empty zap+pq:// host")
			}
			eps = append(eps, host)
		case strings.HasPrefix(lower, "zap://"):
			if requirePQ {
				return nil, ErrPlainZAPForbidden
			}
			host := strings.TrimRight(ep[len("zap://"):], "/")
			if host == "" {
				return nil, errors.New("hanzodlease: empty zap:// host")
			}
			eps = append(eps, host)
		default:
			host := strings.TrimRight(ep, "/")
			if host == "" {
				return nil, errors.New("hanzodlease: empty zap host")
			}
			eps = append(eps, host)
		}
	}
	if len(eps) == 0 {
		return nil, errors.New("hanzodlease: at least one endpoint is required")
	}

	if cfg.Transport != nil {
		return &Store{
			endpoints: eps,
			service:   strings.TrimSpace(cfg.Service),
			transport: cfg.Transport,
		}, nil
	}

	if requirePQ && cfg.TLSConfig == nil {
		return nil, kine.ErrPQConfigRequired
	}
	var tlsCfg *tls.Config
	if cfg.TLSConfig != nil {
		if purePQ {
			tlsCfg = kine.PurePQTLSConfig(cfg.TLSConfig)
		} else {
			tlsCfg = kine.PQTLSConfig(cfg.TLSConfig)
		}
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}

	zt, err := newZAPLeaseTransport(tlsCfg, timeout)
	if err != nil {
		return nil, err
	}
	return &Store{
		endpoints: eps,
		service:   strings.TrimSpace(cfg.Service),
		transport: zt,
	}, nil
}

// Close closes the underlying persistent ZAP transport.
func (s *Store) Close() error {
	if s.transport != nil {
		return s.transport.Close()
	}
	return nil
}

func (s *Store) orderedEndpoints() []string {
	s.mu.Lock()
	start := s.idx % len(s.endpoints)
	s.mu.Unlock()
	out := make([]string, len(s.endpoints))
	for i := range s.endpoints {
		out[i] = s.endpoints[(start+i)%len(s.endpoints)]
	}
	return out
}

func (s *Store) advanceEndpoint() {
	s.mu.Lock()
	s.idx = (s.idx + 1) % len(s.endpoints)
	s.mu.Unlock()
}

func decodeZAPRecord(resp ZAPLeaseResponse) (lease.Record, error) {
	if !resp.Exists || len(resp.Value) == 0 || string(resp.Value) == "null" {
		return lease.Record{Exists: false, ModRev: resp.ModRev}, nil
	}
	var wl lease.WriterLease
	if err := json.Unmarshal(resp.Value, &wl); err != nil {
		return lease.Record{}, fmt.Errorf("hanzodlease zap: decode writer lease: %w", err)
	}
	return lease.Record{
		Lease:  wl,
		ModRev: resp.ModRev,
		Exists: true,
	}, nil
}

func (s *Store) doZAP(ctx context.Context, op uint16, payload []byte) (ZAPLeaseResponse, error) {
	var lastErr error
	for _, ep := range s.orderedEndpoints() {
		if ctx.Err() != nil {
			return ZAPLeaseResponse{}, ctx.Err()
		}
		resp, err := s.transport.Call(ctx, ep, op, payload)
		if err != nil {
			lastErr = err
			s.advanceEndpoint()
			continue
		}
		if resp.ErrCode == LeaseErrUnavailable {
			lastErr = fmt.Errorf("hanzodlease zap: %s unavailable: %s", ep, resp.Err)
			s.advanceEndpoint()
			continue
		}
		return resp, nil
	}
	if lastErr == nil {
		lastErr = lease.ErrQuorumLost
	}
	return ZAPLeaseResponse{}, fmt.Errorf("%w: %v", lease.ErrQuorumLost, lastErr)
}

func (s *Store) Get(ctx context.Context, key string) (lease.Record, error) {
	req, err := EncodeLeaseGetReq(key)
	if err != nil {
		return lease.Record{}, err
	}
	resp, err := s.doZAP(ctx, ZAPOpLeaseGet, req)
	if err != nil {
		return lease.Record{}, err
	}
	if !resp.OK || resp.ErrCode != LeaseErrOK {
		return lease.Record{}, fmt.Errorf("hanzodlease zap: get %s: code=%d (%s)", key, resp.ErrCode, resp.Err)
	}
	return decodeZAPRecord(resp)
}

func (s *Store) Create(ctx context.Context, key string, next lease.WriterLease) (bool, lease.Record, error) {
	valBytes, err := json.Marshal(next)
	if err != nil {
		return false, lease.Record{}, err
	}
	req, err := EncodeLeaseCreateReq(key, s.service, valBytes)
	if err != nil {
		return false, lease.Record{}, err
	}
	resp, err := s.doZAP(ctx, ZAPOpLeaseCreate, req)
	if err != nil {
		return false, lease.Record{}, err
	}
	rec, decErr := decodeZAPRecord(resp)
	if resp.OK && resp.ErrCode == LeaseErrOK {
		return true, rec, decErr
	}
	if resp.ErrCode == LeaseErrConflict {
		return false, rec, decErr
	}
	return false, lease.Record{}, fmt.Errorf("hanzodlease zap: create %s: code=%d (%s)", key, resp.ErrCode, resp.Err)
}

func (s *Store) CompareAndSwap(ctx context.Context, key string, expectedModRev int64, next lease.WriterLease) (bool, lease.Record, error) {
	valBytes, err := json.Marshal(next)
	if err != nil {
		return false, lease.Record{}, err
	}
	req, err := EncodeLeaseCASReq(key, expectedModRev, s.service, valBytes)
	if err != nil {
		return false, lease.Record{}, err
	}
	resp, err := s.doZAP(ctx, ZAPOpLeaseCAS, req)
	if err != nil {
		return false, lease.Record{}, err
	}
	rec, decErr := decodeZAPRecord(resp)
	if resp.OK && resp.ErrCode == LeaseErrOK {
		return true, rec, decErr
	}
	if resp.ErrCode == LeaseErrStaleEpoch {
		return false, rec, lease.ErrStaleEpoch
	}
	if resp.ErrCode == LeaseErrConflict {
		return false, rec, decErr
	}
	return false, lease.Record{}, fmt.Errorf("hanzodlease zap: cas %s: code=%d (%s)", key, resp.ErrCode, resp.Err)
}
