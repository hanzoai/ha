// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Package kine provides Hanzo HA v1's Kubernetes compatibility adapter over
// hanzoai/kine (etcd v3 gRPC KV.Txn ModRevision CAS backed by Quasar+ZAP).
//
// Canonical coordination lives in github.com/hanzoai/ha (backed by native Lux
// Quasar consensus in lux.network/consensus/protocol/quasar). hanzoai/kine
// is retained as the Kubernetes API compatibility adapter; this package bridges
// kine's etcd v3 Txn CAS surface onto lease.Store cleanly.
package kine

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	clientv3 "go.etcd.io/etcd/client/v3"

	"hanzo.ai/ha/lease"
	"hanzo.ai/ha/transport"
)

const (
	defaultDialTimeout      = 1500 * time.Millisecond
	defaultRPCTimeout       = 1500 * time.Millisecond
	defaultKeepAliveTime    = 10 * time.Second
	defaultKeepAliveTimeout = 2 * time.Second
)

// KVClient is the minimal etcd v3 KV interface required by Store, satisfied
// directly by *clientv3.Client and mockable in unit tests without live gRPC.
type KVClient interface {
	Get(ctx context.Context, key string, opts ...clientv3.OpOption) (*clientv3.GetResponse, error)
	Txn(ctx context.Context) clientv3.Txn
	Close() error
}

// Config configures a Kine compatibility Store.
type Config struct {
	Endpoints   []string
	DialTimeout time.Duration
	RPCTimeout  time.Duration
	TLSConfig   *tls.Config
}

// Store implements lease.Store against a hanzoai/kine (or etcd v3) endpoint set.
// Because kine implements Kubernetes-compatible Txn CAS on ModRevision (and does
// not require etcd LeaseKeepAlive), lease liveness is enforced via TTL-checked
// JSON timestamps committed atomically with ModRevision CAS.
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

// NewStore creates a Kine-backed lease.Store for the given endpoints.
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
	pqTLS, initErr := transport.Mutual(cfg.TLSConfig, false)
	dialFn := func(endpoints []string, dt time.Duration) (KVClient, error) {
		if initErr != nil {
			return nil, initErr
		}
		return clientv3.New(clientv3.Config{
			Endpoints:            endpoints,
			DialTimeout:          dt,
			DialKeepAliveTime:    defaultKeepAliveTime,
			DialKeepAliveTimeout: defaultKeepAliveTimeout,
			PermitWithoutStream:  true,
			TLS:                  pqTLS.Clone(),
		})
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
	// Dial only the leading endpoint so etcd's round_robin balancer cannot keep
	// sending RPCs to a stalled peer after rotateAndReset pins a healthy one.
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
// than repeatedly timing out against a stalled local kine endpoint.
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

// Close shuts down the underlying etcd v3 / kine gRPC connection.
func (s *Store) Close() { s.resetClient() }

// Get reads the current lease record for key from hanzoai/kine. When multiple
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
		resp *clientv3.GetResponse
		err  error
	)
	for i := 0; i < attempts; i++ {
		if ctx.Err() != nil {
			return lease.Record{}, ctx.Err()
		}
		cli, cerr := s.getClient()
		if cerr != nil {
			if s.initErr != nil {
				return lease.Record{}, cerr
			}
			err = cerr
			s.rotateAndReset()
			continue
		}
		rctx, cancel := context.WithTimeout(ctx, s.rpcTimeout)
		resp, err = cli.Get(rctx, key)
		cancel()
		if err == nil {
			break
		}
		s.rotateAndReset()
	}
	if err != nil {
		return lease.Record{}, err
	}
	if len(resp.Kvs) == 0 {
		return lease.Record{Exists: false}, nil
	}
	var wl lease.WriterLease
	if err := json.Unmarshal(resp.Kvs[0].Value, &wl); err != nil {
		return lease.Record{}, fmt.Errorf("kine: unmarshal lease %q: %w", key, err)
	}
	if wl.Key == "" {
		wl.Key = key
	}
	return lease.Record{
		Lease:  wl,
		ModRev: resp.Kvs[0].ModRevision,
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

// bytesToImmutableString converts a freshly allocated, never-mutated byte
// slice into a string without copying (safe because clientv3.OpPut copies it
// into []byte immediately and the caller drops payload).
func bytesToImmutableString(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return unsafe.String(unsafe.SliceData(b), len(b))
}

// Create executes a kine-compatible create transaction:
//
//	If(ModRevision(key) == 0).Then(OpPut(key, json))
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
	resp, err := cli.Txn(rctx).
		If(clientv3.Compare(clientv3.ModRevision(key), "=", 0)).
		Then(clientv3.OpPut(key, bytesToImmutableString(payload))).
		Commit()
	if err != nil {
		s.rotateAndReset()
		return false, lease.Record{}, err
	}
	if resp.Succeeded {
		modRev := int64(1)
		if resp.Header != nil && resp.Header.Revision > 0 {
			modRev = resp.Header.Revision
		}
		return true, lease.Record{Lease: next, ModRev: modRev, Exists: true}, nil
	}
	cur, err := s.Get(ctx, key)
	if err != nil {
		return false, lease.Record{}, err
	}
	return false, cur, nil
}

// CompareAndSwap executes a kine-compatible atomic CAS transaction:
//
//	If(ModRevision(key) == expectedModRev).Then(OpPut(key, json)).Else(OpGet(key))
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
	resp, err := cli.Txn(rctx).
		If(clientv3.Compare(clientv3.ModRevision(key), "=", expectedModRev)).
		Then(clientv3.OpPut(key, bytesToImmutableString(payload))).
		Else(clientv3.OpGet(key)).
		Commit()
	if err != nil {
		s.rotateAndReset()
		return false, lease.Record{}, err
	}
	if resp.Succeeded {
		modRev := expectedModRev + 1
		if resp.Header != nil && resp.Header.Revision > 0 {
			modRev = resp.Header.Revision
		}
		return true, lease.Record{Lease: next, ModRev: modRev, Exists: true}, nil
	}
	if len(resp.Responses) > 0 && resp.Responses[0].GetResponseRange() != nil && len(resp.Responses[0].GetResponseRange().Kvs) > 0 {
		kv := resp.Responses[0].GetResponseRange().Kvs[0]
		var cur lease.WriterLease
		if err := json.Unmarshal(kv.Value, &cur); err == nil {
			if cur.Key == "" {
				cur.Key = key
			}
			return false, lease.Record{Lease: cur, ModRev: kv.ModRevision, Exists: true}, nil
		}
	}
	cur, err := s.Get(ctx, key)
	if err != nil {
		return false, lease.Record{}, err
	}
	return false, cur, nil
}

var _ lease.Store = (*Store)(nil)
