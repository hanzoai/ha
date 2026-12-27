// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Package hanzodlease provides a fail-closed Pure-PQ mTLS 1.3 lease.Store
// backed by hanzod's native binary Pure-PQ ZAP writer-lease RPCs (`zap+pq://`,
// opcodes `0x40`–`0x45` on Quasar ZAP port 9182), with explicit legacy HTTPS
// `/v1/ha/leases` (port 9183) compatibility only when callers pass `http(s)://`
// endpoints during rolling upgrades. Non-hostNetwork cluster pods (edge/quasarHA,
// git-lease, s3, zt) use this store instead of host loopback :3690 or :2379.
package hanzodlease

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"hanzo.ai/ha/kine"
	"hanzo.ai/ha/lease"
)

const (
	DefaultTimeout    = 3 * time.Second
	maxRespBodyBytes  = 256 * 1024
)

// Config configures a hanzod writer-lease client.
//
// Endpoint transport selection:
//   - `zap+pq://host:port` (recommended): native binary Pure-PQ ZAP (`0x40`–`0x45`)
//     over persistent mTLS 1.3 (`ML-KEM-1024` + FIPS 204 `ML-DSA`). Fails closed
//     with kine.ErrPQConfigRequired if TLSConfig is nil.
//   - `zap://host:port`: plaintext native binary ZAP (forbidden fail-closed with
//     ErrPlainZAPForbidden whenever RequirePQ or PurePQ is true).
//   - bare `host:port`: uses native binary ZAP when UseZAP is true or port is 9182;
//     otherwise falls back to HTTPS/HTTP for backwards compatibility.
//   - `https://...` / `http://...`: legacy `/v1/ha/leases` HTTP/JSON compatibility.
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
}

// Store implements lease.Store against hanzod over native binary Pure-PQ ZAP
// (`0x40`–`0x45`, default for `zap+pq://` and `UseZAP: true`) or legacy HTTPS
// `/v1/ha/leases` with round-robin failover across cluster nodes.
type Store struct {
	endpoints []string
	service   string
	token     string
	tokenFile string
	client    *http.Client
	zapClient *zapLeaseTransport

	mu  sync.Mutex
	idx int
}

var _ lease.Store = (*Store)(nil)

// NewStore builds a hanzod lease.Store. When RequirePQ, PurePQ, or any `zap+pq://`
// endpoint is set and TLSConfig is nil, it fails closed with kine.ErrPQConfigRequired.
func NewStore(cfg Config) (*Store, error) {
	requirePQ := cfg.RequirePQ || cfg.PurePQ
	purePQ := cfg.PurePQ

	zapMode := cfg.UseZAP
	httpMode := false
	eps := make([]string, 0, len(cfg.Endpoints))
	for _, raw := range cfg.Endpoints {
		ep := strings.TrimSpace(raw)
		if ep == "" {
			continue
		}
		lower := strings.ToLower(ep)
		switch {
		case strings.HasPrefix(lower, "zap+pq://"):
			zapMode = true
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
			zapMode = true
			host := strings.TrimRight(ep[len("zap://"):], "/")
			if host == "" {
				return nil, errors.New("hanzodlease: empty zap:// host")
			}
			eps = append(eps, host)
		case strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://"):
			httpMode = true
			ep = strings.TrimRight(ep, "/")
			ep = strings.TrimSuffix(ep, "/v1/ha/leases")
			ep = strings.TrimSuffix(ep, "/v1/ha")
			eps = append(eps, ep)
		default:
			if zapMode || strings.HasSuffix(ep, ":9182") {
				zapMode = true
				eps = append(eps, strings.TrimRight(ep, "/"))
			} else {
				httpMode = true
				if cfg.TLSConfig != nil || requirePQ {
					ep = "https://" + ep
				} else {
					ep = "http://" + ep
				}
				ep = strings.TrimRight(ep, "/")
				ep = strings.TrimSuffix(ep, "/v1/ha/leases")
				ep = strings.TrimSuffix(ep, "/v1/ha")
				eps = append(eps, ep)
			}
		}
	}
	if len(eps) == 0 {
		return nil, errors.New("hanzodlease: at least one endpoint is required")
	}
	if zapMode && httpMode {
		return nil, errors.New("hanzodlease: cannot mix zap+pq:// and http(s):// endpoints in one Store")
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

	if zapMode {
		zt, err := newZAPLeaseTransport(tlsCfg, timeout)
		if err != nil {
			return nil, err
		}
		return &Store{
			endpoints: eps,
			service:   strings.TrimSpace(cfg.Service),
			zapClient: zt,
		}, nil
	}

	return &Store{
		endpoints: eps,
		service:   strings.TrimSpace(cfg.Service),
		token:     strings.TrimSpace(cfg.Token),
		tokenFile: strings.TrimSpace(cfg.TokenFile),
		client: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				TLSClientConfig:     tlsCfg,
				MaxIdleConns:        8,
				MaxIdleConnsPerHost: 4,
				IdleConnTimeout:     60 * time.Second,
			},
		},
	}, nil
}

// Close closes the underlying persistent ZAP node or idle HTTP connections.
func (s *Store) Close() error {
	if s.zapClient != nil {
		return s.zapClient.close()
	}
	if s.client != nil {
		s.client.CloseIdleConnections()
	}
	return nil
}

func (s *Store) bearer() (string, error) {
	if s.tokenFile != "" {
		raw, err := os.ReadFile(s.tokenFile)
		if err != nil {
			return "", fmt.Errorf("hanzodlease: read token file: %w", err)
		}
		return strings.TrimSpace(string(raw)), nil
	}
	return s.token, nil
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

type apiResponse struct {
	OK     bool            `json:"ok"`
	Exists bool            `json:"exists"`
	ModRev int64           `json:"mod_rev"`
	Key    string          `json:"key"`
	Value  json.RawMessage `json:"value,omitempty"`
	Error  string          `json:"error,omitempty"`
}

func decodeRecord(resp apiResponse) (lease.Record, error) {
	if !resp.Exists || len(resp.Value) == 0 || string(resp.Value) == "null" {
		return lease.Record{Exists: false, ModRev: resp.ModRev}, nil
	}
	var wl lease.WriterLease
	if err := json.Unmarshal(resp.Value, &wl); err != nil {
		return lease.Record{}, fmt.Errorf("hanzodlease: decode writer lease: %w", err)
	}
	return lease.Record{
		Lease:  wl,
		ModRev: resp.ModRev,
		Exists: true,
	}, nil
}

func (s *Store) doJSON(ctx context.Context, method, path string, payload any) (int, apiResponse, error) {
	var bodyBytes []byte
	if payload != nil {
		var err error
		bodyBytes, err = json.Marshal(payload)
		if err != nil {
			return 0, apiResponse{}, err
		}
	}
	tok, err := s.bearer()
	if err != nil {
		return 0, apiResponse{}, err
	}

	var lastErr error
	for _, ep := range s.orderedEndpoints() {
		if ctx.Err() != nil {
			return 0, apiResponse{}, ctx.Err()
		}
		var bodyReader io.Reader
		if bodyBytes != nil {
			bodyReader = bytes.NewReader(bodyBytes)
		}
		req, err := http.NewRequestWithContext(ctx, method, ep+path, bodyReader)
		if err != nil {
			lastErr = err
			s.advanceEndpoint()
			continue
		}
		if bodyBytes != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := s.client.Do(req)
		if err != nil {
			lastErr = err
			s.advanceEndpoint()
			continue
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxRespBodyBytes))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			s.advanceEndpoint()
			continue
		}
		var parsed apiResponse
		_ = json.Unmarshal(raw, &parsed)
		if resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("hanzodlease: %s %s status %d: %s", method, ep+path, resp.StatusCode, parsed.Error)
			s.advanceEndpoint()
			continue
		}
		return resp.StatusCode, parsed, nil
	}
	if lastErr == nil {
		lastErr = lease.ErrQuorumLost
	}
	return 0, apiResponse{}, fmt.Errorf("%w: %v", lease.ErrQuorumLost, lastErr)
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
		resp, err := s.zapClient.call(ctx, ep, op, payload)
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
	if s.zapClient != nil {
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
	status, parsed, err := s.doJSON(ctx, http.MethodGet, "/v1/ha/leases?key="+url.QueryEscape(key), nil)
	if err != nil {
		return lease.Record{}, err
	}
	if status != http.StatusOK {
		return lease.Record{}, fmt.Errorf("hanzodlease: get %s: status %d (%s)", key, status, parsed.Error)
	}
	return decodeRecord(parsed)
}

func (s *Store) Create(ctx context.Context, key string, next lease.WriterLease) (bool, lease.Record, error) {
	if s.zapClient != nil {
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
	body := map[string]any{
		"key":   key,
		"value": next,
	}
	if s.service != "" {
		body["service"] = s.service
	}
	status, parsed, err := s.doJSON(ctx, http.MethodPost, "/v1/ha/leases/create", body)
	if err != nil {
		return false, lease.Record{}, err
	}
	rec, decErr := decodeRecord(parsed)
	if status == http.StatusOK && parsed.OK {
		return true, rec, decErr
	}
	if status == http.StatusConflict {
		return false, rec, decErr
	}
	return false, lease.Record{}, fmt.Errorf("hanzodlease: create %s: status %d (%s)", key, status, parsed.Error)
}

func (s *Store) CompareAndSwap(ctx context.Context, key string, expectedModRev int64, next lease.WriterLease) (bool, lease.Record, error) {
	if s.zapClient != nil {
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
	body := map[string]any{
		"key":              key,
		"expected_mod_rev": expectedModRev,
		"value":            next,
	}
	if s.service != "" {
		body["service"] = s.service
	}
	status, parsed, err := s.doJSON(ctx, http.MethodPost, "/v1/ha/leases/cas", body)
	if err != nil {
		return false, lease.Record{}, err
	}
	rec, decErr := decodeRecord(parsed)
	if status == http.StatusOK && parsed.OK {
		return true, rec, decErr
	}
	if status == http.StatusConflict {
		if strings.Contains(strings.ToLower(parsed.Error), "epoch") {
			return false, rec, lease.ErrStaleEpoch
		}
		return false, rec, decErr
	}
	return false, lease.Record{}, fmt.Errorf("hanzodlease: cas %s: status %d (%s)", key, status, parsed.Error)
}
