// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package kine

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lux.network/zap"
)

// Native binary ZAP opcodes for ModRevision-fenced KV CAS operations.
// Zero gRPC, zero protobuf, zero etcd client dependency.
const (
	ZAPOpKVGet    uint16 = 0x51 // client -> peer: Get(key) -> KVRecord
	ZAPOpKVCreate uint16 = 0x52 // client -> peer: Create(key, val) if ModRevision==0
	ZAPOpKVCAS    uint16 = 0x53 // client -> peer: CAS(key, expectedModRev, val)
)

const (
	zapKVPayloadField = 0
	zapKVObjectSize   = 8
)

// KVRecord is a single versioned key-value entry returned by KVClient / KVBackend.
type KVRecord struct {
	Key         string
	Value       []byte
	ModRevision int64
	Exists      bool
}

// KVClient is the minimal ModRevision-CAS KV interface required by Store,
// satisfied by *ZAPKVClient (native binary ZAP over Pure-PQ mTLS 1.3) and
// mockable in unit tests without live sockets.
type KVClient interface {
	Get(ctx context.Context, key string) (KVRecord, error)
	Create(ctx context.Context, key string, value []byte) (succeeded bool, current KVRecord, err error)
	CompareAndSwap(ctx context.Context, key string, expectedModRev int64, value []byte) (succeeded bool, current KVRecord, err error)
	Close() error
}

// KVBackend is the server-side storage interface behind ZAPKVServer.
type KVBackend interface {
	Get(ctx context.Context, key string) (KVRecord, error)
	Create(ctx context.Context, key string, value []byte) (succeeded bool, current KVRecord, err error)
	CompareAndSwap(ctx context.Context, key string, expectedModRev int64, value []byte) (succeeded bool, current KVRecord, err error)
}

// MemoryKVBackend is a concurrency-safe in-memory KVBackend implementing
// strict ModRevision CAS semantics (useful for tests and embedded nodes).
type MemoryKVBackend struct {
	mu  sync.Mutex
	rev int64
	kvs map[string]KVRecord
}

// NewMemoryKVBackend creates an empty in-memory KVBackend.
func NewMemoryKVBackend() *MemoryKVBackend {
	return &MemoryKVBackend{kvs: make(map[string]KVRecord)}
}

func (m *MemoryKVBackend) Get(_ context.Context, key string) (KVRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.kvs[key]
	if !ok {
		return KVRecord{Key: key, Exists: false}, nil
	}
	rec.Value = append([]byte(nil), rec.Value...)
	return rec, nil
}

func (m *MemoryKVBackend) Create(_ context.Context, key string, value []byte) (bool, KVRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if cur, exists := m.kvs[key]; exists {
		cur.Value = append([]byte(nil), cur.Value...)
		return false, cur, nil
	}
	m.rev++
	rec := KVRecord{
		Key:         key,
		Value:       append([]byte(nil), value...),
		ModRevision: m.rev,
		Exists:      true,
	}
	m.kvs[key] = rec
	ret := rec
	ret.Value = append([]byte(nil), rec.Value...)
	return true, ret, nil
}

func (m *MemoryKVBackend) CompareAndSwap(_ context.Context, key string, expectedModRev int64, value []byte) (bool, KVRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, exists := m.kvs[key]
	var curMod int64
	if exists {
		curMod = cur.ModRevision
	}
	if curMod != expectedModRev {
		if !exists {
			return false, KVRecord{Key: key, Exists: false}, nil
		}
		cur.Value = append([]byte(nil), cur.Value...)
		return false, cur, nil
	}
	m.rev++
	rec := KVRecord{
		Key:         key,
		Value:       append([]byte(nil), value...),
		ModRevision: m.rev,
		Exists:      true,
	}
	m.kvs[key] = rec
	ret := rec
	ret.Value = append([]byte(nil), rec.Value...)
	return true, ret, nil
}

// --- Native binary ZAP framing helpers ---

func encodeZAPKVFrame(op uint16, payload []byte) (*zap.Message, error) {
	b := zap.GetBuilder()
	ob := b.StartObject(zapKVObjectSize)
	ob.SetBytes(zapKVPayloadField, payload)
	ob.FinishAsRoot()
	frame := b.FinishWithFlags(op << 8)
	owned := make([]byte, len(frame))
	copy(owned, frame)
	zap.PutBuilder(b)
	return zap.Parse(owned)
}

func decodeZAPKVFrame(msg *zap.Message) ([]byte, error) {
	if msg == nil {
		return nil, errors.New("kine zap: empty message")
	}
	raw := msg.Root().Bytes(zapKVPayloadField)
	if len(raw) == 0 {
		return nil, errors.New("kine zap: empty payload")
	}
	return raw, nil
}

func appendBinStr(dst []byte, s string) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(s)))
	return append(dst, s...)
}

func appendBinBytes(dst []byte, b []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(b)))
	return append(dst, b...)
}

func appendBinBool(dst []byte, v bool) []byte {
	if v {
		return append(dst, 1)
	}
	return append(dst, 0)
}

type kvBinReader struct {
	b   []byte
	pos int
}

func (r *kvBinReader) boolVal() (bool, error) {
	if r.pos+1 > len(r.b) {
		return false, errors.New("kine zap: truncated bool")
	}
	v := r.b[r.pos] != 0
	r.pos++
	return v, nil
}

func (r *kvBinReader) i64() (int64, error) {
	if r.pos+8 > len(r.b) {
		return 0, errors.New("kine zap: truncated i64")
	}
	v := int64(binary.BigEndian.Uint64(r.b[r.pos : r.pos+8]))
	r.pos += 8
	return v, nil
}

func (r *kvBinReader) bytesCopy() ([]byte, error) {
	if r.pos+4 > len(r.b) {
		return nil, errors.New("kine zap: truncated length")
	}
	n := int(binary.BigEndian.Uint32(r.b[r.pos : r.pos+4]))
	r.pos += 4
	if n < 0 || r.pos+n > len(r.b) {
		return nil, errors.New("kine zap: truncated bytes")
	}
	if n == 0 {
		return nil, nil
	}
	out := make([]byte, n)
	copy(out, r.b[r.pos:r.pos+n])
	r.pos += n
	return out, nil
}

func (r *kvBinReader) str() (string, error) {
	b, err := r.bytesCopy()
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func encodeKVGetReq(key string) []byte {
	dst := make([]byte, 0, 4+len(key))
	return appendBinStr(dst, key)
}

func decodeKVGetReq(raw []byte) (string, error) {
	r := kvBinReader{b: raw}
	return r.str()
}

func encodeKVCreateReq(key string, val []byte) []byte {
	dst := make([]byte, 0, 8+len(key)+len(val))
	dst = appendBinStr(dst, key)
	return appendBinBytes(dst, val)
}

func decodeKVCreateReq(raw []byte) (string, []byte, error) {
	r := kvBinReader{b: raw}
	key, err := r.str()
	if err != nil {
		return "", nil, err
	}
	val, err := r.bytesCopy()
	if err != nil {
		return "", nil, err
	}
	return key, val, nil
}

func encodeKVCASReq(key string, expectedModRev int64, val []byte) []byte {
	dst := make([]byte, 0, 16+len(key)+len(val))
	dst = appendBinStr(dst, key)
	dst = binary.BigEndian.AppendUint64(dst, uint64(expectedModRev))
	return appendBinBytes(dst, val)
}

func decodeKVCASReq(raw []byte) (string, int64, []byte, error) {
	r := kvBinReader{b: raw}
	key, err := r.str()
	if err != nil {
		return "", 0, nil, err
	}
	expected, err := r.i64()
	if err != nil {
		return "", 0, nil, err
	}
	val, err := r.bytesCopy()
	if err != nil {
		return "", 0, nil, err
	}
	return key, expected, val, nil
}

func encodeKVResp(ok bool, errMsg string, succeeded bool, rec KVRecord) []byte {
	dst := make([]byte, 0, 24+len(errMsg)+len(rec.Key)+len(rec.Value))
	dst = appendBinBool(dst, ok)
	dst = appendBinStr(dst, errMsg)
	dst = appendBinBool(dst, succeeded)
	dst = appendBinBool(dst, rec.Exists)
	dst = binary.BigEndian.AppendUint64(dst, uint64(rec.ModRevision))
	dst = appendBinStr(dst, rec.Key)
	dst = appendBinBytes(dst, rec.Value)
	return dst
}

func decodeKVResp(raw []byte) (ok bool, errMsg string, succeeded bool, rec KVRecord, err error) {
	r := kvBinReader{b: raw}
	if ok, err = r.boolVal(); err != nil {
		return
	}
	if errMsg, err = r.str(); err != nil {
		return
	}
	if succeeded, err = r.boolVal(); err != nil {
		return
	}
	if rec.Exists, err = r.boolVal(); err != nil {
		return
	}
	if rec.ModRevision, err = r.i64(); err != nil {
		return
	}
	if rec.Key, err = r.str(); err != nil {
		return
	}
	if rec.Value, err = r.bytesCopy(); err != nil {
		return
	}
	return
}

// normalizeZAPEndpoint strips optional scheme prefixes (zap://, https://, http://)
// while preserving unix:// socket paths and bare host:port addresses.
func normalizeZAPEndpoint(ep string) string {
	ep = strings.TrimSpace(ep)
	if strings.HasPrefix(ep, "unix://") {
		return strings.TrimPrefix(ep, "unix://")
	}
	if strings.Contains(ep, "://") {
		if u, err := url.Parse(ep); err == nil && u.Host != "" {
			return u.Host
		}
	}
	return ep
}

// --- Native binary ZAP KV Client ---

var zapKVClientSeq atomic.Uint64

// ZAPKVClient implements KVClient over native binary ZAP (lux.network/zap)
// with optional Pure-PQ / PQ TLS 1.3 transport.
type ZAPKVClient struct {
	node   *zap.Node
	peerID string
	closed atomic.Bool
}

// DialZAPKVClient connects to a native ZAP KV endpoint with an optional
// PQ/Pure-PQ *tls.Config.
func DialZAPKVClient(endpoint string, dialTimeout time.Duration, tlsCfg *tls.Config) (*ZAPKVClient, error) {
	addr := normalizeZAPEndpoint(endpoint)
	if addr == "" {
		return nil, errors.New("kine zap: empty endpoint")
	}
	var clonedTLS *tls.Config
	if tlsCfg != nil {
		clonedTLS = tlsCfg.Clone()
	}
	clientID := fmt.Sprintf("kine-zap-cli-%d-%d", time.Now().UnixNano(), zapKVClientSeq.Add(1))
	node := zap.NewNode(zap.NodeConfig{
		NodeID:      clientID,
		ServiceType: "_hanzo-kine-cli._tcp",
		Address:     "127.0.0.1:0",
		NoDiscovery: true,
		TLS:         clonedTLS,
		Logger:      slog.New(slog.DiscardHandler),
	})
	if err := node.Start(); err != nil {
		return nil, fmt.Errorf("kine zap: start client node: %w", err)
	}

	type dialRes struct {
		peerID string
		err    error
	}
	ch := make(chan dialRes, 1)
	go func() {
		pid, err := node.ConnectDirectID(addr)
		ch <- dialRes{peerID: pid, err: err}
	}()

	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}
	timer := time.NewTimer(dialTimeout)
	defer timer.Stop()

	select {
	case res := <-ch:
		if res.err != nil {
			node.Stop()
			return nil, fmt.Errorf("kine zap: dial %s: %w", addr, res.err)
		}
		return &ZAPKVClient{node: node, peerID: res.peerID}, nil
	case <-timer.C:
		node.Stop()
		return nil, fmt.Errorf("kine zap: dial %s: %w", addr, context.DeadlineExceeded)
	}
}

func (c *ZAPKVClient) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	c.node.Stop()
	return nil
}

func (c *ZAPKVClient) call(ctx context.Context, op uint16, payload []byte) (succeeded bool, rec KVRecord, err error) {
	if c.closed.Load() {
		return false, KVRecord{}, errors.New("kine zap: client closed")
	}
	reqMsg, err := encodeZAPKVFrame(op, payload)
	if err != nil {
		return false, KVRecord{}, err
	}
	respMsg, err := c.node.Call(ctx, c.peerID, reqMsg)
	if err != nil {
		return false, KVRecord{}, err
	}
	defer respMsg.Release()
	raw, err := decodeZAPKVFrame(respMsg)
	if err != nil {
		return false, KVRecord{}, err
	}
	ok, errMsg, succ, record, err := decodeKVResp(raw)
	if err != nil {
		return false, KVRecord{}, err
	}
	if !ok {
		return false, KVRecord{}, errors.New(errMsg)
	}
	return succ, record, nil
}

func (c *ZAPKVClient) Get(ctx context.Context, key string) (KVRecord, error) {
	_, rec, err := c.call(ctx, ZAPOpKVGet, encodeKVGetReq(key))
	if err != nil {
		return KVRecord{}, err
	}
	if rec.Key == "" {
		rec.Key = key
	}
	return rec, nil
}

func (c *ZAPKVClient) Create(ctx context.Context, key string, value []byte) (bool, KVRecord, error) {
	return c.call(ctx, ZAPOpKVCreate, encodeKVCreateReq(key, value))
}

func (c *ZAPKVClient) CompareAndSwap(ctx context.Context, key string, expectedModRev int64, value []byte) (bool, KVRecord, error) {
	return c.call(ctx, ZAPOpKVCAS, encodeKVCASReq(key, expectedModRev, value))
}

// --- Native binary ZAP KV Server ---

// RegisterZAPKVHandlers binds ZAPOpKVGet, ZAPOpKVCreate, and ZAPOpKVCAS onto an
// existing lux.network/zap Node backed by backend.
func RegisterZAPKVHandlers(node *zap.Node, backend KVBackend) {
	node.Handle(ZAPOpKVGet, func(ctx context.Context, _ string, msg *zap.Message) (*zap.Message, error) {
		raw, err := decodeZAPKVFrame(msg)
		if err != nil {
			return encodeZAPKVFrame(ZAPOpKVGet, encodeKVResp(false, err.Error(), false, KVRecord{}))
		}
		key, err := decodeKVGetReq(raw)
		if err != nil {
			return encodeZAPKVFrame(ZAPOpKVGet, encodeKVResp(false, err.Error(), false, KVRecord{}))
		}
		rec, err := backend.Get(ctx, key)
		if err != nil {
			return encodeZAPKVFrame(ZAPOpKVGet, encodeKVResp(false, err.Error(), false, KVRecord{}))
		}
		return encodeZAPKVFrame(ZAPOpKVGet, encodeKVResp(true, "", rec.Exists, rec))
	})

	node.Handle(ZAPOpKVCreate, func(ctx context.Context, _ string, msg *zap.Message) (*zap.Message, error) {
		raw, err := decodeZAPKVFrame(msg)
		if err != nil {
			return encodeZAPKVFrame(ZAPOpKVCreate, encodeKVResp(false, err.Error(), false, KVRecord{}))
		}
		key, val, err := decodeKVCreateReq(raw)
		if err != nil {
			return encodeZAPKVFrame(ZAPOpKVCreate, encodeKVResp(false, err.Error(), false, KVRecord{}))
		}
		ok, rec, err := backend.Create(ctx, key, val)
		if err != nil {
			return encodeZAPKVFrame(ZAPOpKVCreate, encodeKVResp(false, err.Error(), false, KVRecord{}))
		}
		return encodeZAPKVFrame(ZAPOpKVCreate, encodeKVResp(true, "", ok, rec))
	})

	node.Handle(ZAPOpKVCAS, func(ctx context.Context, _ string, msg *zap.Message) (*zap.Message, error) {
		raw, err := decodeZAPKVFrame(msg)
		if err != nil {
			return encodeZAPKVFrame(ZAPOpKVCAS, encodeKVResp(false, err.Error(), false, KVRecord{}))
		}
		key, expectedModRev, val, err := decodeKVCASReq(raw)
		if err != nil {
			return encodeZAPKVFrame(ZAPOpKVCAS, encodeKVResp(false, err.Error(), false, KVRecord{}))
		}
		ok, rec, err := backend.CompareAndSwap(ctx, key, expectedModRev, val)
		if err != nil {
			return encodeZAPKVFrame(ZAPOpKVCAS, encodeKVResp(false, err.Error(), false, KVRecord{}))
		}
		return encodeZAPKVFrame(ZAPOpKVCAS, encodeKVResp(true, "", ok, rec))
	})
}

// ZAPKVServerConfig configures a standalone native binary ZAP KV server.
type ZAPKVServerConfig struct {
	NodeID    string
	Address   string
	TLSConfig *tls.Config
	RequirePQ bool
	PurePQ    bool
	Backend   KVBackend
	Logger    *slog.Logger
}

// ZAPKVServer serves native binary ZAP KV.Txn/CAS operations over lux.network/zap.
type ZAPKVServer struct {
	node    *zap.Node
	addr    string
	backend KVBackend
}

// NewZAPKVServer creates a ZAPKVServer configured with PQ / Pure-PQ TLS when enabled.
func NewZAPKVServer(cfg ZAPKVServerConfig) (*ZAPKVServer, error) {
	if cfg.Address == "" {
		return nil, errors.New("kine zap server: Address is required")
	}
	if (cfg.RequirePQ || cfg.PurePQ) && cfg.TLSConfig == nil {
		return nil, ErrPQConfigRequired
	}
	var tlsCfg *tls.Config
	if cfg.TLSConfig != nil {
		if cfg.PurePQ {
			tlsCfg = PurePQTLSConfig(cfg.TLSConfig)
		} else {
			tlsCfg = PQTLSConfig(cfg.TLSConfig)
		}
	}
	backend := cfg.Backend
	if backend == nil {
		backend = NewMemoryKVBackend()
	}
	nodeID := cfg.NodeID
	if nodeID == "" {
		nodeID = fmt.Sprintf("kine-zap-srv-%d", time.Now().UnixNano())
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	node := zap.NewNode(zap.NodeConfig{
		NodeID:      nodeID,
		ServiceType: "_hanzo-kine._tcp",
		Address:     cfg.Address,
		NoDiscovery: true,
		TLS:         tlsCfg,
		Logger:      logger,
	})
	RegisterZAPKVHandlers(node, backend)
	return &ZAPKVServer{
		node:    node,
		addr:    cfg.Address,
		backend: backend,
	}, nil
}

func (s *ZAPKVServer) Start() error       { return s.node.Start() }
func (s *ZAPKVServer) Stop()              { s.node.Stop() }
func (s *ZAPKVServer) Addr() string       { return s.addr }
func (s *ZAPKVServer) Backend() KVBackend { return s.backend }

var (
	_ KVClient  = (*ZAPKVClient)(nil)
	_ KVBackend = (*MemoryKVBackend)(nil)
)
