// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package hanzodlease

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lux.network/zap"

	"hanzo.ai/ha/kine"
	"hanzo.ai/ha/lease"
)

// Native binary Pure-PQ ZAP writer-lease opcodes matching
// `hanzoai/node/daemon/src/ha/quasar_zap.rs` (`0x40`–`0x45`) bit-for-bit.
// Replaces legacy HTTP/JSON `:9183 /v1/ha/leases` over the shared Pure-PQ mTLS 1.3
// Quasar ZAP listener (`:9182`).
const (
	ZAPOpLeaseGet        uint16 = 0x40
	ZAPOpLeaseGetResp    uint16 = 0x41
	ZAPOpLeaseCreate     uint16 = 0x42
	ZAPOpLeaseCreateResp uint16 = 0x43
	ZAPOpLeaseCAS        uint16 = 0x44
	ZAPOpLeaseCASResp    uint16 = 0x45
)

// Native binary ZAP lease error codes matching `quasar_zap.rs::LEASE_ERR_*`.
const (
	LeaseErrOK          uint8 = 0
	LeaseErrConflict    uint8 = 1
	LeaseErrStaleEpoch  uint8 = 2
	LeaseErrInvalidKey  uint8 = 3
	LeaseErrUnavailable uint8 = 4
	LeaseErrMalformed   uint8 = 5
)

// ErrPlainZAPForbidden is returned fail-closed when a caller specifies plain
// `zap://` while Pure-PQ / PQ TLS is required.
var ErrPlainZAPForbidden = errors.New("hanzodlease: plain zap:// is forbidden when RequirePQ/PurePQ is enabled; use zap+pq://")

const (
	zapLeasePayloadField = 0
	zapLeaseObjectSize   = 8
)

// ZAPLeaseResponse mirrors `quasar_zap.rs::LeaseZapResp` on the binary wire.
type ZAPLeaseResponse struct {
	OK      bool
	Exists  bool
	ErrCode uint8
	ModRev  int64
	Value   []byte
	Err     string
}

func encodeZAPLeaseFrame(op uint16, payload []byte) (*zap.Message, error) {
	b := zap.GetBuilder()
	ob := b.StartObject(zapLeaseObjectSize)
	ob.SetBytes(zapLeasePayloadField, payload)
	ob.FinishAsRoot()
	frame := b.FinishWithFlags(op << 8)
	owned := make([]byte, len(frame))
	copy(owned, frame)
	zap.PutBuilder(b)
	return zap.Parse(owned)
}

func decodeZAPLeaseFrame(msg *zap.Message) ([]byte, error) {
	if msg == nil {
		return nil, errors.New("hanzodlease zap: empty message")
	}
	raw := msg.Root().Bytes(zapLeasePayloadField)
	if len(raw) == 0 {
		return nil, errors.New("hanzodlease zap: empty payload")
	}
	return raw, nil
}

// EncodeLeaseGetReq encodes `[u16 LE klen][key]` matching `quasar_zap.rs::encode_lease_get_req`.
func EncodeLeaseGetReq(key string) ([]byte, error) {
	if len(key) > 0xFFFF {
		return nil, errors.New("hanzodlease zap: key exceeds u16 length")
	}
	out := make([]byte, 0, 2+len(key))
	out = binary.LittleEndian.AppendUint16(out, uint16(len(key)))
	out = append(out, key...)
	return out, nil
}

// DecodeLeaseGetReq decodes `[u16 LE klen][key]`.
func DecodeLeaseGetReq(raw []byte) (string, error) {
	if len(raw) < 2 {
		return "", errors.New("hanzodlease zap: truncated LEASE_GET request")
	}
	klen := int(binary.LittleEndian.Uint16(raw[0:2]))
	if len(raw) < 2+klen {
		return "", errors.New("hanzodlease zap: truncated LEASE_GET key")
	}
	return string(raw[2 : 2+klen]), nil
}

// EncodeLeaseCreateReq encodes `[u16 LE klen][key][u16 LE slen][service][u32 LE vlen][value]`
// matching `quasar_zap.rs::encode_lease_create_req`.
func EncodeLeaseCreateReq(key, service string, value []byte) ([]byte, error) {
	if len(key) > 0xFFFF || len(service) > 0xFFFF {
		return nil, errors.New("hanzodlease zap: key or service exceeds u16 length")
	}
	out := make([]byte, 0, 2+len(key)+2+len(service)+4+len(value))
	out = binary.LittleEndian.AppendUint16(out, uint16(len(key)))
	out = append(out, key...)
	out = binary.LittleEndian.AppendUint16(out, uint16(len(service)))
	out = append(out, service...)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(value)))
	out = append(out, value...)
	return out, nil
}

// DecodeLeaseCreateReq decodes a binary LEASE_CREATE request.
func DecodeLeaseCreateReq(raw []byte) (key, service string, value []byte, err error) {
	pos := 0
	if len(raw) < pos+2 {
		return "", "", nil, errors.New("hanzodlease zap: truncated LEASE_CREATE klen")
	}
	klen := int(binary.LittleEndian.Uint16(raw[pos : pos+2]))
	pos += 2
	if len(raw) < pos+klen {
		return "", "", nil, errors.New("hanzodlease zap: truncated LEASE_CREATE key")
	}
	key = string(raw[pos : pos+klen])
	pos += klen

	if len(raw) < pos+2 {
		return "", "", nil, errors.New("hanzodlease zap: truncated LEASE_CREATE slen")
	}
	slen := int(binary.LittleEndian.Uint16(raw[pos : pos+2]))
	pos += 2
	if len(raw) < pos+slen {
		return "", "", nil, errors.New("hanzodlease zap: truncated LEASE_CREATE service")
	}
	service = string(raw[pos : pos+slen])
	pos += slen

	if len(raw) < pos+4 {
		return "", "", nil, errors.New("hanzodlease zap: truncated LEASE_CREATE vlen")
	}
	vlen := int(binary.LittleEndian.Uint32(raw[pos : pos+4]))
	pos += 4
	if vlen < 0 || len(raw) < pos+vlen {
		return "", "", nil, errors.New("hanzodlease zap: truncated LEASE_CREATE value")
	}
	if vlen > 0 {
		value = make([]byte, vlen)
		copy(value, raw[pos:pos+vlen])
	}
	return key, service, value, nil
}

// EncodeLeaseCASReq encodes
// `[u16 LE klen][key][i64 LE expected_mod_rev][u16 LE slen][service][u32 LE vlen][value]`
// matching `quasar_zap.rs::encode_lease_cas_req`.
func EncodeLeaseCASReq(key string, expectedModRev int64, service string, value []byte) ([]byte, error) {
	if len(key) > 0xFFFF || len(service) > 0xFFFF {
		return nil, errors.New("hanzodlease zap: key or service exceeds u16 length")
	}
	out := make([]byte, 0, 2+len(key)+8+2+len(service)+4+len(value))
	out = binary.LittleEndian.AppendUint16(out, uint16(len(key)))
	out = append(out, key...)
	out = binary.LittleEndian.AppendUint64(out, uint64(expectedModRev))
	out = binary.LittleEndian.AppendUint16(out, uint16(len(service)))
	out = append(out, service...)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(value)))
	out = append(out, value...)
	return out, nil
}

// DecodeLeaseCASReq decodes a binary LEASE_CAS request.
func DecodeLeaseCASReq(raw []byte) (key string, expectedModRev int64, service string, value []byte, err error) {
	pos := 0
	if len(raw) < pos+2 {
		return "", 0, "", nil, errors.New("hanzodlease zap: truncated LEASE_CAS klen")
	}
	klen := int(binary.LittleEndian.Uint16(raw[pos : pos+2]))
	pos += 2
	if len(raw) < pos+klen {
		return "", 0, "", nil, errors.New("hanzodlease zap: truncated LEASE_CAS key")
	}
	key = string(raw[pos : pos+klen])
	pos += klen

	if len(raw) < pos+8 {
		return "", 0, "", nil, errors.New("hanzodlease zap: truncated LEASE_CAS expected_mod_rev")
	}
	expectedModRev = int64(binary.LittleEndian.Uint64(raw[pos : pos+8]))
	pos += 8

	if len(raw) < pos+2 {
		return "", 0, "", nil, errors.New("hanzodlease zap: truncated LEASE_CAS slen")
	}
	slen := int(binary.LittleEndian.Uint16(raw[pos : pos+2]))
	pos += 2
	if len(raw) < pos+slen {
		return "", 0, "", nil, errors.New("hanzodlease zap: truncated LEASE_CAS service")
	}
	service = string(raw[pos : pos+slen])
	pos += slen

	if len(raw) < pos+4 {
		return "", 0, "", nil, errors.New("hanzodlease zap: truncated LEASE_CAS vlen")
	}
	vlen := int(binary.LittleEndian.Uint32(raw[pos : pos+4]))
	pos += 4
	if vlen < 0 || len(raw) < pos+vlen {
		return "", 0, "", nil, errors.New("hanzodlease zap: truncated LEASE_CAS value")
	}
	if vlen > 0 {
		value = make([]byte, vlen)
		copy(value, raw[pos:pos+vlen])
	}
	return key, expectedModRev, service, value, nil
}

// EncodeLeaseResp encodes
// `[u8 ok][u8 exists][u8 err_code][i64 LE mod_rev][u32 LE vlen][value][u16 LE elen][err]`
// matching `quasar_zap.rs::encode_lease_resp`.
func EncodeLeaseResp(resp ZAPLeaseResponse) []byte {
	eb := []byte(resp.Err)
	if len(eb) > 0xFFFF {
		eb = eb[:0xFFFF]
	}
	out := make([]byte, 0, 1+1+1+8+4+len(resp.Value)+2+len(eb))
	if resp.OK {
		out = append(out, 1)
	} else {
		out = append(out, 0)
	}
	if resp.Exists {
		out = append(out, 1)
	} else {
		out = append(out, 0)
	}
	out = append(out, resp.ErrCode)
	out = binary.LittleEndian.AppendUint64(out, uint64(resp.ModRev))
	out = binary.LittleEndian.AppendUint32(out, uint32(len(resp.Value)))
	out = append(out, resp.Value...)
	out = binary.LittleEndian.AppendUint16(out, uint16(len(eb)))
	out = append(out, eb...)
	return out
}

// DecodeLeaseResp decodes a binary `LeaseZapResp`.
func DecodeLeaseResp(raw []byte) (ZAPLeaseResponse, error) {
	if len(raw) < 15 {
		return ZAPLeaseResponse{}, errors.New("hanzodlease zap: truncated lease response")
	}
	var resp ZAPLeaseResponse
	resp.OK = raw[0] != 0
	resp.Exists = raw[1] != 0
	resp.ErrCode = raw[2]
	resp.ModRev = int64(binary.LittleEndian.Uint64(raw[3:11]))
	vlen := int(binary.LittleEndian.Uint32(raw[11:15]))
	pos := 15
	if vlen < 0 || len(raw) < pos+vlen+2 {
		return ZAPLeaseResponse{}, errors.New("hanzodlease zap: truncated lease response value")
	}
	if vlen > 0 {
		resp.Value = make([]byte, vlen)
		copy(resp.Value, raw[pos:pos+vlen])
	}
	pos += vlen
	elen := int(binary.LittleEndian.Uint16(raw[pos : pos+2]))
	pos += 2
	if len(raw) < pos+elen {
		return ZAPLeaseResponse{}, errors.New("hanzodlease zap: truncated lease response error")
	}
	if elen > 0 {
		resp.Err = string(raw[pos : pos+elen])
	}
	return resp, nil
}

// --- Pooled persistent Pure-PQ ZAP transport client ---

var zapLeaseClientSeq atomic.Uint64

type zapLeaseTransport struct {
	tlsCfg  *tls.Config
	timeout time.Duration

	mu     sync.Mutex
	node   *zap.Node
	peers  map[string]string // endpoint addr -> connected peerID
	closed bool
}

func newZAPLeaseTransport(tlsCfg *tls.Config, timeout time.Duration) (*zapLeaseTransport, error) {
	var cloned *tls.Config
	if tlsCfg != nil {
		cloned = tlsCfg.Clone()
	}
	clientID := fmt.Sprintf("hanzodlease-zap-%d-%d", time.Now().UnixNano(), zapLeaseClientSeq.Add(1))
	node := zap.NewNode(zap.NodeConfig{
		NodeID:      clientID,
		ServiceType: "_hanzo-lease-cli._tcp",
		Address:     "127.0.0.1:0",
		NoDiscovery: true,
		TLS:         cloned,
		Logger:      slog.New(slog.DiscardHandler),
	})
	if err := node.Start(); err != nil {
		return nil, fmt.Errorf("hanzodlease zap: start client node: %w", err)
	}
	return &zapLeaseTransport{
		tlsCfg:  cloned,
		timeout: timeout,
		node:    node,
		peers:   make(map[string]string),
	}, nil
}

func (t *zapLeaseTransport) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	node := t.node
	t.peers = nil
	t.mu.Unlock()
	if node != nil {
		node.Stop()
	}
	return nil
}

func (t *zapLeaseTransport) ensurePeer(ctx context.Context, addr string) (string, error) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return "", errors.New("hanzodlease zap: client closed")
	}
	if pid, ok := t.peers[addr]; ok && pid != "" {
		t.mu.Unlock()
		return pid, nil
	}
	node := t.node
	t.mu.Unlock()

	type dialRes struct {
		pid string
		err error
	}
	ch := make(chan dialRes, 1)
	go func() {
		pid, err := node.ConnectDirectID(addr)
		ch <- dialRes{pid: pid, err: err}
	}()

	dialCtx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()

	select {
	case res := <-ch:
		if res.err != nil {
			return "", fmt.Errorf("hanzodlease zap: dial %s: %w", addr, res.err)
		}
		t.mu.Lock()
		if !t.closed {
			t.peers[addr] = res.pid
		}
		t.mu.Unlock()
		return res.pid, nil
	case <-dialCtx.Done():
		return "", fmt.Errorf("hanzodlease zap: dial %s: %w", addr, dialCtx.Err())
	}
}

func (t *zapLeaseTransport) dropPeer(addr string) {
	t.mu.Lock()
	delete(t.peers, addr)
	t.mu.Unlock()
}

func (t *zapLeaseTransport) Call(ctx context.Context, addr string, op uint16, payload []byte) (ZAPLeaseResponse, error) {
	pid, err := t.ensurePeer(ctx, addr)
	if err != nil {
		return ZAPLeaseResponse{}, err
	}
	reqMsg, err := encodeZAPLeaseFrame(op, payload)
	if err != nil {
		return ZAPLeaseResponse{}, err
	}
	callCtx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()

	respMsg, err := t.node.Call(callCtx, pid, reqMsg)
	if err != nil {
		t.dropPeer(addr)
		return ZAPLeaseResponse{}, fmt.Errorf("hanzodlease zap: call %s op=0x%02x: %w", addr, op, err)
	}
	defer respMsg.Release()

	raw, err := decodeZAPLeaseFrame(respMsg)
	if err != nil {
		return ZAPLeaseResponse{}, err
	}
	return DecodeLeaseResp(raw)
}

// --- Native Binary ZAP Lease Server (0x40–0x45, wire-identical to hanzod) ---

func validateZAPLeaseKey(key string) error {
	if !strings.HasPrefix(key, "/hanzo/ha/") || len(key) > 256 || strings.Contains(key, "..") {
		return fmt.Errorf("invalid HA lease key %q: must start with /hanzo/ha/", key)
	}
	return nil
}

// RegisterZAPLeaseHandlers mounts the native binary ZAP writer-lease RPCs
// (`0x40`–`0x45`) on an existing `lux.network/zap` Node backed by `backend`.
func RegisterZAPLeaseHandlers(node *zap.Node, backend lease.Store) {
	node.Handle(ZAPOpLeaseGet, func(ctx context.Context, _ string, msg *zap.Message) (*zap.Message, error) {
		raw, err := decodeZAPLeaseFrame(msg)
		if err != nil {
			return encodeZAPLeaseFrame(ZAPOpLeaseGetResp, EncodeLeaseResp(ZAPLeaseResponse{
				ErrCode: LeaseErrMalformed,
				Err:     err.Error(),
			}))
		}
		key, err := DecodeLeaseGetReq(raw)
		if err != nil {
			return encodeZAPLeaseFrame(ZAPOpLeaseGetResp, EncodeLeaseResp(ZAPLeaseResponse{
				ErrCode: LeaseErrMalformed,
				Err:     err.Error(),
			}))
		}
		if err := validateZAPLeaseKey(key); err != nil {
			return encodeZAPLeaseFrame(ZAPOpLeaseGetResp, EncodeLeaseResp(ZAPLeaseResponse{
				ErrCode: LeaseErrInvalidKey,
				Err:     err.Error(),
			}))
		}
		rec, err := backend.Get(ctx, key)
		if err != nil {
			return encodeZAPLeaseFrame(ZAPOpLeaseGetResp, EncodeLeaseResp(ZAPLeaseResponse{
				ErrCode: LeaseErrUnavailable,
				Err:     err.Error(),
			}))
		}
		if !rec.Exists {
			return encodeZAPLeaseFrame(ZAPOpLeaseGetResp, EncodeLeaseResp(ZAPLeaseResponse{
				OK:      true,
				Exists:  false,
				ErrCode: LeaseErrOK,
			}))
		}
		val, err := json.Marshal(rec.Lease)
		if err != nil {
			return encodeZAPLeaseFrame(ZAPOpLeaseGetResp, EncodeLeaseResp(ZAPLeaseResponse{
				ErrCode: LeaseErrUnavailable,
				Err:     err.Error(),
			}))
		}
		return encodeZAPLeaseFrame(ZAPOpLeaseGetResp, EncodeLeaseResp(ZAPLeaseResponse{
			OK:      true,
			Exists:  true,
			ErrCode: LeaseErrOK,
			ModRev:  rec.ModRev,
			Value:   val,
		}))
	})

	node.Handle(ZAPOpLeaseCreate, func(ctx context.Context, _ string, msg *zap.Message) (*zap.Message, error) {
		raw, err := decodeZAPLeaseFrame(msg)
		if err != nil {
			return encodeZAPLeaseFrame(ZAPOpLeaseCreateResp, EncodeLeaseResp(ZAPLeaseResponse{
				ErrCode: LeaseErrMalformed,
				Err:     err.Error(),
			}))
		}
		key, _, valBytes, err := DecodeLeaseCreateReq(raw)
		if err != nil {
			return encodeZAPLeaseFrame(ZAPOpLeaseCreateResp, EncodeLeaseResp(ZAPLeaseResponse{
				ErrCode: LeaseErrMalformed,
				Err:     err.Error(),
			}))
		}
		if err := validateZAPLeaseKey(key); err != nil {
			return encodeZAPLeaseFrame(ZAPOpLeaseCreateResp, EncodeLeaseResp(ZAPLeaseResponse{
				ErrCode: LeaseErrInvalidKey,
				Err:     err.Error(),
			}))
		}
		var next lease.WriterLease
		if err := json.Unmarshal(valBytes, &next); err != nil {
			return encodeZAPLeaseFrame(ZAPOpLeaseCreateResp, EncodeLeaseResp(ZAPLeaseResponse{
				ErrCode: LeaseErrMalformed,
				Err:     err.Error(),
			}))
		}
		ok, rec, err := backend.Create(ctx, key, next)
		if err != nil {
			return encodeZAPLeaseFrame(ZAPOpLeaseCreateResp, EncodeLeaseResp(ZAPLeaseResponse{
				ErrCode: LeaseErrUnavailable,
				Err:     err.Error(),
			}))
		}
		var curVal []byte
		if rec.Exists {
			curVal, _ = json.Marshal(rec.Lease)
		}
		if ok {
			return encodeZAPLeaseFrame(ZAPOpLeaseCreateResp, EncodeLeaseResp(ZAPLeaseResponse{
				OK:      true,
				Exists:  rec.Exists,
				ErrCode: LeaseErrOK,
				ModRev:  rec.ModRev,
				Value:   curVal,
			}))
		}
		return encodeZAPLeaseFrame(ZAPOpLeaseCreateResp, EncodeLeaseResp(ZAPLeaseResponse{
			OK:      false,
			Exists:  rec.Exists,
			ErrCode: LeaseErrConflict,
			ModRev:  rec.ModRev,
			Value:   curVal,
			Err:     "lease already exists",
		}))
	})

	node.Handle(ZAPOpLeaseCAS, func(ctx context.Context, _ string, msg *zap.Message) (*zap.Message, error) {
		raw, err := decodeZAPLeaseFrame(msg)
		if err != nil {
			return encodeZAPLeaseFrame(ZAPOpLeaseCASResp, EncodeLeaseResp(ZAPLeaseResponse{
				ErrCode: LeaseErrMalformed,
				Err:     err.Error(),
			}))
		}
		key, expectedModRev, _, valBytes, err := DecodeLeaseCASReq(raw)
		if err != nil {
			return encodeZAPLeaseFrame(ZAPOpLeaseCASResp, EncodeLeaseResp(ZAPLeaseResponse{
				ErrCode: LeaseErrMalformed,
				Err:     err.Error(),
			}))
		}
		if err := validateZAPLeaseKey(key); err != nil {
			return encodeZAPLeaseFrame(ZAPOpLeaseCASResp, EncodeLeaseResp(ZAPLeaseResponse{
				ErrCode: LeaseErrInvalidKey,
				Err:     err.Error(),
			}))
		}
		var next lease.WriterLease
		if err := json.Unmarshal(valBytes, &next); err != nil {
			return encodeZAPLeaseFrame(ZAPOpLeaseCASResp, EncodeLeaseResp(ZAPLeaseResponse{
				ErrCode: LeaseErrMalformed,
				Err:     err.Error(),
			}))
		}
		// Match hanzod's monotonic epoch fence before CAS.
		if !strings.HasSuffix(key, "/state") {
			cur, gerr := backend.Get(ctx, key)
			if gerr != nil {
				return encodeZAPLeaseFrame(ZAPOpLeaseCASResp, EncodeLeaseResp(ZAPLeaseResponse{
					ErrCode: LeaseErrUnavailable,
					Err:     gerr.Error(),
				}))
			}
			if cur.Exists && next.Epoch < cur.Lease.Epoch {
				curVal, _ := json.Marshal(cur.Lease)
				return encodeZAPLeaseFrame(ZAPOpLeaseCASResp, EncodeLeaseResp(ZAPLeaseResponse{
					OK:      false,
					Exists:  true,
					ErrCode: LeaseErrStaleEpoch,
					ModRev:  cur.ModRev,
					Value:   curVal,
					Err:     "stale or regressive epoch",
				}))
			}
		}
		ok, rec, err := backend.CompareAndSwap(ctx, key, expectedModRev, next)
		if err != nil {
			errCode := LeaseErrUnavailable
			if errors.Is(err, lease.ErrStaleEpoch) {
				errCode = LeaseErrStaleEpoch
			}
			var curVal []byte
			if rec.Exists {
				curVal, _ = json.Marshal(rec.Lease)
			}
			return encodeZAPLeaseFrame(ZAPOpLeaseCASResp, EncodeLeaseResp(ZAPLeaseResponse{
				OK:      false,
				Exists:  rec.Exists,
				ErrCode: errCode,
				ModRev:  rec.ModRev,
				Value:   curVal,
				Err:     err.Error(),
			}))
		}
		var curVal []byte
		if rec.Exists {
			curVal, _ = json.Marshal(rec.Lease)
		}
		if ok {
			return encodeZAPLeaseFrame(ZAPOpLeaseCASResp, EncodeLeaseResp(ZAPLeaseResponse{
				OK:      true,
				Exists:  rec.Exists,
				ErrCode: LeaseErrOK,
				ModRev:  rec.ModRev,
				Value:   curVal,
			}))
		}
		return encodeZAPLeaseFrame(ZAPOpLeaseCASResp, EncodeLeaseResp(ZAPLeaseResponse{
			OK:      false,
			Exists:  rec.Exists,
			ErrCode: LeaseErrConflict,
			ModRev:  rec.ModRev,
			Value:   curVal,
			Err:     "lease CAS revision mismatch",
		}))
	})
}

// ZAPLeaseServerConfig configures a native binary Pure-PQ ZAP lease server.
type ZAPLeaseServerConfig struct {
	NodeID    string
	Address   string
	TLSConfig *tls.Config
	RequirePQ bool
	PurePQ    bool
	Backend   lease.Store
	Logger    *slog.Logger
}

// ZAPLeaseServer serves native binary ZAP writer-lease RPCs (`0x40`–`0x45`) over
// `lux.network/zap`, matching `hanzod`'s `QuasarZapServer` wire contract.
type ZAPLeaseServer struct {
	node    *zap.Node
	addr    string
	backend lease.Store
}

// NewZAPLeaseServer builds a Pure-PQ ZAP writer-lease server.
func NewZAPLeaseServer(cfg ZAPLeaseServerConfig) (*ZAPLeaseServer, error) {
	if cfg.Address == "" {
		return nil, errors.New("hanzodlease zap server: Address is required")
	}
	if (cfg.RequirePQ || cfg.PurePQ) && cfg.TLSConfig == nil {
		return nil, kine.ErrPQConfigRequired
	}
	var tlsCfg *tls.Config
	if cfg.TLSConfig != nil {
		if cfg.PurePQ {
			tlsCfg = kine.PurePQTLSConfig(cfg.TLSConfig)
		} else {
			tlsCfg = kine.PQTLSConfig(cfg.TLSConfig)
		}
	}
	backend := cfg.Backend
	if backend == nil {
		backend = lease.NewMemoryStore("")
	}
	nodeID := cfg.NodeID
	if nodeID == "" {
		nodeID = fmt.Sprintf("hanzodlease-zap-srv-%d", time.Now().UnixNano())
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	node := zap.NewNode(zap.NodeConfig{
		NodeID:      nodeID,
		ServiceType: "_hanzo-lease._tcp",
		Address:     cfg.Address,
		NoDiscovery: true,
		TLS:         tlsCfg,
		Logger:      logger,
	})
	RegisterZAPLeaseHandlers(node, backend)
	return &ZAPLeaseServer{
		node:    node,
		addr:    cfg.Address,
		backend: backend,
	}, nil
}

func (s *ZAPLeaseServer) Start() error         { return s.node.Start() }
func (s *ZAPLeaseServer) Stop()                { s.node.Stop() }
func (s *ZAPLeaseServer) Addr() string         { return s.addr }
func (s *ZAPLeaseServer) Backend() lease.Store { return s.backend }
