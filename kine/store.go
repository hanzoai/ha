// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Package kine provides the canonical Quasar+ZAP hanzo-kine etcd v3 gRPC
// LeaseStore and LeaseWatcher for github.com/hanzoai/ha. It uses only
// google.golang.org/grpc and google.golang.org/protobuf/encoding/protowire
// (zero external etcd client dependency).
package kine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/hanzoai/ha"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/encoding/protowire"
)

const (
	defaultRPCMaxWait = 2500 * time.Millisecond
	etcdKVRangeMethod = "/etcdserverpb.KV/Range"
	etcdKVTxnMethod   = "/etcdserverpb.KV/Txn"
	etcdWatchMethod   = "/etcdserverpb.Watch/Watch"
)

// Store implements both ha.LeaseStore and ha.LeaseWatcher against a multi-node
// hanzod Quasar+ZAP kine cluster (:2379).
type Store struct {
	endpoints []string
	timeout   time.Duration

	mu      sync.Mutex
	conn    *grpc.ClientConn
	connIdx int
}

var (
	_ ha.LeaseStore   = (*Store)(nil)
	_ ha.LeaseWatcher = (*Store)(nil)
)

// NewStore creates a Store targeting the given kine endpoints.
func NewStore(endpoints []string) *Store {
	clean := make([]string, 0, len(endpoints))
	for _, ep := range endpoints {
		ep = strings.TrimSpace(ep)
		ep = strings.TrimPrefix(ep, "http://")
		ep = strings.TrimPrefix(ep, "https://")
		if ep != "" {
			clean = append(clean, ep)
		}
	}
	return &Store{
		endpoints: clean,
		timeout:   defaultRPCMaxWait,
	}
}

// Close closes any active gRPC transport connection.
func (s *Store) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil {
		_ = s.conn.Close()
		s.conn = nil
	}
}

func (s *Store) getOrDial(advance bool) (*grpc.ClientConn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.endpoints) == 0 {
		return nil, errors.New("kine: no endpoints configured")
	}
	if advance {
		if s.conn != nil {
			_ = s.conn.Close()
			s.conn = nil
		}
		s.connIdx = (s.connIdx + 1) % len(s.endpoints)
	}
	if s.conn != nil {
		return s.conn, nil
	}
	target := s.endpoints[s.connIdx%len(s.endpoints)]
	conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, err
	}
	s.conn = conn
	return conn, nil
}

func (s *Store) resetConn() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil {
		_ = s.conn.Close()
		s.conn = nil
	}
	if len(s.endpoints) > 0 {
		s.connIdx = (s.connIdx + 1) % len(s.endpoints)
	}
}

func (s *Store) invoke(ctx context.Context, method string, reqBytes []byte) ([]byte, error) {
	if len(s.endpoints) == 0 {
		return nil, errors.New("kine: no endpoints configured")
	}
	var lastErr error
	for attempt := 0; attempt < len(s.endpoints); attempt++ {
		conn, err := s.getOrDial(attempt > 0)
		if err != nil {
			lastErr = err
			continue
		}
		rctx, cancel := context.WithTimeout(ctx, s.timeout)
		var resp rawBytes
		err = conn.Invoke(rctx, method, rawBytes(reqBytes), &resp, grpc.ForceCodec(rawCodec{}))
		cancel()
		if err == nil {
			return []byte(resp), nil
		}
		lastErr = err
		s.resetConn()
	}
	return nil, fmt.Errorf("kine %s failed across %d endpoints: %w", method, len(s.endpoints), lastErr)
}

// Get reads the current WriterLease and ModRevision for key.
func (s *Store) Get(ctx context.Context, key string) (ha.LeaseRecord, error) {
	respBytes, err := s.invoke(ctx, etcdKVRangeMethod, encodeRangeRequest([]byte(key)))
	if err != nil {
		return ha.LeaseRecord{}, err
	}
	rr, err := decodeRangeResponse(respBytes)
	if err != nil {
		return ha.LeaseRecord{}, fmt.Errorf("kine: decode range %q: %w", key, err)
	}
	if len(rr.kvs) == 0 {
		return ha.LeaseRecord{Exists: false}, nil
	}
	var lease ha.WriterLease
	if err := json.Unmarshal(rr.kvs[0].value, &lease); err != nil {
		return ha.LeaseRecord{}, fmt.Errorf("kine: unmarshal lease %q: %w", key, err)
	}
	return ha.LeaseRecord{
		Lease:  lease,
		ModRev: rr.kvs[0].modRevision,
		Exists: true,
	}, nil
}

// Create atomically creates key iff ModRevision(key) == 0.
func (s *Store) Create(ctx context.Context, key string, lease ha.WriterLease) (bool, ha.LeaseRecord, error) {
	return s.CompareAndSwap(ctx, key, 0, lease)
}

// CompareAndSwap executes If(ModRevision(key) == expectedModRev).Then(Put).Else(Get).
func (s *Store) CompareAndSwap(ctx context.Context, key string, expectedModRev int64, next ha.WriterLease) (bool, ha.LeaseRecord, error) {
	payload, err := json.Marshal(next)
	if err != nil {
		return false, ha.LeaseRecord{}, err
	}
	respBytes, err := s.invoke(ctx, etcdKVTxnMethod, encodeCASTxnRequest([]byte(key), expectedModRev, payload))
	if err != nil {
		return false, ha.LeaseRecord{}, err
	}
	tr, err := decodeTxnResponse(respBytes)
	if err != nil {
		return false, ha.LeaseRecord{}, fmt.Errorf("kine: decode txn %q: %w", key, err)
	}
	if tr.succeeded {
		modRev := tr.headerRevision
		if modRev == 0 {
			modRev = expectedModRev + 1
		}
		return true, ha.LeaseRecord{Lease: next, ModRev: modRev, Exists: true}, nil
	}
	if tr.elseRange != nil && len(tr.elseRange.kvs) > 0 {
		var cur ha.WriterLease
		if err := json.Unmarshal(tr.elseRange.kvs[0].value, &cur); err == nil {
			return false, ha.LeaseRecord{
				Lease:  cur,
				ModRev: tr.elseRange.kvs[0].modRevision,
				Exists: true,
			}, nil
		}
	}
	cur, err := s.Get(ctx, key)
	if err != nil {
		return false, ha.LeaseRecord{}, err
	}
	return false, cur, nil
}

// WatchPrefix opens a single bidirectional etcdserverpb.Watch/Watch stream for
// all keys matching prefix, delivering real-time consensus changes to the
// shared ha.Coordinator.
func (s *Store) WatchPrefix(ctx context.Context, prefix string) (<-chan ha.WatchEvent, error) {
	conn, err := s.getOrDial(false)
	if err != nil {
		return nil, err
	}
	desc := &grpc.StreamDesc{
		StreamName:    "Watch",
		ServerStreams: true,
		ClientStreams: true,
	}
	stream, err := conn.NewStream(ctx, desc, etcdWatchMethod, grpc.ForceCodec(rawCodec{}))
	if err != nil {
		s.resetConn()
		return nil, err
	}
	req := encodeWatchCreateRequest([]byte(prefix), prefixRangeEnd([]byte(prefix)))
	if err := stream.SendMsg(rawBytes(req)); err != nil {
		s.resetConn()
		return nil, err
	}

	out := make(chan ha.WatchEvent, 32)
	go func() {
		defer close(out)
		for {
			var resp rawBytes
			if err := stream.RecvMsg(&resp); err != nil {
				if ctx.Err() == nil {
					s.resetConn()
					select {
					case out <- ha.WatchEvent{Err: err}:
					case <-ctx.Done():
					}
				}
				return
			}
			wr, err := decodeWatchResponse([]byte(resp))
			if err != nil {
				select {
				case out <- ha.WatchEvent{Err: err}:
				case <-ctx.Done():
				}
				return
			}
			if wr.canceled {
				select {
				case out <- ha.WatchEvent{Err: errors.New("kine watch canceled")}:
				case <-ctx.Done():
				}
				return
			}
			for _, ev := range wr.events {
				key := string(ev.kv.key)
				if ev.eventType == 1 { // DELETE
					select {
					case out <- ha.WatchEvent{Key: key, Deleted: true}:
					case <-ctx.Done():
						return
					}
					continue
				}
				var lease ha.WriterLease
				if err := json.Unmarshal(ev.kv.value, &lease); err != nil {
					continue
				}
				select {
				case out <- ha.WatchEvent{
					Key: key,
					Record: ha.LeaseRecord{
						Lease:  lease,
						ModRev: ev.kv.modRevision,
						Exists: true,
					},
				}:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return out, nil
}

func prefixRangeEnd(prefix []byte) []byte {
	end := append([]byte(nil), prefix...)
	for i := len(end) - 1; i >= 0; i-- {
		if end[i] < 0xff {
			end[i]++
			return end[:i+1]
		}
	}
	return []byte{0}
}

// --- Minimal etcd v3 protobuf wire codec (matches etcdserverpb / mvccpb) ---

type rawBytes []byte

type rawCodec struct{}

func (rawCodec) Name() string { return "proto" }

func (rawCodec) Marshal(v any) ([]byte, error) {
	b, ok := v.(rawBytes)
	if !ok {
		return nil, fmt.Errorf("rawCodec: unexpected marshal type %T", v)
	}
	return []byte(b), nil
}

func (rawCodec) Unmarshal(data []byte, v any) error {
	dst, ok := v.(*rawBytes)
	if !ok {
		return fmt.Errorf("rawCodec: unexpected unmarshal type %T", v)
	}
	*dst = append((*dst)[:0], data...)
	return nil
}

type pbKeyValue struct {
	key         []byte
	modRevision int64
	value       []byte
}

type pbRangeResponse struct {
	headerRevision int64
	kvs            []pbKeyValue
}

type pbTxnResponse struct {
	headerRevision int64
	succeeded      bool
	elseRange      *pbRangeResponse
}

type pbWatchEvent struct {
	eventType int32
	kv        pbKeyValue
}

type pbWatchResponse struct {
	canceled bool
	events   []pbWatchEvent
}

func encodeRangeRequest(key []byte) []byte {
	var b []byte
	b = protowire.AppendTag(b, 1, protowire.BytesType)
	b = protowire.AppendBytes(b, key)
	return b
}

func encodePutRequest(key, value []byte) []byte {
	var b []byte
	b = protowire.AppendTag(b, 1, protowire.BytesType)
	b = protowire.AppendBytes(b, key)
	b = protowire.AppendTag(b, 2, protowire.BytesType)
	b = protowire.AppendBytes(b, value)
	return b
}

func encodeCompareModRevEqual(key []byte, modRev int64) []byte {
	var b []byte
	b = protowire.AppendTag(b, 2, protowire.VarintType)
	b = protowire.AppendVarint(b, 2) // MOD
	b = protowire.AppendTag(b, 3, protowire.BytesType)
	b = protowire.AppendBytes(b, key)
	b = protowire.AppendTag(b, 6, protowire.VarintType)
	b = protowire.AppendVarint(b, uint64(modRev))
	return b
}

func encodeCASTxnRequest(key []byte, expectedModRev int64, value []byte) []byte {
	cmp := encodeCompareModRevEqual(key, expectedModRev)
	var putOp []byte
	putOp = protowire.AppendTag(putOp, 2, protowire.BytesType)
	putOp = protowire.AppendBytes(putOp, encodePutRequest(key, value))
	var getOp []byte
	getOp = protowire.AppendTag(getOp, 1, protowire.BytesType)
	getOp = protowire.AppendBytes(getOp, encodeRangeRequest(key))
	var txn []byte
	txn = protowire.AppendTag(txn, 1, protowire.BytesType)
	txn = protowire.AppendBytes(txn, cmp)
	txn = protowire.AppendTag(txn, 2, protowire.BytesType)
	txn = protowire.AppendBytes(txn, putOp)
	txn = protowire.AppendTag(txn, 3, protowire.BytesType)
	txn = protowire.AppendBytes(txn, getOp)
	return txn
}

func encodeWatchCreateRequest(key, rangeEnd []byte) []byte {
	var cr []byte
	cr = protowire.AppendTag(cr, 1, protowire.BytesType)
	cr = protowire.AppendBytes(cr, key)
	if len(rangeEnd) > 0 {
		cr = protowire.AppendTag(cr, 2, protowire.BytesType)
		cr = protowire.AppendBytes(cr, rangeEnd)
	}
	var req []byte
	req = protowire.AppendTag(req, 1, protowire.BytesType) // create_request
	req = protowire.AppendBytes(req, cr)
	return req
}

func decodeHeaderRevision(b []byte) (int64, error) {
	var rev int64
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return 0, protowire.ParseError(n)
		}
		b = b[n:]
		if num == 3 && typ == protowire.VarintType {
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return 0, protowire.ParseError(m)
			}
			rev = int64(v)
			b = b[m:]
			continue
		}
		m := protowire.ConsumeFieldValue(num, typ, b)
		if m < 0 {
			return 0, protowire.ParseError(m)
		}
		b = b[m:]
	}
	return rev, nil
}

func decodeKeyValue(b []byte) (pbKeyValue, error) {
	var kv pbKeyValue
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return kv, protowire.ParseError(n)
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return kv, protowire.ParseError(m)
			}
			kv.key = append([]byte(nil), v...)
			b = b[m:]
		case num == 3 && typ == protowire.VarintType:
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return kv, protowire.ParseError(m)
			}
			kv.modRevision = int64(v)
			b = b[m:]
		case num == 5 && typ == protowire.BytesType:
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return kv, protowire.ParseError(m)
			}
			kv.value = append([]byte(nil), v...)
			b = b[m:]
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return kv, protowire.ParseError(m)
			}
			b = b[m:]
		}
	}
	return kv, nil
}

func decodeRangeResponse(b []byte) (pbRangeResponse, error) {
	var out pbRangeResponse
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return out, protowire.ParseError(n)
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return out, protowire.ParseError(m)
			}
			rev, err := decodeHeaderRevision(v)
			if err != nil {
				return out, err
			}
			out.headerRevision = rev
			b = b[m:]
		case num == 2 && typ == protowire.BytesType:
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return out, protowire.ParseError(m)
			}
			kv, err := decodeKeyValue(v)
			if err != nil {
				return out, err
			}
			out.kvs = append(out.kvs, kv)
			b = b[m:]
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return out, protowire.ParseError(m)
			}
			b = b[m:]
		}
	}
	return out, nil
}

func decodeTxnResponse(b []byte) (pbTxnResponse, error) {
	var out pbTxnResponse
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return out, protowire.ParseError(n)
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return out, protowire.ParseError(m)
			}
			rev, err := decodeHeaderRevision(v)
			if err != nil {
				return out, err
			}
			out.headerRevision = rev
			b = b[m:]
		case num == 2 && typ == protowire.VarintType:
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return out, protowire.ParseError(m)
			}
			out.succeeded = v != 0
			b = b[m:]
		case num == 3 && typ == protowire.BytesType:
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return out, protowire.ParseError(m)
			}
			if out.elseRange == nil {
				if rr := decodeResponseOpRange(v); rr != nil {
					out.elseRange = rr
				}
			}
			b = b[m:]
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return out, protowire.ParseError(m)
			}
			b = b[m:]
		}
	}
	return out, nil
}

func decodeResponseOpRange(b []byte) *pbRangeResponse {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil
		}
		b = b[n:]
		if num == 1 && typ == protowire.BytesType {
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil
			}
			rr, err := decodeRangeResponse(v)
			if err == nil {
				return &rr
			}
			b = b[m:]
			continue
		}
		m := protowire.ConsumeFieldValue(num, typ, b)
		if m < 0 {
			return nil
		}
		b = b[m:]
	}
	return nil
}

func decodeWatchEvent(b []byte) (pbWatchEvent, error) {
	var ev pbWatchEvent
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return ev, protowire.ParseError(n)
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.VarintType:
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return ev, protowire.ParseError(m)
			}
			ev.eventType = int32(v)
			b = b[m:]
		case num == 2 && typ == protowire.BytesType:
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return ev, protowire.ParseError(m)
			}
			kv, err := decodeKeyValue(v)
			if err != nil {
				return ev, err
			}
			ev.kv = kv
			b = b[m:]
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return ev, protowire.ParseError(m)
			}
			b = b[m:]
		}
	}
	return ev, nil
}

func decodeWatchResponse(b []byte) (pbWatchResponse, error) {
	var out pbWatchResponse
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return out, protowire.ParseError(n)
		}
		b = b[n:]
		switch {
		case num == 4 && typ == protowire.VarintType:
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return out, protowire.ParseError(m)
			}
			out.canceled = v != 0
			b = b[m:]
		case num == 11 && typ == protowire.BytesType:
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return out, protowire.ParseError(m)
			}
			ev, err := decodeWatchEvent(v)
			if err != nil {
				return out, err
			}
			out.events = append(out.events, ev)
			b = b[m:]
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return out, protowire.ParseError(m)
			}
			b = b[m:]
		}
	}
	return out, nil
}
