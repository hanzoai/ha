// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasar

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"lux.network/zap"

	"hanzo.ai/ha/transport"
)

// Native pipelined Pure-PQ ZAP client/server opcodes (0x39-0x3D).
const (
	ZAPOpClientApplyBatch       uint16 = 0x39 // client -> Quasar: pipelined Apply / ApplyBatch
	ZAPOpClientReadLinearizable uint16 = 0x3A // client -> Quasar: single-RTT linearizable ReadIndex + query
	ZAPOpClientWatchSubscribe   uint16 = 0x3B // client -> Quasar: register WatchStream push subscription
	ZAPOpClientWatchEvent       uint16 = 0x3C // Quasar -> client: multiplexed watch event push
	ZAPOpClientApplyReply       uint16 = 0x3D // Quasar -> client: async pipelined ApplyBatch reply
)

// ClientApplyResponse is returned by Native Pipelined Pure-PQ ZAP Apply / ApplyBatch
// calls, carrying the finalized Quasar proof metadata alongside StateMachine results.
type ClientApplyResponse struct {
	ReqID     uint64
	OK        bool
	Err       string
	Epoch     uint64
	Height    uint64
	StateHash [32]byte
	Results   []Result
	Cert      *QuasarCert
}

// ClientReadResponse is returned by Native Pipelined Pure-PQ ZAP ReadLinearizable
// calls in a single Pure-PQ ZAP RTT.
type ClientReadResponse struct {
	OK        bool
	Err       string
	Epoch     uint64
	Height    uint64
	StateHash [32]byte
	Data      []byte
}

// WatchEvent is pushed asynchronously over the shared Pure-PQ ZAP connection on
// every finalized Quasar commit.
type WatchEvent struct {
	Epoch     uint64
	Height    uint64
	StateHash [32]byte
	Payload   []byte
}

// --- Binary codecs for native pipelined ZAP client RPCs ---

func encodeClientApplyReq(reqID uint64, includeCert bool, payloads [][]byte) []byte {
	total := 16
	for _, p := range payloads {
		total += 4 + len(p)
	}
	dst := make([]byte, 0, total)
	dst = binary.BigEndian.AppendUint64(dst, reqID)
	dst = appendBool(dst, includeCert)
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(payloads)))
	for _, p := range payloads {
		dst = appendBytes(dst, p)
	}
	return dst
}

func decodeClientApplyReq(raw []byte) (reqID uint64, includeCert bool, payloads [][]byte, err error) {
	r := binReader{b: raw}
	if reqID, err = r.u64(); err != nil {
		return
	}
	if includeCert, err = r.boolVal(); err != nil {
		return
	}
	n, err := r.u32()
	if err != nil {
		return
	}
	payloads = make([][]byte, n)
	for i := uint32(0); i < n; i++ {
		if payloads[i], err = r.bytesCopy(); err != nil {
			return
		}
	}
	return
}

func encodeClientApplyResp(resp *ClientApplyResponse) []byte {
	dst := make([]byte, 0, 128)
	dst = binary.BigEndian.AppendUint64(dst, resp.ReqID)
	dst = appendBool(dst, resp.OK)
	dst = appendString(dst, resp.Err)
	dst = binary.BigEndian.AppendUint64(dst, resp.Epoch)
	dst = binary.BigEndian.AppendUint64(dst, resp.Height)
	dst = append(dst, resp.StateHash[:]...)
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(resp.Results)))
	for _, res := range resp.Results {
		dst = appendBytes(dst, res.Data)
		dst = appendString(dst, res.Err)
	}
	dst = appendBool(dst, resp.Cert != nil)
	if resp.Cert != nil {
		dst = appendQuasarCert(dst, resp.Cert)
	}
	return dst
}

func decodeClientApplyResp(raw []byte) (ClientApplyResponse, error) {
	r := binReader{b: raw}
	var resp ClientApplyResponse
	var err error
	if resp.ReqID, err = r.u64(); err != nil {
		return resp, err
	}
	if resp.OK, err = r.boolVal(); err != nil {
		return resp, err
	}
	if resp.Err, err = r.str(); err != nil {
		return resp, err
	}
	if resp.Epoch, err = r.u64(); err != nil {
		return resp, err
	}
	if resp.Height, err = r.u64(); err != nil {
		return resp, err
	}
	if resp.StateHash, err = r.hash32(); err != nil {
		return resp, err
	}
	rn, err := r.u32()
	if err != nil {
		return resp, err
	}
	if rn > 0 {
		resp.Results = make([]Result, rn)
		for i := uint32(0); i < rn; i++ {
			if resp.Results[i].Data, err = r.bytesCopy(); err != nil {
				return resp, err
			}
			if resp.Results[i].Err, err = r.str(); err != nil {
				return resp, err
			}
		}
	}
	hasCert, err := r.boolVal()
	if err != nil {
		return resp, err
	}
	if hasCert {
		c, err := readQuasarCert(&r)
		if err != nil {
			return resp, err
		}
		resp.Cert = &c
	}
	return resp, nil
}

func encodeClientReadResp(resp *ClientReadResponse) []byte {
	dst := make([]byte, 0, 64+len(resp.Data))
	dst = appendBool(dst, resp.OK)
	dst = appendString(dst, resp.Err)
	dst = binary.BigEndian.AppendUint64(dst, resp.Epoch)
	dst = binary.BigEndian.AppendUint64(dst, resp.Height)
	dst = append(dst, resp.StateHash[:]...)
	dst = appendBytes(dst, resp.Data)
	return dst
}

func decodeClientReadResp(raw []byte) (ClientReadResponse, error) {
	r := binReader{b: raw}
	var resp ClientReadResponse
	var err error
	if resp.OK, err = r.boolVal(); err != nil {
		return resp, err
	}
	if resp.Err, err = r.str(); err != nil {
		return resp, err
	}
	if resp.Epoch, err = r.u64(); err != nil {
		return resp, err
	}
	if resp.Height, err = r.u64(); err != nil {
		return resp, err
	}
	if resp.StateHash, err = r.hash32(); err != nil {
		return resp, err
	}
	if resp.Data, err = r.bytesCopy(); err != nil {
		return resp, err
	}
	return resp, nil
}

func encodeWatchEvent(ev *WatchEvent) []byte {
	dst := make([]byte, 0, 56+len(ev.Payload))
	dst = binary.BigEndian.AppendUint64(dst, ev.Epoch)
	dst = binary.BigEndian.AppendUint64(dst, ev.Height)
	dst = append(dst, ev.StateHash[:]...)
	dst = appendBytes(dst, ev.Payload)
	return dst
}

func decodeWatchEvent(raw []byte) (WatchEvent, error) {
	r := binReader{b: raw}
	var ev WatchEvent
	var err error
	if ev.Epoch, err = r.u64(); err != nil {
		return ev, err
	}
	if ev.Height, err = r.u64(); err != nil {
		return ev, err
	}
	if ev.StateHash, err = r.hash32(); err != nil {
		return ev, err
	}
	if ev.Payload, err = r.bytesCopy(); err != nil {
		return ev, err
	}
	return ev, nil
}

// --- Server-side Native Pipelined Pure-PQ ZAP handlers on Quasar ---

func (e *Quasar) handleZAPClientApplyBatch(_ context.Context, from string, msg *zap.Message) (*zap.Message, error) {
	raw, err := decodeZAPRaw(msg)
	if err != nil {
		return encodeZAPRaw(ZAPOpClientApplyBatch, encodeFinalizedAck(&finalizedAck{OK: false, Err: err.Error()}))
	}
	reqID, includeCert, payloads, err := decodeClientApplyReq(raw)
	if err != nil {
		return encodeZAPRaw(ZAPOpClientApplyBatch, encodeFinalizedAck(&finalizedAck{OK: false, Err: err.Error()}))
	}

	// Execute asynchronously off dispatchLoop so concurrent pipelined client
	// writes on the same Pure-PQ ZAP TCP connection enter Quasar's group-commit
	// coalescer simultaneously with zero head-of-line blocking!
	e.wg.Add(1)
	go func(peerID string, rid uint64, wantCert bool, items [][]byte) {
		defer e.wg.Done()
		out := ClientApplyResponse{ReqID: rid}
		ctx, cancel := context.WithTimeout(e.ctx, defaultRPCTimeout)
		var (
			results []Result
			serr    error
		)
		if len(items) == 1 {
			var res Result
			res, serr = e.Submit(ctx, items[0])
			if serr == nil {
				results = []Result{res}
			}
		} else {
			results, serr = e.SubmitBatch(ctx, items)
		}
		cancel()

		if serr != nil {
			out.OK = false
			out.Err = serr.Error()
		} else {
			e.mu.RLock()
			out.Epoch = e.epoch
			out.Height = e.height
			if wantCert && len(e.logEntries) > 0 {
				c := e.logEntries[len(e.logEntries)-1].Cert
				out.Cert = &c
			}
			e.mu.RUnlock()
			out.StateHash = e.sm.StateHash()
			out.OK = true
			out.Results = results
		}
		if replyMsg, merr := encodeZAPRaw(ZAPOpClientApplyReply, encodeClientApplyResp(&out)); merr == nil {
			_ = e.zapNode.Send(e.ctx, peerID, replyMsg)
		}
	}(from, reqID, includeCert, payloads)

	return encodeZAPRaw(ZAPOpClientApplyBatch, encodeFinalizedAck(&finalizedAck{OK: true}))
}

func (e *Quasar) handleZAPClientReadLinearizable(ctx context.Context, _ string, msg *zap.Message) (*zap.Message, error) {
	query, err := decodeZAPRaw(msg)
	if err != nil {
		return encodeZAPRaw(ZAPOpClientReadLinearizable, encodeClientReadResp(&ClientReadResponse{OK: false, Err: err.Error()}))
	}
	rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	err = e.EnsureLinearizableRead(rctx)
	cancel()
	if err != nil {
		return encodeZAPRaw(ZAPOpClientReadLinearizable, encodeClientReadResp(&ClientReadResponse{OK: false, Err: err.Error()}))
	}

	if e.readSM == nil {
		return encodeZAPRaw(ZAPOpClientReadLinearizable, encodeClientReadResp(&ClientReadResponse{Err: "quasar: state machine does not support queries"}))
	}
	data, err := e.readSM.Read(query)
	if err != nil {
		return encodeZAPRaw(ZAPOpClientReadLinearizable, encodeClientReadResp(&ClientReadResponse{OK: false, Err: err.Error()}))
	}
	e.mu.RLock()
	ep, h := e.epoch, e.height
	e.mu.RUnlock()
	return encodeZAPRaw(ZAPOpClientReadLinearizable, encodeClientReadResp(&ClientReadResponse{
		OK:        true,
		Epoch:     ep,
		Height:    h,
		StateHash: e.sm.StateHash(),
		Data:      data,
	}))
}

func (e *Quasar) handleZAPClientWatchSubscribe(_ context.Context, from string, msg *zap.Message) (*zap.Message, error) {
	raw, err := decodeZAPRaw(msg)
	if err != nil {
		return encodeZAPRaw(ZAPOpClientWatchSubscribe, encodeFinalizedAck(&finalizedAck{OK: false, Err: err.Error()}))
	}
	subscribe := len(raw) > 0 && raw[0] != 0
	e.watchMu.Lock()
	if subscribe {
		e.watchSubs[from] = struct{}{}
	} else {
		delete(e.watchSubs, from)
	}
	e.watchMu.Unlock()
	return encodeZAPRaw(ZAPOpClientWatchSubscribe, encodeFinalizedAck(&finalizedAck{OK: true}))
}

func (e *Quasar) broadcastWatchEvent(entry CommittedEntry, postHash [32]byte) {
	if e.zapNode == nil {
		return
	}
	e.watchMu.RLock()
	if len(e.watchSubs) == 0 {
		e.watchMu.RUnlock()
		return
	}
	subs := make([]string, 0, len(e.watchSubs))
	for pid := range e.watchSubs {
		subs = append(subs, pid)
	}
	e.watchMu.RUnlock()

	payload := entry.Payload
	if len(payload) == 0 && len(entry.Batch) > 0 {
		payload = entry.Batch[0]
	}
	evBytes := encodeWatchEvent(&WatchEvent{
		Epoch:     entry.Epoch,
		Height:    entry.Height,
		StateHash: postHash,
		Payload:   payload,
	})
	for _, pid := range subs {
		if msg, err := encodeZAPRaw(ZAPOpClientWatchEvent, evBytes); err == nil {
			_ = e.zapNode.Send(e.ctx, pid, msg)
		}
	}
}

// --- Native Pipelined Pure-PQ ZAP Client ---

// ZAPClientConfig configures a native pipelined Pure-PQ ZAP client speaking
// directly to a Quasar cluster (zero ZooKeeper wire framing, zero Raft shim).
type ZAPClientConfig struct {
	ClientID   string
	TargetAddr string
	TLSConfig  *tls.Config
	Logger     *slog.Logger
}

// ZAPClient multiplexes pipelined ApplyBatch, ReadLinearizable, and push
// WatchStream traffic over ONE persistent Pure-PQ mTLS 1.3 ZAP connection.
type ZAPClient struct {
	zapNode *zap.Node
	peerID  atomic.Pointer[string]
	nextReq atomic.Uint64
	pendMu  sync.Mutex
	pending map[uint64]chan ClientApplyResponse
	watchCh chan WatchEvent
	closed  atomic.Bool
}

// DialZAPClient establishes a persistent Pure-PQ mTLS 1.3 ZAP connection to
// cfg.TargetAddr and starts the multiplexed client receiver loop.
func DialZAPClient(cfg ZAPClientConfig) (*ZAPClient, error) {
	if cfg.ClientID == "" {
		cfg.ClientID = fmt.Sprintf("quasar-client-%d", time.Now().UnixNano())
	}
	if cfg.TargetAddr == "" {
		return nil, errors.New("quasar: TargetAddr is required")
	}
	tlsCfg, err := transport.Mutual(cfg.TLSConfig, false)
	if err != nil {
		return nil, err
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	c := &ZAPClient{
		pending: make(map[uint64]chan ClientApplyResponse, 128),
		watchCh: make(chan WatchEvent, 256),
	}
	c.zapNode = zap.NewNode(zap.NodeConfig{
		NodeID:      cfg.ClientID,
		ServiceType: "_hanzo-quasar-cli._tcp",
		Address:     "127.0.0.1:0",
		NoDiscovery: true,
		TLS:         tlsCfg,
		Logger:      cfg.Logger,
	})
	c.zapNode.Handle(ZAPOpClientApplyReply, func(_ context.Context, from string, msg *zap.Message) (*zap.Message, error) {
		if peer := c.peerID.Load(); peer == nil || from != *peer {
			return nil, ErrCertInvalid
		}
		raw, err := decodeZAPRaw(msg)
		if err != nil {
			return nil, nil
		}
		resp, err := decodeClientApplyResp(raw)
		if err != nil {
			return nil, nil
		}
		c.pendMu.Lock()
		ch, ok := c.pending[resp.ReqID]
		if ok {
			delete(c.pending, resp.ReqID)
		}
		c.pendMu.Unlock()
		if ok {
			select {
			case ch <- resp:
			default:
			}
		}
		return nil, nil
	})
	c.zapNode.Handle(ZAPOpClientWatchEvent, func(_ context.Context, from string, msg *zap.Message) (*zap.Message, error) {
		if peer := c.peerID.Load(); peer == nil || from != *peer {
			return nil, ErrCertInvalid
		}
		raw, err := decodeZAPRaw(msg)
		if err != nil {
			return nil, nil
		}
		ev, err := decodeWatchEvent(raw)
		if err != nil {
			return nil, nil
		}
		select {
		case c.watchCh <- ev:
		default:
		}
		return nil, nil
	})

	if err := c.zapNode.Start(); err != nil {
		return nil, fmt.Errorf("quasar: start ZAPClient: %w", err)
	}
	peerID, err := c.zapNode.ConnectDirectID(cfg.TargetAddr)
	if err != nil {
		c.zapNode.Stop()
		return nil, fmt.Errorf("quasar: dial %s: %w", cfg.TargetAddr, err)
	}
	c.peerID.Store(&peerID)
	return c, nil
}

// Close shuts down the persistent Pure-PQ ZAP client cleanly.
func (c *ZAPClient) Close() {
	if !c.closed.CompareAndSwap(false, true) {
		return
	}
	c.zapNode.Stop()
}

// Apply submits one payload over the pipelined Pure-PQ ZAP connection.
func (c *ZAPClient) Apply(ctx context.Context, payload []byte, includeCert bool) (ClientApplyResponse, error) {
	return c.ApplyBatch(ctx, [][]byte{payload}, includeCert)
}

// ApplyBatch submits payloads atomically over the pipelined Pure-PQ ZAP
// connection. Multiple goroutines may invoke Apply/ApplyBatch concurrently on
// the same ZAPClient; all requests pipeline without head-of-line blocking and
// coalesce into shared Quasar v4 ML-DSA-65 consensus rounds.
func (c *ZAPClient) ApplyBatch(ctx context.Context, payloads [][]byte, includeCert bool) (ClientApplyResponse, error) {
	if c.closed.Load() {
		return ClientApplyResponse{}, ErrClosed
	}
	rid := c.nextReq.Add(1)
	ch := make(chan ClientApplyResponse, 1)
	c.pendMu.Lock()
	c.pending[rid] = ch
	c.pendMu.Unlock()
	defer func() {
		c.pendMu.Lock()
		delete(c.pending, rid)
		c.pendMu.Unlock()
	}()

	reqMsg, err := encodeZAPRaw(ZAPOpClientApplyBatch, encodeClientApplyReq(rid, includeCert, payloads))
	if err != nil {
		return ClientApplyResponse{}, err
	}
	ackMsg, err := c.zapNode.Call(ctx, *c.peerID.Load(), reqMsg)
	if err != nil {
		return ClientApplyResponse{}, err
	}
	defer ackMsg.Release()
	ackRaw, err := decodeZAPRaw(ackMsg)
	if err != nil {
		return ClientApplyResponse{}, err
	}
	ack, err := decodeFinalizedAck(ackRaw)
	if err != nil {
		return ClientApplyResponse{}, err
	}
	if !ack.OK {
		return ClientApplyResponse{}, errors.New(ack.Err)
	}

	select {
	case resp := <-ch:
		if !resp.OK {
			return resp, errors.New(resp.Err)
		}
		return resp, nil
	case <-ctx.Done():
		return ClientApplyResponse{}, ctx.Err()
	}
}

// ReadLinearizable executes a single-RTT linearizable ReadIndex query over
// Pure-PQ ZAP and returns (Epoch, Height, StateHash, Data).
func (c *ZAPClient) ReadLinearizable(ctx context.Context, query []byte) (ClientReadResponse, error) {
	if c.closed.Load() {
		return ClientReadResponse{}, ErrClosed
	}
	if len(query) == 0 {
		query = []byte{0}
	}
	reqMsg, err := encodeZAPRaw(ZAPOpClientReadLinearizable, query)
	if err != nil {
		return ClientReadResponse{}, err
	}
	respMsg, err := c.zapNode.Call(ctx, *c.peerID.Load(), reqMsg)
	if err != nil {
		return ClientReadResponse{}, err
	}
	defer respMsg.Release()
	raw, err := decodeZAPRaw(respMsg)
	if err != nil {
		return ClientReadResponse{}, err
	}
	resp, err := decodeClientReadResp(raw)
	if err != nil {
		return ClientReadResponse{}, err
	}
	if !resp.OK {
		return resp, errors.New(resp.Err)
	}
	return resp, nil
}

// WatchStream subscribes to push-delivered WatchEvents over the same Pure-PQ
// ZAP connection.
func (c *ZAPClient) WatchStream(ctx context.Context) (<-chan WatchEvent, error) {
	reqMsg, err := encodeZAPRaw(ZAPOpClientWatchSubscribe, []byte{1})
	if err != nil {
		return nil, err
	}
	respMsg, err := c.zapNode.Call(ctx, *c.peerID.Load(), reqMsg)
	if err != nil {
		return nil, err
	}
	respMsg.Release()
	return c.watchCh, nil
}
