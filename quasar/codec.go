// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasar

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"sort"
	"sync"

	"lux.network/zap"
)

// Pooled byte buffers and SHA-256 hashers eliminate per-RPC/WAL allocations on
// the Quasar consensus hot path.
var (
	frameBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 0, 8192)
			return &b
		},
	}
	sha256Pool = sync.Pool{
		New: func() any {
			return sha256.New()
		},
	}
)

func getFrameBuf(minCap int) *[]byte {
	bp := frameBufPool.Get().(*[]byte)
	if cap(*bp) < minCap {
		*bp = make([]byte, 0, minCap)
	} else {
		*bp = (*bp)[:0]
	}
	return bp
}

func putFrameBuf(bp *[]byte) {
	if cap(*bp) > 4*1024*1024 {
		return // avoid pinning giant snapshot buffers in pool
	}
	*bp = (*bp)[:0]
	frameBufPool.Put(bp)
}

// --- Zero-copy binary ZAP message framing (lux.network/zap v1.2.14) ---

const (
	zapPayloadField = 0
	zapObjectSize   = 8
)

// wireMagic leads every consensus payload. The v1.2.4 wire carried JSON, which
// begins with '{'; a payload that does not begin with the magic is refused
// without effect, so members of two protocol generations can never form a quorum.
var wireMagic = [4]byte{'Q', 'S', 'W', 2}

// errLegacyWire marks a payload from a v1.2.4 member.
var errLegacyWire = errors.New("quasar: peer speaks the v1.2.4 JSON wire")

var errBadWire = errors.New("quasar: payload lacks the wire magic")

// encodeZAPRaw wraps binary payload bytes in a pooled ZAP Version2 frame with
// opcode in flags. Callers own the returned *zap.Message; Builder is returned
// to lux.network/zap's pool immediately after copying out the finished frame.
func encodeZAPRaw(op uint16, payload []byte) (*zap.Message, error) {
	framed := make([]byte, 0, len(wireMagic)+len(payload))
	framed = append(framed, wireMagic[:]...)
	framed = append(framed, payload...)
	b := zap.GetBuilder()
	ob := b.StartObject(zapObjectSize)
	ob.SetBytes(zapPayloadField, framed)
	ob.FinishAsRoot()
	frame := b.FinishWithFlags(op << 8)
	// Copy out before returning Builder to zap's pool (per zap.GetBuilder contract).
	owned := make([]byte, len(frame))
	copy(owned, frame)
	zap.PutBuilder(b)
	return zap.Parse(owned)
}

func decodeZAPRaw(msg *zap.Message) ([]byte, error) {
	if msg == nil {
		return nil, errors.New("quasar: empty ZAP message")
	}
	raw := msg.Root().Bytes(zapPayloadField)
	if len(raw) == 0 {
		return nil, errors.New("quasar: empty ZAP payload")
	}
	if len(raw) < len(wireMagic) || !bytes.Equal(raw[:len(wireMagic)], wireMagic[:]) {
		if raw[0] == '{' {
			return nil, errLegacyWire
		}
		return nil, errBadWire
	}
	return raw[len(wireMagic):], nil
}

// --- Binary primitive helpers ---

func appendBytes(dst []byte, b []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(b)))
	return append(dst, b...)
}

func appendString(dst []byte, s string) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(s)))
	return append(dst, s...)
}

func appendBool(dst []byte, v bool) []byte {
	if v {
		return append(dst, 1)
	}
	return append(dst, 0)
}

type binReader struct {
	b   []byte
	pos int
}

func (r *binReader) u8() (uint8, error) {
	if r.pos+1 > len(r.b) {
		return 0, errors.New("quasar: truncated u8")
	}
	v := r.b[r.pos]
	r.pos++
	return v, nil
}

func (r *binReader) boolVal() (bool, error) {
	v, err := r.u8()
	return v != 0, err
}

func (r *binReader) u32() (uint32, error) {
	if r.pos+4 > len(r.b) {
		return 0, errors.New("quasar: truncated u32")
	}
	v := binary.BigEndian.Uint32(r.b[r.pos : r.pos+4])
	r.pos += 4
	return v, nil
}

func (r *binReader) u64() (uint64, error) {
	if r.pos+8 > len(r.b) {
		return 0, errors.New("quasar: truncated u64")
	}
	v := binary.BigEndian.Uint64(r.b[r.pos : r.pos+8])
	r.pos += 8
	return v, nil
}

func (r *binReader) hash32() ([32]byte, error) {
	var out [32]byte
	if r.pos+32 > len(r.b) {
		return out, errors.New("quasar: truncated hash32")
	}
	copy(out[:], r.b[r.pos:r.pos+32])
	r.pos += 32
	return out, nil
}

func (r *binReader) bytesCopy() ([]byte, error) {
	n, err := r.u32()
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}
	if r.pos+int(n) > len(r.b) {
		return nil, errors.New("quasar: truncated bytes")
	}
	out := make([]byte, n)
	copy(out, r.b[r.pos:r.pos+int(n)])
	r.pos += int(n)
	return out, nil
}

// count reads a u32 element count and rejects one that the bytes left cannot
// hold at minElem bytes apiece, so a hostile count never sizes an allocation.
func (r *binReader) count(minElem int) (uint32, error) {
	n, err := r.u32()
	if err != nil {
		return 0, err
	}
	if uint64(n)*uint64(minElem) > uint64(len(r.b)-r.pos) {
		return 0, errors.New("quasar: element count exceeds payload")
	}
	return n, nil
}

func (r *binReader) str() (string, error) {
	n, err := r.u32()
	if err != nil {
		return "", err
	}
	if n == 0 {
		return "", nil
	}
	if r.pos+int(n) > len(r.b) {
		return "", errors.New("quasar: truncated string")
	}
	s := string(r.b[r.pos : r.pos+int(n)])
	r.pos += int(n)
	return s, nil
}

// --- Binary codecs for QuasarCert and CommittedEntry (zero base64/JSON overhead) ---

func appendQuasarCert(dst []byte, c *QuasarCert) []byte {
	dst = binary.BigEndian.AppendUint32(dst, c.ChainID)
	dst = binary.BigEndian.AppendUint64(dst, c.Epoch)
	dst = binary.BigEndian.AppendUint64(dst, c.Height)
	dst = append(dst, c.PrevHash[:]...)
	dst = append(dst, c.ValueHash[:]...)
	dst = appendBytes(dst, c.FinalityDigest)
	dst = appendBytes(dst, c.AggregateBLS)

	// Deterministic signer ordering for canonical binary encoding.
	n := len(c.MLDSASigs)
	dst = binary.BigEndian.AppendUint32(dst, uint32(n))
	if n > 0 {
		ids := make([]string, 0, n)
		for k := range c.MLDSASigs {
			ids = append(ids, k)
		}
		sort.Strings(ids)
		for _, id := range ids {
			dst = appendString(dst, id)
			dst = appendBytes(dst, c.MLDSASigs[id])
		}
	}
	return dst
}

func readQuasarCert(r *binReader) (QuasarCert, error) {
	var c QuasarCert
	var err error
	if c.ChainID, err = r.u32(); err != nil {
		return c, err
	}
	if c.Epoch, err = r.u64(); err != nil {
		return c, err
	}
	if c.Height, err = r.u64(); err != nil {
		return c, err
	}
	if c.PrevHash, err = r.hash32(); err != nil {
		return c, err
	}
	if c.ValueHash, err = r.hash32(); err != nil {
		return c, err
	}
	if c.FinalityDigest, err = r.bytesCopy(); err != nil {
		return c, err
	}
	if c.AggregateBLS, err = r.bytesCopy(); err != nil {
		return c, err
	}
	n, err := r.count(8)
	if err != nil {
		return c, err
	}
	if n > 0 {
		c.MLDSASigs = make(map[string][]byte, n)
		for i := uint32(0); i < n; i++ {
			id, err := r.str()
			if err != nil {
				return c, err
			}
			sig, err := r.bytesCopy()
			if err != nil {
				return c, err
			}
			c.MLDSASigs[id] = sig
		}
	}
	return c, nil
}

func appendCommittedEntry(dst []byte, e *CommittedEntry) []byte {
	dst = binary.BigEndian.AppendUint64(dst, e.Height)
	dst = binary.BigEndian.AppendUint64(dst, e.Epoch)
	dst = binary.BigEndian.AppendUint64(dst, uint64(e.TimestampMs))
	dst = appendBytes(dst, e.Payload)
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(e.Batch)))
	for _, item := range e.Batch {
		dst = appendBytes(dst, item)
	}
	dst = appendQuasarCert(dst, &e.Cert)
	dst = append(dst, e.StateHash[:]...)
	return dst
}

func readCommittedEntry(r *binReader) (CommittedEntry, error) {
	var e CommittedEntry
	var err error
	if e.Height, err = r.u64(); err != nil {
		return e, err
	}
	if e.Epoch, err = r.u64(); err != nil {
		return e, err
	}
	ts, err := r.u64()
	if err != nil {
		return e, err
	}
	e.TimestampMs = int64(ts)
	if e.Payload, err = r.bytesCopy(); err != nil {
		return e, err
	}
	bn, err := r.count(4)
	if err != nil {
		return e, err
	}
	if bn > 0 {
		e.Batch = make([][]byte, bn)
		for i := uint32(0); i < bn; i++ {
			if e.Batch[i], err = r.bytesCopy(); err != nil {
				return e, err
			}
		}
	}
	if e.Cert, err = readQuasarCert(r); err != nil {
		return e, err
	}
	if e.StateHash, err = r.hash32(); err != nil {
		return e, err
	}
	return e, nil
}

// --- RPC message binary codecs ---

func encodeProposeReq(req *proposeReq) []byte {
	dst := make([]byte, 0, 128+len(req.Payload))
	dst = binary.BigEndian.AppendUint64(dst, req.Epoch)
	dst = binary.BigEndian.AppendUint64(dst, req.Height)
	dst = binary.BigEndian.AppendUint64(dst, uint64(req.TimestampMs))
	dst = append(dst, req.PrevHash[:]...)
	dst = appendBytes(dst, req.Payload)
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(req.Batch)))
	for _, b := range req.Batch {
		dst = appendBytes(dst, b)
	}
	return dst
}

func decodeProposeReq(raw []byte) (proposeReq, error) {
	r := binReader{b: raw}
	var req proposeReq
	var err error
	if req.Epoch, err = r.u64(); err != nil {
		return req, err
	}
	if req.Height, err = r.u64(); err != nil {
		return req, err
	}
	ts, err := r.u64()
	if err != nil {
		return req, err
	}
	req.TimestampMs = int64(ts)
	if req.PrevHash, err = r.hash32(); err != nil {
		return req, err
	}
	if req.Payload, err = r.bytesCopy(); err != nil {
		return req, err
	}
	bn, err := r.count(4)
	if err != nil {
		return req, err
	}
	if bn > 0 {
		req.Batch = make([][]byte, bn)
		for i := uint32(0); i < bn; i++ {
			if req.Batch[i], err = r.bytesCopy(); err != nil {
				return req, err
			}
		}
	}
	return req, nil
}

func encodeProposeResp(resp *proposeResp) []byte {
	dst := make([]byte, 0, 64+len(resp.SigBLS)+len(resp.SigMLDSA))
	dst = appendBool(dst, resp.OK)
	dst = appendString(dst, resp.Err)
	dst = appendString(dst, resp.NodeID)
	dst = binary.BigEndian.AppendUint64(dst, resp.Epoch)
	dst = binary.BigEndian.AppendUint64(dst, resp.Height)
	dst = appendBytes(dst, resp.SigBLS)
	dst = appendBytes(dst, resp.SigMLDSA)
	return dst
}

func decodeProposeResp(raw []byte) (proposeResp, error) {
	r := binReader{b: raw}
	var resp proposeResp
	var err error
	if resp.OK, err = r.boolVal(); err != nil {
		return resp, err
	}
	if resp.Err, err = r.str(); err != nil {
		return resp, err
	}
	if resp.NodeID, err = r.str(); err != nil {
		return resp, err
	}
	if resp.Epoch, err = r.u64(); err != nil {
		return resp, err
	}
	if resp.Height, err = r.u64(); err != nil {
		return resp, err
	}
	if resp.SigBLS, err = r.bytesCopy(); err != nil {
		return resp, err
	}
	if resp.SigMLDSA, err = r.bytesCopy(); err != nil {
		return resp, err
	}
	return resp, nil
}

func encodeFinalizedAck(a *finalizedAck) []byte {
	dst := make([]byte, 0, 24+len(a.Err))
	dst = appendBool(dst, a.OK)
	dst = binary.BigEndian.AppendUint64(dst, a.Height)
	dst = appendString(dst, a.Err)
	return dst
}

func decodeFinalizedAck(raw []byte) (finalizedAck, error) {
	r := binReader{b: raw}
	var a finalizedAck
	var err error
	if a.OK, err = r.boolVal(); err != nil {
		return a, err
	}
	if a.Height, err = r.u64(); err != nil {
		return a, err
	}
	if a.Err, err = r.str(); err != nil {
		return a, err
	}
	return a, nil
}

func encodeHeartbeatReq(req *heartbeatReq) []byte {
	dst := make([]byte, 0, 48)
	dst = binary.BigEndian.AppendUint64(dst, req.Epoch)
	dst = binary.BigEndian.AppendUint64(dst, req.Height)
	dst = append(dst, req.StateHash[:]...)
	return dst
}

func decodeHeartbeatReq(raw []byte) (heartbeatReq, error) {
	r := binReader{b: raw}
	var req heartbeatReq
	var err error
	if req.Epoch, err = r.u64(); err != nil {
		return req, err
	}
	if req.Height, err = r.u64(); err != nil {
		return req, err
	}
	if req.StateHash, err = r.hash32(); err != nil {
		return req, err
	}
	return req, nil
}

func encodeHeartbeatResp(resp *heartbeatResp) []byte {
	dst := make([]byte, 0, 56)
	dst = appendBool(dst, resp.OK)
	dst = binary.BigEndian.AppendUint64(dst, resp.Epoch)
	dst = binary.BigEndian.AppendUint64(dst, resp.Height)
	dst = append(dst, resp.StateHash[:]...)
	return dst
}

func decodeHeartbeatResp(raw []byte) (heartbeatResp, error) {
	r := binReader{b: raw}
	var resp heartbeatResp
	var err error
	if resp.OK, err = r.boolVal(); err != nil {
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
	return resp, nil
}

func encodeReadIndexResp(resp *readIndexResp) []byte {
	dst := make([]byte, 0, 64+len(resp.LeaderID))
	dst = appendBool(dst, resp.OK)
	dst = appendString(dst, resp.LeaderID)
	dst = binary.BigEndian.AppendUint64(dst, resp.Epoch)
	dst = binary.BigEndian.AppendUint64(dst, resp.Height)
	dst = append(dst, resp.StateHash[:]...)
	return dst
}

func decodeReadIndexResp(raw []byte) (readIndexResp, error) {
	r := binReader{b: raw}
	var resp readIndexResp
	var err error
	if resp.OK, err = r.boolVal(); err != nil {
		return resp, err
	}
	if resp.LeaderID, err = r.str(); err != nil {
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
	return resp, nil
}

func encodeViewChangeReq(req *viewChangeReq) []byte {
	dst := make([]byte, 0, 24)
	dst = binary.BigEndian.AppendUint64(dst, req.Epoch)
	dst = binary.BigEndian.AppendUint64(dst, req.Height)
	dst = binary.BigEndian.AppendUint64(dst, req.LastEpoch)
	return dst
}

func decodeViewChangeReq(raw []byte) (viewChangeReq, error) {
	r := binReader{b: raw}
	var req viewChangeReq
	var err error
	if req.Epoch, err = r.u64(); err != nil {
		return req, err
	}
	if req.Height, err = r.u64(); err != nil {
		return req, err
	}
	if req.LastEpoch, err = r.u64(); err != nil {
		return req, err
	}
	return req, nil
}

func encodeViewChangeResp(resp *viewChangeResp) []byte {
	dst := make([]byte, 0, 64+len(resp.SigBLS)+len(resp.SigMLDSA))
	dst = appendBool(dst, resp.Granted)
	dst = appendString(dst, resp.NodeID)
	dst = binary.BigEndian.AppendUint64(dst, resp.Epoch)
	dst = binary.BigEndian.AppendUint64(dst, resp.Height)
	dst = binary.BigEndian.AppendUint64(dst, resp.LastEpoch)
	dst = appendBytes(dst, resp.SigBLS)
	dst = appendBytes(dst, resp.SigMLDSA)
	return dst
}

func decodeViewChangeResp(raw []byte) (viewChangeResp, error) {
	r := binReader{b: raw}
	var resp viewChangeResp
	var err error
	if resp.Granted, err = r.boolVal(); err != nil {
		return resp, err
	}
	if resp.NodeID, err = r.str(); err != nil {
		return resp, err
	}
	if resp.Epoch, err = r.u64(); err != nil {
		return resp, err
	}
	if resp.Height, err = r.u64(); err != nil {
		return resp, err
	}
	if resp.LastEpoch, err = r.u64(); err != nil {
		return resp, err
	}
	if resp.SigBLS, err = r.bytesCopy(); err != nil {
		return resp, err
	}
	if resp.SigMLDSA, err = r.bytesCopy(); err != nil {
		return resp, err
	}
	return resp, nil
}

func encodeForwardReq(req *forwardReq) []byte {
	dst := make([]byte, 0, 32+len(req.Payload))
	dst = binary.BigEndian.AppendUint64(dst, req.ForwardID)
	dst = appendBytes(dst, req.Payload)
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(req.Batch)))
	for _, b := range req.Batch {
		dst = appendBytes(dst, b)
	}
	return dst
}

func decodeForwardReq(raw []byte) (forwardReq, error) {
	r := binReader{b: raw}
	var req forwardReq
	var err error
	if req.ForwardID, err = r.u64(); err != nil {
		return req, err
	}
	if req.Payload, err = r.bytesCopy(); err != nil {
		return req, err
	}
	bn, err := r.count(4)
	if err != nil {
		return req, err
	}
	if bn > 0 {
		req.Batch = make([][]byte, bn)
		for i := uint32(0); i < bn; i++ {
			if req.Batch[i], err = r.bytesCopy(); err != nil {
				return req, err
			}
		}
	}
	return req, nil
}

func encodeForwardResp(resp *forwardResp) []byte {
	dst := make([]byte, 0, 128)
	dst = binary.BigEndian.AppendUint64(dst, resp.ForwardID)
	dst = appendBool(dst, resp.OK)
	dst = appendString(dst, resp.LeaderID)
	dst = appendString(dst, resp.Err)
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(resp.Results)))
	for _, res := range resp.Results {
		dst = appendBytes(dst, res.Data)
		dst = appendString(dst, res.Err)
	}
	dst = appendBool(dst, resp.Entry != nil)
	if resp.Entry != nil {
		dst = appendCommittedEntry(dst, resp.Entry)
	}
	return dst
}

func decodeForwardResp(raw []byte) (forwardResp, error) {
	r := binReader{b: raw}
	var resp forwardResp
	var err error
	if resp.ForwardID, err = r.u64(); err != nil {
		return resp, err
	}
	if resp.OK, err = r.boolVal(); err != nil {
		return resp, err
	}
	if resp.LeaderID, err = r.str(); err != nil {
		return resp, err
	}
	if resp.Err, err = r.str(); err != nil {
		return resp, err
	}
	rn, err := r.count(8)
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
	hasEnt, err := r.boolVal()
	if err != nil {
		return resp, err
	}
	if hasEnt {
		ent, err := readCommittedEntry(&r)
		if err != nil {
			return resp, err
		}
		resp.Entry = &ent
	}
	return resp, nil
}

func encodeSyncReq(req *syncReq) []byte {
	dst := make([]byte, 0, 32)
	dst = binary.BigEndian.AppendUint64(dst, req.FromHeight)
	dst = binary.BigEndian.AppendUint32(dst, uint32(req.SnapOffset))
	dst = binary.BigEndian.AppendUint64(dst, req.SnapHeight)
	dst = appendBool(dst, req.ForceSnapshot)
	return dst
}

func decodeSyncReq(raw []byte) (syncReq, error) {
	r := binReader{b: raw}
	var req syncReq
	var err error
	if req.FromHeight, err = r.u64(); err != nil {
		return req, err
	}
	off, err := r.u32()
	if err != nil {
		return req, err
	}
	req.SnapOffset = int(off)
	if req.SnapHeight, err = r.u64(); err != nil {
		return req, err
	}
	if req.ForceSnapshot, err = r.boolVal(); err != nil {
		return req, err
	}
	return req, nil
}

func encodeSyncResp(resp *syncResp) []byte {
	dst := make([]byte, 0, 128+len(resp.SnapChunk))
	dst = appendBool(dst, resp.NeedSnapshot)
	dst = appendBool(dst, resp.Building)
	dst = binary.BigEndian.AppendUint64(dst, resp.SnapHeight)
	dst = binary.BigEndian.AppendUint64(dst, resp.SnapEpoch)
	dst = append(dst, resp.SnapLastHash[:]...)
	dst = append(dst, resp.SnapStateHash[:]...)
	dst = binary.BigEndian.AppendUint32(dst, uint32(resp.SnapOffset))
	dst = binary.BigEndian.AppendUint32(dst, uint32(resp.SnapTotal))
	dst = appendBytes(dst, resp.SnapChunk)
	dst = appendBool(dst, resp.HasMore)
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(resp.Entries)))
	for i := range resp.Entries {
		dst = appendCommittedEntry(dst, &resp.Entries[i])
	}
	return dst
}

func decodeSyncResp(raw []byte) (syncResp, error) {
	r := binReader{b: raw}
	var resp syncResp
	var err error
	if resp.NeedSnapshot, err = r.boolVal(); err != nil {
		return resp, err
	}
	if resp.Building, err = r.boolVal(); err != nil {
		return resp, err
	}
	if resp.SnapHeight, err = r.u64(); err != nil {
		return resp, err
	}
	if resp.SnapEpoch, err = r.u64(); err != nil {
		return resp, err
	}
	if resp.SnapLastHash, err = r.hash32(); err != nil {
		return resp, err
	}
	if resp.SnapStateHash, err = r.hash32(); err != nil {
		return resp, err
	}
	off, err := r.u32()
	if err != nil {
		return resp, err
	}
	resp.SnapOffset = int(off)
	tot, err := r.u32()
	if err != nil {
		return resp, err
	}
	resp.SnapTotal = int(tot)
	if resp.SnapChunk, err = r.bytesCopy(); err != nil {
		return resp, err
	}
	if resp.HasMore, err = r.boolVal(); err != nil {
		return resp, err
	}
	en, err := r.count(100)
	if err != nil {
		return resp, err
	}
	if en > 0 {
		resp.Entries = make([]CommittedEntry, en)
		for i := uint32(0); i < en; i++ {
			if resp.Entries[i], err = readCommittedEntry(&r); err != nil {
				return resp, err
			}
		}
	}
	return resp, nil
}

// computeEntryHash computes a deterministic SHA-256 digest over the previous
// entry's hash, height, timestamp, single payload, and batch items using a
// pooled SHA-256 hasher. Binding prev makes every certificate vouch for the
// whole history before it.
func computeEntryHash(prev [32]byte, height uint64, tsMs int64, payload []byte, batch [][]byte) [32]byte {
	h := sha256Pool.Get().(hash.Hash)
	h.Reset()
	defer sha256Pool.Put(h)

	_, _ = h.Write([]byte("hanzo/ha/quasar/entry/v2:"))
	_, _ = h.Write(prev[:])
	var hdr [24]byte
	binary.BigEndian.PutUint64(hdr[0:8], height)
	binary.BigEndian.PutUint64(hdr[8:16], uint64(tsMs))
	binary.BigEndian.PutUint32(hdr[16:20], uint32(len(payload)))
	binary.BigEndian.PutUint32(hdr[20:24], uint32(len(batch)))
	_, _ = h.Write(hdr[:])
	if len(payload) > 0 {
		_, _ = h.Write(payload)
	}
	for _, b := range batch {
		binary.BigEndian.PutUint32(hdr[0:4], uint32(len(b)))
		_, _ = h.Write(hdr[0:4])
		_, _ = h.Write(b)
	}
	var sum [32]byte
	h.Sum(sum[:0])
	return sum
}

func encodeSnapshotMeta(s *SnapshotMeta) []byte {
	dst := make([]byte, 0, 88+len(s.Data))
	dst = binary.BigEndian.AppendUint64(dst, s.LastHeight)
	dst = binary.BigEndian.AppendUint64(dst, s.LastEpoch)
	dst = append(dst, s.LastHash[:]...)
	dst = append(dst, s.StateHash[:]...)
	dst = appendBytes(dst, s.Data)
	return dst
}

func decodeSnapshotMeta(raw []byte) (SnapshotMeta, error) {
	r := binReader{b: raw}
	var s SnapshotMeta
	var err error
	if s.LastHeight, err = r.u64(); err != nil {
		return s, fmt.Errorf("quasar: decode snapshot: %w", err)
	}
	if s.LastEpoch, err = r.u64(); err != nil {
		return s, fmt.Errorf("quasar: decode snapshot: %w", err)
	}
	if s.LastHash, err = r.hash32(); err != nil {
		return s, fmt.Errorf("quasar: decode snapshot: %w", err)
	}
	if s.StateHash, err = r.hash32(); err != nil {
		return s, fmt.Errorf("quasar: decode snapshot: %w", err)
	}
	if s.Data, err = r.bytesCopy(); err != nil {
		return s, fmt.Errorf("quasar: decode snapshot: %w", err)
	}
	return s, nil
}
