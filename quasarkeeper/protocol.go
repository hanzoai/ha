// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Package quasarkeeper implements a native Go ZooKeeper / ClickHouse Keeper
// wire-protocol server backed directly by Lux Quasar post-quantum consensus
// (BLS-12-381 + FIPS 204 ML-DSA-65 over Pure-PQ mTLS ZAP) with zero Raft.
package quasarkeeper

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Special ZooKeeper wire XIDs matching Coordination/ZooKeeperConstants.h.
const (
	WatchXID   int64 = -1
	PingXID    int64 = -2
	AuthXID    int64 = -4
	CloseXID32 int64 = 0x7FFFFFFF
	CloseXID64 int64 = 0x7FFFFFFFFFFFFFFF
)

// Protocol versions negotiated in the ZooKeeper / ClickHouse Keeper handshake.
const (
	ProtoVersionDefault     int32 = 0
	ProtoVersionCompression int32 = 10
	ProtoVersionXID64       int32 = 11
	ProtoVersionTracing     int32 = 12
	ProtoVersionReject      int32 = 42

	ClientHandshakeLen         int32 = 44
	ClientHandshakeLenReadOnly int32 = 45
	ServerHandshakeLen         int32 = 36
	ServerHandshakeLenReadOnly int32 = 37
	PasswordLength                   = 16
	MaxFrameSize               int32 = 64 << 20 // 64 MiB
)

// OpNum identifies ZooKeeper and ClickHouse Keeper binary protocol operations.
type OpNum int32

const (
	OpClose                        OpNum = -11
	OpError                        OpNum = -1
	OpCreate                       OpNum = 1
	OpRemove                       OpNum = 2
	OpExists                       OpNum = 3
	OpGet                          OpNum = 4
	OpSet                          OpNum = 5
	OpGetACL                       OpNum = 6
	OpSetACL                       OpNum = 7
	OpSimpleList                   OpNum = 8
	OpSync                         OpNum = 9
	OpHeartbeat                    OpNum = 11
	OpList                         OpNum = 12
	OpCheck                        OpNum = 13
	OpMulti                        OpNum = 14
	OpCreate2                      OpNum = 15
	OpReconfig                     OpNum = 16
	OpCheckWatch                   OpNum = 17
	OpRemoveWatch                  OpNum = 18
	OpMultiRead                    OpNum = 22
	OpAuth                         OpNum = 100
	OpSetWatch                     OpNum = 101
	OpSetWatch2                    OpNum = 105
	OpAddWatch                     OpNum = 106
	OpFilteredList                 OpNum = 500
	OpCheckNotExists               OpNum = 501
	OpCreateIfNotExists            OpNum = 502
	OpRemoveRecursive              OpNum = 503
	OpCheckStat                    OpNum = 504
	OpTryRemove                    OpNum = 505
	OpFilteredListWithStatsAndData OpNum = 506
)

// ErrorCode represents ZooKeeper / ClickHouse Keeper wire error codes.
type ErrorCode int32

const (
	ErrZOK                      ErrorCode = 0
	ErrZSystemError             ErrorCode = -1
	ErrZRuntimeInconsistency    ErrorCode = -2
	ErrZDataInconsistency       ErrorCode = -3
	ErrZConnectionLoss          ErrorCode = -4
	ErrZMarshallingError        ErrorCode = -5
	ErrZUnimplemented           ErrorCode = -6
	ErrZOperationTimeout        ErrorCode = -7
	ErrZBadArguments            ErrorCode = -8
	ErrZInvalidState            ErrorCode = -9
	ErrZOutOfMemory             ErrorCode = -10
	ErrZAPIError                ErrorCode = -100
	ErrZNoNode                  ErrorCode = -101
	ErrZNoAuth                  ErrorCode = -102
	ErrZBadVersion              ErrorCode = -103
	ErrZNoChildrenForEphemerals ErrorCode = -108
	ErrZNodeExists              ErrorCode = -110
	ErrZNotEmpty                ErrorCode = -111
	ErrZSessionExpired          ErrorCode = -112
	ErrZInvalidCallback         ErrorCode = -113
	ErrZInvalidACL              ErrorCode = -114
	ErrZAuthFailed              ErrorCode = -115
	ErrZClosing                 ErrorCode = -116
	ErrZNothing                 ErrorCode = -117
	ErrZSessionMoved            ErrorCode = -118
	ErrZNotReadOnly             ErrorCode = -119
	ErrZNoWatcher               ErrorCode = -121
)

// WatchEventType matches Coordination::Event.
type WatchEventType int32

const (
	EventCreated     WatchEventType = 1
	EventDeleted     WatchEventType = 2
	EventChanged     WatchEventType = 3
	EventChild       WatchEventType = 4
	EventSession     WatchEventType = -1
	EventNotWatching WatchEventType = -2
)

// KeeperState matches ZooKeeper watch state constants.
const (
	StateDisconnected  int32 = 0
	StateSyncConnected int32 = 3
	StateAuthFailed    int32 = 4
	StateConnectedRO   int32 = 5
	StateExpired       int32 = -112
)

// ListFilterType matches Coordination::ListRequestType.
type ListFilterType uint8

const (
	ListFilterAll            ListFilterType = 0
	ListFilterPersistentOnly ListFilterType = 1
	ListFilterEphemeralOnly  ListFilterType = 2
)

// AddWatchMode matches Coordination::AddWatchMode.
const (
	AddWatchPersistent          int32 = 0
	AddWatchPersistentRecursive int32 = 1
)

// ACL permissions and default world:anyone ACL.
const (
	ACLRead   int32 = 1
	ACLWrite  int32 = 2
	ACLCreate int32 = 4
	ACLDelete int32 = 8
	ACLAdmin  int32 = 16
	ACLAll    int32 = 0x1F
)

// ACL matches Coordination::ACL.
type ACL struct {
	Permissions int32  `json:"permissions"`
	Scheme      string `json:"scheme"`
	ID          string `json:"id"`
}

// DefaultACLs returns the standard ZooKeeper world:anyone full-access ACL list.
func DefaultACLs() []ACL {
	return []ACL{{Permissions: ACLAll, Scheme: "world", ID: "anyone"}}
}

// Stat matches Coordination::Stat (68 bytes on the wire).
type Stat struct {
	Czxid          int64 `json:"czxid"`
	Mzxid          int64 `json:"mzxid"`
	Ctime          int64 `json:"ctime"`
	Mtime          int64 `json:"mtime"`
	Version        int32 `json:"version"`
	Cversion       int32 `json:"cversion"`
	Aversion       int32 `json:"aversion"`
	EphemeralOwner int64 `json:"ephemeral_owner"`
	DataLength     int32 `json:"data_length"`
	NumChildren    int32 `json:"num_children"`
	Pzxid          int64 `json:"pzxid"`
}

// KeeperFeatureFlagsBytes encodes the exact ClickHouse Keeper feature flag
// bitmap exposed at /keeper/feature_flags (matching KeeperFeatureFlags.cpp):
//   - Byte 0 (0xFF): FILTERED_LIST, MULTI_READ, CHECK_NOT_EXISTS,
//     CREATE_IF_NOT_EXISTS, REMOVE_RECURSIVE, MULTI_WATCHES, CHECK_STAT,
//     PERSISTENT_WATCHES
//   - Byte 1 (0xE0): CREATE_WITH_STATS, TRY_REMOVE, LIST_WITH_STAT_AND_DATA
func KeeperFeatureFlagsBytes() []byte {
	return []byte{0xFF, 0xE0}
}

// HandshakeRequest represents the initial ZooKeeper/ClickHouse client handshake.
type HandshakeRequest struct {
	ProtocolVersion int32
	UseXID64        bool
	UseCompression  bool
	SupportsTracing bool
	LastZxidSeen    int64
	TimeoutMs       int32
	SessionID       int64
	Password        [PasswordLength]byte
	HasReadOnly     bool
	ReadOnly        bool
}

// HandshakeResponse represents the server's handshake response.
type HandshakeResponse struct {
	ProtocolVersion int32
	TimeoutMs       int32
	SessionID       int64
	Password        [PasswordLength]byte
	HasReadOnly     bool
	ReadOnly        bool
}

// isFourLetterWord reports whether the first 4 bytes of a connection match a
// ZooKeeper / ClickHouse Keeper 4-letter administrative command.
func isFourLetterWord(b [4]byte) bool {
	switch string(b[:]) {
	case "ruok", "mntr", "stat", "srvr", "isro", "conf", "cons", "crst", "dump", "envi", "srst", "wchs", "wchc", "wchp", "dirs", "lgif", "rqld", "api_":
		return true
	default:
		return false
	}
}

// wireReader is a minimal bounds-checked big-endian ZooKeeper binary decoder.
type wireReader struct {
	buf []byte
	pos int
}

func newWireReader(b []byte) *wireReader { return &wireReader{buf: b} }

func (r *wireReader) remaining() int { return len(r.buf) - r.pos }

func (r *wireReader) readByte() (byte, error) {
	if r.pos >= len(r.buf) {
		return 0, io.ErrUnexpectedEOF
	}
	v := r.buf[r.pos]
	r.pos++
	return v, nil
}

func (r *wireReader) readBool() (bool, error) {
	b, err := r.readByte()
	return b != 0, err
}

func (r *wireReader) readInt32() (int32, error) {
	if r.remaining() < 4 {
		return 0, io.ErrUnexpectedEOF
	}
	v := int32(binary.BigEndian.Uint32(r.buf[r.pos : r.pos+4]))
	r.pos += 4
	return v, nil
}

func (r *wireReader) readInt64() (int64, error) {
	if r.remaining() < 8 {
		return 0, io.ErrUnexpectedEOF
	}
	v := int64(binary.BigEndian.Uint64(r.buf[r.pos : r.pos+8]))
	r.pos += 8
	return v, nil
}

func (r *wireReader) readBytes() ([]byte, error) {
	n, err := r.readInt32()
	if err != nil {
		return nil, err
	}
	if n == -1 {
		return nil, nil
	}
	if n < 0 || n > MaxFrameSize || r.remaining() < int(n) {
		return nil, fmt.Errorf("quasarkeeper: invalid byte slice length %d (rem=%d)", n, r.remaining())
	}
	out := make([]byte, n)
	copy(out, r.buf[r.pos:r.pos+int(n)])
	r.pos += int(n)
	return out, nil
}

func (r *wireReader) readString() (string, error) {
	b, err := r.readBytes()
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (r *wireReader) readStrings() ([]string, error) {
	n, err := r.readInt32()
	if err != nil {
		return nil, err
	}
	if n <= 0 {
		return nil, nil
	}
	if n > 1<<20 {
		return nil, fmt.Errorf("quasarkeeper: string vector too large: %d", n)
	}
	out := make([]string, n)
	for i := int32(0); i < n; i++ {
		s, err := r.readString()
		if err != nil {
			return nil, err
		}
		out[i] = s
	}
	return out, nil
}

func (r *wireReader) readACLs() ([]ACL, error) {
	n, err := r.readInt32()
	if err != nil {
		return nil, err
	}
	if n <= 0 {
		return nil, nil
	}
	if n > 1024 {
		return nil, fmt.Errorf("quasarkeeper: too many ACLs: %d", n)
	}
	acls := make([]ACL, n)
	for i := int32(0); i < n; i++ {
		perms, err := r.readInt32()
		if err != nil {
			return nil, err
		}
		scheme, err := r.readString()
		if err != nil {
			return nil, err
		}
		id, err := r.readString()
		if err != nil {
			return nil, err
		}
		acls[i] = ACL{Permissions: perms, Scheme: scheme, ID: id}
	}
	return acls, nil
}

func (r *wireReader) readStat() (Stat, error) {
	var s Stat
	var err error
	if s.Czxid, err = r.readInt64(); err != nil {
		return s, err
	}
	if s.Mzxid, err = r.readInt64(); err != nil {
		return s, err
	}
	if s.Ctime, err = r.readInt64(); err != nil {
		return s, err
	}
	if s.Mtime, err = r.readInt64(); err != nil {
		return s, err
	}
	if s.Version, err = r.readInt32(); err != nil {
		return s, err
	}
	if s.Cversion, err = r.readInt32(); err != nil {
		return s, err
	}
	if s.Aversion, err = r.readInt32(); err != nil {
		return s, err
	}
	if s.EphemeralOwner, err = r.readInt64(); err != nil {
		return s, err
	}
	if s.DataLength, err = r.readInt32(); err != nil {
		return s, err
	}
	if s.NumChildren, err = r.readInt32(); err != nil {
		return s, err
	}
	if s.Pzxid, err = r.readInt64(); err != nil {
		return s, err
	}
	return s, nil
}

// wireWriter builds big-endian ZooKeeper wire payloads.
type wireWriter struct {
	buf bytes.Buffer
}

func (w *wireWriter) writeByte(b byte) { _ = w.buf.WriteByte(b) }

func (w *wireWriter) writeBool(v bool) {
	if v {
		w.writeByte(1)
	} else {
		w.writeByte(0)
	}
}

func (w *wireWriter) writeInt32(v int32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(v))
	_, _ = w.buf.Write(b[:])
}

func (w *wireWriter) writeInt64(v int64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(v))
	_, _ = w.buf.Write(b[:])
}

func (w *wireWriter) writeBytes(b []byte) {
	w.writeInt32(int32(len(b)))
	_, _ = w.buf.Write(b)
}

func (w *wireWriter) writeString(s string) {
	w.writeInt32(int32(len(s)))
	_, _ = w.buf.WriteString(s)
}

func (w *wireWriter) writeStrings(ss []string) {
	w.writeInt32(int32(len(ss)))
	for _, s := range ss {
		w.writeString(s)
	}
}

func (w *wireWriter) writeACLs(acls []ACL) {
	w.writeInt32(int32(len(acls)))
	for _, a := range acls {
		w.writeInt32(a.Permissions)
		w.writeString(a.Scheme)
		w.writeString(a.ID)
	}
}

func (w *wireWriter) writeStat(s Stat) {
	w.writeInt64(s.Czxid)
	w.writeInt64(s.Mzxid)
	w.writeInt64(s.Ctime)
	w.writeInt64(s.Mtime)
	w.writeInt32(s.Version)
	w.writeInt32(s.Cversion)
	w.writeInt32(s.Aversion)
	w.writeInt64(s.EphemeralOwner)
	w.writeInt32(s.DataLength)
	w.writeInt32(s.NumChildren)
	w.writeInt64(s.Pzxid)
}

func (w *wireWriter) framed() []byte {
	body := w.buf.Bytes()
	out := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(out[:4], uint32(len(body)))
	copy(out[4:], body)
	return out
}

// decodeHandshake parses the handshake payload (after the 4-byte length prefix).
// Note: ClickHouse sets handshake_length=45 even when protocolVersion 11/12 adds
// 1 or 2 flag bytes before lastZxidSeen, so we read sequentially from r.
func decodeHandshake(firstLen int32, r io.Reader) (HandshakeRequest, error) {
	var req HandshakeRequest
	if firstLen < ClientHandshakeLen || firstLen > 256 {
		return req, fmt.Errorf("quasarkeeper: invalid handshake length %d", firstLen)
	}
	// Read protocolVersion first to determine exact extra bytes for v11/v12.
	var verBuf [4]byte
	if _, err := io.ReadFull(r, verBuf[:]); err != nil {
		return req, err
	}
	req.ProtocolVersion = int32(binary.BigEndian.Uint32(verBuf[:]))

	extra := 0
	switch req.ProtocolVersion {
	case ProtoVersionDefault:
	case ProtoVersionCompression:
		req.UseCompression = true
	case ProtoVersionXID64:
		req.UseXID64 = true
		extra = 1 // bool use_compression
	case ProtoVersionTracing:
		req.SupportsTracing = true
		extra = 2 // bool use_xid_64, bool use_compression
	default:
		return req, fmt.Errorf("quasarkeeper: unsupported handshake protocol version %d", req.ProtocolVersion)
	}

	remLen := int(firstLen) - 4 + extra
	payload := make([]byte, remLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		return req, err
	}
	wr := newWireReader(payload)

	switch req.ProtocolVersion {
	case ProtoVersionXID64:
		var err error
		if req.UseCompression, err = wr.readBool(); err != nil {
			return req, err
		}
	case ProtoVersionTracing:
		var err error
		if req.UseXID64, err = wr.readBool(); err != nil {
			return req, err
		}
		if req.UseCompression, err = wr.readBool(); err != nil {
			return req, err
		}
	}

	var err error
	if req.LastZxidSeen, err = wr.readInt64(); err != nil {
		return req, err
	}
	if req.TimeoutMs, err = wr.readInt32(); err != nil {
		return req, err
	}
	if req.SessionID, err = wr.readInt64(); err != nil {
		return req, err
	}
	pwd, err := wr.readBytes()
	if err != nil {
		return req, err
	}
	copy(req.Password[:], pwd)
	if wr.remaining() >= 1 {
		req.HasReadOnly = true
		if req.ReadOnly, err = wr.readBool(); err != nil {
			return req, err
		}
	}
	return req, nil
}

func encodeHandshakeResponse(resp HandshakeResponse) []byte {
	var w wireWriter
	w.writeInt32(resp.ProtocolVersion)
	w.writeInt32(resp.TimeoutMs)
	w.writeInt64(resp.SessionID)
	w.writeBytes(resp.Password[:])
	if resp.HasReadOnly {
		w.writeBool(resp.ReadOnly)
	}
	return w.framed()
}

// Request is a decoded ZooKeeper / ClickHouse Keeper wire request.
type Request struct {
	XID               int64          `json:"xid,omitempty"`
	Op                OpNum          `json:"op"`
	Path              string         `json:"path,omitempty"`
	Data              []byte         `json:"data,omitempty"`
	ACLs              []ACL          `json:"acls,omitempty"`
	Flags             int32          `json:"flags,omitempty"`
	Version           int32          `json:"version,omitempty"`
	Watch             bool           `json:"watch,omitempty"`
	ListFilter        ListFilterType `json:"list_filter,omitempty"`
	WithStat          bool           `json:"with_stat,omitempty"`
	WithData          bool           `json:"with_data,omitempty"`
	RemoveLimit       uint32         `json:"remove_limit,omitempty"`
	StatToCheck       *Stat          `json:"stat_to_check,omitempty"`
	AuthType          int32          `json:"auth_type,omitempty"`
	AuthScheme        string         `json:"auth_scheme,omitempty"`
	AuthData          []byte         `json:"auth_data,omitempty"`
	WatchMode         int32          `json:"watch_mode,omitempty"`
	RelativeZxid      int64          `json:"relative_zxid,omitempty"`
	DataWatches       []string       `json:"data_watches,omitempty"`
	ExistWatches      []string       `json:"exist_watches,omitempty"`
	ChildWatches      []string       `json:"child_watches,omitempty"`
	PersistWatches    []string       `json:"persist_watches,omitempty"`
	PersistRecWatches []string       `json:"persist_rec_watches,omitempty"`
	SubRequests       []Request      `json:"sub_requests,omitempty"`
}

// IsEphemeral reports whether a Create request has the ephemeral flag set.
func (r Request) IsEphemeral() bool { return (r.Flags & 1) != 0 }

// IsSequential reports whether a Create request has the sequential flag set.
func (r Request) IsSequential() bool { return (r.Flags & 2) != 0 }

// IsWriteOp reports whether an operation mutates consensus state.
func (r Request) IsWriteOp() bool {
	switch r.Op {
	case OpCreate, OpCreate2, OpCreateIfNotExists,
		OpRemove, OpTryRemove, OpRemoveRecursive,
		OpSet, OpSetACL, OpMulti, OpClose:
		return true
	default:
		return false
	}
}

// Response is a wire response to a Request.
type Response struct {
	XID         int64
	Zxid        int64
	Err         ErrorCode
	Op          OpNum
	PathCreated string
	Data        []byte
	Stat        Stat
	Children    []string
	ChildStats  []Stat
	ChildData   [][]byte
	ACLs        []ACL
	SyncPath    string
	SubResps    []Response
	MultiFailed bool
}

// WatchNotification represents an asynchronous ZooKeeper watch event.
type WatchNotification struct {
	Type  WatchEventType
	State int32
	Path  string
}

func readFrame(r io.Reader) ([]byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	n := int32(binary.BigEndian.Uint32(lenBuf[:]))
	if n < 0 || n > MaxFrameSize {
		return nil, fmt.Errorf("quasarkeeper: invalid frame length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// decodeRequest parses one framed request (excluding the 4-byte length prefix).
func decodeRequest(frame []byte, useXID64, supportsTracing bool) (Request, error) {
	wr := newWireReader(frame)
	var req Request
	if useXID64 {
		xid, err := wr.readInt64()
		if err != nil {
			return req, err
		}
		req.XID = xid
	} else {
		xid32, err := wr.readInt32()
		if err != nil {
			return req, err
		}
		req.XID = int64(xid32)
	}
	opRaw, err := wr.readInt32()
	if err != nil {
		return req, err
	}
	req.Op = OpNum(opRaw)
	if err := decodeRequestBody(&req, wr); err != nil {
		return req, err
	}
	if supportsTracing && wr.remaining() > 0 {
		// Tracing context is trailing metadata; ignore safely after request body.
		_ = wr
	}
	return req, nil
}

func decodeRequestBody(req *Request, wr *wireReader) error {
	var err error
	switch req.Op {
	case OpHeartbeat, OpClose:
		return nil
	case OpAuth:
		if req.AuthType, err = wr.readInt32(); err != nil {
			return err
		}
		if req.AuthScheme, err = wr.readString(); err != nil {
			return err
		}
		if req.AuthData, err = wr.readBytes(); err != nil {
			return err
		}
		return nil
	case OpSync:
		req.Path, err = wr.readString()
		return err
	case OpCreate, OpCreate2, OpCreateIfNotExists:
		if req.Path, err = wr.readString(); err != nil {
			return err
		}
		if req.Data, err = wr.readBytes(); err != nil {
			return err
		}
		if req.ACLs, err = wr.readACLs(); err != nil {
			return err
		}
		if req.Flags, err = wr.readInt32(); err != nil {
			return err
		}
		return nil
	case OpRemove, OpTryRemove:
		if req.Path, err = wr.readString(); err != nil {
			return err
		}
		if req.Version, err = wr.readInt32(); err != nil {
			return err
		}
		return nil
	case OpRemoveRecursive:
		if req.Path, err = wr.readString(); err != nil {
			return err
		}
		lim, err := wr.readInt32()
		if err != nil {
			return err
		}
		req.RemoveLimit = uint32(lim)
		return nil
	case OpExists, OpGet, OpSimpleList, OpList:
		if req.Path, err = wr.readString(); err != nil {
			return err
		}
		if req.Watch, err = wr.readBool(); err != nil {
			return err
		}
		return nil
	case OpFilteredList:
		if req.Path, err = wr.readString(); err != nil {
			return err
		}
		if req.Watch, err = wr.readBool(); err != nil {
			return err
		}
		ft, err := wr.readByte()
		if err != nil {
			return err
		}
		req.ListFilter = ListFilterType(ft)
		return nil
	case OpFilteredListWithStatsAndData:
		if req.Path, err = wr.readString(); err != nil {
			return err
		}
		if req.Watch, err = wr.readBool(); err != nil {
			return err
		}
		ft, err := wr.readByte()
		if err != nil {
			return err
		}
		req.ListFilter = ListFilterType(ft)
		if req.WithStat, err = wr.readBool(); err != nil {
			return err
		}
		if req.WithData, err = wr.readBool(); err != nil {
			return err
		}
		return nil
	case OpSet:
		if req.Path, err = wr.readString(); err != nil {
			return err
		}
		if req.Data, err = wr.readBytes(); err != nil {
			return err
		}
		if req.Version, err = wr.readInt32(); err != nil {
			return err
		}
		return nil
	case OpGetACL:
		req.Path, err = wr.readString()
		return err
	case OpSetACL:
		if req.Path, err = wr.readString(); err != nil {
			return err
		}
		if req.ACLs, err = wr.readACLs(); err != nil {
			return err
		}
		if req.Version, err = wr.readInt32(); err != nil {
			return err
		}
		return nil
	case OpCheck, OpCheckNotExists:
		if req.Path, err = wr.readString(); err != nil {
			return err
		}
		if req.Version, err = wr.readInt32(); err != nil {
			return err
		}
		return nil
	case OpCheckStat:
		if req.Path, err = wr.readString(); err != nil {
			return err
		}
		if req.Version, err = wr.readInt32(); err != nil {
			return err
		}
		st, err := wr.readStat()
		if err != nil {
			return err
		}
		req.StatToCheck = &st
		return nil
	case OpCheckWatch, OpRemoveWatch, OpAddWatch:
		if req.Path, err = wr.readString(); err != nil {
			return err
		}
		if req.WatchMode, err = wr.readInt32(); err != nil {
			return err
		}
		return nil
	case OpSetWatch:
		if req.RelativeZxid, err = wr.readInt64(); err != nil {
			return err
		}
		if req.DataWatches, err = wr.readStrings(); err != nil {
			return err
		}
		if req.ExistWatches, err = wr.readStrings(); err != nil {
			return err
		}
		if req.ChildWatches, err = wr.readStrings(); err != nil {
			return err
		}
		return nil
	case OpSetWatch2:
		if req.RelativeZxid, err = wr.readInt64(); err != nil {
			return err
		}
		if req.DataWatches, err = wr.readStrings(); err != nil {
			return err
		}
		if req.ExistWatches, err = wr.readStrings(); err != nil {
			return err
		}
		if req.ChildWatches, err = wr.readStrings(); err != nil {
			return err
		}
		if req.PersistWatches, err = wr.readStrings(); err != nil {
			return err
		}
		if req.PersistRecWatches, err = wr.readStrings(); err != nil {
			return err
		}
		return nil
	case OpMulti, OpMultiRead:
		for {
			opRaw, err := wr.readInt32()
			if err != nil {
				return err
			}
			done, err := wr.readBool()
			if err != nil {
				return err
			}
			if _, err := wr.readInt32(); err != nil { // err field (-1)
				return err
			}
			if done {
				return nil
			}
			sub := Request{Op: OpNum(opRaw)}
			if err := decodeRequestBody(&sub, wr); err != nil {
				return err
			}
			req.SubRequests = append(req.SubRequests, sub)
		}
	default:
		return fmt.Errorf("quasarkeeper: unsupported op %d", req.Op)
	}
}

func encodeResponse(resp Response, useXID64 bool) []byte {
	var w wireWriter
	if useXID64 {
		w.writeInt64(resp.XID)
	} else {
		w.writeInt32(int32(resp.XID))
	}
	w.writeInt64(resp.Zxid)
	w.writeInt32(int32(resp.Err))
	if resp.Err == ErrZOK {
		encodeResponseBody(&w, resp)
	}
	return w.framed()
}

func encodeResponseBody(w *wireWriter, resp Response) {
	switch resp.Op {
	case OpHeartbeat, OpAuth, OpRemove, OpTryRemove, OpRemoveRecursive,
		OpCheck, OpCheckNotExists, OpCheckStat,
		OpCheckWatch, OpRemoveWatch, OpAddWatch, OpSetWatch, OpSetWatch2, OpClose:
		// Empty body on ZOK.
	case OpError:
		w.writeInt32(int32(resp.Err))
	case OpSync:
		w.writeString(resp.SyncPath)
	case OpCreate, OpCreateIfNotExists:
		w.writeString(resp.PathCreated)
	case OpCreate2:
		w.writeString(resp.PathCreated)
		w.writeStat(resp.Stat)
	case OpExists, OpSet, OpSetACL:
		w.writeStat(resp.Stat)
	case OpGet:
		w.writeBytes(resp.Data)
		w.writeStat(resp.Stat)
	case OpGetACL:
		w.writeACLs(resp.ACLs)
		w.writeStat(resp.Stat)
	case OpSimpleList:
		w.writeStrings(resp.Children)
	case OpList, OpFilteredList:
		w.writeStrings(resp.Children)
		w.writeStat(resp.Stat)
	case OpFilteredListWithStatsAndData:
		w.writeStrings(resp.Children)
		w.writeStat(resp.Stat)
		w.writeInt32(int32(len(resp.ChildStats)))
		for _, st := range resp.ChildStats {
			w.writeStat(st)
		}
		w.writeInt32(int32(len(resp.ChildData)))
		for _, d := range resp.ChildData {
			w.writeBytes(d)
		}
	case OpMulti, OpMultiRead:
		for _, sub := range resp.SubResps {
			w.writeInt32(int32(sub.Op))
			w.writeBool(false)
			w.writeInt32(int32(sub.Err))
			if sub.Err == ErrZOK || sub.Op == OpError {
				encodeResponseBody(w, sub)
			}
		}
		// Multi footer: op=-1, done=true, err=-1
		w.writeInt32(int32(OpError))
		w.writeBool(true)
		w.writeInt32(-1)
	}
}

func encodeWatchNotification(n WatchNotification, useXID64 bool) []byte {
	var w wireWriter
	if useXID64 {
		w.writeInt64(WatchXID)
	} else {
		w.writeInt32(int32(WatchXID))
	}
	w.writeInt64(-1) // watch zxid is always -1
	w.writeInt32(int32(ErrZOK))
	w.writeInt32(int32(n.Type))
	w.writeInt32(n.State)
	w.writeString(n.Path)
	return w.framed()
}

// ErrUnsupportedCompression is returned internally when a client asks for LZ4
// wire compression so the server rejects with ProtoVersionReject (42) and
// ClickHouse automatically retries uncompressed.
var ErrUnsupportedCompression = errors.New("quasarkeeper: wire compression disabled")
