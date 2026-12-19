// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasarkeeper

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultMinSessionTimeoutMs = 2000
	defaultMaxSessionTimeoutMs = 120000
	defaultSessionTimeoutMs    = 30000
)

// ServerConfig configures the ZooKeeper / ClickHouse Keeper binary wire server.
type ServerConfig struct {
	ClientAddr          string // e.g. ":9181" or "127.0.0.1:0"
	MinSessionTimeoutMs int32
	MaxSessionTimeoutMs int32
	Engine              EngineConfig
	Logger              *slog.Logger
}

// Server exposes the ZooKeeper / ClickHouse Keeper binary protocol (and 4LW
// commands) backed by a Native Go Quasar PQ consensus Engine. Zero Raft.
type Server struct {
	cfg     ServerConfig
	engine  *Engine
	logger  *slog.Logger
	nodeSeq uint64

	ln     net.Listener
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu          sync.Mutex
	conns       map[net.Conn]struct{}
	closed      bool
	nextSession atomic.Int64

	packetsRecv atomic.Int64
	packetsSent atomic.Int64
	startedAt   time.Time
}

// NewServer constructs a Quasar Keeper Server and its underlying Quasar Engine.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.ClientAddr == "" {
		cfg.ClientAddr = ":9181"
	}
	if cfg.MinSessionTimeoutMs <= 0 {
		cfg.MinSessionTimeoutMs = defaultMinSessionTimeoutMs
	}
	if cfg.MaxSessionTimeoutMs <= 0 {
		cfg.MaxSessionTimeoutMs = defaultMaxSessionTimeoutMs
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Engine.Logger == nil {
		cfg.Engine.Logger = cfg.Logger
	}

	eng, err := NewEngine(cfg.Engine)
	if err != nil {
		return nil, err
	}

	// Derive a unique positive 16-bit node prefix for session IDs from rank.
	var rank uint64 = 1
	for i, id := range eng.ValOrder() {
		if id == cfg.Engine.NodeID {
			rank = uint64(i + 1)
			break
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		cfg:       cfg,
		engine:    eng,
		logger:    cfg.Logger,
		nodeSeq:   rank,
		ctx:       ctx,
		cancel:    cancel,
		conns:     make(map[net.Conn]struct{}),
		startedAt: time.Now(),
	}
	return s, nil
}

// Start binds the TCP :9181 listener and starts the Quasar consensus Engine.
func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.cfg.ClientAddr)
	if err != nil {
		return fmt.Errorf("quasarkeeper: listen %s: %w", s.cfg.ClientAddr, err)
	}
	s.ln = ln

	if err := s.engine.Start(); err != nil {
		_ = ln.Close()
		return err
	}

	s.wg.Add(1)
	go s.acceptLoop()
	return nil
}

// Addr returns the bound TCP client address (useful when ClientAddr is ":0").
func (s *Server) Addr() string {
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

// Engine returns the underlying Quasar consensus Engine.
func (s *Server) Engine() *Engine { return s.engine }

// Close stops accepting connections, closes active client sockets, and stops
// the Quasar Engine cleanly with zero leaked goroutines.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()

	s.cancel()
	if s.ln != nil {
		_ = s.ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	s.engine.Stop()
	return nil
}

func (s *Server) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			select {
			case <-s.ctx.Done():
				return
			default:
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.conns[conn] = struct{}{}
		s.mu.Unlock()

		s.wg.Add(1)
		go s.serveConn(conn)
	}
}

type clientConn struct {
	conn            net.Conn
	writeMu         sync.Mutex
	sessionID       int64
	timeoutMs       int32
	useXID64        bool
	supportsTracing bool
	closed          atomic.Bool
}

func (c *clientConn) writeRaw(b []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return net.ErrClosed
	}
	_, err := c.conn.Write(b)
	return err
}

func (s *Server) serveConn(rawConn net.Conn) {
	defer s.wg.Done()
	defer func() {
		s.mu.Lock()
		delete(s.conns, rawConn)
		s.mu.Unlock()
		_ = rawConn.Close()
	}()

	// Peek first 4 bytes to distinguish 4-letter word admin commands from binary handshake.
	var first4 [4]byte
	_ = rawConn.SetReadDeadline(time.Now().Add(15 * time.Second))
	if _, err := io.ReadFull(rawConn, first4[:]); err != nil {
		return
	}
	if isFourLetterWord(first4) {
		s.handleFourLetterWord(rawConn, string(first4[:]))
		return
	}

	firstLen := int32(binary.BigEndian.Uint32(first4[:]))
	hsReq, err := decodeHandshake(firstLen, rawConn)
	if err != nil {
		return
	}
	_ = rawConn.SetReadDeadline(time.Time{})

	// If ClickHouse requests LZ4 compression, reply with ProtoVersionReject (42)
	// so ClickHouse ZooKeeperImpl immediately retries uncompressed cleanly.
	if hsReq.UseCompression {
		rej := encodeHandshakeResponse(HandshakeResponse{
			ProtocolVersion: ProtoVersionReject,
			TimeoutMs:       hsReq.TimeoutMs,
			HasReadOnly:     hsReq.HasReadOnly,
		})
		_, _ = rawConn.Write(rej)
		return
	}

	timeoutMs := hsReq.TimeoutMs
	if timeoutMs <= 0 {
		timeoutMs = defaultSessionTimeoutMs
	}
	if timeoutMs < s.cfg.MinSessionTimeoutMs {
		timeoutMs = s.cfg.MinSessionTimeoutMs
	}
	if timeoutMs > s.cfg.MaxSessionTimeoutMs {
		timeoutMs = s.cfg.MaxSessionTimeoutMs
	}

	// Ensure Quasar quorum is healthy before accepting a session; if unhealthy,
	// fail closed with ProtoVersionReject so ClickHouse fails over to another node.
	if !s.engine.Status().QuorumHealthy {
		// Wait briefly for initial election on cold start.
		wctx, wcancel := context.WithTimeout(s.ctx, 2*time.Second)
		_, werr := s.engine.WaitForLeader(wctx)
		wcancel()
		if werr != nil {
			rej := encodeHandshakeResponse(HandshakeResponse{
				ProtocolVersion: ProtoVersionReject,
				TimeoutMs:       timeoutMs,
				HasReadOnly:     hsReq.HasReadOnly,
			})
			_, _ = rawConn.Write(rej)
			return
		}
	}

	sid := hsReq.SessionID
	var passwd [PasswordLength]byte
	if sid == 0 || !s.engine.Tree().SessionExists(sid) {
		sid = s.allocateSessionID()
		_, _ = rand.Read(passwd[:])
		cctx, ccancel := context.WithTimeout(s.ctx, 5*time.Second)
		_, cerr := s.engine.Submit(cctx, Mutation{
			Kind:      MutSessionCreate,
			SessionID: sid,
			TimeoutMs: timeoutMs,
			Password:  passwd,
		})
		ccancel()
		if cerr != nil {
			rej := encodeHandshakeResponse(HandshakeResponse{
				ProtocolVersion: ProtoVersionReject,
				TimeoutMs:       timeoutMs,
				HasReadOnly:     hsReq.HasReadOnly,
			})
			_, _ = rawConn.Write(rej)
			return
		}
	} else {
		passwd = hsReq.Password
		s.engine.touchSession(sid)
	}

	cc := &clientConn{
		conn:            rawConn,
		sessionID:       sid,
		timeoutMs:       timeoutMs,
		useXID64:        hsReq.UseXID64,
		supportsTracing: hsReq.SupportsTracing,
	}

	// Register watch delivery sink for this session BEFORE completing handshake.
	s.engine.watches.registerSession(sid, func(n WatchNotification) {
		frame := encodeWatchNotification(n, cc.useXID64)
		if err := cc.writeRaw(frame); err == nil {
			s.packetsSent.Add(1)
		}
	})
	defer func() {
		cc.closed.Store(true)
		s.engine.watches.unregisterSession(sid)
	}()

	hsResp := encodeHandshakeResponse(HandshakeResponse{
		ProtocolVersion: hsReq.ProtocolVersion,
		TimeoutMs:       timeoutMs,
		SessionID:       sid,
		Password:        passwd,
		HasReadOnly:     hsReq.HasReadOnly,
		ReadOnly:        false,
	})
	if err := cc.writeRaw(hsResp); err != nil {
		return
	}

	readDeadlineDur := time.Duration(timeoutMs) * time.Millisecond * 2
	if readDeadlineDur < 5*time.Second {
		readDeadlineDur = 5 * time.Second
	}

	for {
		_ = rawConn.SetReadDeadline(time.Now().Add(readDeadlineDur))
		frame, err := readFrame(rawConn)
		if err != nil {
			return
		}
		s.packetsRecv.Add(1)
		s.engine.touchSession(sid)

		req, err := decodeRequest(frame, cc.useXID64, cc.supportsTracing)
		if err != nil {
			return
		}

		if req.Op == OpClose {
			// Expire session & ephemerals atomically via Quasar, then close
			// without writing a CloseResponse (matches ClickHouse ZooKeeperImpl).
			cctx, ccancel := context.WithTimeout(s.ctx, 3*time.Second)
			_, _ = s.engine.Submit(cctx, Mutation{
				Kind:      MutSessionExpire,
				SessionID: sid,
			})
			ccancel()
			return
		}

		resp := s.dispatchRequest(cc, req)
		out := encodeResponse(resp, cc.useXID64)
		if err := cc.writeRaw(out); err != nil {
			return
		}
		s.packetsSent.Add(1)
	}
}

func (s *Server) dispatchRequest(cc *clientConn, req Request) Response {
	zxid := s.engine.Tree().Zxid()
	switch req.Op {
	case OpHeartbeat:
		return Response{XID: req.XID, Zxid: zxid, Err: ErrZOK, Op: OpHeartbeat}

	case OpAuth:
		return Response{XID: req.XID, Zxid: zxid, Err: ErrZOK, Op: OpAuth}

	case OpSync:
		// Sync ensures local tree has caught up with the Quasar leader.
		st := s.engine.Status()
		if !st.IsLeader && st.LeaderID != "" {
			_ = s.engine.syncFromPeer(s.ctx, st.LeaderID)
		}
		return Response{XID: req.XID, Zxid: s.engine.Tree().Zxid(), Err: ErrZOK, Op: OpSync, SyncPath: req.Path}

	case OpCheckWatch:
		if s.engine.watches.checkWatch(cc.sessionID, req.Path, req.WatchMode) {
			return Response{XID: req.XID, Zxid: zxid, Err: ErrZOK, Op: OpCheckWatch}
		}
		return Response{XID: req.XID, Zxid: zxid, Err: ErrZNoWatcher, Op: OpCheckWatch}

	case OpRemoveWatch:
		if s.engine.watches.removeWatch(cc.sessionID, req.Path, req.WatchMode) {
			return Response{XID: req.XID, Zxid: zxid, Err: ErrZOK, Op: OpRemoveWatch}
		}
		return Response{XID: req.XID, Zxid: zxid, Err: ErrZNoWatcher, Op: OpRemoveWatch}

	case OpAddWatch:
		path, ok := normalizePath(req.Path)
		if !ok {
			return Response{XID: req.XID, Zxid: zxid, Err: ErrZBadArguments, Op: OpAddWatch}
		}
		s.engine.watches.addPersistentWatch(cc.sessionID, path, req.WatchMode == AddWatchPersistentRecursive)
		return Response{XID: req.XID, Zxid: zxid, Err: ErrZOK, Op: OpAddWatch}

	case OpSetWatch, OpSetWatch2:
		for _, p := range req.DataWatches {
			if np, ok := normalizePath(p); ok {
				s.engine.watches.addDataWatch(cc.sessionID, np)
			}
		}
		for _, p := range req.ExistWatches {
			if np, ok := normalizePath(p); ok {
				s.engine.watches.addDataWatch(cc.sessionID, np)
			}
		}
		for _, p := range req.ChildWatches {
			if np, ok := normalizePath(p); ok {
				s.engine.watches.addChildWatch(cc.sessionID, np)
			}
		}
		for _, p := range req.PersistWatches {
			if np, ok := normalizePath(p); ok {
				s.engine.watches.addPersistentWatch(cc.sessionID, np, false)
			}
		}
		for _, p := range req.PersistRecWatches {
			if np, ok := normalizePath(p); ok {
				s.engine.watches.addPersistentWatch(cc.sessionID, np, true)
			}
		}
		return Response{XID: req.XID, Zxid: zxid, Err: ErrZOK, Op: req.Op}

	case OpExists, OpGet, OpGetACL, OpSimpleList, OpList,
		OpFilteredList, OpFilteredListWithStatsAndData, OpMultiRead,
		OpCheck, OpCheckNotExists, OpCheckStat:
		rctx, rcancel := context.WithTimeout(s.ctx, 3*time.Second)
		rerr := s.engine.EnsureLinearizableRead(rctx)
		rcancel()
		if rerr != nil {
			code := ErrZConnectionLoss
			if errors.Is(rerr, context.DeadlineExceeded) {
				code = ErrZOperationTimeout
			}
			return Response{XID: req.XID, Zxid: s.engine.Tree().Zxid(), Err: code, Op: req.Op}
		}
		resp, _ := s.engine.Tree().ReadWithWatches(req, func(specs []WatchSpec) {
			for _, ws := range specs {
				switch ws.Kind {
				case WatchData:
					s.engine.watches.addDataWatch(cc.sessionID, ws.Path)
				case WatchChild:
					s.engine.watches.addChildWatch(cc.sessionID, ws.Path)
				}
			}
		})
		return resp

	case OpCreate, OpCreate2, OpCreateIfNotExists,
		OpRemove, OpTryRemove, OpRemoveRecursive,
		OpSet, OpSetACL, OpMulti:
		reqCopy := req
		rctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
		defer cancel()
		resp, err := s.engine.Submit(rctx, Mutation{
			Kind:      MutRequest,
			SessionID: cc.sessionID,
			Request:   &reqCopy,
		})
		if err != nil {
			code := ErrZConnectionLoss
			if errors.Is(err, context.DeadlineExceeded) {
				code = ErrZOperationTimeout
			}
			return Response{XID: req.XID, Zxid: s.engine.Tree().Zxid(), Err: code, Op: req.Op}
		}
		resp.XID = req.XID
		return resp

	default:
		return Response{XID: req.XID, Zxid: zxid, Err: ErrZUnimplemented, Op: req.Op}
	}
}

func (s *Server) allocateSessionID() int64 {
	seq := s.nextSession.Add(1)
	// Positive 64-bit session ID partitioned by node rank + timestamp bits + seq.
	ts := uint64(time.Now().UnixMilli()) & 0xFFFFFFFF
	id := int64(((s.nodeSeq & 0x7FFF) << 48) | ((ts & 0xFFFF) << 32) | (uint64(seq) & 0xFFFFFFFF))
	if id <= 0 {
		id = seq
	}
	return id
}

func (s *Server) handleFourLetterWord(conn net.Conn, cmd string) {
	st := s.engine.Status()
	znodes, ephs, approxBytes := s.engine.Tree().Stats()
	watches := s.engine.watches.count()
	s.mu.Lock()
	aliveConns := len(s.conns)
	s.mu.Unlock()

	role := "follower"
	if st.Validators == 1 {
		role = "standalone"
	} else if st.IsLeader {
		role = "leader"
	} else if !st.QuorumHealthy {
		role = "observer"
	}

	var out string
	switch cmd {
	case "ruok":
		if st.QuorumHealthy {
			out = "imok"
		} else {
			out = "notok"
		}
	case "isro":
		if st.QuorumHealthy {
			out = "rw"
		} else {
			out = "ro"
		}
	case "mntr":
		var b strings.Builder
		fmt.Fprintf(&b, "zk_version\thanzo-quasarkeeper-v1.0.0\n")
		fmt.Fprintf(&b, "zk_server_state\t%s\n", role)
		fmt.Fprintf(&b, "zk_znode_count\t%d\n", znodes)
		fmt.Fprintf(&b, "zk_watch_count\t%d\n", watches)
		fmt.Fprintf(&b, "zk_ephemerals_count\t%d\n", ephs)
		fmt.Fprintf(&b, "zk_approximate_data_size\t%d\n", approxBytes)
		fmt.Fprintf(&b, "zk_num_alive_connections\t%d\n", aliveConns)
		fmt.Fprintf(&b, "zk_packets_received\t%d\n", s.packetsRecv.Load())
		fmt.Fprintf(&b, "zk_packets_sent\t%d\n", s.packetsSent.Load())
		fmt.Fprintf(&b, "zk_outstanding_requests\t0\n")
		fmt.Fprintf(&b, "zk_quasar_epoch\t%d\n", st.Epoch)
		fmt.Fprintf(&b, "zk_quasar_height\t%d\n", st.Height)
		fmt.Fprintf(&b, "zk_quasar_validators\t%d\n", st.Validators)
		fmt.Fprintf(&b, "zk_quasar_threshold\t%d\n", st.Threshold)
		fmt.Fprintf(&b, "zk_quasar_pure_pq\t%t\n", st.PurePQ)
		fmt.Fprintf(&b, "zk_quasar_crypto\t%s\n", st.Crypto)
		fmt.Fprintf(&b, "zk_quasar_state_hash\t%s\n", st.StateHash)
		out = b.String()
	case "stat", "srvr":
		out = fmt.Sprintf(
			"Hanzo Quasar Keeper v1.0.0 (Quasar BLS-12-381+ML-DSA-65 / Pure-PQ ZAP, ZERO Raft)\n"+
				"Received: %d\nSent: %d\nConnections: %d\nOutstanding: 0\n"+
				"Zxid: 0x%x\nMode: %s\nNode count: %d\nQuasar epoch: %d\nQuasar height: %d\n",
			s.packetsRecv.Load(), s.packetsSent.Load(), aliveConns,
			st.Zxid, role, znodes, st.Epoch, st.Height,
		)
	case "wchs":
		out = fmt.Sprintf("%d connections watching\nTotal watches:%d\n", aliveConns, watches)
	case "conf":
		out = fmt.Sprintf("clientPort=%s\nzapAddr=%s\nnodeId=%s\nvalidators=%d\nthreshold=%d\nconsensus=quasar\n",
			s.Addr(), s.cfg.Engine.ZAPAddr, st.NodeID, st.Validators, st.Threshold)
	case "api_":
		out = "1\n"
	default:
		out = fmt.Sprintf("Hanzo Quasar Keeper (%s) mode=%s zxid=0x%x\n", cmd, role, st.Zxid)
	}
	_, _ = conn.Write([]byte(out))
}
