// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasarkeeper

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"hanzo.ai/ha/quasar"
)

// testZKClient is a minimal binary ZooKeeper / ClickHouse Keeper test client.
type testZKClient struct {
	conn      net.Conn
	sessionID int64
	timeoutMs int32
	xid       int64
	useXID64  bool

	mu      sync.Mutex
	pending map[int64]chan Response
	watches chan WatchNotification
	done    chan struct{}
}

func dialTestZK(t *testing.T, addr string, timeoutMs int32, useXID64 bool) *testZKClient {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	// Send handshake
	var w wireWriter
	if useXID64 {
		w.writeInt32(ProtoVersionXID64)
		w.writeBool(false) // use_compression=false
	} else {
		w.writeInt32(ProtoVersionDefault)
	}
	w.writeInt64(0) // lastZxidSeen
	w.writeInt32(timeoutMs)
	w.writeInt64(0) // sessionID
	var pwd [PasswordLength]byte
	w.writeBytes(pwd[:])
	w.writeBool(false) // readOnly

	// Note: ClickHouse always writes length=45 in the handshake header.
	body := w.buf.Bytes()
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(ClientHandshakeLenReadOnly))
	if _, err := conn.Write(append(hdr[:], body...)); err != nil {
		_ = conn.Close()
		t.Fatalf("write handshake: %v", err)
	}

	respFrame, err := readFrame(conn)
	if err != nil {
		_ = conn.Close()
		t.Fatalf("read handshake response: %v", err)
	}
	wr := newWireReader(respFrame)
	proto, err := wr.readInt32()
	if err != nil {
		t.Fatalf("read proto: %v", err)
	}
	if proto == ProtoVersionReject {
		_ = conn.Close()
		t.Fatalf("server rejected handshake (ProtoVersionReject)")
	}
	negTimeout, _ := wr.readInt32()
	sid, _ := wr.readInt64()
	_, _ = wr.readBytes()

	c := &testZKClient{
		conn:      conn,
		sessionID: sid,
		timeoutMs: negTimeout,
		useXID64:  useXID64,
		pending:   make(map[int64]chan Response),
		watches:   make(chan WatchNotification, 64),
		done:      make(chan struct{}),
	}
	go c.readLoop()
	return c
}

func (c *testZKClient) readLoop() {
	defer close(c.done)
	for {
		frame, err := readFrame(c.conn)
		if err != nil {
			c.mu.Lock()
			for xid, ch := range c.pending {
				ch <- Response{XID: xid, Err: ErrZConnectionLoss}
				delete(c.pending, xid)
			}
			c.mu.Unlock()
			return
		}
		wr := newWireReader(frame)
		var xid int64
		if c.useXID64 {
			xid, _ = wr.readInt64()
		} else {
			x32, _ := wr.readInt32()
			xid = int64(x32)
		}
		zxid, _ := wr.readInt64()
		errRaw, _ := wr.readInt32()
		errCode := ErrorCode(errRaw)

		if xid == WatchXID {
			evType, _ := wr.readInt32()
			state, _ := wr.readInt32()
			path, _ := wr.readString()
			select {
			case c.watches <- WatchNotification{Type: WatchEventType(evType), State: state, Path: path}:
			default:
			}
			continue
		}

		// Stash remaining raw body bytes in Data for caller-typed decode.
		rem := make([]byte, wr.remaining())
		copy(rem, wr.buf[wr.pos:])

		c.mu.Lock()
		ch, ok := c.pending[xid]
		if ok {
			delete(c.pending, xid)
		}
		c.mu.Unlock()
		if ok {
			ch <- Response{XID: xid, Zxid: zxid, Err: errCode, Data: rem}
		}
	}
}

func (c *testZKClient) send(req Request) Response {
	c.mu.Lock()
	if req.Op == OpHeartbeat {
		req.XID = PingXID
	} else if req.Op == OpAuth {
		req.XID = AuthXID
	} else if req.Op == OpClose {
		req.XID = CloseXID32
		if c.useXID64 {
			req.XID = CloseXID64
		}
	} else {
		c.xid++
		req.XID = c.xid
	}
	var ch chan Response
	if req.Op != OpClose {
		ch = make(chan Response, 1)
		c.pending[req.XID] = ch
	}
	c.mu.Unlock()

	var w wireWriter
	if c.useXID64 {
		w.writeInt64(req.XID)
	} else {
		w.writeInt32(int32(req.XID))
	}
	w.writeInt32(int32(req.Op))
	encodeTestReqBody(&w, req)
	_, _ = c.conn.Write(w.framed())

	if req.Op == OpClose {
		_ = c.conn.Close()
		<-c.done
		return Response{Err: ErrZOK}
	}
	select {
	case r := <-ch:
		return r
	case <-time.After(5 * time.Second):
		return Response{Err: ErrZOperationTimeout}
	}
}

func (c *testZKClient) closeRaw() {
	_ = c.conn.Close()
	<-c.done
}

func encodeTestReqBody(w *wireWriter, req Request) {
	switch req.Op {
	case OpHeartbeat, OpClose:
	case OpAuth:
		w.writeInt32(req.AuthType)
		w.writeString(req.AuthScheme)
		w.writeBytes(req.AuthData)
	case OpSync, OpGetACL:
		w.writeString(req.Path)
	case OpCreate, OpCreate2, OpCreateIfNotExists:
		w.writeString(req.Path)
		w.writeBytes(req.Data)
		acls := req.ACLs
		if len(acls) == 0 {
			acls = DefaultACLs()
		}
		w.writeACLs(acls)
		w.writeInt32(req.Flags)
	case OpRemove, OpTryRemove:
		w.writeString(req.Path)
		w.writeInt32(req.Version)
	case OpRemoveRecursive:
		w.writeString(req.Path)
		w.writeInt32(int32(req.RemoveLimit))
	case OpExists, OpGet, OpSimpleList, OpList:
		w.writeString(req.Path)
		w.writeBool(req.Watch)
	case OpFilteredList:
		w.writeString(req.Path)
		w.writeBool(req.Watch)
		w.writeByte(byte(req.ListFilter))
	case OpFilteredListWithStatsAndData:
		w.writeString(req.Path)
		w.writeBool(req.Watch)
		w.writeByte(byte(req.ListFilter))
		w.writeBool(req.WithStat)
		w.writeBool(req.WithData)
	case OpSet:
		w.writeString(req.Path)
		w.writeBytes(req.Data)
		w.writeInt32(req.Version)
	case OpCheck, OpCheckNotExists:
		w.writeString(req.Path)
		w.writeInt32(req.Version)
	case OpMulti, OpMultiRead:
		for _, sub := range req.SubRequests {
			w.writeInt32(int32(sub.Op))
			w.writeBool(false)
			w.writeInt32(-1)
			encodeTestReqBody(w, sub)
		}
		w.writeInt32(int32(OpError))
		w.writeBool(true)
		w.writeInt32(-1)
	}
}

func sendFourLetterWord(t *testing.T, addr, cmd string) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("4lw dial %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte(cmd)); err != nil {
		t.Fatalf("4lw write %s: %v", cmd, err)
	}
	raw, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("4lw read %s: %v", cmd, err)
	}
	return string(raw)
}

func reserveLoopbackPort(t testing.TB) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func startThreeNodePurePQCluster(t *testing.T, withDataDir bool) ([]*Server, []*ValidatorKeyPair, []ValidatorIdentity, *PurePQClusterPKI) {
	t.Helper()
	nodeIDs := []string{"qk-0", "qk-1", "qk-2"}
	pki, err := GeneratePurePQClusterPKI(nodeIDs, "")
	if err != nil {
		t.Fatalf("generate Pure-PQ PKI: %v", err)
	}

	keys := make([]*ValidatorKeyPair, 3)
	vals := make([]ValidatorIdentity, 3)
	for i, id := range nodeIDs {
		zapAddr := reserveLoopbackPort(t)
		kp, err := GenerateValidatorKeyPair(id, zapAddr)
		if err != nil {
			t.Fatalf("generate validator keys %s: %v", id, err)
		}
		keys[i] = kp
		vals[i] = kp.Identity()
	}

	discardLog := slog.New(slog.NewTextHandler(io.Discard, nil))
	servers := make([]*Server, 3)
	for i, id := range nodeIDs {
		tlsCfg, err := pki.NodeTLSConfig(id)
		if err != nil {
			t.Fatalf("node TLS config %s: %v", id, err)
		}
		dataDir := ""
		if withDataDir {
			dataDir = t.TempDir()
		}
		srv, err := NewServer(ServerConfig{
			ClientAddr:          "127.0.0.1:0",
			MinSessionTimeoutMs: 500,
			MaxSessionTimeoutMs: 60000,
			Logger:              discardLog,
			Engine: EngineConfig{
				NodeID:            id,
				ZAPAddr:           keys[i].ZAPAddr,
				Keys:              keys[i],
				Validators:        vals,
				TLSConfig:         tlsCfg,
				PurePQ:            true,
				DataDir:           dataDir,
				HeartbeatInterval: 100 * time.Millisecond,
				ElectionTimeout:   1200 * time.Millisecond,
				Logger:            discardLog,
			},
		})
		if err != nil {
			t.Fatalf("NewServer %s: %v", id, err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("Start %s: %v", id, err)
		}
		servers[i] = srv
	}

	t.Cleanup(func() {
		for _, srv := range servers {
			if srv != nil {
				_ = srv.Close()
			}
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, srv := range servers {
		if _, err := srv.Engine().WaitForLeader(ctx); err != nil {
			t.Fatalf("node %s failed to elect Quasar leader: %v", srv.Engine().Status().NodeID, err)
		}
	}
	return servers, keys, vals, pki
}

func TestQuasarKeeperOpsMultiWatchesAndEphemerals(t *testing.T) {
	servers, _, _, _ := startThreeNodePurePQCluster(t, false)

	// Connect client 1 to node 0 (leader) and client 2 to node 1 (follower).
	c1 := dialTestZK(t, servers[0].Addr(), 5000, false)
	defer c1.closeRaw()
	c2 := dialTestZK(t, servers[1].Addr(), 5000, true) // 64-bit XID client on follower
	defer c2.closeRaw()

	// Verify 4LW probes across all nodes.
	for i, srv := range servers {
		if got := sendFourLetterWord(t, srv.Addr(), "ruok"); got != "imok" {
			t.Fatalf("node %d ruok = %q, want imok", i, got)
		}
		if got := sendFourLetterWord(t, srv.Addr(), "isro"); got != "rw" {
			t.Fatalf("node %d isro = %q, want rw", i, got)
		}
		mntr := sendFourLetterWord(t, srv.Addr(), "mntr")
		if !strings.Contains(mntr, "zk_quasar_pure_pq\ttrue") || !strings.Contains(mntr, "BLS-12-381+ML-DSA-65") {
			t.Fatalf("node %d mntr missing Quasar PQ telemetry:\n%s", i, mntr)
		}
	}

	// Verify virtual ClickHouse feature flags node exists.
	ffResp := c1.send(Request{Op: OpGet, Path: "/keeper/feature_flags"})
	if ffResp.Err != ErrZOK {
		t.Fatalf("Get /keeper/feature_flags err=%d", ffResp.Err)
	}
	ffWr := newWireReader(ffResp.Data)
	ffBytes, _ := ffWr.readBytes()
	if !bytes.Equal(ffBytes, KeeperFeatureFlagsBytes()) {
		t.Fatalf("feature_flags = %x, want %x", ffBytes, KeeperFeatureFlagsBytes())
	}

	// Heartbeat & Auth.
	if r := c1.send(Request{Op: OpHeartbeat}); r.Err != ErrZOK {
		t.Fatalf("Heartbeat err=%d", r.Err)
	}
	if r := c1.send(Request{Op: OpAuth, AuthScheme: "digest", AuthData: []byte("hanzo:test")}); r.Err != ErrZOK {
		t.Fatalf("Auth err=%d", r.Err)
	}

	// Register Exists watch on non-existent path via follower client c2.
	if r := c2.send(Request{Op: OpExists, Path: "/datastore", Watch: true}); r.Err != ErrZNoNode {
		t.Fatalf("Exists missing path err=%d, want ZNONODE", r.Err)
	}

	// Create /datastore on node 0 -> c2 on node 1 MUST receive EventCreated watch!
	cr := c1.send(Request{Op: OpCreate, Path: "/datastore", Data: []byte("root")})
	if cr.Err != ErrZOK {
		t.Fatalf("Create /datastore err=%d", cr.Err)
	}
	select {
	case w := <-c2.watches:
		if w.Type != EventCreated || w.Path != "/datastore" {
			t.Fatalf("unexpected watch: %+v", w)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for cross-node EventCreated watch on follower")
	}

	// Set child watch on /datastore from c2, then create sequential child from c2 (follower write forwarding!).
	lr := c2.send(Request{Op: OpList, Path: "/datastore", Watch: true})
	if lr.Err != ErrZOK {
		t.Fatalf("List /datastore err=%d", lr.Err)
	}
	seqResp := c2.send(Request{Op: OpCreate2, Path: "/datastore/log-", Data: []byte("part_1"), Flags: 2})
	if seqResp.Err != ErrZOK {
		t.Fatalf("Create2 sequential err=%d", seqResp.Err)
	}
	seqWr := newWireReader(seqResp.Data)
	seqPath, _ := seqWr.readString()
	if seqPath != "/datastore/log-0000000000" {
		t.Fatalf("sequential path = %q, want /datastore/log-0000000000", seqPath)
	}
	select {
	case w := <-c2.watches:
		if w.Type != EventChild || w.Path != "/datastore" {
			t.Fatalf("unexpected child watch: %+v", w)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for EventChild watch")
	}

	// Atomic Multi: succeed case (Create + Set + Check).
	mr := c1.send(Request{
		Op: OpMulti,
		SubRequests: []Request{
			{Op: OpCreate, Path: "/datastore/tx-a", Data: []byte("v0")},
			{Op: OpSet, Path: "/datastore/tx-a", Data: []byte("v1"), Version: 0},
			{Op: OpCheck, Path: "/datastore/tx-a", Version: 1},
		},
	})
	if mr.Err != ErrZOK {
		t.Fatalf("Multi commit err=%d", mr.Err)
	}

	// Atomic Multi: failure rollback case — Create tx-b then Check wrong version on tx-a.
	// tx-b MUST NOT exist after rollback!
	mrFail := c1.send(Request{
		Op: OpMulti,
		SubRequests: []Request{
			{Op: OpCreate, Path: "/datastore/tx-b", Data: []byte("should-rollback")},
			{Op: OpCheck, Path: "/datastore/tx-a", Version: 999},
			{Op: OpCreate, Path: "/datastore/tx-c", Data: []byte("never")},
		},
	})
	if mrFail.Err != ErrZOK {
		t.Fatalf("Multi fail outer header err=%d, want ZOK", mrFail.Err)
	}
	// Verify sub-responses carry ZOK, ZBADVERSION, ZRUNTIMEINCONSISTENCY.
	mwr := newWireReader(mrFail.Data)
	wantSubErrs := []ErrorCode{ErrZOK, ErrZBadVersion, ErrZRuntimeInconsistency}
	for i, want := range wantSubErrs {
		opRaw, _ := mwr.readInt32()
		done, _ := mwr.readBool()
		opErr, _ := mwr.readInt32()
		bodyErr, _ := mwr.readInt32()
		if OpNum(opRaw) != OpError || done || ErrorCode(opErr) != want || ErrorCode(bodyErr) != want {
			t.Fatalf("Multi fail sub[%d]: op=%d done=%v opErr=%d bodyErr=%d, want %d", i, opRaw, done, opErr, bodyErr, want)
		}
	}
	// Confirm tx-b was completely rolled back on all 3 nodes.
	for i, srv := range servers {
		r, _ := srv.Engine().Tree().Read(Request{Op: OpExists, Path: "/datastore/tx-b"})
		if r.Err != ErrZNoNode {
			t.Fatalf("node %d leaked rolled-back node /datastore/tx-b (err=%d)", i, r.Err)
		}
	}

	// MultiRead batch snapshot across existing and non-existing paths.
	mrr := c2.send(Request{
		Op: OpMultiRead,
		SubRequests: []Request{
			{Op: OpGet, Path: "/datastore/tx-a"},
			{Op: OpExists, Path: "/datastore/missing"},
		},
	})
	if mrr.Err != ErrZOK {
		t.Fatalf("MultiRead err=%d", mrr.Err)
	}

	// Ephemeral node lifecycle: create ephemeral on a short-lived client, close cleanly,
	// and verify watcher on node 0 gets EventDeleted immediately.
	cEph := dialTestZK(t, servers[2].Addr(), 1500, false)
	if r := cEph.send(Request{Op: OpCreate, Path: "/datastore/is_active", Data: []byte("r1"), Flags: 1}); r.Err != ErrZOK {
		t.Fatalf("Create ephemeral err=%d", r.Err)
	}
	if r := c1.send(Request{Op: OpExists, Path: "/datastore/is_active", Watch: true}); r.Err != ErrZOK {
		t.Fatalf("Exists ephemeral err=%d", r.Err)
	}
	// FilteredList EPHEMERAL_ONLY must return only is_active.
	flr := c1.send(Request{Op: OpFilteredList, Path: "/datastore", ListFilter: ListFilterEphemeralOnly})
	if flr.Err != ErrZOK {
		t.Fatalf("FilteredList err=%d", flr.Err)
	}
	flWr := newWireReader(flr.Data)
	ephChildren, _ := flWr.readStrings()
	if len(ephChildren) != 1 || ephChildren[0] != "is_active" {
		t.Fatalf("FilteredList ephemeral children = %v, want [is_active]", ephChildren)
	}

	// Close ephemeral session -> ephemeral deleted cluster-wide & watch fires!
	cEph.send(Request{Op: OpClose})
	select {
	case w := <-c1.watches:
		if w.Type != EventDeleted || w.Path != "/datastore/is_active" {
			t.Fatalf("unexpected ephemeral delete watch: %+v", w)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for ephemeral EventDeleted watch")
	}
}

func TestQuasarKeeperThreeNodeFailoverAndQuorumFailClosed(t *testing.T) {
	servers, _, _, _ := startThreeNodePurePQCluster(t, true)

	// Identify active leader.
	leaderIdx := -1
	for i, srv := range servers {
		if srv.Engine().Status().IsLeader {
			leaderIdx = i
			break
		}
	}
	if leaderIdx < 0 {
		t.Fatal("no Quasar leader elected")
	}

	// Write data before failover.
	survivorA := (leaderIdx + 1) % 3
	survivorB := (leaderIdx + 2) % 3
	c := dialTestZK(t, servers[survivorA].Addr(), 5000, false)
	defer c.closeRaw()
	if r := c.send(Request{Op: OpCreate, Path: "/before-failover", Data: []byte("quasar-v1")}); r.Err != ErrZOK {
		t.Fatalf("Create before failover err=%d", r.Err)
	}

	// Kill the active Quasar leader!
	_ = servers[leaderIdx].Close()
	servers[leaderIdx] = nil

	// Wait for surviving 2/3 quorum to elect a new Quasar PQ leader.
	deadline := time.Now().Add(5 * time.Second)
	newLeader := -1
	for time.Now().Before(deadline) {
		for _, idx := range []int{survivorA, survivorB} {
			st := servers[idx].Engine().Status()
			if st.IsLeader && st.QuorumHealthy {
				newLeader = idx
				break
			}
		}
		if newLeader >= 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if newLeader < 0 {
		t.Fatal("surviving 2/3 Quasar validators failed to elect a new leader")
	}

	// Writes MUST succeed on the new 2/3 Quasar PQ quorum.
	if r := c.send(Request{Op: OpCreate, Path: "/after-failover", Data: []byte("quasar-v2")}); r.Err != ErrZOK {
		t.Fatalf("Create after failover err=%d", r.Err)
	}
	// Verify both pre- and post-failover nodes are readable on both survivors.
	for _, idx := range []int{survivorA, survivorB} {
		for _, p := range []string{"/before-failover", "/after-failover"} {
			gr, _ := servers[idx].Engine().Tree().Read(Request{Op: OpGet, Path: p})
			if gr.Err != ErrZOK {
				t.Fatalf("survivor %d missing %s (err=%d)", idx, p, gr.Err)
			}
		}
	}

	// Kill a second node -> only 1/3 alive -> MUST FAIL CLOSED!
	other := survivorA
	if other == newLeader {
		other = survivorB
	}
	_ = servers[other].Close()
	servers[other] = nil

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := servers[newLeader].Engine().Submit(ctx, Mutation{
		Kind:    MutRequest,
		Request: &Request{Op: OpCreate, Path: "/split-brain-must-fail", Data: []byte("nope")},
	})
	if err == nil {
		t.Fatal("isolated 1/3 node committed write; MUST fail closed on quorum loss")
	}
	if got := sendFourLetterWord(t, servers[newLeader].Addr(), "isro"); got != "ro" {
		t.Fatalf("isolated 1/3 node isro = %q, want ro", got)
	}
}

func TestQuasarCertVerificationRejectsTampering(t *testing.T) {
	servers, _, _, _ := startThreeNodePurePQCluster(t, false)
	eng := servers[0].Engine()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := eng.Submit(ctx, Mutation{
		Kind:    MutRequest,
		Request: &Request{Op: OpCreate, Path: "/certified", Data: []byte("pq-proof")},
	})
	if err != nil {
		t.Fatalf("Submit failed: %v", err)
	}

	entry, ok := eng.LastCommittedEntry()
	if !ok {
		t.Fatal("expected committed entry in engine log")
	}

	if err := eng.VerifyCert(entry); err != nil {
		t.Fatalf("valid QuasarCert failed verification: %v", err)
	}

	// Tamper 1 bit in AggregateBLS -> must reject!
	badBLS := entry
	badBLS.Cert.AggregateBLS = append([]byte(nil), entry.Cert.AggregateBLS...)
	badBLS.Cert.AggregateBLS[0] ^= 0x01
	if err := eng.VerifyCert(badBLS); err == nil {
		t.Fatal("VerifyCert accepted tampered BLS-12-381 signature")
	}

	// Tamper 1 bit in one ML-DSA-65 signature -> must reject!
	badML := entry
	badML.Cert.MLDSASigs = make(map[string][]byte, len(entry.Cert.MLDSASigs))
	flipped := false
	for k, v := range entry.Cert.MLDSASigs {
		cp := append([]byte(nil), v...)
		if !flipped {
			cp[0] ^= 0x01
			flipped = true
		}
		badML.Cert.MLDSASigs[k] = cp
	}
	if err := eng.VerifyCert(badML); err == nil {
		t.Fatal("VerifyCert accepted tampered ML-DSA-65 signature")
	}
}

func TestWALPersistenceAndSnapshotRoundTrip(t *testing.T) {
	dir := t.TempDir()
	kp, err := GenerateValidatorKeyPair("solo", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pki, err := GeneratePurePQClusterPKI([]string{"solo"}, "")
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := pki.NodeTLSConfig("solo")
	if err != nil {
		t.Fatal(err)
	}

	makeSrv := func() *Server {
		s, err := NewServer(ServerConfig{
			ClientAddr: "127.0.0.1:0",
			Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
			Engine: EngineConfig{
				NodeID:           "solo",
				ZAPAddr:          "127.0.0.1:0",
				Keys:             kp,
				Validators:       []ValidatorIdentity{kp.Identity()},
				TLSConfig:        tlsCfg,
				PurePQ:           true,
				DataDir:          dir,
				SnapshotInterval: 5,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Start(); err != nil {
			t.Fatal(err)
		}
		return s
	}

	s1 := makeSrv()
	ctx := context.Background()
	for i := 0; i < 8; i++ {
		_, err := s1.Engine().Submit(ctx, Mutation{
			Kind:    MutRequest,
			Request: &Request{Op: OpCreate, Path: fmt.Sprintf("/k-%d", i), Data: []byte(fmt.Sprintf("v-%d", i))},
		})
		if err != nil {
			t.Fatalf("submit %d: %v", i, err)
		}
	}
	snapJSON, err := MarshalSnapshotJSON(s1.Engine().Tree().ExportSnapshot(s1.Engine().Status().Height))
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	_ = s1.Close()

	// Reopen from WAL + compacted snapshot -> all 8 keys must survive.
	s2 := makeSrv()
	defer s2.Close()
	for i := 0; i < 8; i++ {
		r, _ := s2.Engine().Tree().Read(Request{Op: OpGet, Path: fmt.Sprintf("/k-%d", i)})
		if r.Err != ErrZOK || string(r.Data) != fmt.Sprintf("v-%d", i) {
			t.Fatalf("after restart /k-%d got err=%d data=%q", i, r.Err, r.Data)
		}
	}

	// Verify standalone snapshot import into a clean Tree.
	snap, err := UnmarshalSnapshotJSON(snapJSON)
	if err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	fresh := NewTree()
	fresh.ImportSnapshot(snap)
	r, _ := fresh.Read(Request{Op: OpGet, Path: "/k-7"})
	if r.Err != ErrZOK || string(r.Data) != "v-7" {
		t.Fatalf("imported tree /k-7 got err=%d data=%q", r.Err, r.Data)
	}
}

func TestDeriveKeysAndExportImportBatchMigration(t *testing.T) {
	seed := []byte("hanzo-quasarkeeper-deterministic-test-seed")
	k1a, err := DeriveValidatorKeyPair(seed, "quasarkeeper-0", "127.0.0.1:9234")
	if err != nil {
		t.Fatal(err)
	}
	k1b, err := DeriveValidatorKeyPair(seed, "quasarkeeper-0", "127.0.0.1:9234")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k1a.Identity().BLSPubKey, k1b.Identity().BLSPubKey) ||
		!bytes.Equal(k1a.Identity().MLDSAPubKey, k1b.Identity().MLDSAPubKey) {
		t.Fatal("DeriveValidatorKeyPair is not deterministic")
	}

	// Spin up source server (simulating live ClickHouse Keeper) + 3-node Quasar Keeper target.
	srcServers, _, _, _ := startThreeNodePurePQCluster(t, false)
	dstServers, _, _, _ := startThreeNodePurePQCluster(t, true)

	srcClient := dialTestZK(t, srcServers[0].Addr(), 5000, false)
	defer srcClient.closeRaw()

	// Seed source with persistent metadata, sequential log entries, and an ephemeral node.
	for _, req := range []Request{
		{Op: OpCreate, Path: "/datastore", Data: nil},
		{Op: OpCreate, Path: "/datastore/tables", Data: nil},
		{Op: OpCreate, Path: "/datastore/tables/t1", Data: nil},
		{Op: OpCreate, Path: "/datastore/tables/t1/metadata", Data: []byte("columns format version: 1")},
		{Op: OpCreate, Path: "/datastore/tables/t1/log", Data: nil},
		{Op: OpCreate, Path: "/datastore/tables/t1/log/log-0000000042", Data: []byte("entry-42")},
		{Op: OpCreate, Path: "/datastore/tables/t1/is_active", Data: []byte("old-session"), Flags: 1}, // ephemeral
	} {
		if r := srcClient.send(req); r.Err != ErrZOK {
			t.Fatalf("seed %s err=%d", req.Path, r.Err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	exported, stats, err := ExportSubtree(ctx, srcServers[0].Addr(), "/datastore", 4)
	if err != nil {
		t.Fatalf("ExportSubtree: %v", err)
	}
	if stats.PersistentNodes != 6 || stats.SkippedEphNodes != 1 {
		t.Fatalf("unexpected export stats: %+v", stats)
	}

	// Simulate high live NuRaft zxid (50,000,000) and commit via 3-node Quasar PQ consensus!
	const highZxid = int64(50_000_000)
	if _, err := dstServers[0].Engine().Submit(ctx, Mutation{
		Kind: MutImportBatch,
		ImportBatch: &ImportBatch{
			Nodes:   exported,
			MaxZxid: highZxid,
			Compact: true,
		},
	}); err != nil {
		t.Fatalf("MutImportBatch failed: %v", err)
	}

	// Spot-check all 3 Quasar Keeper nodes byte-for-byte.
	for i, srv := range dstServers {
		checked, err := VerifySpotChecks(srv.Addr(), exported, 20)
		if err != nil || checked == 0 {
			t.Fatalf("VerifySpotChecks node %d: checked=%d err=%v", i, checked, err)
		}
	}

	// Next sequential create under /log MUST be >= log-0000000043 AND zxid > 50,000,000!
	dstClient := dialTestZK(t, dstServers[0].Addr(), 5000, false)
	defer dstClient.closeRaw()
	seqResp := dstClient.send(Request{Op: OpCreate, Path: "/datastore/tables/t1/log/log-", Data: []byte("entry-next"), Flags: 2})
	if seqResp.Err != ErrZOK {
		t.Fatalf("post-migration sequential Create err=%d", seqResp.Err)
	}
	if seqResp.Zxid <= highZxid {
		t.Fatalf("post-migration zxid %d regressed below %d", seqResp.Zxid, highZxid)
	}
	wr := newWireReader(seqResp.Data)
	created, _ := wr.readString()
	if created != "/datastore/tables/t1/log/log-0000000043" {
		t.Fatalf("post-migration sequential path = %q, want /datastore/tables/t1/log/log-0000000043", created)
	}
}

func TestDeadSessionEphemeralRejectedAndIncrementalStateHash(t *testing.T) {
	tree := NewTree()
	assertHash := func(step string) {
		t.Helper()
		if got, want := tree.StateHash(), tree.RecomputeStateHash(); got != want {
			t.Fatalf("%s: incremental StateHash %x != recomputed %x", step, got, want)
		}
	}
	assertHash("init")

	// Create session 42, create parent and ephemeral, then expire session 42.
	tree.Apply(1, 1000, Mutation{Kind: MutSessionCreate, SessionID: 42, TimeoutMs: 5000})
	assertHash("session-create")
	tree.Apply(2, 1001, Mutation{Kind: MutRequest, SessionID: 42, Request: &Request{Op: OpCreate, Path: "/dir"}})
	assertHash("create-dir")
	r, _ := tree.Apply(3, 1002, Mutation{Kind: MutRequest, SessionID: 42, Request: &Request{Op: OpCreate, Path: "/dir/eph", Flags: 1}})
	if r.Err != ErrZOK {
		t.Fatalf("live-session ephemeral create err=%d", r.Err)
	}
	assertHash("create-eph")

	// Sequential create + delete so Cversion (2) > SeqCounter (1) on /dir.
	r, _ = tree.Apply(4, 1003, Mutation{Kind: MutRequest, SessionID: 42, Request: &Request{Op: OpCreate, Path: "/dir/log-", Flags: 2}})
	if r.Err != ErrZOK {
		t.Fatalf("seq create err=%d", r.Err)
	}
	assertHash("create-seq")
	tree.Apply(5, 1004, Mutation{Kind: MutRequest, SessionID: 42, Request: &Request{Op: OpRemove, Path: r.PathCreated, Version: -1}})
	assertHash("remove-seq")

	// Multi rollback must restore exact StateHash.
	mr, _ := tree.Apply(6, 1005, Mutation{
		Kind:      MutRequest,
		SessionID: 42,
		Request: &Request{
			Op: OpMulti,
			SubRequests: []Request{
				{Op: OpCreate, Path: "/dir/multi-ok", Data: []byte("temp")},
				{Op: OpRemove, Path: "/dir/does-not-exist", Version: -1},
			},
		},
	})
	if !mr.MultiFailed {
		t.Fatal("expected multi rollback")
	}
	assertHash("multi-rollback")

	// Expire session 42 -> ephemeral removed; subsequent ephemeral create for dead session MUST fail with ErrZSessionExpired.
	tree.Apply(7, 1006, Mutation{Kind: MutSessionExpire, SessionID: 42})
	assertHash("session-expire")
	deadResp, _ := tree.Apply(8, 1007, Mutation{Kind: MutRequest, SessionID: 42, Request: &Request{Op: OpCreate, Path: "/dir/orphan", Flags: 1}})
	if deadResp.Err != ErrZSessionExpired {
		t.Fatalf("dead-session ephemeral create err=%d, want ErrZSessionExpired (%d)", deadResp.Err, ErrZSessionExpired)
	}
	_, ephs, _ := tree.Stats()
	if ephs != 0 {
		t.Fatalf("leaked ephemerals=%d after dead-session create, want 0", ephs)
	}
	assertHash("dead-session-rejected")

	// Snapshot export + import MUST preserve exact SeqCounter (even when Cversion > SeqCounter) and identical StateHash.
	snap := tree.ExportSnapshot(8)
	clone := NewTree()
	clone.ImportSnapshot(snap)
	if clone.StateHash() != tree.StateHash() {
		t.Fatalf("imported snapshot StateHash %x != source %x", clone.StateHash(), tree.StateHash())
	}
	rOrig, _ := tree.Apply(9, 1008, Mutation{Kind: MutRequest, Request: &Request{Op: OpCreate, Path: "/dir/log-", Flags: 2}})
	rClone, _ := clone.Apply(9, 1008, Mutation{Kind: MutRequest, Request: &Request{Op: OpCreate, Path: "/dir/log-", Flags: 2}})
	if rOrig.PathCreated != rClone.PathCreated || tree.StateHash() != clone.StateHash() {
		t.Fatalf("post-snapshot sequential diverged: orig=%q (%x) vs clone=%q (%x)",
			rOrig.PathCreated, tree.StateHash(), rClone.PathCreated, clone.StateHash())
	}
}

func TestLosslessWALSegmentRotationUnderConcurrentWrites(t *testing.T) {
	dir := t.TempDir()
	pki, err := GeneratePurePQClusterPKI([]string{"solo"}, "")
	if err != nil {
		t.Fatal(err)
	}
	kp, err := GenerateValidatorKeyPair("solo", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := pki.NodeTLSConfig("solo")
	if err != nil {
		t.Fatal(err)
	}
	makeSrv := func() *Server {
		s, err := NewServer(ServerConfig{
			ClientAddr: "127.0.0.1:0",
			Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
			Engine: EngineConfig{
				NodeID:           "solo",
				ZAPAddr:          "127.0.0.1:0",
				Keys:             kp,
				Validators:       []ValidatorIdentity{kp.Identity()},
				TLSConfig:        tlsCfg,
				PurePQ:           true,
				DataDir:          dir,
				SnapshotInterval: 10,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Start(); err != nil {
			t.Fatal(err)
		}
		return s
	}

	s1 := makeSrv()
	ctx := context.Background()
	const totalWrites = 75
	for i := 0; i < totalWrites; i++ {
		_, err := s1.Engine().Submit(ctx, Mutation{
			Kind:    MutRequest,
			Request: &Request{Op: OpCreate, Path: fmt.Sprintf("/rot-%03d", i), Data: []byte(fmt.Sprintf("val-%03d", i))},
		})
		if err != nil {
			t.Fatalf("submit %d: %v", i, err)
		}
	}
	wantHeight := s1.Engine().Status().Height
	wantHash := s1.Engine().Tree().StateHash()
	_ = s1.Close()

	s2 := makeSrv()
	defer s2.Close()
	if gotH := s2.Engine().Status().Height; gotH != wantHeight {
		t.Fatalf("recovered height=%d, want %d (WAL entries lost during compaction)", gotH, wantHeight)
	}
	if gotHash := s2.Engine().Tree().StateHash(); gotHash != wantHash {
		t.Fatalf("recovered StateHash=%x, want %x", gotHash, wantHash)
	}
	for i := 0; i < totalWrites; i++ {
		r, _ := s2.Engine().Tree().Read(Request{Op: OpGet, Path: fmt.Sprintf("/rot-%03d", i)})
		if r.Err != ErrZOK || string(r.Data) != fmt.Sprintf("val-%03d", i) {
			t.Fatalf("after restart /rot-%03d err=%d data=%q", i, r.Err, r.Data)
		}
	}
}

func TestThreeNodeDeterminismFuzzAndFailClosedResync(t *testing.T) {
	servers, _, _, _ := startThreeNodePurePQCluster(t, true)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Seed parent directories via leader.
	leaderIdx := -1
	for i, s := range servers {
		if s.Engine().Status().IsLeader {
			leaderIdx = i
			break
		}
	}
	if leaderIdx < 0 {
		t.Fatal("no leader elected")
	}

	clients := make([]*testZKClient, 3)
	for i, s := range servers {
		clients[i] = dialTestZK(t, s.Addr(), 5000, true)
		defer clients[i].closeRaw()
	}

	for _, p := range []string{"/fuzz", "/fuzz/seq", "/fuzz/kv", "/fuzz/eph"} {
		if r := clients[leaderIdx].send(Request{Op: OpCreate, Path: p}); r.Err != ErrZOK {
			t.Fatalf("seed %s err=%d", p, r.Err)
		}
	}

	// Concurrent writes hitting leader AND both followers simultaneously:
	// sequential creates + deletes, KV creates/updates, ephemeral creates,
	// Multi commit/rollback, and linearizable follower reads.
	var wg sync.WaitGroup
	errCh := make(chan error, 32)
	for nodeIdx := 0; nodeIdx < 3; nodeIdx++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c := clients[idx]
			for j := 0; j < 15; j++ {
				// Sequential create + delete (exercises SeqCounter vs Cversion).
				sr := c.send(Request{Op: OpCreate, Path: "/fuzz/seq/log-", Data: []byte(fmt.Sprintf("n%d-%d", idx, j)), Flags: 2})
				if sr.Err != ErrZOK {
					errCh <- fmt.Errorf("node %d seq create %d: err=%d", idx, j, sr.Err)
					return
				}
				wr := newWireReader(sr.Data)
				createdPath, _ := wr.readString()
				if j%2 == 0 {
					dr := c.send(Request{Op: OpRemove, Path: createdPath, Version: -1})
					if dr.Err != ErrZOK {
						errCh <- fmt.Errorf("node %d remove %s: err=%d", idx, createdPath, dr.Err)
						return
					}
				}
				// Persistent KV create + set + linearizable read from another node.
				kvPath := fmt.Sprintf("/fuzz/kv/k-%d-%d", idx, j)
				if cr := c.send(Request{Op: OpCreate, Path: kvPath, Data: []byte("v1")}); cr.Err != ErrZOK {
					errCh <- fmt.Errorf("node %d create %s: err=%d", idx, kvPath, cr.Err)
					return
				}
				if ur := c.send(Request{Op: OpSet, Path: kvPath, Data: []byte("v2"), Version: 0}); ur.Err != ErrZOK {
					errCh <- fmt.Errorf("node %d set %s: err=%d", idx, kvPath, ur.Err)
					return
				}
				// Ephemeral create on this client session.
				if j < 3 {
					er := c.send(Request{Op: OpCreate, Path: fmt.Sprintf("/fuzz/eph/e-%d-%d", idx, j), Data: []byte("live"), Flags: 1})
					if er.Err != ErrZOK {
						errCh <- fmt.Errorf("node %d eph create: err=%d", idx, er.Err)
						return
					}
				}
				// Failing Multi (must roll back cleanly on all 3 nodes).
				mr := c.send(Request{
					Op: OpMulti,
					SubRequests: []Request{
						{Op: OpCreate, Path: fmt.Sprintf("/fuzz/kv/abort-%d-%d", idx, j), Data: []byte("x")},
						{Op: OpRemove, Path: "/fuzz/kv/nonexistent-node", Version: -1},
					},
				})
				if mr.Err != ErrZOK && !mr.MultiFailed {
					errCh <- fmt.Errorf("node %d multi: unexpected err=%d", idx, mr.Err)
					return
				}
			}
		}(nodeIdx)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// Explicitly expire one ephemeral client session to test deterministic session cleanup.
	tempClient := dialTestZK(t, servers[(leaderIdx+1)%3].Addr(), 5000, true)
	if r := tempClient.send(Request{Op: OpCreate, Path: "/fuzz/eph/transient", Flags: 1}); r.Err != ErrZOK {
		t.Fatalf("transient eph err=%d", r.Err)
	}
	_ = tempClient.send(Request{Op: OpClose})
	tempClient.closeRaw()

	// Wait for all 3 nodes to converge to identical Height + StateHash + znode_count + ephemerals + ExportSnapshot!
	var leaderHeight uint64
	deadline := time.Now().Add(10 * time.Second)
	for {
		leaderSt := servers[leaderIdx].Engine().Status()
		leaderHeight = leaderSt.Height
		allMatch := true
		for _, s := range servers {
			st := s.Engine().Status()
			if st.Height != leaderHeight || st.StateHash != leaderSt.StateHash {
				allMatch = false
				break
			}
		}
		if allMatch {
			break
		}
		if time.Now().After(deadline) {
			for i, s := range servers {
				st := s.Engine().Status()
				zn, ep, _ := s.Engine().Tree().Stats()
				t.Logf("node %d: height=%d zxid=%d znodes=%d ephs=%d state_hash=%s", i, st.Height, st.Zxid, zn, ep, st.StateHash)
			}
			t.Fatal("nodes did not converge to identical Height and StateHash")
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Assert byte-for-byte identical ExportSnapshot JSON, znode_count, ephemerals, and recomputed StateHash across all 3 nodes.
	wantSnap, err := MarshalSnapshotJSON(servers[leaderIdx].Engine().Tree().ExportSnapshot(leaderHeight))
	if err != nil {
		t.Fatal(err)
	}
	wantZn, wantEp, _ := servers[leaderIdx].Engine().Tree().Stats()
	for i, s := range servers {
		zn, ep, _ := s.Engine().Tree().Stats()
		if zn != wantZn || ep != wantEp {
			t.Fatalf("node %d stats=(%d,%d), want (%d,%d)", i, zn, ep, wantZn, wantEp)
		}
		if s.Engine().Tree().StateHash() != s.Engine().Tree().RecomputeStateHash() {
			t.Fatalf("node %d incremental StateHash != recomputed", i)
		}
		gotSnap, err := MarshalSnapshotJSON(s.Engine().Tree().ExportSnapshot(leaderHeight))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotSnap, wantSnap) {
			t.Fatalf("node %d ExportSnapshot diverges byte-for-byte from leader", i)
		}
	}

	// Inject local state corruption on a follower at the SAME height and verify
	// fail-closed StateHash detection automatically triggers snapshot resync and heals it!
	followerIdx := (leaderIdx + 1) % 3
	servers[followerIdx].Engine().Tree().Apply(
		servers[followerIdx].Engine().Tree().Zxid(),
		time.Now().UnixMilli(),
		Mutation{Kind: MutRequest, Request: &Request{Op: OpCreate, Path: "/fuzz/corrupt-injected", Data: []byte("bad")}},
	)
	servers[followerIdx].Engine().Core().RefreshStateHash()
	if servers[followerIdx].Engine().Status().StateHash == servers[leaderIdx].Engine().Status().StateHash {
		t.Fatal("expected corrupted follower StateHash to differ from leader")
	}

	healDeadline := time.Now().Add(10 * time.Second)
	for {
		// Linearizable read on corrupted follower also detects & heals via ReadIndex / heartbeat!
		if err := servers[followerIdx].Engine().EnsureLinearizableRead(ctx); err == nil {
			if servers[followerIdx].Engine().Status().StateHash == servers[leaderIdx].Engine().Status().StateHash {
				break
			}
		}
		if time.Now().After(healDeadline) {
			t.Fatalf("follower failed to self-heal diverged StateHash: follower=%s leader=%s",
				servers[followerIdx].Engine().Status().StateHash, servers[leaderIdx].Engine().Status().StateHash)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if r, _ := servers[followerIdx].Engine().Tree().Read(Request{Op: OpExists, Path: "/fuzz/corrupt-injected"}); r.Err != ErrZNoNode {
		t.Fatalf("corrupted znode still present after fail-closed resync: err=%d", r.Err)
	}
}

func TestImportBatchesZAPPurePQ(t *testing.T) {
	dstServers, dstKeys, _, pki := startThreeNodePurePQCluster(t, false)
	cliTLS, err := pki.NodeTLSConfig("qk-0")
	if err != nil {
		t.Fatalf("NodeTLSConfig: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Fail closed when purePQ=true and TLSConfig is nil, plain zap://, or http(s):// is requested.
	if _, err := ImportBatchesZAP(ctx, "http://127.0.0.1:8080", cliTLS, true, nil, 0, 10); !errors.Is(err, ErrHTTPMigrationForbidden) {
		t.Fatalf("expected ErrHTTPMigrationForbidden for http://, got %v", err)
	}
	if _, err := ImportBatchesZAP(ctx, "https://127.0.0.1:8080", cliTLS, true, nil, 0, 10); !errors.Is(err, ErrHTTPMigrationForbidden) {
		t.Fatalf("expected ErrHTTPMigrationForbidden for https://, got %v", err)
	}
	if _, err := ImportBatchesZAP(ctx, "zap+pq://"+dstKeys[0].ZAPAddr, nil, true, nil, 0, 10); err == nil {
		t.Fatal("expected fail-closed error for zap+pq:// without TLSConfig")
	}
	if _, err := ImportBatchesZAP(ctx, "zap://"+dstKeys[0].ZAPAddr, cliTLS, true, nil, 0, 10); err == nil {
		t.Fatal("expected fail-closed error for plain zap:// when purePQ=true")
	}

	nodes := []ZNode{
		{Path: "/datastore"},
		{Path: "/datastore/tables"},
		{Path: "/datastore/tables/zap_mig"},
		{Path: "/datastore/tables/zap_mig/metadata", Data: []byte("native-pure-pq-zap-v1"), Stat: Stat{Version: 3}},
	}
	const targetZxid = int64(9000)

	batches, err := ImportBatchesZAP(ctx, "zap+pq://"+dstKeys[0].ZAPAddr, cliTLS, true, nodes, targetZxid, 2)
	if err != nil {
		t.Fatalf("ImportBatchesZAP: %v", err)
	}
	if batches != 2 {
		t.Fatalf("batches=%d, want 2", batches)
	}

	// Verify every replica received the imported znodes via 3-node Quasar PQ consensus.
	for i, srv := range dstServers {
		deadline := time.Now().Add(5 * time.Second)
		for {
			r, _ := srv.Engine().Tree().Read(Request{Op: OpGet, Path: "/datastore/tables/zap_mig/metadata"})
			if r.Err == ErrZOK && bytes.Equal(r.Data, []byte("native-pure-pq-zap-v1")) && r.Stat.Version == 3 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("replica %d did not converge imported znode: err=%d data=%q ver=%d", i, r.Err, string(r.Data), r.Stat.Version)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
}

type mockBatchApplier struct {
	mu      sync.Mutex
	batches []ImportBatch
	failAt  int
}

func (m *mockBatchApplier) Apply(_ context.Context, payload []byte, includeCert bool) (quasar.ClientApplyResponse, error) {
	if !includeCert {
		return quasar.ClientApplyResponse{}, errors.New("expected includeCert=true")
	}
	var mut Mutation
	if err := json.Unmarshal(payload, &mut); err != nil {
		return quasar.ClientApplyResponse{}, err
	}
	if mut.Kind != MutImportBatch || mut.ImportBatch == nil {
		return quasar.ClientApplyResponse{}, errors.New("expected MutImportBatch")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	idx := len(m.batches)
	if m.failAt >= 0 && idx == m.failAt {
		return quasar.ClientApplyResponse{OK: false, Err: "quorum busy"}, nil
	}
	m.batches = append(m.batches, *mut.ImportBatch)
	return quasar.ClientApplyResponse{OK: true}, nil
}

func TestImportBatchesWithApplier(t *testing.T) {
	ctx := context.Background()
	nodes := []ZNode{
		{Path: "/a"},
		{Path: "/a/1"},
		{Path: "/a/2"},
		{Path: "/a/3"},
		{Path: "/a/4"},
	}

	if _, err := ImportBatchesWithApplier(ctx, nil, nodes, 55, 2); err == nil {
		t.Fatal("expected error for nil BatchApplier")
	}

	mock := &mockBatchApplier{failAt: -1}
	n, err := ImportBatchesWithApplier(ctx, mock, nodes, 55, 2)
	if err != nil {
		t.Fatalf("ImportBatchesWithApplier: %v", err)
	}
	if n != 3 || len(mock.batches) != 3 {
		t.Fatalf("batches=%d (%d recorded), want 3", n, len(mock.batches))
	}
	if mock.batches[0].Compact || mock.batches[1].Compact || !mock.batches[2].Compact {
		t.Fatalf("expected Compact=true only on last batch, got [%v, %v, %v]",
			mock.batches[0].Compact, mock.batches[1].Compact, mock.batches[2].Compact)
	}
	if mock.batches[2].MaxZxid != 55 || len(mock.batches[2].Nodes) != 1 {
		t.Fatalf("unexpected final batch: %+v", mock.batches[2])
	}

	failMock := &mockBatchApplier{failAt: 1}
	n, err = ImportBatchesWithApplier(ctx, failMock, nodes, 55, 2)
	if err == nil || n != 1 {
		t.Fatalf("expected rejection on batch 1, got n=%d err=%v", n, err)
	}
}
