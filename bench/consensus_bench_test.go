// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package bench

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"testing"
	"time"

	hraft "github.com/hashicorp/raft"
	raftboltdb "github.com/hashicorp/raft-boltdb/v2"

	"hanzo.ai/ha/quasar"
	"hanzo.ai/ha/quasarha"
	"hanzo.ai/ha/quasarkeeper"
	qraft "hanzo.ai/ha/raft"
)

// --- Shared KV StateMachine (Unified Native Quasar) ---

type benchKVSM struct {
	mu        sync.RWMutex
	kv        map[string][]byte
	stateHash [32]byte
}

func newBenchKVSM() *benchKVSM {
	return &benchKVSM{kv: make(map[string][]byte, 1024)}
}

func (m *benchKVSM) StateHash() [32]byte {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.stateHash
}

func (m *benchKVSM) Get(k string) ([]byte, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.kv[k]
	return v, ok
}

func (m *benchKVSM) Read(query []byte) ([]byte, error) {
	v, ok := m.Get(string(query))
	if !ok {
		return nil, nil
	}
	return v, nil
}

func (m *benchKVSM) Apply(entry quasar.Entry) (quasar.Result, [32]byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.applyLocked(entry.Payload)
	return quasar.Result{Data: []byte{1}}, m.stateHash
}

func (m *benchKVSM) ApplyBatch(entries []quasar.Entry) ([]quasar.Result, [32]byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]quasar.Result, len(entries))
	for i, ent := range entries {
		m.applyLocked(ent.Payload)
		out[i] = quasar.Result{Data: []byte{1}}
	}
	return out, m.stateHash
}

func (m *benchKVSM) applyLocked(payload []byte) {
	if len(payload) < 4 {
		return
	}
	klen := int(binary.BigEndian.Uint32(payload[0:4]))
	if 4+klen > len(payload) {
		return
	}
	k := string(payload[4 : 4+klen])
	v := append([]byte(nil), payload[4+klen:]...)
	if prev, exists := m.kv[k]; exists {
		xor32(&m.stateHash, hashPair(k, prev))
	}
	m.kv[k] = v
	xor32(&m.stateHash, hashPair(k, v))
}

func (m *benchKVSM) Capture() (func() []byte, [32]byte) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cp := make(map[string][]byte, len(m.kv))
	for k, v := range m.kv {
		cp[k] = v
	}
	return func() []byte {
		raw, _ := json.Marshal(cp)
		return raw
	}, m.stateHash
}

func (m *benchKVSM) Restore(data []byte) ([32]byte, error) {
	next := make(map[string][]byte)
	if len(data) > 0 {
		if err := json.Unmarshal(data, &next); err != nil {
			return [32]byte{}, err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.kv = next
	var acc [32]byte
	for k, v := range next {
		xor32(&acc, hashPair(k, v))
	}
	m.stateHash = acc
	return acc, nil
}

func xor32(dst *[32]byte, h [32]byte) {
	for i := range dst {
		dst[i] ^= h[i]
	}
}

func hashPair(k string, v []byte) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte(k))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(v)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func makeKVPayload(key string, val []byte) []byte {
	b := make([]byte, 4+len(key)+len(val))
	binary.BigEndian.PutUint32(b[0:4], uint32(len(key)))
	copy(b[4:4+len(key)], key)
	copy(b[4+len(key):], val)
	return b
}

// --- Shared KV FSM for Raft-over-Quasar and Classical hashicorp/raft ---

type qRaftKVFSM struct {
	mu sync.RWMutex
	kv map[string][]byte
}

func newQRaftKVFSM() *qRaftKVFSM { return &qRaftKVFSM{kv: make(map[string][]byte, 1024)} }

func (f *qRaftKVFSM) applyBytes(payload []byte) any {
	if len(payload) < 4 {
		return nil
	}
	if payload[0] == 0xFF && len(payload) >= 5 {
		n := int(binary.BigEndian.Uint32(payload[1:5]))
		off := 5
		f.mu.Lock()
		for i := 0; i < n && off+4 <= len(payload); i++ {
			sz := int(binary.BigEndian.Uint32(payload[off : off+4]))
			off += 4
			if off+sz > len(payload) {
				break
			}
			item := payload[off : off+sz]
			off += sz
			if len(item) >= 4 {
				kl := int(binary.BigEndian.Uint32(item[0:4]))
				if 4+kl <= len(item) {
					f.kv[string(item[4:4+kl])] = append([]byte(nil), item[4+kl:]...)
				}
			}
		}
		f.mu.Unlock()
		return nil
	}
	klen := int(binary.BigEndian.Uint32(payload[0:4]))
	if 4+klen > len(payload) {
		return nil
	}
	k := string(payload[4 : 4+klen])
	v := append([]byte(nil), payload[4+klen:]...)
	f.mu.Lock()
	f.kv[k] = v
	f.mu.Unlock()
	return nil
}

func (f *qRaftKVFSM) Get(k string) ([]byte, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	v, ok := f.kv[k]
	return v, ok
}

func (f *qRaftKVFSM) Apply(l *qraft.Log) any { return f.applyBytes(l.Data) }

type qSnap struct{ data []byte }

func (s *qSnap) Persist(sink qraft.SnapshotSink) error {
	if _, err := sink.Write(s.data); err != nil {
		_ = sink.Cancel()
		return err
	}
	return sink.Close()
}
func (s *qSnap) Release() {}

func (f *qRaftKVFSM) Snapshot() (qraft.FSMSnapshot, error) {
	f.mu.RLock()
	raw, err := json.Marshal(f.kv)
	f.mu.RUnlock()
	return &qSnap{data: raw}, err
}

func (f *qRaftKVFSM) Restore(rc io.ReadCloser) error {
	defer rc.Close()
	raw, err := io.ReadAll(rc)
	if err != nil {
		return err
	}
	next := make(map[string][]byte)
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &next)
	}
	f.mu.Lock()
	f.kv = next
	f.mu.Unlock()
	return nil
}

type hRaftKVFSM struct{ inner *qRaftKVFSM }

func (f *hRaftKVFSM) Apply(l *hraft.Log) any { return f.inner.applyBytes(l.Data) }

type hSnap struct{ data []byte }

func (s *hSnap) Persist(sink hraft.SnapshotSink) error {
	if _, err := sink.Write(s.data); err != nil {
		_ = sink.Cancel()
		return err
	}
	return sink.Close()
}
func (s *hSnap) Release() {}

func (f *hRaftKVFSM) Snapshot() (hraft.FSMSnapshot, error) {
	f.inner.mu.RLock()
	raw, err := json.Marshal(f.inner.kv)
	f.inner.mu.RUnlock()
	return &hSnap{data: raw}, err
}

func (f *hRaftKVFSM) Restore(rc io.ReadCloser) error { return f.inner.Restore(rc) }

func packClassicalBatch(items [][]byte) []byte {
	total := 5
	for _, it := range items {
		total += 4 + len(it)
	}
	buf := make([]byte, 0, total)
	buf = append(buf, 0xFF)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(items)))
	for _, it := range items {
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(it)))
		buf = append(buf, it...)
	}
	return buf
}

// --- Cluster builders ---

func reservePort(tb testing.TB) string {
	tb.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func startNativeQuasarCluster(tb testing.TB, walDir bool) ([]*quasar.Quasar, []*benchKVSM, []string, *quasar.PurePQClusterPKI) {
	tb.Helper()
	allIDs := []string{"nq-0", "nq-1", "nq-2", "cli-leader", "cli-follower"}
	pki, err := quasar.GeneratePurePQClusterPKI(allIDs, "")
	if err != nil {
		tb.Fatal(err)
	}
	ids := allIDs[:3]
	addrs := make([]string, 3)
	kps := make([]*quasar.ValidatorKeyPair, 3)
	vals := make([]quasar.ValidatorIdentity, 3)
	for i, id := range ids {
		addrs[i] = reservePort(tb)
		kp, err := quasar.GenerateValidatorKeyPair(id, addrs[i])
		if err != nil {
			tb.Fatal(err)
		}
		kps[i] = kp
		vals[i] = kp.Identity()
	}

	nodes := make([]*quasar.Quasar, 3)
	sms := make([]*benchKVSM, 3)
	for i, id := range ids {
		tlsCfg, err := pki.NodeTLSConfig(id)
		if err != nil {
			tb.Fatal(err)
		}
		dir := ""
		if walDir {
			dir = tb.TempDir()
		}
		sms[i] = newBenchKVSM()
		n, err := quasar.New(quasar.Config{
			NodeID:            id,
			ZAPAddr:           addrs[i],
			Domain:            quasarha.DomainDataDatastore,
			AnchorChainID:     quasar.HanzoNetworkChainID,
			Keys:              kps[i],
			Validators:        vals,
			StateMachine:      sms[i],
			TLSConfig:         tlsCfg,
			PurePQ:            true,
			DataDir:           dir,
			HeartbeatInterval: 80 * time.Millisecond,
			ElectionTimeout:   350 * time.Millisecond,
			Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		if err != nil {
			tb.Fatal(err)
		}
		if err := n.Start(); err != nil {
			tb.Fatal(err)
		}
		nodes[i] = n
	}
	tb.Cleanup(func() {
		for _, n := range nodes {
			if n != nil {
				n.Stop()
			}
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, n := range nodes {
		if _, err := n.WaitForLeader(ctx); err != nil {
			tb.Fatal(err)
		}
	}
	return nodes, sms, addrs, pki
}

func startRaftOverQuasarCluster(tb testing.TB, walDir bool) ([]*qraft.Node, []*qRaftKVFSM) {
	tb.Helper()
	ids := []string{"rq-0", "rq-1", "rq-2"}
	pki, err := quasar.GeneratePurePQClusterPKI(ids, "")
	if err != nil {
		tb.Fatal(err)
	}
	addrs := make([]string, 3)
	kps := make([]*quasar.ValidatorKeyPair, 3)
	vals := make([]quasar.ValidatorIdentity, 3)
	for i, id := range ids {
		addrs[i] = reservePort(tb)
		kp, err := quasar.GenerateValidatorKeyPair(id, addrs[i])
		if err != nil {
			tb.Fatal(err)
		}
		kps[i] = kp
		vals[i] = kp.Identity()
	}

	nodes := make([]*qraft.Node, 3)
	fsms := make([]*qRaftKVFSM, 3)
	for i, id := range ids {
		tlsCfg, err := pki.NodeTLSConfig(id)
		if err != nil {
			tb.Fatal(err)
		}
		dir := ""
		if walDir {
			dir = tb.TempDir()
		}
		fsms[i] = newQRaftKVFSM()
		n, err := qraft.NewNode(qraft.Config{
			FSM: fsms[i],
			Engine: quasar.Config{
				NodeID:            id,
				ZAPAddr:           addrs[i],
				Domain:            quasarha.DomainPubSub,
				AnchorChainID:     quasar.HanzoNetworkChainID,
				Keys:              kps[i],
				Validators:        vals,
				TLSConfig:         tlsCfg,
				PurePQ:            true,
				DataDir:           dir,
				HeartbeatInterval: 80 * time.Millisecond,
				ElectionTimeout:   350 * time.Millisecond,
				Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
			},
		})
		if err != nil {
			tb.Fatal(err)
		}
		if err := n.Start(); err != nil {
			tb.Fatal(err)
		}
		nodes[i] = n
	}
	tb.Cleanup(func() {
		for _, n := range nodes {
			if n != nil {
				_ = n.Shutdown()
			}
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, n := range nodes {
		if _, err := n.WaitForLeader(ctx); err != nil {
			tb.Fatal(err)
		}
	}
	return nodes, fsms
}

func startZKOverQuasarCluster(tb testing.TB, walDir bool) []*quasarkeeper.Server {
	tb.Helper()
	ids := []string{"zk-0", "zk-1", "zk-2"}
	pki, err := quasarkeeper.GeneratePurePQClusterPKI(ids, "")
	if err != nil {
		tb.Fatal(err)
	}
	addrs := make([]string, 3)
	kps := make([]*quasarkeeper.ValidatorKeyPair, 3)
	vals := make([]quasarkeeper.ValidatorIdentity, 3)
	for i, id := range ids {
		addrs[i] = reservePort(tb)
		kp, err := quasarkeeper.GenerateValidatorKeyPair(id, addrs[i])
		if err != nil {
			tb.Fatal(err)
		}
		kps[i] = kp
		vals[i] = kp.Identity()
	}

	srvs := make([]*quasarkeeper.Server, 3)
	for i, id := range ids {
		tlsCfg, err := pki.NodeTLSConfig(id)
		if err != nil {
			tb.Fatal(err)
		}
		dir := ""
		if walDir {
			dir = tb.TempDir()
		}
		s, err := quasarkeeper.NewServer(quasarkeeper.ServerConfig{
			ClientAddr: "127.0.0.1:0",
			Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
			Engine: quasarkeeper.EngineConfig{
				NodeID:            id,
				ZAPAddr:           addrs[i],
				Keys:              kps[i],
				Validators:        vals,
				TLSConfig:         tlsCfg,
				PurePQ:            true,
				DataDir:           dir,
				HeartbeatInterval: 80 * time.Millisecond,
				ElectionTimeout:   350 * time.Millisecond,
			},
		})
		if err != nil {
			tb.Fatal(err)
		}
		if err := s.Start(); err != nil {
			tb.Fatal(err)
		}
		srvs[i] = s
	}
	tb.Cleanup(func() {
		for _, s := range srvs {
			if s != nil {
				_ = s.Close()
			}
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, s := range srvs {
		if _, err := s.Engine().WaitForLeader(ctx); err != nil {
			tb.Fatal(err)
		}
	}
	return srvs
}

type zkWireClient struct {
	conn net.Conn
	xid  int32
}

func dialZKWire(tb testing.TB, addr string) *zkWireClient {
	tb.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		tb.Fatal(err)
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, int32(45))
	_ = binary.Write(&buf, binary.BigEndian, int32(0))
	_ = binary.Write(&buf, binary.BigEndian, int64(0))
	_ = binary.Write(&buf, binary.BigEndian, int32(30000))
	_ = binary.Write(&buf, binary.BigEndian, int64(0))
	_ = binary.Write(&buf, binary.BigEndian, int32(16))
	buf.Write(make([]byte, 16))
	buf.WriteByte(0)
	if _, err := conn.Write(buf.Bytes()); err != nil {
		tb.Fatal(err)
	}
	if _, err := readZKFrame(conn); err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = conn.Close() })
	return &zkWireClient{conn: conn}
}

func readZKFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func (c *zkWireClient) writeString(buf *bytes.Buffer, s string) {
	_ = binary.Write(buf, binary.BigEndian, int32(len(s)))
	buf.WriteString(s)
}

func (c *zkWireClient) writeBytes(buf *bytes.Buffer, b []byte) {
	_ = binary.Write(buf, binary.BigEndian, int32(len(b)))
	buf.Write(b)
}

func (c *zkWireClient) roundTrip(body []byte) error {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(body)))
	if _, err := c.conn.Write(append(hdr[:], body...)); err != nil {
		return err
	}
	resp, err := readZKFrame(c.conn)
	if err != nil {
		return err
	}
	if len(resp) < 16 {
		return fmt.Errorf("short zk response: %d", len(resp))
	}
	errCode := int32(binary.BigEndian.Uint32(resp[12:16]))
	if errCode != 0 {
		return fmt.Errorf("zk err=%d", errCode)
	}
	return nil
}

func (c *zkWireClient) Create(path string, data []byte) error {
	c.xid++
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, c.xid)
	_ = binary.Write(&buf, binary.BigEndian, int32(quasarkeeper.OpCreate))
	c.writeString(&buf, path)
	c.writeBytes(&buf, data)
	_ = binary.Write(&buf, binary.BigEndian, int32(1))
	_ = binary.Write(&buf, binary.BigEndian, int32(31))
	c.writeString(&buf, "world")
	c.writeString(&buf, "anyone")
	_ = binary.Write(&buf, binary.BigEndian, int32(0))
	return c.roundTrip(buf.Bytes())
}

func (c *zkWireClient) Set(path string, data []byte) error {
	c.xid++
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, c.xid)
	_ = binary.Write(&buf, binary.BigEndian, int32(quasarkeeper.OpSet))
	c.writeString(&buf, path)
	c.writeBytes(&buf, data)
	_ = binary.Write(&buf, binary.BigEndian, int32(-1))
	return c.roundTrip(buf.Bytes())
}

func (c *zkWireClient) MultiSet(paths []string, data []byte) error {
	c.xid++
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, c.xid)
	_ = binary.Write(&buf, binary.BigEndian, int32(quasarkeeper.OpMulti))
	for _, p := range paths {
		_ = binary.Write(&buf, binary.BigEndian, int32(quasarkeeper.OpSet))
		buf.WriteByte(0)
		_ = binary.Write(&buf, binary.BigEndian, int32(-1))
		c.writeString(&buf, p)
		c.writeBytes(&buf, data)
		_ = binary.Write(&buf, binary.BigEndian, int32(-1))
	}
	_ = binary.Write(&buf, binary.BigEndian, int32(-1))
	buf.WriteByte(1)
	_ = binary.Write(&buf, binary.BigEndian, int32(-1))
	return c.roundTrip(buf.Bytes())
}

func (c *zkWireClient) Get(path string) error {
	c.xid++
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, c.xid)
	_ = binary.Write(&buf, binary.BigEndian, int32(quasarkeeper.OpGet))
	c.writeString(&buf, path)
	buf.WriteByte(0)
	return c.roundTrip(buf.Bytes())
}

func startClassicalRaftCluster(tb testing.TB) ([]*hraft.Raft, []*hRaftKVFSM, []*hraft.NetworkTransport) {
	tb.Helper()
	ids := []string{"hr-0", "hr-1", "hr-2"}
	nodes := make([]*hraft.Raft, 3)
	fsms := make([]*hRaftKVFSM, 3)
	transports := make([]*hraft.NetworkTransport, 3)
	servers := make([]hraft.Server, 3)
	stores := make([]*raftboltdb.BoltStore, 3)

	for i, id := range ids {
		dir := tb.TempDir()
		cfg := hraft.DefaultConfig()
		cfg.LocalID = hraft.ServerID(id)
		cfg.HeartbeatTimeout = 120 * time.Millisecond
		cfg.ElectionTimeout = 250 * time.Millisecond
		cfg.LeaderLeaseTimeout = 100 * time.Millisecond
		cfg.CommitTimeout = 10 * time.Millisecond
		cfg.LogOutput = io.Discard

		trans, err := hraft.NewTCPTransport("127.0.0.1:0", nil, 3, 2*time.Second, io.Discard)
		if err != nil {
			tb.Fatal(err)
		}
		transports[i] = trans
		servers[i] = hraft.Server{ID: cfg.LocalID, Address: trans.LocalAddr()}

		boltStore, err := raftboltdb.NewBoltStore(filepath.Join(dir, "raft.db"))
		if err != nil {
			tb.Fatal(err)
		}
		stores[i] = boltStore
		snaps, err := hraft.NewFileSnapshotStore(dir, 2, io.Discard)
		if err != nil {
			tb.Fatal(err)
		}
		fsms[i] = &hRaftKVFSM{inner: newQRaftKVFSM()}
		r, err := hraft.NewRaft(cfg, fsms[i], boltStore, boltStore, snaps, trans)
		if err != nil {
			tb.Fatal(err)
		}
		nodes[i] = r
	}

	if err := nodes[0].BootstrapCluster(hraft.Configuration{Servers: servers}).Error(); err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() {
		for i := range nodes {
			if nodes[i] != nil {
				_ = nodes[i].Shutdown().Error()
			}
			if transports[i] != nil {
				_ = transports[i].Close()
			}
			if stores[i] != nil {
				_ = stores[i].Close()
			}
		}
	})

	deadline := time.Now().Add(10 * time.Second)
	for {
		leaderFound := false
		for _, r := range nodes {
			if r.State() == hraft.Leader {
				leaderFound = true
				break
			}
		}
		if leaderFound {
			break
		}
		if time.Now().After(deadline) {
			tb.Fatal("hashicorp/raft failed to elect leader")
		}
		time.Sleep(20 * time.Millisecond)
	}
	return nodes, fsms, transports
}

// --- Standard Go Benchmarks (-bench -benchmem) ---

var benchVal64 = bytes.Repeat([]byte("q"), 64)

func BenchmarkWrite_Batch1_NativeQuasar(b *testing.B) {
	nodes, _, _, _ := startNativeQuasarCluster(b, true)
	leader := nodes[0]
	for _, n := range nodes {
		if n.Status().IsLeader {
			leader = n
		}
	}
	payload := makeKVPayload("bench/k0", benchVal64)
	ctx := context.Background()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := leader.Submit(ctx, payload); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWrite_Batch16_NativeQuasar(b *testing.B) {
	nodes, _, _, _ := startNativeQuasarCluster(b, true)
	leader := nodes[0]
	for _, n := range nodes {
		if n.Status().IsLeader {
			leader = n
		}
	}
	batch := make([][]byte, 16)
	for i := range batch {
		batch[i] = makeKVPayload(fmt.Sprintf("bench/b16-%d", i), benchVal64)
	}
	ctx := context.Background()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := leader.SubmitBatch(ctx, batch); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWrite_Batch64_NativeQuasar(b *testing.B) {
	nodes, _, _, _ := startNativeQuasarCluster(b, true)
	leader := nodes[0]
	for _, n := range nodes {
		if n.Status().IsLeader {
			leader = n
		}
	}
	batch := make([][]byte, 64)
	for i := range batch {
		batch[i] = makeKVPayload(fmt.Sprintf("bench/b64-%d", i), benchVal64)
	}
	ctx := context.Background()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := leader.SubmitBatch(ctx, batch); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWrite_Batch1_NativePipelinedZAP(b *testing.B) {
	nodes, _, addrs, pki := startNativeQuasarCluster(b, true)
	leaderIdx := 0
	for i, n := range nodes {
		if n.Status().IsLeader {
			leaderIdx = i
		}
	}
	cliTLS, _ := pki.NodeTLSConfig("cli-leader")
	cli, err := quasar.DialZAPClient(quasar.ZAPClientConfig{
		ClientID:   "cli-leader",
		TargetAddr: addrs[leaderIdx],
		TLSConfig:  cliTLS,
		PurePQ:     true,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		b.Fatal(err)
	}
	defer cli.Close()
	payload := makeKVPayload("bench/k0", benchVal64)
	ctx := context.Background()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := cli.Apply(ctx, payload, false); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWrite_Batch16_NativePipelinedZAP(b *testing.B) {
	nodes, _, addrs, pki := startNativeQuasarCluster(b, true)
	leaderIdx := 0
	for i, n := range nodes {
		if n.Status().IsLeader {
			leaderIdx = i
		}
	}
	cliTLS, _ := pki.NodeTLSConfig("cli-leader")
	cli, err := quasar.DialZAPClient(quasar.ZAPClientConfig{
		ClientID:   "cli-leader",
		TargetAddr: addrs[leaderIdx],
		TLSConfig:  cliTLS,
		PurePQ:     true,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		b.Fatal(err)
	}
	defer cli.Close()
	batch := make([][]byte, 16)
	for i := range batch {
		batch[i] = makeKVPayload(fmt.Sprintf("bench/b16-%d", i), benchVal64)
	}
	ctx := context.Background()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := cli.ApplyBatch(ctx, batch, false); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWrite_Batch64_NativePipelinedZAP(b *testing.B) {
	nodes, _, addrs, pki := startNativeQuasarCluster(b, true)
	leaderIdx := 0
	for i, n := range nodes {
		if n.Status().IsLeader {
			leaderIdx = i
		}
	}
	cliTLS, _ := pki.NodeTLSConfig("cli-leader")
	cli, err := quasar.DialZAPClient(quasar.ZAPClientConfig{
		ClientID:   "cli-leader",
		TargetAddr: addrs[leaderIdx],
		TLSConfig:  cliTLS,
		PurePQ:     true,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		b.Fatal(err)
	}
	defer cli.Close()
	batch := make([][]byte, 64)
	for i := range batch {
		batch[i] = makeKVPayload(fmt.Sprintf("bench/b64-%d", i), benchVal64)
	}
	ctx := context.Background()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := cli.ApplyBatch(ctx, batch, false); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWrite_Batch1_RaftAdaptorQuasar(b *testing.B) {
	nodes, _ := startRaftOverQuasarCluster(b, true)
	leader := nodes[0]
	for _, n := range nodes {
		if n.State() == qraft.Leader {
			leader = n
		}
	}
	payload := makeKVPayload("bench/k0", benchVal64)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := leader.Apply(payload, 5*time.Second).Error(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWrite_Batch16_RaftAdaptorQuasar(b *testing.B) {
	nodes, _ := startRaftOverQuasarCluster(b, true)
	leader := nodes[0]
	for _, n := range nodes {
		if n.State() == qraft.Leader {
			leader = n
		}
	}
	batch := make([][]byte, 16)
	for i := range batch {
		batch[i] = makeKVPayload(fmt.Sprintf("bench/b16-%d", i), benchVal64)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := leader.ApplyBatch(batch, 5*time.Second); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWrite_Batch64_RaftAdaptorQuasar(b *testing.B) {
	nodes, _ := startRaftOverQuasarCluster(b, true)
	leader := nodes[0]
	for _, n := range nodes {
		if n.State() == qraft.Leader {
			leader = n
		}
	}
	batch := make([][]byte, 64)
	for i := range batch {
		batch[i] = makeKVPayload(fmt.Sprintf("bench/b64-%d", i), benchVal64)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := leader.ApplyBatch(batch, 5*time.Second); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWrite_Batch1_ZooKeeperAdaptorQuasar(b *testing.B) {
	srvs := startZKOverQuasarCluster(b, true)
	leader := srvs[0]
	for _, s := range srvs {
		if s.Engine().Status().IsLeader {
			leader = s
		}
	}
	cli := dialZKWire(b, leader.Addr())
	if err := cli.Create("/bench0", benchVal64); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := cli.Set("/bench0", benchVal64); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWrite_Batch16_ZooKeeperAdaptorQuasar(b *testing.B) {
	srvs := startZKOverQuasarCluster(b, true)
	leader := srvs[0]
	for _, s := range srvs {
		if s.Engine().Status().IsLeader {
			leader = s
		}
	}
	cli := dialZKWire(b, leader.Addr())
	paths := make([]string, 16)
	for i := range paths {
		paths[i] = fmt.Sprintf("/b16-%d", i)
		if err := cli.Create(paths[i], benchVal64); err != nil {
			b.Fatal(err)
		}
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := cli.MultiSet(paths, benchVal64); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWrite_Batch64_ZooKeeperAdaptorQuasar(b *testing.B) {
	srvs := startZKOverQuasarCluster(b, true)
	leader := srvs[0]
	for _, s := range srvs {
		if s.Engine().Status().IsLeader {
			leader = s
		}
	}
	cli := dialZKWire(b, leader.Addr())
	paths := make([]string, 64)
	for i := range paths {
		paths[i] = fmt.Sprintf("/b64-%d", i)
		if err := cli.Create(paths[i], benchVal64); err != nil {
			b.Fatal(err)
		}
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := cli.MultiSet(paths, benchVal64); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWrite_Batch1_ClassicalRaft(b *testing.B) {
	nodes, _, _ := startClassicalRaftCluster(b)
	leader := nodes[0]
	for _, n := range nodes {
		if n.State() == hraft.Leader {
			leader = n
		}
	}
	payload := makeKVPayload("bench/k0", benchVal64)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := leader.Apply(payload, 5*time.Second).Error(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWrite_Batch16_ClassicalRaft(b *testing.B) {
	nodes, _, _ := startClassicalRaftCluster(b)
	leader := nodes[0]
	for _, n := range nodes {
		if n.State() == hraft.Leader {
			leader = n
		}
	}
	items := make([][]byte, 16)
	for i := range items {
		items[i] = makeKVPayload(fmt.Sprintf("bench/b16-%d", i), benchVal64)
	}
	packed := packClassicalBatch(items)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := leader.Apply(packed, 5*time.Second).Error(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWrite_Batch64_ClassicalRaft(b *testing.B) {
	nodes, _, _ := startClassicalRaftCluster(b)
	leader := nodes[0]
	for _, n := range nodes {
		if n.State() == hraft.Leader {
			leader = n
		}
	}
	items := make([][]byte, 64)
	for i := range items {
		items[i] = makeKVPayload(fmt.Sprintf("bench/b64-%d", i), benchVal64)
	}
	packed := packClassicalBatch(items)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := leader.Apply(packed, 5*time.Second).Error(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLinearizableRead_Follower_NativeQuasar(b *testing.B) {
	nodes, sms, _, _ := startNativeQuasarCluster(b, false)
	var leader, follower *quasar.Quasar
	var followerSM *benchKVSM
	for i, n := range nodes {
		if n.Status().IsLeader {
			leader = n
		} else {
			follower = n
			followerSM = sms[i]
		}
	}
	ctx := context.Background()
	_, _ = leader.Submit(ctx, makeKVPayload("read/k", benchVal64))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := follower.EnsureLinearizableRead(ctx); err != nil {
			b.Fatal(err)
		}
		_, _ = followerSM.Get("read/k")
	}
}

func BenchmarkLinearizableRead_Follower_NativePipelinedZAP(b *testing.B) {
	nodes, _, addrs, pki := startNativeQuasarCluster(b, false)
	var leaderIdx, followerIdx int
	for i, n := range nodes {
		if n.Status().IsLeader {
			leaderIdx = i
		} else {
			followerIdx = i
		}
	}
	ctx := context.Background()
	_, _ = nodes[leaderIdx].Submit(ctx, makeKVPayload("read/k", benchVal64))
	cliTLS, _ := pki.NodeTLSConfig("cli-follower")
	cli, err := quasar.DialZAPClient(quasar.ZAPClientConfig{
		ClientID:   "cli-follower",
		TargetAddr: addrs[followerIdx],
		TLSConfig:  cliTLS,
		PurePQ:     true,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		b.Fatal(err)
	}
	defer cli.Close()
	q := []byte("read/k")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := cli.ReadLinearizable(ctx, q); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLinearizableRead_Follower_RaftAdaptorQuasar(b *testing.B) {
	nodes, fsms := startRaftOverQuasarCluster(b, false)
	var leader, follower *qraft.Node
	var followerFSM *qRaftKVFSM
	for i, n := range nodes {
		if n.State() == qraft.Leader {
			leader = n
		} else {
			follower = n
			followerFSM = fsms[i]
		}
	}
	_ = leader.Apply(makeKVPayload("read/k", benchVal64), 5*time.Second).Error()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := follower.Barrier(5 * time.Second).Error(); err != nil {
			b.Fatal(err)
		}
		_, _ = followerFSM.Get("read/k")
	}
}

func BenchmarkLinearizableRead_Follower_ZooKeeperAdaptorQuasar(b *testing.B) {
	srvs := startZKOverQuasarCluster(b, false)
	var leader, follower *quasarkeeper.Server
	for _, s := range srvs {
		if s.Engine().Status().IsLeader {
			leader = s
		} else {
			follower = s
		}
	}
	lcli := dialZKWire(b, leader.Addr())
	if err := lcli.Create("/readk", benchVal64); err != nil {
		b.Fatal(err)
	}
	fcli := dialZKWire(b, follower.Addr())
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := fcli.Get("/readk"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLinearizableRead_Leader_ClassicalRaft(b *testing.B) {
	nodes, fsms, _ := startClassicalRaftCluster(b)
	var leader *hraft.Raft
	var leaderFSM *hRaftKVFSM
	for i, n := range nodes {
		if n.State() == hraft.Leader {
			leader = n
			leaderFSM = fsms[i]
		}
	}
	_ = leader.Apply(makeKVPayload("read/k", benchVal64), 5*time.Second).Error()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := leader.VerifyLeader().Error(); err != nil {
			b.Fatal(err)
		}
		_, _ = leaderFSM.inner.Get("read/k")
	}
}

// --- Full Apples-to-Apples Latency / Pipelining / Failover / Memory Report ---

type latencyStats struct {
	OpsPerSec float64 `json:"ops_per_sec"`
	P50Ms     float64 `json:"p50_ms"`
	P95Ms     float64 `json:"p95_ms"`
	P99Ms     float64 `json:"p99_ms"`
	Count     int     `json:"count"`
}

type systemBenchReport struct {
	System              string        `json:"system"`
	Crypto              string        `json:"crypto"`
	WriteBatch1         latencyStats  `json:"write_batch_1"`
	WriteBatch16        latencyStats  `json:"write_batch_16"`
	WriteBatch64        latencyStats  `json:"write_batch_64"`
	WritePipelined64    *latencyStats `json:"write_pipelined_64,omitempty"`
	ReadLeader          latencyStats  `json:"read_leader"`
	ReadFollower        latencyStats  `json:"read_follower"`
	WatchPushMs         *float64      `json:"watch_push_p50_ms,omitempty"`
	LeaderFailoverMs    float64       `json:"leader_failover_ms"`
	ClusterHeapAllocMiB float64       `json:"cluster_heap_alloc_mib"`
}

func measureOps(n int, batchSize int, fn func(i int) error) latencyStats {
	durs := make([]time.Duration, n)
	startAll := time.Now()
	for i := 0; i < n; i++ {
		t0 := time.Now()
		if err := fn(i); err != nil {
			panic(err)
		}
		durs[i] = time.Since(t0)
	}
	elapsed := time.Since(startAll)
	sort.Slice(durs, func(i, j int) bool { return durs[i] < durs[j] })
	pct := func(p float64) float64 {
		idx := int(float64(len(durs)-1) * p)
		return float64(durs[idx].Microseconds()) / 1000.0
	}
	return latencyStats{
		OpsPerSec: float64(n*batchSize) / elapsed.Seconds(),
		P50Ms:     pct(0.50),
		P95Ms:     pct(0.95),
		P99Ms:     pct(0.99),
		Count:     n * batchSize,
	}
}

func measurePipelined(concurrency, opsPerWorker int, fn func(worker, iter int) error) latencyStats {
	total := concurrency * opsPerWorker
	durs := make([]time.Duration, total)
	startAll := time.Now()
	var wg sync.WaitGroup
	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func(wid int) {
			defer wg.Done()
			base := wid * opsPerWorker
			for i := 0; i < opsPerWorker; i++ {
				t0 := time.Now()
				if err := fn(wid, i); err != nil {
					panic(err)
				}
				durs[base+i] = time.Since(t0)
			}
		}(w)
	}
	wg.Wait()
	elapsed := time.Since(startAll)
	sort.Slice(durs, func(i, j int) bool { return durs[i] < durs[j] })
	pct := func(p float64) float64 {
		idx := int(float64(len(durs)-1) * p)
		return float64(durs[idx].Microseconds()) / 1000.0
	}
	return latencyStats{
		OpsPerSec: float64(total) / elapsed.Seconds(),
		P50Ms:     pct(0.50),
		P95Ms:     pct(0.95),
		P99Ms:     pct(0.99),
		Count:     total,
	}
}

func currentHeapMiB() float64 {
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return float64(ms.HeapAlloc) / (1024.0 * 1024.0)
}

func TestFullBenchmarkReport(t *testing.T) {
	if os.Getenv("RUN_FULL_BENCH_REPORT") != "1" {
		t.Skip("set RUN_FULL_BENCH_REPORT=1 to generate full apples-to-apples JSON benchmark report")
	}

	var reports []systemBenchReport

	// 1. Unified Native Quasar (Direct In-Process API)
	{
		baseHeap := currentHeapMiB()
		nodes, sms, _, _ := startNativeQuasarCluster(t, true)
		var leader, follower *quasar.Quasar
		var leaderIdx, followerIdx int
		for i, n := range nodes {
			if n.Status().IsLeader {
				leader = n
				leaderIdx = i
			} else {
				follower = n
				followerIdx = i
			}
		}
		ctx := context.Background()
		p1 := makeKVPayload("rep/k0", benchVal64)
		b16 := make([][]byte, 16)
		for i := range b16 {
			b16[i] = makeKVPayload(fmt.Sprintf("rep/b16-%d", i), benchVal64)
		}
		b64 := make([][]byte, 64)
		for i := range b64 {
			b64[i] = makeKVPayload(fmt.Sprintf("rep/b64-%d", i), benchVal64)
		}
		for i := 0; i < 10; i++ {
			_, _ = leader.Submit(ctx, p1)
		}

		w1 := measureOps(150, 1, func(_ int) error { _, err := leader.Submit(ctx, p1); return err })
		w16 := measureOps(100, 16, func(_ int) error { _, err := leader.SubmitBatch(ctx, b16); return err })
		w64 := measureOps(60, 64, func(_ int) error { _, err := leader.SubmitBatch(ctx, b64); return err })
		wp64 := measurePipelined(64, 15, func(w, i int) error {
			_, err := leader.Submit(ctx, makeKVPayload(fmt.Sprintf("rep/p-%d-%d", w, i), benchVal64))
			return err
		})
		rl := measureOps(500, 1, func(_ int) error {
			if err := leader.EnsureLinearizableRead(ctx); err != nil {
				return err
			}
			_, _ = sms[leaderIdx].Get("rep/k0")
			return nil
		})
		rf := measureOps(200, 1, func(_ int) error {
			if err := follower.EnsureLinearizableRead(ctx); err != nil {
				return err
			}
			_, _ = sms[followerIdx].Get("rep/k0")
			return nil
		})
		heapDelta := currentHeapMiB() - baseHeap
		if heapDelta < 0 {
			heapDelta = currentHeapMiB()
		}

		tFail := time.Now()
		leader.Stop()
		nodes[leaderIdx] = nil
		for {
			if _, err := follower.Submit(ctx, makeKVPayload("rep/post-fail", benchVal64)); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		failMs := float64(time.Since(tFail).Microseconds()) / 1000.0

		reports = append(reports, systemBenchReport{
			System:              "Unified Native Quasar (Direct API)",
			Crypto:              "Pure-PQ ML-KEM-1024 ZAP + BLS-12-381 + FIPS 204 ML-DSA-65",
			WriteBatch1:         w1,
			WriteBatch16:        w16,
			WriteBatch64:        w64,
			WritePipelined64:    &wp64,
			ReadLeader:          rl,
			ReadFollower:        rf,
			LeaderFailoverMs:    failMs,
			ClusterHeapAllocMiB: heapDelta,
		})
	}

	// 2. Native Pipelined Pure-PQ ZAP Client (Single persistent ML-KEM-1024 + ML-DSA-65 stream)
	{
		baseHeap := currentHeapMiB()
		nodes, _, addrs, pki := startNativeQuasarCluster(t, true)
		var leaderIdx, followerIdx int
		for i, n := range nodes {
			if n.Status().IsLeader {
				leaderIdx = i
			} else {
				followerIdx = i
			}
		}
		lTLS, _ := pki.NodeTLSConfig("cli-leader")
		fTLS, _ := pki.NodeTLSConfig("cli-follower")
		lcli, err := quasar.DialZAPClient(quasar.ZAPClientConfig{
			ClientID:   "cli-leader",
			TargetAddr: addrs[leaderIdx],
			TLSConfig:  lTLS,
			PurePQ:     true,
			Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer lcli.Close()
		fcli, err := quasar.DialZAPClient(quasar.ZAPClientConfig{
			ClientID:   "cli-follower",
			TargetAddr: addrs[followerIdx],
			TLSConfig:  fTLS,
			PurePQ:     true,
			Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer fcli.Close()

		ctx := context.Background()
		watchCh, err := fcli.WatchStream(ctx)
		if err != nil {
			t.Fatal(err)
		}

		p1 := makeKVPayload("rep/k0", benchVal64)
		b16 := make([][]byte, 16)
		for i := range b16 {
			b16[i] = makeKVPayload(fmt.Sprintf("rep/b16-%d", i), benchVal64)
		}
		b64 := make([][]byte, 64)
		for i := range b64 {
			b64[i] = makeKVPayload(fmt.Sprintf("rep/b64-%d", i), benchVal64)
		}
		for i := 0; i < 10; i++ {
			_, _ = lcli.Apply(ctx, p1, false)
		}
		// Drain warmup watches.
		for len(watchCh) > 0 {
			<-watchCh
		}

		// Measure WatchStream push delivery latency on follower after leader Apply.
		watchDurs := make([]time.Duration, 30)
		for i := 0; i < 30; i++ {
			t0 := time.Now()
			if _, err := lcli.Apply(ctx, p1, false); err != nil {
				t.Fatal(err)
			}
			<-watchCh
			watchDurs[i] = time.Since(t0)
		}
		sort.Slice(watchDurs, func(i, j int) bool { return watchDurs[i] < watchDurs[j] })
		watchP50 := float64(watchDurs[len(watchDurs)/2].Microseconds()) / 1000.0

		w1 := measureOps(150, 1, func(_ int) error { _, err := lcli.Apply(ctx, p1, true); return err })
		w16 := measureOps(100, 16, func(_ int) error { _, err := lcli.ApplyBatch(ctx, b16, true); return err })
		w64 := measureOps(60, 64, func(_ int) error { _, err := lcli.ApplyBatch(ctx, b64, true); return err })
		wp64 := measurePipelined(64, 15, func(w, i int) error {
			_, err := lcli.Apply(ctx, makeKVPayload(fmt.Sprintf("zap/p-%d-%d", w, i), benchVal64), false)
			return err
		})
		q := []byte("rep/k0")
		rl := measureOps(500, 1, func(_ int) error { _, err := lcli.ReadLinearizable(ctx, q); return err })
		rf := measureOps(200, 1, func(_ int) error { _, err := fcli.ReadLinearizable(ctx, q); return err })
		heapDelta := currentHeapMiB() - baseHeap
		if heapDelta < 0 {
			heapDelta = currentHeapMiB()
		}

		tFail := time.Now()
		nodes[leaderIdx].Stop()
		nodes[leaderIdx] = nil
		for {
			if _, err := fcli.Apply(ctx, makeKVPayload("rep/post-fail", benchVal64), false); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		failMs := float64(time.Since(tFail).Microseconds()) / 1000.0

		reports = append(reports, systemBenchReport{
			System:              "Native Pipelined Pure-PQ ZAP (ZAPClient)",
			Crypto:              "Pure-PQ ML-KEM-1024 ZAP + BLS-12-381 + FIPS 204 ML-DSA-65 (Cert+Watch)",
			WriteBatch1:         w1,
			WriteBatch16:        w16,
			WriteBatch64:        w64,
			WritePipelined64:    &wp64,
			ReadLeader:          rl,
			ReadFollower:        rf,
			WatchPushMs:         &watchP50,
			LeaderFailoverMs:    failMs,
			ClusterHeapAllocMiB: heapDelta,
		})
	}

	// 3. Raft Drop-In Adaptor over Quasar
	{
		baseHeap := currentHeapMiB()
		nodes, fsms := startRaftOverQuasarCluster(t, true)
		var leader, follower *qraft.Node
		var leaderIdx, followerIdx int
		for i, n := range nodes {
			if n.State() == qraft.Leader {
				leader = n
				leaderIdx = i
			} else {
				follower = n
				followerIdx = i
			}
		}
		p1 := makeKVPayload("rep/k0", benchVal64)
		b16 := make([][]byte, 16)
		for i := range b16 {
			b16[i] = makeKVPayload(fmt.Sprintf("rep/b16-%d", i), benchVal64)
		}
		b64 := make([][]byte, 64)
		for i := range b64 {
			b64[i] = makeKVPayload(fmt.Sprintf("rep/b64-%d", i), benchVal64)
		}
		for i := 0; i < 10; i++ {
			_ = leader.Apply(p1, 5*time.Second).Error()
		}

		w1 := measureOps(150, 1, func(_ int) error { return leader.Apply(p1, 5*time.Second).Error() })
		w16 := measureOps(100, 16, func(_ int) error { _, err := leader.ApplyBatch(b16, 5*time.Second); return err })
		w64 := measureOps(60, 64, func(_ int) error { _, err := leader.ApplyBatch(b64, 5*time.Second); return err })
		rl := measureOps(500, 1, func(_ int) error {
			if err := leader.Barrier(5 * time.Second).Error(); err != nil {
				return err
			}
			_, _ = fsms[leaderIdx].Get("rep/k0")
			return nil
		})
		rf := measureOps(200, 1, func(_ int) error {
			if err := follower.Barrier(5 * time.Second).Error(); err != nil {
				return err
			}
			_, _ = fsms[followerIdx].Get("rep/k0")
			return nil
		})
		heapDelta := currentHeapMiB() - baseHeap
		if heapDelta < 0 {
			heapDelta = currentHeapMiB()
		}

		tFail := time.Now()
		_ = leader.Shutdown()
		nodes[leaderIdx] = nil
		for {
			if err := follower.Apply(makeKVPayload("rep/post-fail", benchVal64), 2*time.Second).Error(); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		failMs := float64(time.Since(tFail).Microseconds()) / 1000.0

		reports = append(reports, systemBenchReport{
			System:              "Raft Drop-In Adaptor (over Quasar)",
			Crypto:              "Pure-PQ ML-KEM-1024 ZAP + BLS-12-381 + FIPS 204 ML-DSA-65",
			WriteBatch1:         w1,
			WriteBatch16:        w16,
			WriteBatch64:        w64,
			ReadLeader:          rl,
			ReadFollower:        rf,
			LeaderFailoverMs:    failMs,
			ClusterHeapAllocMiB: heapDelta,
		})
	}

	// 4. ZooKeeper Wire Adaptor (:9181) over Quasar
	{
		baseHeap := currentHeapMiB()
		srvs := startZKOverQuasarCluster(t, true)
		var leader, follower *quasarkeeper.Server
		var leaderIdx int
		for i, s := range srvs {
			if s.Engine().Status().IsLeader {
				leader = s
				leaderIdx = i
			} else {
				follower = s
			}
		}
		lcli := dialZKWire(t, leader.Addr())
		fcli := dialZKWire(t, follower.Addr())
		if err := lcli.Create("/rep0", benchVal64); err != nil {
			t.Fatal(err)
		}
		p16 := make([]string, 16)
		for i := range p16 {
			p16[i] = fmt.Sprintf("/rb16-%d", i)
			if err := lcli.Create(p16[i], benchVal64); err != nil {
				t.Fatal(err)
			}
		}
		p64 := make([]string, 64)
		for i := range p64 {
			p64[i] = fmt.Sprintf("/rb64-%d", i)
			if err := lcli.Create(p64[i], benchVal64); err != nil {
				t.Fatal(err)
			}
		}

		w1 := measureOps(150, 1, func(_ int) error { return lcli.Set("/rep0", benchVal64) })
		w16 := measureOps(100, 16, func(_ int) error { return lcli.MultiSet(p16, benchVal64) })
		w64 := measureOps(60, 64, func(_ int) error { return lcli.MultiSet(p64, benchVal64) })
		rl := measureOps(500, 1, func(_ int) error { return lcli.Get("/rep0") })
		rf := measureOps(200, 1, func(_ int) error { return fcli.Get("/rep0") })
		heapDelta := currentHeapMiB() - baseHeap
		if heapDelta < 0 {
			heapDelta = currentHeapMiB()
		}

		tFail := time.Now()
		_ = leader.Close()
		srvs[leaderIdx] = nil
		for {
			if err := fcli.Set("/rep0", benchVal64); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		failMs := float64(time.Since(tFail).Microseconds()) / 1000.0

		reports = append(reports, systemBenchReport{
			System:              "ZooKeeper Wire Adaptor (:9181 over Quasar)",
			Crypto:              "Pure-PQ ML-KEM-1024 ZAP + BLS-12-381 + FIPS 204 ML-DSA-65",
			WriteBatch1:         w1,
			WriteBatch16:        w16,
			WriteBatch64:        w64,
			ReadLeader:          rl,
			ReadFollower:        rf,
			LeaderFailoverMs:    failMs,
			ClusterHeapAllocMiB: heapDelta,
		})
	}

	// 5. Classical Raft Reference (hashicorp/raft v1.7.0 + BoltDB over TCP)
	{
		baseHeap := currentHeapMiB()
		nodes, fsms, _ := startClassicalRaftCluster(t)
		var leader, follower *hraft.Raft
		var leaderIdx int
		for i, n := range nodes {
			if n.State() == hraft.Leader {
				leader = n
				leaderIdx = i
			} else {
				follower = n
			}
		}
		p1 := makeKVPayload("rep/k0", benchVal64)
		items16 := make([][]byte, 16)
		for i := range items16 {
			items16[i] = makeKVPayload(fmt.Sprintf("rep/b16-%d", i), benchVal64)
		}
		b16 := packClassicalBatch(items16)
		items64 := make([][]byte, 64)
		for i := range items64 {
			items64[i] = makeKVPayload(fmt.Sprintf("rep/b64-%d", i), benchVal64)
		}
		b64 := packClassicalBatch(items64)
		for i := 0; i < 10; i++ {
			_ = leader.Apply(p1, 5*time.Second).Error()
		}

		w1 := measureOps(150, 1, func(_ int) error { return leader.Apply(p1, 5*time.Second).Error() })
		w16 := measureOps(100, 16, func(_ int) error { return leader.Apply(b16, 5*time.Second).Error() })
		w64 := measureOps(60, 64, func(_ int) error { return leader.Apply(b64, 5*time.Second).Error() })
		rl := measureOps(500, 1, func(_ int) error {
			if err := leader.VerifyLeader().Error(); err != nil {
				return err
			}
			_, _ = fsms[leaderIdx].inner.Get("rep/k0")
			return nil
		})
		rf := measureOps(200, 1, func(_ int) error {
			if err := leader.Barrier(5 * time.Second).Error(); err != nil {
				return err
			}
			_, _ = fsms[leaderIdx].inner.Get("rep/k0")
			return nil
		})
		heapDelta := currentHeapMiB() - baseHeap
		if heapDelta < 0 {
			heapDelta = currentHeapMiB()
		}

		tFail := time.Now()
		_ = leader.Shutdown().Error()
		nodes[leaderIdx] = nil
		for {
			var newL *hraft.Raft
			for _, n := range nodes {
				if n != nil && n.State() == hraft.Leader {
					newL = n
					break
				}
			}
			if newL != nil {
				if err := newL.Apply(makeKVPayload("rep/post-fail", benchVal64), 2*time.Second).Error(); err == nil {
					break
				}
			}
			_ = follower
			time.Sleep(10 * time.Millisecond)
		}
		failMs := float64(time.Since(tFail).Microseconds()) / 1000.0

		reports = append(reports, systemBenchReport{
			System:              "Classical Raft (hashicorp/raft v1.7.0 + BoltDB)",
			Crypto:              "None (Unauthenticated TCP, Zero PQ Finality, Zero StateHash)",
			WriteBatch1:         w1,
			WriteBatch16:        w16,
			WriteBatch64:        w64,
			ReadLeader:          rl,
			ReadFollower:        rf,
			LeaderFailoverMs:    failMs,
			ClusterHeapAllocMiB: heapDelta,
		})
	}

	out, _ := json.MarshalIndent(reports, "", "  ")
	if path := os.Getenv("BENCH_REPORT_OUT"); path != "" {
		_ = os.WriteFile(path, out, 0o644)
	}
	t.Logf("\n%s\n", string(out))
}
