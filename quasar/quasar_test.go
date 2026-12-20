// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasar

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"hanzo.ai/ha"
	"hanzo.ai/ha/lease"
	"hanzo.ai/ha/quasarha"
	"hanzo.ai/ha/topology"
)

// kvSM is a minimal deterministic KV StateMachine with O(1) incremental StateHash
// used to test and benchmark the unified Quasar core directly.
type kvSM struct {
	mu        sync.RWMutex
	kv        map[string][]byte
	stateHash [32]byte
	restored  []int // key count of every snapshot installed
}

func newKVSM() *kvSM {
	return &kvSM{kv: make(map[string][]byte, 256)}
}

func (m *kvSM) StateHash() [32]byte {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.stateHash
}

func (m *kvSM) restores() []int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]int(nil), m.restored...)
}

func (m *kvSM) Get(k string) ([]byte, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.kv[k]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), v...), true
}

func (m *kvSM) Read(query []byte) ([]byte, error) {
	v, ok := m.Get(string(query))
	if !ok {
		return nil, nil
	}
	return v, nil
}

func (m *kvSM) Apply(entry Entry) (Result, [32]byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.applyLocked(entry.Payload)
	return Result{Data: []byte("ok")}, m.stateHash
}

func (m *kvSM) ApplyBatch(entries []Entry) ([]Result, [32]byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Result, len(entries))
	for i, ent := range entries {
		m.applyLocked(ent.Payload)
		out[i] = Result{Data: []byte("ok")}
	}
	return out, m.stateHash
}

func (m *kvSM) applyLocked(payload []byte) {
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
		xorHash32(&m.stateHash, hashKV(k, prev))
	}
	m.kv[k] = v
	xorHash32(&m.stateHash, hashKV(k, v))
}

func (m *kvSM) Capture() (func() []byte, [32]byte) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cp := make(map[string][]byte, len(m.kv))
	for k, v := range m.kv {
		cp[k] = v
	}
	return func() []byte {
		buf := make([]byte, 0, len(cp)*32)
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(cp)))
		for k, v := range cp {
			buf = appendString(buf, k)
			buf = appendBytes(buf, v)
		}
		return buf
	}, m.stateHash
}

func (m *kvSM) Restore(data []byte) ([32]byte, error) {
	r := binReader{b: data}
	n, err := r.u32()
	if err != nil {
		return [32]byte{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.kv = make(map[string][]byte, n)
	m.restored = append(m.restored, int(n))
	var acc [32]byte
	for i := uint32(0); i < n; i++ {
		k, err := r.str()
		if err != nil {
			return [32]byte{}, err
		}
		v, err := r.bytesCopy()
		if err != nil {
			return [32]byte{}, err
		}
		m.kv[k] = v
		xorHash32(&acc, hashKV(k, v))
	}
	m.stateHash = acc
	return acc, nil
}

func encodeKVPayload(k string, v []byte) []byte {
	b := make([]byte, 4+len(k)+len(v))
	binary.BigEndian.PutUint32(b[0:4], uint32(len(k)))
	copy(b[4:4+len(k)], k)
	copy(b[4+len(k):], v)
	return b
}

func hashKV(k string, v []byte) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte("kv:"))
	_, _ = h.Write([]byte(k))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(v)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func reservePort(t testing.TB) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func startThreeNodeEngineCluster(
	t testing.TB,
	smFactory func() StateMachine,
	withDataDir bool,
	anchor AnchorObserver,
) ([]*Quasar, []StateMachine) {
	t.Helper()
	ids := []string{"q-0", "q-1", "q-2"}
	pki, err := GeneratePurePQClusterPKI(ids, "")
	if err != nil {
		t.Fatal(err)
	}
	addrs := make([]string, 3)
	kps := make([]*ValidatorKeyPair, 3)
	vals := make([]ValidatorIdentity, 3)
	for i, id := range ids {
		addrs[i] = reservePort(t)
		kp, err := GenerateValidatorKeyPair(id, addrs[i])
		if err != nil {
			t.Fatal(err)
		}
		kps[i] = kp
		vals[i] = kp.Identity()
	}

	engines := make([]*Quasar, 3)
	sms := make([]StateMachine, 3)
	for i, id := range ids {
		tlsCfg, err := pki.NodeTLSConfig(id)
		if err != nil {
			t.Fatal(err)
		}
		dir := ""
		if withDataDir {
			dir = t.TempDir()
		}
		sm := smFactory()
		sms[i] = sm
		eng, err := New(Config{
			NodeID:            id,
			ZAPAddr:           addrs[i],
			Domain:            quasarha.DomainDataSQL,
			AnchorChainID:     HanzoNetworkChainID,
			Keys:              kps[i],
			Validators:        vals,
			StateMachine:      sm,
			TLSConfig:         tlsCfg,
			PurePQ:            true,
			DataDir:           dir,
			HeartbeatInterval: 80 * time.Millisecond,
			ElectionTimeout:   400 * time.Millisecond,
			SnapshotInterval:  50,
			AnchorObserver:    anchor,
			Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := eng.Start(); err != nil {
			t.Fatal(err)
		}
		engines[i] = eng
	}
	t.Cleanup(func() {
		for _, eng := range engines {
			if eng != nil {
				eng.Stop()
			}
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, eng := range engines {
		if _, err := eng.WaitForLeader(ctx); err != nil {
			t.Fatalf("WaitForLeader %s: %v", eng.Status().NodeID, err)
		}
	}
	return engines, sms
}

func TestUnifiedEngineBatchAnchorAndFailClosedResync(t *testing.T) {
	var (
		anchorMu sync.Mutex
		anchored []AnchorEvent
	)
	obs := AnchorObserverFunc(func(ev AnchorEvent) {
		anchorMu.Lock()
		anchored = append(anchored, ev)
		anchorMu.Unlock()
	})
	disp := NewAsyncAnchorDispatcher(obs, 512)
	defer disp.Close()

	engines, sms := startThreeNodeEngineCluster(t, func() StateMachine { return newKVSM() }, true, disp)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Single Submit + explicit SubmitBatch(16) + concurrent coalesced Submit.
	if _, err := engines[0].Submit(ctx, encodeKVPayload("single", []byte("v0"))); err != nil {
		t.Fatalf("Submit single: %v", err)
	}

	batch16 := make([][]byte, 16)
	for i := range batch16 {
		batch16[i] = encodeKVPayload(fmt.Sprintf("b-%02d", i), []byte(fmt.Sprintf("val-%02d", i)))
	}
	res16, err := engines[0].SubmitBatch(ctx, batch16)
	if err != nil || len(res16) != 16 {
		t.Fatalf("SubmitBatch(16): len=%d err=%v", len(res16), err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := engines[idx%3].Submit(ctx, encodeKVPayload(fmt.Sprintf("c-%02d", idx), []byte("concurrent")))
			if err != nil {
				t.Errorf("concurrent Submit %d: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()

	// 2. Linearizable ReadIndex across all 3 nodes + exact StateHash convergence.
	for i, eng := range engines {
		if err := eng.EnsureLinearizableRead(ctx); err != nil {
			t.Fatalf("EnsureLinearizableRead node %d: %v", i, err)
		}
	}
	wantSH := engines[0].Status().StateHash
	for i := 1; i < 3; i++ {
		if got := engines[i].Status().StateHash; got != wantSH {
			t.Fatalf("node %d StateHash %s != %s", i, got, wantSH)
		}
		kv := sms[i].(*kvSM)
		v, ok := kv.Get("b-15")
		if !ok || string(v) != "val-15" {
			t.Fatalf("node %d missing b-15: ok=%v val=%q", i, ok, v)
		}
	}

	// 3. Verify chain-native AnchorObserver emitted valid events targeting hanzo.network (36963).
	deadline := time.Now().Add(3 * time.Second)
	for {
		anchorMu.Lock()
		n := len(anchored)
		anchorMu.Unlock()
		if n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("expected AnchorObserver events for hanzo.network 36963")
		}
		time.Sleep(10 * time.Millisecond)
	}
	anchorMu.Lock()
	ev := anchored[len(anchored)-1]
	anchorMu.Unlock()
	if ev.TargetChainID != HanzoNetworkChainID || ev.Height == 0 || ev.Epoch == 0 || ev.StateHash == ([32]byte{}) {
		t.Fatalf("invalid AnchorEvent: %+v", ev)
	}
	if len(ev.Cert.AggregateBLS) == 0 || len(ev.Cert.MLDSASigs) < 2 {
		t.Fatalf("AnchorEvent missing dual PQ signatures: bls=%d mldsa=%d", len(ev.Cert.AggregateBLS), len(ev.Cert.MLDSASigs))
	}

	// 4. Inject corruption on a follower and verify fail-closed StateHash self-healing.
	leaderIdx := 0
	for i, eng := range engines {
		if eng.Status().IsLeader {
			leaderIdx = i
			break
		}
	}
	followerIdx := (leaderIdx + 1) % 3
	sms[followerIdx].(*kvSM).Apply(Entry{Payload: encodeKVPayload("corrupt", []byte("poison"))})
	engines[followerIdx].RefreshStateHash()
	if engines[followerIdx].Status().StateHash == engines[leaderIdx].Status().StateHash {
		t.Fatal("expected corrupted StateHash to differ")
	}
	healDeadline := time.Now().Add(5 * time.Second)
	for {
		_ = engines[followerIdx].EnsureLinearizableRead(ctx)
		if engines[followerIdx].Status().StateHash == engines[leaderIdx].Status().StateHash {
			break
		}
		if time.Now().After(healDeadline) {
			t.Fatalf("follower failed to heal diverged StateHash")
		}
		time.Sleep(30 * time.Millisecond)
	}
	if _, ok := sms[followerIdx].(*kvSM).Get("corrupt"); ok {
		t.Fatal("corrupt key survived fail-closed snapshot resync")
	}
}

func TestUnifiedLeaseStoreAndElectorOverQuasar(t *testing.T) {
	engines, sms := startThreeNodeEngineCluster(t, func() StateMachine { return NewLeaseStateMachine() }, false, nil)

	voters := make([]quasarha.VoterSigner, 3)
	members := make([]ha.Member, 3)
	for i := 0; i < 3; i++ {
		v, err := quasarha.GenerateVoter(fmt.Sprintf("q-%d", i), fmt.Sprintf("az-%d", i), 1)
		if err != nil {
			t.Fatal(err)
		}
		voters[i] = v
		members[i] = ha.Member{ID: fmt.Sprintf("q-%d", i), Addr: fmt.Sprintf("10.0.0.%d:5432", i+1)}
	}
	auth, err := quasarha.NewAuthority(quasarha.AuthorityConfig{
		Domain:  quasarha.DomainDataSQL,
		Profile: topology.ProfileCFT3,
		Voters:  voters,
	})
	if err != nil {
		t.Fatal(err)
	}

	prefOwner, ok := ha.Owner("/hanzo/ha/pg/writer", members)
	if !ok {
		t.Fatal("ha.Owner returned false")
	}
	selfIdx := 0
	for i, m := range members {
		if m.ID == prefOwner.ID {
			selfIdx = i
			break
		}
	}
	otherIdx := (selfIdx + 1) % 3

	storePrimary := NewLeaseStore(engines[selfIdx], sms[selfIdx].(*LeaseStateMachine))
	storeFollower := NewLeaseStore(engines[otherIdx], sms[otherIdx].(*LeaseStateMachine))

	elector, err := lease.NewElector(lease.ElectorConfig{
		Store:     storePrimary,
		Key:       "/hanzo/ha/pg/writer",
		Self:      members[selfIdx],
		Peers:     members,
		Authority: auth,
		LeaseTTL:  2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, err := elector.Acquire(ctx, "/hanzo/ha/pg/writer")
	if err != nil {
		t.Fatalf("Acquire via Quasar LeaseStore: %v", err)
	}
	if got.Owner.ID != members[selfIdx].ID || got.Round != 1 {
		t.Fatalf("unexpected initial lease: %+v", got)
	}

	// Read from follower LeaseStore must see identical epoch via linearizable ReadIndex.
	rec, err := storeFollower.Get(ctx, "/hanzo/ha/pg/writer")
	if err != nil || !rec.Exists || rec.Lease.Node != members[selfIdx].ID || rec.Lease.Epoch != 1 {
		t.Fatalf("follower LeaseStore.Get mismatch: rec=%+v err=%v", rec, err)
	}
}

func TestNativePipelinedPurePQZAPClient(t *testing.T) {
	ids := []string{"q-0", "q-1", "q-2", "client-0"}
	pki, err := GeneratePurePQClusterPKI(ids, "")
	if err != nil {
		t.Fatal(err)
	}
	nodeIDs := ids[:3]
	addrs := make([]string, 3)
	kps := make([]*ValidatorKeyPair, 3)
	vals := make([]ValidatorIdentity, 3)
	for i, id := range nodeIDs {
		addrs[i] = reservePort(t)
		kp, err := GenerateValidatorKeyPair(id, addrs[i])
		if err != nil {
			t.Fatal(err)
		}
		kps[i] = kp
		vals[i] = kp.Identity()
	}

	nodes := make([]*Quasar, 3)
	for i, id := range nodeIDs {
		tlsCfg, err := pki.NodeTLSConfig(id)
		if err != nil {
			t.Fatal(err)
		}
		n, err := New(Config{
			NodeID:            id,
			ClientDoor:        true,
			ZAPAddr:           addrs[i],
			Domain:            quasarha.DomainDataDatastore,
			AnchorChainID:     HanzoNetworkChainID,
			Keys:              kps[i],
			Validators:        vals,
			StateMachine:      newKVSM(),
			TLSConfig:         tlsCfg,
			PurePQ:            true,
			HeartbeatInterval: 80 * time.Millisecond,
			ElectionTimeout:   400 * time.Millisecond,
			Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := n.Start(); err != nil {
			t.Fatal(err)
		}
		nodes[i] = n
	}
	t.Cleanup(func() {
		for _, n := range nodes {
			if n != nil {
				n.Stop()
			}
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	leaderIdx := 0
	for i, n := range nodes {
		if _, err := n.WaitForLeader(ctx); err != nil {
			t.Fatal(err)
		}
		if n.Status().IsLeader {
			leaderIdx = i
		}
	}

	cliTLS, err := pki.NodeTLSConfig("client-0")
	if err != nil {
		t.Fatal(err)
	}
	cli, err := DialZAPClient(ZAPClientConfig{
		ClientID:   "client-0",
		TargetAddr: addrs[leaderIdx],
		TLSConfig:  cliTLS,
		PurePQ:     true,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("DialZAPClient: %v", err)
	}
	defer cli.Close()

	watchCh, err := cli.WatchStream(ctx)
	if err != nil {
		t.Fatalf("WatchStream: %v", err)
	}

	// 1. Batched ApplyBatch with full QuasarCert + StateHash.
	batch := make([][]byte, 8)
	for i := range batch {
		batch[i] = encodeKVPayload(fmt.Sprintf("zap/k-%d", i), []byte(fmt.Sprintf("v-%d", i)))
	}
	aresp, err := cli.ApplyBatch(ctx, batch, true)
	if err != nil || !aresp.OK || len(aresp.Results) != 8 || aresp.Cert == nil {
		t.Fatalf("ApplyBatch failed: resp=%+v err=%v", aresp, err)
	}
	if len(aresp.Cert.AggregateBLS) == 0 || len(aresp.Cert.MLDSASigs) < 2 {
		t.Fatalf("missing PQ cert in native ZAP reply")
	}

	// 2. Push WatchStream must have delivered the finalized event.
	select {
	case ev := <-watchCh:
		if ev.Height == 0 || ev.StateHash == ([32]byte{}) {
			t.Fatalf("invalid WatchEvent: %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for native ZAP WatchStream event")
	}

	// 3. 24 concurrent pipelined writes multiplexed over ONE Pure-PQ ZAP connection.
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if _, err := cli.Apply(ctx, encodeKVPayload(fmt.Sprintf("pipe/%02d", idx), []byte("pipelined")), false); err != nil {
				t.Errorf("pipelined Apply %d: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()

	// 4. Single-RTT linearizable ReadLinearizable over Pure-PQ ZAP.
	rresp, err := cli.ReadLinearizable(ctx, []byte("pipe/23"))
	if err != nil || string(rresp.Data) != "pipelined" || rresp.Height == 0 {
		t.Fatalf("ReadLinearizable: resp=%+v err=%v", rresp, err)
	}
}
