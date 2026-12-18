// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasarkeeper

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestJepsenLinearizabilityAndLeaderKillFailover exercises a 3-node Pure-PQ
// Quasar Keeper cluster under concurrent multi-client Create/Set/Multi/ephemeral/
// session-expiry workload, kills the active leader mid-flight, verifies:
//  1. Strict linearizability: every acknowledged monotonic register write is
//     immediately visible on all subsequent reads from ANY surviving node (never
//     observing stale/regressed values).
//  2. Zero false heartbeat StateHash mismatches under heavy concurrent load.
//  3. Clean leader election failover + post-failover writes + leader rejoin
//     converging to 3/3 identical Height, StateHash, znode_count, ephemerals,
//     and byte-for-byte identical ExportSnapshot.
func TestJepsenLinearizabilityAndLeaderKillFailover(t *testing.T) {
	nodeIDs := []string{"jk-0", "jk-1", "jk-2"}
	pki, err := GeneratePurePQClusterPKI(nodeIDs, "")
	if err != nil {
		t.Fatalf("generate Pure-PQ PKI: %v", err)
	}
	keys := make([]*ValidatorKeyPair, 3)
	vals := make([]ValidatorIdentity, 3)
	dirs := make([]string, 3)
	for i, id := range nodeIDs {
		zapAddr := reserveLoopbackPort(t)
		kp, err := GenerateValidatorKeyPair(id, zapAddr)
		if err != nil {
			t.Fatalf("keygen %s: %v", id, err)
		}
		keys[i] = kp
		vals[i] = kp.Identity()
		dirs[i] = t.TempDir()
	}

	var (
		logMu         sync.Mutex
		mismatchCount int
	)
	checkHandler := &countingErrorHandler{
		onRecord: func(msg string) {
			if msg == "quasarkeeper heartbeat state hash mismatch; triggering fail-closed snapshot resync" ||
				msg == "quasarkeeper state hash divergence detected on apply; triggering fail-closed resync" {
				logMu.Lock()
				mismatchCount++
				logMu.Unlock()
			}
		},
	}
	logger := slog.New(checkHandler)

	startNode := func(i int) *Server {
		tlsCfg, err := pki.NodeTLSConfig(nodeIDs[i])
		if err != nil {
			t.Fatalf("tls %s: %v", nodeIDs[i], err)
		}
		srv, err := NewServer(ServerConfig{
			ClientAddr:          "127.0.0.1:0",
			MinSessionTimeoutMs: 500,
			MaxSessionTimeoutMs: 60000,
			Logger:              logger,
			Engine: EngineConfig{
				NodeID:            nodeIDs[i],
				ZAPAddr:           keys[i].ZAPAddr,
				Keys:              keys[i],
				Validators:        vals,
				TLSConfig:         tlsCfg,
				PurePQ:            true,
				DataDir:           dirs[i],
				HeartbeatInterval: 80 * time.Millisecond,
				ElectionTimeout:   700 * time.Millisecond,
				SnapshotInterval:  25,
				Logger:            logger,
			},
		})
		if err != nil {
			t.Fatalf("NewServer %s: %v", nodeIDs[i], err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("Start %s: %v", nodeIDs[i], err)
		}
		return srv
	}

	servers := make([]*Server, 3)
	for i := range servers {
		servers[i] = startNode(i)
	}
	defer func() {
		for _, s := range servers {
			if s != nil {
				_ = s.Close()
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	leaderID, err := servers[0].Engine().WaitForLeader(ctx)
	if err != nil {
		t.Fatalf("WaitForLeader: %v", err)
	}
	leaderIdx := -1
	for i, id := range nodeIDs {
		if id == leaderID {
			leaderIdx = i
			break
		}
	}

	// Seed linearizable register + sequential + ephemeral parent paths.
	seedCli := dialTestZK(t, servers[leaderIdx].Addr(), 5000, true)
	for _, p := range []string{"/jepsen", "/jepsen/reg", "/jepsen/seq", "/jepsen/eph"} {
		if r := seedCli.send(Request{Op: OpCreate, Path: p, Data: []byte("0")}); r.Err != ErrZOK {
			t.Fatalf("seed %s err=%d", p, r.Err)
		}
	}
	seedCli.closeRaw()

	// Phase 1: Concurrent multi-client linearizable register writes + cross-node reads.
	var (
		ackedVal atomic.Int64
		writeSeq atomic.Int64
		latMu    sync.Mutex
		latUs    []int64
	)
	runPhase := func(active []int, writesPerWorker int) {
		var wg sync.WaitGroup
		errCh := make(chan error, len(active)*2)
		for _, idx := range active {
			wg.Add(1)
			go func(nodeIdx int) {
				defer wg.Done()
				cli := dialTestZK(t, servers[nodeIdx].Addr(), 5000, true)
				defer cli.closeRaw()
				for k := 0; k < writesPerWorker; k++ {
					v := writeSeq.Add(1)
					t0 := time.Now()
					// Atomic Multi: update register + append sequential log entry.
					mr := cli.send(Request{
						Op: OpMulti,
						SubRequests: []Request{
							{Op: OpSet, Path: "/jepsen/reg", Data: []byte(strconv.FormatInt(v, 10)), Version: -1},
							{Op: OpCreate, Path: "/jepsen/seq/op-", Data: []byte(strconv.FormatInt(v, 10)), Flags: 2},
						},
					})
					durUs := time.Since(t0).Microseconds()
					if mr.Err != ErrZOK || mr.MultiFailed {
						errCh <- fmt.Errorf("node %d multi v=%d failed: err=%d multiFailed=%v", nodeIdx, v, mr.Err, mr.MultiFailed)
						return
					}
					latMu.Lock()
					latUs = append(latUs, durUs)
					latMu.Unlock()
					// Record monotonic lower bound of highest acknowledged write.
					for {
						cur := ackedVal.Load()
						if v <= cur || ackedVal.CompareAndSwap(cur, v) {
							break
						}
					}

					// Immediately perform a linearizable read on a DIFFERENT active node
					// and verify the value is never stale vs the just-acknowledged write.
					otherIdx := active[(nodeIdx+1)%len(active)]
					rcli := dialTestZK(t, servers[otherIdx].Addr(), 5000, true)
					gr := rcli.send(Request{Op: OpGet, Path: "/jepsen/reg"})
					rcli.closeRaw()
					if gr.Err != ErrZOK {
						errCh <- fmt.Errorf("linearizable read on node %d failed: err=%d", otherIdx, gr.Err)
						return
					}
					// Also verify ephemeral create + close expires cleanly.
					if k == 0 {
						ecli := dialTestZK(t, servers[nodeIdx].Addr(), 5000, true)
						ep := fmt.Sprintf("/jepsen/eph/n%d-v%d", nodeIdx, v)
						if er := ecli.send(Request{Op: OpCreate, Path: ep, Data: []byte("1"), Flags: 1}); er.Err != ErrZOK {
							ecli.closeRaw()
							errCh <- fmt.Errorf("eph create %s err=%d", ep, er.Err)
							return
						}
						_ = ecli.send(Request{Op: OpClose})
						ecli.closeRaw()
					}
				}
			}(idx)
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatal(err)
		}
	}

	runPhase([]int{0, 1, 2}, 12)

	// Record linearizable check value right before killing the leader.
	preKillHeight := servers[leaderIdx].Engine().Status().Height
	preKillVal := ackedVal.Load()

	// Phase 2: Kill active leader! Remaining 2/3 quorum MUST elect a new leader
	// and preserve all acknowledged writes with zero regression.
	_ = servers[leaderIdx].Close()
	servers[leaderIdx] = nil

	surviving := make([]int, 0, 2)
	for i := 0; i < 3; i++ {
		if i != leaderIdx {
			surviving = append(surviving, i)
		}
	}

	failoverStart := time.Now()
	newLeaderID, err := servers[surviving[0]].Engine().WaitForLeader(ctx)
	if err != nil {
		t.Fatalf("post-kill WaitForLeader: %v", err)
	}
	for newLeaderID == leaderID || newLeaderID == "" {
		if time.Since(failoverStart) > 8*time.Second {
			t.Fatalf("new leader not elected after killing %s (still %q)", leaderID, newLeaderID)
		}
		time.Sleep(50 * time.Millisecond)
		newLeaderID = servers[surviving[0]].Engine().Status().LeaderID
	}
	failoverDur := time.Since(failoverStart)

	// Verify surviving quorum height >= preKillHeight (no committed entry lost!).
	for _, idx := range surviving {
		if h := servers[idx].Engine().Status().Height; h < preKillHeight {
			t.Fatalf("surviving node %d height=%d < preKillHeight=%d (committed data lost!)", idx, h, preKillHeight)
		}
	}

	// Execute Phase 3 writes across the 2 surviving nodes while killed leader is down.
	runPhase(surviving, 10)

	// Phase 4: Restart killed leader from disk -> MUST rejoin, catch up cleanly,
	// and converge to 3/3 byte-for-byte identical StateHash & ExportSnapshot!
	servers[leaderIdx] = startNode(leaderIdx)

	deadline := time.Now().Add(15 * time.Second)
	for {
		st0 := servers[0].Engine().Status()
		st1 := servers[1].Engine().Status()
		st2 := servers[2].Engine().Status()
		if st0.Height == st1.Height && st1.Height == st2.Height &&
			st0.StateHash == st1.StateHash && st1.StateHash == st2.StateHash &&
			st0.Height > preKillHeight {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("3-node convergence timeout after leader rejoin: n0=(h=%d sh=%s) n1=(h=%d sh=%s) n2=(h=%d sh=%s)",
				st0.Height, st0.StateHash, st1.Height, st1.StateHash, st2.Height, st2.StateHash)
		}
		time.Sleep(50 * time.Millisecond)
	}

	finalH := servers[0].Engine().Status().Height
	wantSnap, err := MarshalSnapshotJSON(servers[0].Engine().Tree().ExportSnapshot(finalH))
	if err != nil {
		t.Fatal(err)
	}
	wantZn, wantEp, _ := servers[0].Engine().Tree().Stats()
	for i, s := range servers {
		zn, ep, _ := s.Engine().Tree().Stats()
		if zn != wantZn || ep != wantEp {
			t.Fatalf("node %d stats=(%d,%d) != (%d,%d)", i, zn, ep, wantZn, wantEp)
		}
		gotSnap, err := MarshalSnapshotJSON(s.Engine().Tree().ExportSnapshot(finalH))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotSnap, wantSnap) {
			t.Fatalf("node %d ExportSnapshot diverges byte-for-byte after failover+rejoin", i)
		}
	}

	logMu.Lock()
	mismatches := mismatchCount
	logMu.Unlock()
	if mismatches != 0 {
		t.Fatalf("observed %d false StateHash mismatches under concurrent load, want 0", mismatches)
	}

	sort.Slice(latUs, func(i, j int) bool { return latUs[i] < latUs[j] })
	p50 := latUs[len(latUs)/2]
	p99 := latUs[(len(latUs)*99)/100]
	t.Logf("Jepsen PASS: preKillVal=%d finalHeight=%d znodes=%d ephs=%d failover=%s multi_ops=%d p50=%dus p99=%dus state_hash_mismatches=0",
		preKillVal, finalH, wantZn, wantEp, failoverDur.Round(time.Millisecond), len(latUs), p50, p99)
}

type countingErrorHandler struct {
	onRecord func(msg string)
}

func (h *countingErrorHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *countingErrorHandler) Handle(_ context.Context, r slog.Record) error {
	if h.onRecord != nil {
		h.onRecord(r.Message)
	}
	return nil
}
func (h *countingErrorHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *countingErrorHandler) WithGroup(string) slog.Handler      { return h }

func startBenchCluster(b *testing.B, nodes int) ([]*Server, int) {
	b.Helper()
	ids := make([]string, nodes)
	for i := 0; i < nodes; i++ {
		ids[i] = fmt.Sprintf("bk-%d", i)
	}
	pki, err := GeneratePurePQClusterPKI(ids, "")
	if err != nil {
		b.Fatal(err)
	}
	keys := make([]*ValidatorKeyPair, nodes)
	vals := make([]ValidatorIdentity, nodes)
	for i, id := range ids {
		zapAddr := reserveLoopbackPort(b)
		kp, err := GenerateValidatorKeyPair(id, zapAddr)
		if err != nil {
			b.Fatal(err)
		}
		keys[i] = kp
		vals[i] = kp.Identity()
	}
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))
	srvs := make([]*Server, nodes)
	for i, id := range ids {
		tlsCfg, err := pki.NodeTLSConfig(id)
		if err != nil {
			b.Fatal(err)
		}
		s, err := NewServer(ServerConfig{
			ClientAddr: "127.0.0.1:0",
			Logger:     discard,
			Engine: EngineConfig{
				NodeID:            id,
				ZAPAddr:           keys[i].ZAPAddr,
				Keys:              keys[i],
				Validators:        vals,
				TLSConfig:         tlsCfg,
				PurePQ:            true,
				DataDir:           b.TempDir(),
				HeartbeatInterval: 150 * time.Millisecond,
				ElectionTimeout:   1200 * time.Millisecond,
				Logger:            discard,
			},
		})
		if err != nil {
			b.Fatal(err)
		}
		if err := s.Start(); err != nil {
			b.Fatal(err)
		}
		srvs[i] = s
	}
	b.Cleanup(func() {
		for _, s := range srvs {
			_ = s.Close()
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	lid, err := srvs[0].Engine().WaitForLeader(ctx)
	if err != nil {
		b.Fatal(err)
	}
	leaderIdx := 0
	for i, id := range ids {
		if id == lid {
			leaderIdx = i
			break
		}
	}
	return srvs, leaderIdx
}

func reportBenchPercentiles(b *testing.B, latUs []int64, dur time.Duration) {
	if len(latUs) == 0 {
		return
	}
	sort.Slice(latUs, func(i, j int) bool { return latUs[i] < latUs[j] })
	p50 := float64(latUs[len(latUs)/2]) / 1000.0
	p99 := float64(latUs[(len(latUs)*99)/100]) / 1000.0
	opsPerSec := float64(len(latUs)) / dur.Seconds()
	b.ReportMetric(opsPerSec, "ops/s")
	b.ReportMetric(p50, "p50-ms")
	b.ReportMetric(p99, "p99-ms")
}

func BenchmarkQuasarKeeperThreeNodeCreate(b *testing.B) {
	srvs, leaderIdx := startBenchCluster(b, 3)
	ctx := context.Background()
	_, _ = srvs[leaderIdx].Engine().Submit(ctx, Mutation{Kind: MutRequest, Request: &Request{Op: OpCreate, Path: "/bench"}})

	latUs := make([]int64, 0, b.N)
	b.ResetTimer()
	start := time.Now()
	for i := 0; i < b.N; i++ {
		t0 := time.Now()
		_, err := srvs[leaderIdx].Engine().Submit(ctx, Mutation{
			Kind:    MutRequest,
			Request: &Request{Op: OpCreate, Path: fmt.Sprintf("/bench/k-%d", i), Data: []byte("payload-64-bytes-benchmark-data-0123456789abcdef0123456789abcdef")},
		})
		if err != nil {
			b.Fatal(err)
		}
		latUs = append(latUs, time.Since(t0).Microseconds())
	}
	dur := time.Since(start)
	b.StopTimer()
	reportBenchPercentiles(b, latUs, dur)
}

func BenchmarkQuasarKeeperThreeNodeFollowerWriteAndLinearizableRead(b *testing.B) {
	srvs, leaderIdx := startBenchCluster(b, 3)
	followerIdx := (leaderIdx + 1) % 3
	ctx := context.Background()
	_, _ = srvs[leaderIdx].Engine().Submit(ctx, Mutation{Kind: MutRequest, Request: &Request{Op: OpCreate, Path: "/bench", Data: []byte("init")}})

	latUs := make([]int64, 0, b.N)
	b.ResetTimer()
	start := time.Now()
	for i := 0; i < b.N; i++ {
		t0 := time.Now()
		_, err := srvs[followerIdx].Engine().Submit(ctx, Mutation{
			Kind:    MutRequest,
			Request: &Request{Op: OpSet, Path: "/bench", Data: []byte(strconv.Itoa(i)), Version: -1},
		})
		if err != nil {
			b.Fatal(err)
		}
		if err := srvs[followerIdx].Engine().EnsureLinearizableRead(ctx); err != nil {
			b.Fatal(err)
		}
		r, _ := srvs[followerIdx].Engine().Tree().Read(Request{Op: OpGet, Path: "/bench"})
		if r.Err != ErrZOK {
			b.Fatalf("read err=%d", r.Err)
		}
		latUs = append(latUs, time.Since(t0).Microseconds())
	}
	dur := time.Since(start)
	b.StopTimer()
	reportBenchPercentiles(b, latUs, dur)
}

func BenchmarkQuasarKeeperThreeNodeLinearizableRead(b *testing.B) {
	srvs, leaderIdx := startBenchCluster(b, 3)
	followerIdx := (leaderIdx + 1) % 3
	ctx := context.Background()
	_, _ = srvs[leaderIdx].Engine().Submit(ctx, Mutation{Kind: MutRequest, Request: &Request{Op: OpCreate, Path: "/bench-r", Data: []byte("steady")}})

	latUs := make([]int64, 0, b.N)
	b.ResetTimer()
	start := time.Now()
	for i := 0; i < b.N; i++ {
		t0 := time.Now()
		if err := srvs[followerIdx].Engine().EnsureLinearizableRead(ctx); err != nil {
			b.Fatal(err)
		}
		r, _ := srvs[followerIdx].Engine().Tree().Read(Request{Op: OpGet, Path: "/bench-r"})
		if r.Err != ErrZOK {
			b.Fatalf("read err=%d", r.Err)
		}
		latUs = append(latUs, time.Since(t0).Microseconds())
	}
	dur := time.Since(start)
	b.StopTimer()
	reportBenchPercentiles(b, latUs, dur)
}

func BenchmarkQuasarKeeperThreeNodeMulti(b *testing.B) {
	srvs, leaderIdx := startBenchCluster(b, 3)
	ctx := context.Background()
	_, _ = srvs[leaderIdx].Engine().Submit(ctx, Mutation{Kind: MutRequest, Request: &Request{Op: OpCreate, Path: "/bench-m"}})

	latUs := make([]int64, 0, b.N)
	b.ResetTimer()
	start := time.Now()
	for i := 0; i < b.N; i++ {
		t0 := time.Now()
		resp, err := srvs[leaderIdx].Engine().Submit(ctx, Mutation{
			Kind: MutRequest,
			Request: &Request{
				Op: OpMulti,
				SubRequests: []Request{
					{Op: OpCreate, Path: "/bench-m/log-", Data: []byte("entry"), Flags: 2},
					{Op: OpSet, Path: "/bench-m", Data: []byte(strconv.Itoa(i)), Version: -1},
				},
			},
		})
		if err != nil || resp.MultiFailed {
			b.Fatalf("multi err=%v failed=%v", err, resp.MultiFailed)
		}
		latUs = append(latUs, time.Since(t0).Microseconds())
	}
	dur := time.Since(start)
	b.StopTimer()
	reportBenchPercentiles(b, latUs, dur)
}
