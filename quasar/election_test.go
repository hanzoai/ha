// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasar

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lux.network/zap"
)

const testElectionTimeout = 400 * time.Millisecond // matches startThreeNodeEngineCluster

// throttledSM models a CPU-starved node: every applied entry costs delay, and
// the snapshot encoder can be held open through gate.
type throttledSM struct {
	*kvSM
	delay   atomic.Int64 // nanoseconds per applied entry
	gate    atomic.Pointer[chan struct{}]
	started chan struct{} // signalled when an encoder is entered
}

func newThrottledSM() *throttledSM {
	return &throttledSM{kvSM: newKVSM(), started: make(chan struct{}, 8)}
}

func (m *throttledSM) Apply(entry Entry) (Result, [32]byte) {
	time.Sleep(time.Duration(m.delay.Load()))
	return m.kvSM.Apply(entry)
}

func (m *throttledSM) ApplyBatch(entries []Entry) ([]Result, [32]byte) {
	time.Sleep(time.Duration(m.delay.Load()) * time.Duration(len(entries)))
	return m.kvSM.ApplyBatch(entries)
}

func (m *throttledSM) Capture() (func() []byte, [32]byte) {
	encode, sh := m.kvSM.Capture()
	return func() []byte {
		if g := m.gate.Load(); g != nil {
			select {
			case m.started <- struct{}{}:
			default:
			}
			<-*g
		}
		return encode()
	}, sh
}

func startThrottledCluster(t *testing.T, withDataDir bool) ([]*Quasar, []*throttledSM) {
	t.Helper()
	engines, sms := startThreeNodeEngineCluster(t, func() StateMachine { return newThrottledSM() }, withDataDir, nil)
	out := make([]*throttledSM, len(sms))
	for i, sm := range sms {
		out[i] = sm.(*throttledSM)
	}
	return engines, out
}

// roles waits for one agreed, healthy leader and returns it with its followers.
func roles(t *testing.T, engines []*Quasar) (*Quasar, []int, []*Quasar) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for i, e := range engines {
			if st := e.Status(); st.IsLeader && st.QuorumHealthy {
				var fi []int
				var fs []*Quasar
				agreed := true
				for j, o := range engines {
					if j == i {
						continue
					}
					if o.Status().LeaderID != st.NodeID {
						agreed = false
					}
					fi = append(fi, j)
					fs = append(fs, o)
				}
				if agreed {
					return e, fi, fs
				}
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no agreed leader")
	return nil, nil, nil
}

func epochsOf(engines []*Quasar) []uint64 {
	out := make([]uint64, len(engines))
	for i, e := range engines {
		out[i] = e.Status().Epoch
	}
	return out
}

func mustMsg(t *testing.T, op uint16, payload []byte) *zap.Message {
	t.Helper()
	msg, err := encodeZAPRaw(op, payload)
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func commitN(t *testing.T, e *Quasar, n int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for i := 0; i < n; i++ {
		if _, err := e.SubmitBatch(ctx, [][]byte{encodeKVPayload(fmt.Sprintf("k-%d", i), []byte("v"))}); err != nil {
			t.Fatalf("commit %d: %v", i, err)
		}
	}
}

// A follower that tries to start an election while the leader is healthy must
// neither raise any epoch nor unseat the leader.
func TestFollowerElectionAttemptsNeverRaiseEpoch(t *testing.T) {
	engines, _ := startThrottledCluster(t, false)
	leader, _, followers := roles(t, engines)
	before := epochsOf(engines)

	ctx := context.Background()
	for round := 0; round < 10; round++ {
		for _, f := range followers {
			if err := f.tryElect(ctx); err == nil {
				t.Fatalf("round %d: %s won an election against a live leader", round, f.cfg.NodeID)
			}
		}
	}
	after := epochsOf(engines)
	for i := range before {
		if before[i] != after[i] {
			t.Fatalf("epochs moved: before=%v after=%v", before, after)
		}
	}
	if !leader.Status().IsLeader {
		t.Fatal("leader was deposed by follower election attempts")
	}
}

// A node that cannot reach any peer never advances its epoch.
func TestIsolatedFollowerNeverRaisesEpoch(t *testing.T) {
	engines, _ := startThrottledCluster(t, false)
	leader, _, followers := roles(t, engines)
	survivor := followers[0]
	leader.Stop()
	followers[1].Stop()

	before := survivor.Status().Epoch
	time.Sleep(6 * testElectionTimeout)
	if after := survivor.Status().Epoch; after != before {
		t.Fatalf("isolated node raised epoch %d -> %d", before, after)
	}
}

// A leader that loses its quorum steps down after one election timeout and
// reports not ready, without raising the epoch.
func TestLeaderStepsDownOnlyWhenQuorumLost(t *testing.T) {
	engines, _ := startThrottledCluster(t, false)
	leader, _, followers := roles(t, engines)
	before := leader.Status().Epoch
	for _, f := range followers {
		f.Stop()
	}

	deadline := time.Now().Add(8 * testElectionTimeout)
	for leader.Status().LeaderID != "" {
		if time.Now().After(deadline) {
			t.Fatal("leader kept leading without a quorum")
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(3 * testElectionTimeout)
	st := leader.Status()
	if st.Ready || st.QuorumHealthy {
		t.Fatalf("leader without quorum reports ready=%v healthy=%v", st.Ready, st.QuorumHealthy)
	}
	if st.Epoch != before {
		t.Fatalf("epoch moved %d -> %d while quorum was lost", before, st.Epoch)
	}
}

// One follower throttled hard enough to fall far behind: nobody's epoch moves
// and the leader does not change while it lags, it reports not ready while its
// lag exceeds the readiness bound, and it rejoins by catching up, with no election.
func TestThrottledFollowerLagsAndRejoinsWithoutElection(t *testing.T) {
	engines, sms := startThrottledCluster(t, false)
	leader, fi, followers := roles(t, engines)
	slow, slowSM := followers[0], sms[fi[0]]
	want := epochsOf(engines)
	leaderID := leader.cfg.NodeID

	slowSM.delay.Store(int64(500 * time.Millisecond))
	stop := make(chan struct{})
	var wrote atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_, err := leader.SubmitBatch(ctx, [][]byte{encodeKVPayload(fmt.Sprintf("w-%d", i), []byte("v"))})
			cancel()
			if err != nil {
				t.Errorf("write %d: %v", i, err)
				return
			}
			wrote.Add(1)
		}
	}()

	check := func(phase string) {
		got := epochsOf(engines)
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("%s: epochs moved: want=%v got=%v", phase, want, got)
			}
		}
		if st := leader.Status(); !st.IsLeader || st.NodeID != leaderID {
			t.Fatalf("%s: leader changed", phase)
		}
	}

	sawNotReady := false
	began := time.Now()
	deadline := began.Add(45 * time.Second)
	for time.Now().Before(deadline) {
		check("lagging")
		st := slow.Status()
		if st.Lag > readyLagBound {
			if st.Ready {
				t.Fatalf("follower lag %d above bound %d reports ready", st.Lag, readyLagBound)
			}
			sawNotReady = true
		}
		if sawNotReady && (wrote.Load() > 2000 || time.Since(began) > 8*time.Second) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	close(stop)
	wg.Wait()
	t.Logf("lagging phase: writes=%d slow lag=%d", wrote.Load(), slow.Status().Lag)
	if !sawNotReady {
		t.Fatalf("follower never lagged past the readiness bound (writes=%d) slow=%+v leader=%+v", wrote.Load(), slow.Status(), leader.Status())
	}

	slowSM.delay.Store(0)
	lh := leader.Status().Height
	deadline = time.Now().Add(20 * time.Second)
	for {
		check("rejoin")
		if st := slow.Status(); st.Height >= lh && st.Ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("follower did not catch up: %+v leader height %d", slow.Status(), lh)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if a, b := slow.Status().StateHash, leader.Status().StateHash; slow.Status().Height == leader.Status().Height && a != b {
		t.Fatalf("state hash diverged after catch-up: %s != %s", a, b)
	}
}

// A peer that stops reading must cost the leader a bounded number of calls:
// replication to it fails at once, commits continue through the other peer,
// control traffic to it still has its own budget, and no goroutines pile up.
func TestStalledPeerCostsBoundedCalls(t *testing.T) {
	engines, _ := startThrottledCluster(t, false)
	leader, _, followers := roles(t, engines)
	stalled := followers[0].cfg.NodeID
	want := epochsOf(engines)

	ps := leader.slots[stalled]
	for i := 0; i < peerInflightMax; i++ {
		ps.data <- struct{}{}
	}
	ctx := context.Background()
	if _, err := leader.callPeerBin(ctx, stalled, ZAPOpPropose, nil); !errors.Is(err, errPeerBusy) {
		t.Fatalf("propose to a peer with a full budget: %v, want errPeerBusy", err)
	}
	if _, err := leader.callPeerBin(ctx, stalled, ZAPOpHeartbeat, nil); errors.Is(err, errPeerBusy) {
		t.Fatal("control call shares the replication budget")
	}

	before := runtime.NumGoroutine()
	commitN(t, leader, 500)
	if grew := runtime.NumGoroutine() - before; grew > 4*peerInflightMax {
		t.Fatalf("goroutines grew by %d while a peer was stalled", grew)
	}
	got := epochsOf(engines)
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("epochs moved: want=%v got=%v", want, got)
		}
	}
	if !leader.Status().IsLeader {
		t.Fatal("leader stepped down while one peer was stalled")
	}
}

// Finalized entries are compared against the local height before any signature
// work: a stale entry is acknowledged and a gap triggers sync, even when the
// certificate is garbage, and a forged contiguous entry is never applied.
func TestFinalizedChecksHeightBeforeCertificate(t *testing.T) {
	engines, _ := startThrottledCluster(t, false)
	leader, _, followers := roles(t, engines)
	commitN(t, leader, 5)
	f := followers[0]
	deadline := time.Now().Add(5 * time.Second)
	for f.Status().Height < leader.Status().Height && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	h := f.Status().Height

	send := func(height uint64) finalizedAck {
		ent := CommittedEntry{Height: height, Epoch: 1, Payload: []byte("forged")}
		resp, err := f.handleZAPFinalized(context.Background(), leader.cfg.NodeID, mustMsg(t, ZAPOpFinalized, appendCommittedEntry(nil, &ent)))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := decodeZAPRaw(resp)
		if err != nil {
			t.Fatal(err)
		}
		ack, err := decodeFinalizedAck(raw)
		if err != nil {
			t.Fatal(err)
		}
		return ack
	}

	if ack := send(h); !ack.OK {
		t.Fatalf("stale entry not acknowledged: %+v", ack)
	}
	if ack := send(h + 10); ack.OK || ack.Err != "catching up" {
		t.Fatalf("gap entry: %+v, want catching up", ack)
	}
	if ack := send(h + 1); ack.OK {
		t.Fatalf("forged contiguous entry acknowledged: %+v", ack)
	}
	time.Sleep(200 * time.Millisecond)
	if got := f.Status().Height; got != h {
		t.Fatalf("forged entry changed height %d -> %d", h, got)
	}
}

// Snapshot encoding must run with applyMu released: a held encoder blocks
// neither the apply lock nor new commits.
func TestSnapshotEncodeRunsOutsideApplyMu(t *testing.T) {
	engines, sms := startThrottledCluster(t, true)
	leader, _, _ := roles(t, engines)
	var lsm *throttledSM
	for i, e := range engines {
		if e == leader {
			lsm = sms[i]
		}
	}
	commitN(t, leader, 3)

	check := func(name string, trigger func() error) {
		gate := make(chan struct{})
		lsm.gate.Store(&gate)
		done := make(chan error, 1)
		go func() { done <- trigger() }()
		select {
		case <-lsm.started:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: encoder never started", name)
		}
		if !leader.applyMu.TryLock() {
			t.Fatalf("%s: applyMu held while the snapshot encoder runs", name)
		}
		leader.applyMu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		if _, err := leader.SubmitBatch(ctx, [][]byte{encodeKVPayload(name, []byte("v"))}); err != nil {
			t.Fatalf("%s: commit blocked behind snapshot encoding: %v", name, err)
		}
		cancel()
		close(gate)
		lsm.gate.Store(nil)
		if err := <-done; err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}

	check("compact", leader.ForceCompact)
	check("sync-snapshot", func() error {
		_, err := leader.handleZAPSyncReq(context.Background(), "q-x", mustMsg(t, ZAPOpSyncReq, encodeSyncReq(&syncReq{ForceSnapshot: true})))
		return err
	})
}

// The catch-up log is bounded by bytes and by age, and always keeps its newest entry.
func TestRetainedLogBoundedByBytesAndAge(t *testing.T) {
	now := time.Now()
	big := make([]byte, 8<<20)
	var l retainedLog
	for h := uint64(1); h <= 40; h++ {
		l.push(CommittedEntry{Height: h, TimestampMs: now.UnixMilli(), Payload: big}, now)
	}
	if l.bytes > maxRetainedLogBytes || l.bytes <= 0 {
		t.Fatalf("log holds %d bytes, bound %d", l.bytes, maxRetainedLogBytes)
	}
	if l.base == 0 || len(l.entries) >= 40 {
		t.Fatalf("byte bound dropped nothing: base=%d len=%d", l.base, len(l.entries))
	}
	if _, _, ok := l.after(l.base - 1); ok {
		t.Fatal("entries before the retained window were served")
	}
	if got, _, ok := l.after(l.base); !ok || len(got) == 0 || got[0].Height != l.base+1 {
		t.Fatalf("after(base): ok=%v n=%d", ok, len(got))
	}

	var aged retainedLog
	old := now.Add(-2 * maxRetainedLogAge).UnixMilli()
	for h := uint64(1); h <= 5; h++ {
		aged.push(CommittedEntry{Height: h, TimestampMs: old}, now)
	}
	aged.push(CommittedEntry{Height: 6, TimestampMs: now.UnixMilli()}, now)
	if len(aged.entries) != 1 || aged.base != 5 {
		t.Fatalf("age bound: len=%d base=%d, want only the fresh entry", len(aged.entries), aged.base)
	}
	var lone retainedLog
	lone.push(CommittedEntry{Height: 1, TimestampMs: old}, now)
	if _, ok := lone.last(); !ok {
		t.Fatal("newest entry dropped")
	}
}

// A voter grants an election probe only to a candidate whose next epoch is
// ahead and whose log is not behind, and only when no live leader is known; a
// probe never changes the voter's state.
func TestPreVoteDecisions(t *testing.T) {
	engines, _ := startThrottledCluster(t, false)
	leader, _, followers := roles(t, engines)
	commitN(t, followers[0], 3)
	v := followers[0]
	leader.Stop()
	followers[1].Stop()
	v.mu.Lock()
	v.nextElection = time.Now().Add(time.Hour)
	v.mu.Unlock()

	probe := func(epoch, height, lastEpoch uint64) viewChangeResp {
		resp, err := v.handleZAPPreVote(context.Background(), "q-x", mustMsg(t, ZAPOpPreVote, encodeViewChangeReq(&viewChangeReq{Epoch: epoch, Height: height, LastEpoch: lastEpoch})))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := decodeZAPRaw(resp)
		if err != nil {
			t.Fatal(err)
		}
		vr, err := decodeViewChangeResp(raw)
		if err != nil {
			t.Fatal(err)
		}
		return vr
	}
	st := v.Status()
	v.mu.Lock()
	v.lastLeaderPing = time.Now().Add(-time.Hour) // leader considered dead
	lastEp := v.lastEntryEpoch
	v.mu.Unlock()

	cases := []struct {
		name                     string
		epoch, height, lastEpoch uint64
		leaderLive               bool
		want                     bool
	}{
		{"ahead, caught up, no leader", st.Epoch + 1, st.Height, lastEp, false, true},
		{"behind on log", st.Epoch + 1, st.Height - 1, lastEp, false, false},
		{"same height, older last epoch", st.Epoch + 1, st.Height, lastEp - 1, false, false},
		{"epoch not ahead", st.Epoch, st.Height, lastEp, false, false},
		{"live leader", st.Epoch + 1, st.Height, lastEp, true, false},
	}
	for _, c := range cases {
		v.mu.Lock()
		if c.leaderLive {
			v.lastLeaderPing = time.Now()
		} else {
			v.lastLeaderPing = time.Now().Add(-time.Hour)
		}
		v.mu.Unlock()
		if got := probe(c.epoch, c.height, c.lastEpoch).Granted; got != c.want {
			t.Errorf("%s: granted=%v want %v", c.name, got, c.want)
		}
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.epoch != st.Epoch {
		t.Fatalf("pre-vote changed the voter's epoch %d -> %d", st.Epoch, v.epoch)
	}
}

// Ready needs a known live leader and a lag within the readiness bound.
func TestReadyNeedsLeaderAndBoundedLag(t *testing.T) {
	engines, _ := startThrottledCluster(t, false)
	leader, _, followers := roles(t, engines)
	f := followers[0]
	lid := leader.cfg.NodeID
	commitN(t, f, 2)
	leader.Stop()
	followers[1].Stop()
	f.mu.Lock()
	f.nextElection = time.Now().Add(time.Hour)
	h := f.height
	f.mu.Unlock()

	set := func(leader string, ping time.Time, leaderHeight uint64) StatusSnapshot {
		f.mu.Lock()
		f.leaderID, f.lastLeaderPing, f.lastLeaderHeight = leader, ping, leaderHeight
		f.mu.Unlock()
		return f.Status()
	}
	if st := set(lid, time.Now(), h+readyLagBound); !st.Ready {
		t.Fatalf("lag at the bound must be ready: %+v", st)
	}
	if st := set(lid, time.Now(), h+readyLagBound+1); st.Ready || !st.QuorumHealthy {
		t.Fatalf("lag past the bound: ready=%v healthy=%v", st.Ready, st.QuorumHealthy)
	}
	if st := set("", time.Now(), h); st.Ready {
		t.Fatal("ready without a known leader")
	}
	if st := set(lid, time.Now().Add(-time.Hour), h); st.Ready {
		t.Fatal("ready with a silent leader")
	}
}

// Writes that reach a follower are forwarded one request each; on the leader
// they must join the same group commit as local writes instead of costing a
// round apiece. A forwarded multi-payload batch still commits in one round.
func TestForwardedWritesShareGroupCommit(t *testing.T) {
	engines, sms := startThrottledCluster(t, false)
	leader, _, followers := roles(t, engines)
	f := followers[0]

	const n, workers = 200, 32
	h0 := leader.Status().Height
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var next atomic.Int64
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= n {
					return
				}
				if _, err := f.Submit(ctx, encodeKVPayload(fmt.Sprintf("fw-%d", i), []byte("v"))); err != nil {
					errs <- fmt.Errorf("write %d: %w", i, err)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	rounds := leader.Status().Height - h0
	t.Logf("%d forwarded writes committed in %d rounds", n, rounds)
	if rounds > n/2 {
		t.Fatalf("forwarded writes took %d rounds for %d writes; want at most %d", rounds, n, n/2)
	}

	// A forwarded batch is one round, applied in order.
	h1 := leader.Status().Height
	var batch [][]byte
	for i := 0; i < 5; i++ {
		batch = append(batch, encodeKVPayload("ord", []byte{byte('a' + i)}))
	}
	if _, err := f.SubmitBatch(ctx, batch); err != nil {
		t.Fatal(err)
	}
	if got := leader.Status().Height - h1; got != 1 {
		t.Fatalf("forwarded batch took %d rounds, want 1", got)
	}

	deadline := time.Now().Add(15 * time.Second)
	for {
		want := sms[0].StateHash()
		same := true
		for _, sm := range sms {
			if sm.StateHash() != want {
				same = false
			}
		}
		if same {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("state hashes did not converge")
		}
		time.Sleep(20 * time.Millisecond)
	}
	for i, sm := range sms {
		if v, ok := sm.kvSM.Get("ord"); !ok || string(v) != "e" {
			t.Fatalf("node %d ord=%q ok=%v, want last payload e", i, v, ok)
		}
		for j := 0; j < n; j++ {
			if _, ok := sm.kvSM.Get(fmt.Sprintf("fw-%d", j)); !ok {
				t.Fatalf("node %d missing fw-%d", i, j)
			}
		}
	}
}
