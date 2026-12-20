// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasar

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"lux.network/zap"

	"hanzo.ai/ha/quasarha"
)

// rig runs a cluster whose members can be stopped and reopened on the same
// data directory, so a test can kill a member at an exact point and see what a
// restart recovers.
type rig struct {
	t    *testing.T
	pki  *PurePQClusterPKI
	vals []ValidatorIdentity
	ms   []*rigMember
	hb   time.Duration
	et   time.Duration
}

type rigMember struct {
	id   string
	addr string
	dir  string
	kp   *ValidatorKeyPair
	sm   *kvSM
	eng  *Quasar
}

// newRig prepares n members. Names in extra get certificates from the same CA
// but are not members.
func newRig(t *testing.T, n int, extra ...string) *rig {
	t.Helper()
	ids := make([]string, n)
	for i := range ids {
		ids[i] = fmt.Sprintf("q-%d", i)
	}
	pki, err := GeneratePurePQClusterPKI(append(append([]string(nil), ids...), extra...), "")
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, pki: pki, hb: 80 * time.Millisecond, et: 400 * time.Millisecond}
	for _, id := range ids {
		addr := reservePort(t)
		kp, err := GenerateValidatorKeyPair(id, addr)
		if err != nil {
			t.Fatal(err)
		}
		r.ms = append(r.ms, &rigMember{id: id, addr: addr, dir: t.TempDir(), kp: kp})
		r.vals = append(r.vals, kp.Identity())
	}
	t.Cleanup(func() {
		for i := range r.ms {
			r.stop(i)
		}
	})
	return r
}

// build opens member i on its data directory without starting it.
func (r *rig) build(i int) *Quasar {
	r.t.Helper()
	m := r.ms[i]
	tlsCfg, err := r.pki.NodeTLSConfig(m.id)
	if err != nil {
		r.t.Fatal(err)
	}
	m.sm = newKVSM()
	eng, err := New(Config{
		NodeID:            m.id,
		ZAPAddr:           m.addr,
		Domain:            quasarha.DomainDataSQL,
		AnchorChainID:     HanzoNetworkChainID,
		Keys:              m.kp,
		Validators:        r.vals,
		StateMachine:      m.sm,
		TLSConfig:         tlsCfg,
		PurePQ:            true,
		DataDir:           m.dir,
		HeartbeatInterval: r.hb,
		ElectionTimeout:   r.et,
		SnapshotInterval:  50,
		Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		r.t.Fatalf("open %s: %v", m.id, err)
	}
	m.eng = eng
	return eng
}

func (r *rig) start(i int) *Quasar {
	r.t.Helper()
	eng := r.build(i)
	if err := eng.Start(); err != nil {
		r.t.Fatal(err)
	}
	return eng
}

func (r *rig) startAll() {
	for i := range r.ms {
		r.start(i)
	}
}

func (r *rig) stop(i int) {
	if m := r.ms[i]; m.eng != nil {
		m.eng.Stop()
		m.eng = nil
	}
}

func (r *rig) restart(i int) *Quasar {
	r.stop(i)
	return r.start(i)
}

func (r *rig) live() []*Quasar {
	var out []*Quasar
	for _, m := range r.ms {
		if m.eng != nil {
			out = append(out, m.eng)
		}
	}
	return out
}

func (r *rig) index(e *Quasar) int {
	for i, m := range r.ms {
		if m.eng == e {
			return i
		}
	}
	r.t.Fatal("engine not in rig")
	return -1
}

// leader waits for a healthy leader among the live members.
func (r *rig) leader(d time.Duration) *Quasar {
	r.t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		for _, e := range r.live() {
			if st := e.Status(); st.IsLeader && st.QuorumHealthy {
				return e
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	r.t.Fatalf("no leader among live members within %v", d)
	return nil
}

// put commits key on whichever live member accepts it, retrying across
// elections. Writes are idempotent, so a retry after an unknown outcome is safe.
func (r *rig) put(key string, d time.Duration) {
	r.t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		for _, e := range r.live() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_, err := e.Submit(ctx, encodeKVPayload(key, []byte("1")))
			cancel()
			if err == nil {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	r.t.Fatalf("could not commit %q within %v", key, d)
}

func (r *rig) converge(d time.Duration) {
	r.t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		live := r.live()
		ok := len(live) > 0
		for _, e := range live[1:] {
			if a, b := e.Status(), live[0].Status(); a.Height != b.Height || a.StateHash != b.StateHash {
				ok = false
			}
		}
		if ok {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	r.t.Fatal("live members did not converge")
}

// has waits for member i's state machine to hold key.
func (r *rig) has(i int, key string, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if v, ok := r.ms[i].sm.Get(key); ok && string(v) == "1" {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

func decodeResp[T any](t *testing.T, resp *zap.Message, dec func([]byte) (T, error)) T {
	t.Helper()
	raw, err := decodeZAPRaw(resp)
	if err != nil {
		t.Fatal(err)
	}
	v, err := dec(raw)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// vote asks voter for its vote in epoch on behalf of candidate.
func vote(t *testing.T, voter *Quasar, candidate string, epoch uint64) bool {
	t.Helper()
	resp, err := voter.handleZAPViewChange(context.Background(), candidate, mustMsg(t, ZAPOpViewChange, votePayload(voter, candidate, epoch)))
	if err != nil {
		t.Fatal(err)
	}
	return decodeResp(t, resp, decodeViewChangeResp).Granted
}

// C1: the leader acknowledged a write on the strength of followers' signatures.
// No follower has applied it and none will hear of it from the leader. Losing
// the leader and restarting both followers must still leave the write in the
// log the next leader extends.
func TestAckedWriteSurvivesLeaderLossBeforeFollowersApply(t *testing.T) {
	r := newRig(t, 3)
	r.startAll()
	lead := r.leader(10 * time.Second)
	li := r.index(lead)
	for i := 0; i < 3; i++ {
		r.put(fmt.Sprintf("base-%d", i), 10*time.Second)
	}
	r.converge(10 * time.Second)

	dropFinalized := func(_ context.Context, _ string, _ *zap.Message) (*zap.Message, error) {
		return encodeZAPRaw(ZAPOpFinalized, encodeFinalizedAck(&finalizedAck{Err: "dropped"}))
	}
	emptySync := func(_ context.Context, _ string, _ *zap.Message) (*zap.Message, error) {
		return encodeZAPRaw(ZAPOpSyncReq, encodeSyncResp(&syncResp{}))
	}
	for i, m := range r.ms {
		if i != li {
			m.eng.zapNode.Handle(ZAPOpFinalized, dropFinalized)
		}
	}
	lead.zapNode.Handle(ZAPOpSyncReq, emptySync)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	if _, err := lead.Submit(ctx, encodeKVPayload("acked", []byte("1"))); err != nil {
		cancel()
		t.Fatalf("leader did not acknowledge: %v", err)
	}
	cancel()

	r.stop(li)
	var followers []int
	for i := range r.ms {
		if i != li {
			followers = append(followers, i)
			r.stop(i)
		}
	}
	for _, i := range followers {
		r.start(i)
	}
	r.leader(15 * time.Second)
	r.put("later", 15*time.Second)
	for _, i := range followers {
		if !r.has(i, "acked", 10*time.Second) {
			t.Errorf("%s lost the acknowledged write", r.ms[i].id)
		}
		if !r.has(i, "later", 10*time.Second) {
			t.Errorf("%s missing the later write", r.ms[i].id)
		}
	}

	// The old leader returns with the write already committed and converges
	// on the same history.
	r.start(li)
	r.converge(20 * time.Second)
	if !r.has(li, "acked", 5*time.Second) {
		t.Error("returning leader lost the acknowledged write")
	}
}

// H1: a vote, once granted, outlives a restart. The same voter must not grant
// the epoch to a second candidate, and must not sign proposals from a leader it
// did not vote for.
func TestVoteSurvivesRestart(t *testing.T) {
	r := newRig(t, 3)
	r.startAll()
	lead := r.leader(10 * time.Second)
	li := r.index(lead)
	for i := 0; i < 3; i++ {
		r.put(fmt.Sprintf("base-%d", i), 10*time.Second)
	}
	r.converge(10 * time.Second)

	ai, bi := (li+1)%3, (li+2)%3
	r.stop(li)
	r.stop(bi)
	a := r.ms[ai].eng
	time.Sleep(3 * r.et) // the dead leader no longer holds the voter's loyalty

	epoch := a.Status().Epoch + 1
	if !vote(t, a, r.ms[bi].id, epoch) {
		t.Fatal("first vote of the epoch refused")
	}

	a = r.restart(ai)
	time.Sleep(3 * r.et)
	if vote(t, a, r.ms[li].id, epoch) {
		t.Fatal("voter granted the same epoch to a second candidate after a restart")
	}

	a.mu.RLock()
	h, prev := a.height, a.lastHash
	a.mu.RUnlock()
	resp, err := a.handleZAPPropose(context.Background(), r.ms[li].id,
		mustMsg(t, ZAPOpPropose, proposePayload(r.ms[li].id, epoch, h+1, prev, encodeKVPayload("forged", []byte("1")))))
	if err != nil {
		t.Fatal(err)
	}
	if decodeResp(t, resp, decodeProposeResp).OK {
		t.Fatal("voter signed a proposal from a leader it did not vote for")
	}

	if !vote(t, a, r.ms[li].id, epoch+1) {
		t.Fatal("a later epoch must still be grantable")
	}
}

// H2: a heartbeat names no leader; the leader is the authenticated member that
// sent it. A sender outside the membership, or a payload that names someone
// else, cannot refresh the lease of a dead leader or take over a follower, so
// with the real leader gone the survivors elect a new one while the forgeries
// keep arriving.
func TestForgedHeartbeatsDoNotBlockElection(t *testing.T) {
	r := newRig(t, 3)
	r.startAll()
	lead := r.leader(10 * time.Second)
	li := r.index(lead)
	r.put("base", 10*time.Second)
	r.converge(10 * time.Second)

	r.stop(li)
	var survivors []int
	for i := range r.ms {
		if i != li {
			survivors = append(survivors, i)
		}
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		tick := time.NewTicker(30 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
			}
			for _, ti := range survivors {
				target := r.ms[ti].eng
				st := target.Status()
				msg, err := encodeZAPRaw(ZAPOpHeartbeat, heartbeatPayload("ghost", st.Epoch, st.Height))
				if err != nil {
					continue
				}
				for _, from := range []string{"ghost", "q-9"} {
					_, _ = target.handleZAPHeartbeat(context.Background(), from, msg)
				}
			}
		}
	}()
	defer func() { close(stop); wg.Wait() }()

	next := r.leader(10 * time.Second)
	if id := next.Status().NodeID; id == r.ms[li].id {
		t.Fatalf("dead member %s still leads", id)
	}
	for _, ti := range survivors {
		if l := r.ms[ti].eng.Status().LeaderID; l == "ghost" || l == "q-9" {
			t.Fatalf("%s follows a forged leader %s", r.ms[ti].id, l)
		}
	}
	r.put("after", 10*time.Second)
}

// M1: the finalize queue's tail must always equal the applied height plus the
// entries actually queued. A reset that lands between a handler's enqueue and
// its tail update leaves a tail for an entry that was dropped, and the node
// then advertises a position it does not hold.
func TestFinalizeTailNeverOutrunsQueue(t *testing.T) {
	r := newRig(t, 3)
	r.hb, r.et = 2*time.Millisecond, 40*time.Millisecond
	eng := r.build(0) // never started: nothing applies, so the queue only moves by hand
	from := r.ms[1].id

	send := func(height uint64) {
		ent := CommittedEntry{Height: height, Epoch: 1, Payload: []byte("x")}
		msg, err := encodeZAPRaw(ZAPOpFinalized, appendCommittedEntry(nil, &ent))
		if err != nil {
			return
		}
		_, _ = eng.handleZAPFinalized(context.Background(), from, msg)
	}

	procs := max(runtime.GOMAXPROCS(0), 4)
	bad := 0
	const rounds = 400
	for round := 0; round < rounds; round++ {
		var wg sync.WaitGroup
		for g := 0; g < procs/2; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 30; i++ {
					send(eng.finTail.Load() + 1)
				}
			}()
		}
		for g := 0; g < procs/2; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 30; i++ {
					eng.resetFinalizeQueue()
					runtime.Gosched()
				}
			}()
		}
		wg.Wait()
		tail, queued := eng.finTail.Load(), uint64(len(eng.finCh))
		eng.mu.RLock()
		h := eng.height
		eng.mu.RUnlock()
		if tail != h+queued {
			bad++
			t.Logf("round %d: tail=%d height=%d queued=%d", round, tail, h, queued)
		}
		eng.resetFinalizeQueue()
	}
	if bad > 0 {
		t.Fatalf("tail disagreed with the queue in %d of %d rounds", bad, rounds)
	}
}

// M3: a snapshot encoded slowly must not replace a newer one that reached the
// disk first.
func TestOlderSnapshotNeverReplacesNewer(t *testing.T) {
	dir := t.TempDir()
	w, err := openWAL(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()

	slow, err := takeTicket(w) // compaction at height 50 starts encoding
	if err != nil {
		t.Fatal(err)
	}
	fast, err := takeTicket(w) // compaction at height 100 starts and finishes first
	if err != nil {
		t.Fatal(err)
	}
	if err := saveWith(w, SnapshotMeta{LastHeight: 100, Data: []byte("new")}, fast); err != nil {
		t.Fatal(err)
	}
	_ = saveWith(w, SnapshotMeta{LastHeight: 50, Data: []byte("old")}, slow)

	snap, _, err := w.load()
	if err != nil {
		t.Fatal(err)
	}
	if snap == nil || snap.LastHeight != 100 || string(snap.Data) != "new" {
		t.Fatalf("on-disk snapshot rolled back: %+v", snap)
	}
}

// M3: replay must refuse a log with a hole in it instead of applying what is
// left on top of an older state.
func TestReplayRefusesHeightGap(t *testing.T) {
	dir := t.TempDir()
	kp, err := GenerateValidatorKeyPair("solo", "")
	if err != nil {
		t.Fatal(err)
	}
	open := func() (*Quasar, *kvSM, error) {
		sm := newKVSM()
		eng, err := New(Config{
			NodeID: "solo", Domain: quasarha.DomainDataSQL, AnchorChainID: HanzoNetworkChainID,
			Keys: kp, StateMachine: sm, DataDir: dir,
			Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		return eng, sm, err
	}
	for seg := 0; seg < 3; seg++ { // one WAL segment per open
		eng, _, err := open()
		if err != nil {
			t.Fatal(err)
		}
		if err := eng.Start(); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 5; i++ {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if _, err := eng.Submit(ctx, encodeKVPayload(fmt.Sprintf("s%d-%d", seg, i), []byte("1"))); err != nil {
				t.Fatal(err)
			}
			cancel()
		}
		eng.Stop()
	}

	// Control: the untouched log replays whole.
	eng, sm, err := open()
	if err != nil {
		t.Fatalf("replay of an intact log: %v", err)
	}
	if got := eng.Status().Height; got != 15 {
		t.Fatalf("intact replay height %d, want 15", got)
	}
	if _, ok := sm.Get("s1-0"); !ok {
		t.Fatal("intact replay lost an entry")
	}
	eng.Stop()

	segs, _ := filepath.Glob(filepath.Join(dir, "quasar.wal.*"))
	if len(segs) < 3 {
		t.Fatalf("expected at least 3 segments, found %d", len(segs))
	}
	if err := os.Remove(segs[1]); err != nil { // heights 6..10
		t.Fatal(err)
	}
	if eng, _, err := open(); err == nil {
		eng.Stop()
		t.Fatalf("replay accepted a log missing heights 6..10 and opened at height %d", eng.Status().Height)
	}
}

// C2: members that lost their data must never form a quorum over an empty
// tree, however many of them are up. They take the history from a member that
// has it.
func TestEmptyMembersNeverFormQuorum(t *testing.T) {
	r := newRig(t, 3)
	r.startAll()
	r.leader(10 * time.Second)
	for i := 0; i < 3; i++ {
		r.put(fmt.Sprintf("base-%d", i), 10*time.Second)
	}
	r.converge(10 * time.Second)
	for i := range r.ms {
		r.stop(i)
	}
	for _, i := range []int{1, 2} {
		if err := os.RemoveAll(r.ms[i].dir); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(r.ms[i].dir, 0o750); err != nil {
			t.Fatal(err)
		}
	}

	r.start(1)
	r.start(2)
	until := time.Now().Add(4 * time.Second)
	for time.Now().Before(until) {
		for _, e := range r.live() {
			if st := e.Status(); st.IsLeader || st.Height != 0 {
				t.Fatalf("%s: two empty members formed a quorum (leader=%v height=%d)", st.NodeID, st.IsLeader, st.Height)
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	_, err := r.ms[1].eng.Submit(ctx, encodeKVPayload("empty-write", []byte("1")))
	cancel()
	if err == nil {
		t.Fatal("empty members acknowledged a write")
	}

	r.start(0)
	r.leader(20 * time.Second)
	r.converge(30 * time.Second)
	for i := range r.ms {
		for k := 0; k < 3; k++ {
			if !r.has(i, fmt.Sprintf("base-%d", k), 5*time.Second) {
				t.Errorf("%s lost base-%d", r.ms[i].id, k)
			}
		}
		if _, ok := r.ms[i].sm.Get("empty-write"); ok {
			t.Errorf("%s holds a write that was never acknowledged", r.ms[i].id)
		}
	}
}

// C3: a certificate from the cluster CA is not membership. A peer whose
// certificate names no validator is refused at the handshake.
func TestStrangerCertIsRefused(t *testing.T) {
	r := newRig(t, 3, "intruder")
	r.startAll()
	r.leader(10 * time.Second)

	tlsCfg, err := r.pki.NodeTLSConfig("intruder")
	if err != nil {
		t.Fatal(err)
	}
	n := zap.NewNode(zap.NodeConfig{
		NodeID: "intruder", ServiceType: "_hanzo-qkeeper._tcp", Address: reservePort(t),
		NoDiscovery: true, TLS: tlsCfg, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err := n.Start(); err != nil {
		t.Fatal(err)
	}
	defer n.Stop()

	id, err := n.ConnectDirectID(r.ms[0].addr)
	if err != nil {
		return // refused at the handshake
	}
	st := r.ms[0].eng.Status()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	msg, err := encodeZAPRaw(ZAPOpHeartbeat, heartbeatPayload("intruder", st.Epoch+5, st.Height))
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := n.Call(ctx, id, msg); err == nil && resp != nil {
		t.Fatal("a certificate that names no validator was served")
	}
	if got := r.ms[0].eng.Status(); got.Epoch != st.Epoch {
		t.Fatalf("the stranger moved the epoch %d -> %d", st.Epoch, got.Epoch)
	}
}
