// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"lux.network/zap"
)

// A candidate that lost epoch E follows the winner and must also sign for it:
// with the member that voted for the winner down, the winner and the loser are
// the quorum, and writes must still commit.
func TestLostCandidateSignsForWinner(t *testing.T) {
	r := newRig(t, 3)
	r.startAll()
	lead := r.leader(10 * time.Second)
	li := r.index(lead)
	r.put("base", 10*time.Second)
	r.converge(10 * time.Second)

	fi := (li + 1) % 3
	gi := (li + 2) % 3
	f := r.ms[fi].eng
	f.mu.Lock()
	f.votedFor = f.cfg.NodeID // lost candidate of the leader's epoch
	f.leaderID = ""
	f.lastLeaderPing = time.Time{}
	f.mu.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	for f.Status().LeaderID != r.ms[li].id {
		if time.Now().After(deadline) {
			t.Fatalf("lost candidate follows %q, want %s", f.Status().LeaderID, r.ms[li].id)
		}
		time.Sleep(10 * time.Millisecond)
	}
	r.stop(gi)

	end := time.Now().Add(15 * time.Second)
	for time.Now().Before(end) {
		for _, e := range r.live() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_, err := e.Submit(ctx, encodeKVPayload("after", []byte("1")))
			cancel()
			if err == nil {
				return
			}
		}
	}
	st := r.ms[li].eng.Status()
	t.Fatalf("two of three members up, leader ready=%v quorum=%v: no write committed in 15s", st.Ready, st.QuorumHealthy)
}

// With five members the winner needs three signatures. A member that voted for
// the candidate that lost the leader's epoch follows the winner too, and must
// sign for it: with the winner's own voters down, the winner, the loser and the
// loser's voter are the quorum.
func TestLostCandidateVoterSignsForWinnerAtFiveMembers(t *testing.T) {
	r := newRig(t, 5)
	r.startAll()
	lead := r.leader(15 * time.Second)
	li := r.index(lead)
	r.put("base", 10*time.Second)
	r.converge(10 * time.Second)

	ai, ci, bi, di := (li+1)%5, (li+2)%5, (li+3)%5, (li+4)%5
	a, c := r.ms[ai].eng, r.ms[ci].eng
	c.mu.Lock()
	c.votedFor = c.cfg.NodeID // lost candidate of the leader's epoch
	c.leaderID = ""
	c.lastLeaderPing = time.Time{}
	c.mu.Unlock()
	a.mu.Lock()
	a.votedFor = c.cfg.NodeID // voted for the lost candidate
	a.mu.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	for c.Status().LeaderID != r.ms[li].id {
		if time.Now().After(deadline) {
			t.Fatalf("lost candidate follows %q, want %s", c.Status().LeaderID, r.ms[li].id)
		}
		time.Sleep(10 * time.Millisecond)
	}
	r.stop(bi)
	r.stop(di)

	end := time.Now().Add(15 * time.Second)
	for time.Now().Before(end) {
		for _, e := range r.live() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_, err := e.Submit(ctx, encodeKVPayload("after", []byte("1")))
			cancel()
			if err == nil {
				return
			}
		}
	}
	st := r.ms[li].eng.Status()
	t.Fatalf("three of five members up, leader ready=%v quorum=%v: no write committed in 15s", st.Ready, st.QuorumHealthy)
}

// Replay restores the accepted proposal of the highest epoch for the next
// height, whatever order the records were logged in.
func TestReplayKeepsHighestEpochProposal(t *testing.T) {
	r := newRig(t, 3)
	r.startAll()
	lead := r.leader(10 * time.Second)
	li := r.index(lead)
	r.put("base", 10*time.Second)
	r.converge(10 * time.Second)
	fi := (li + 1) % 3
	f := r.ms[fi].eng
	f.mu.RLock()
	h, last, ep := f.height, f.lastHash, f.epoch
	f.mu.RUnlock()
	r.stop(fi)

	w, err := openWAL(r.ms[fi].dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(epoch uint64, v string) *CommittedEntry {
		p := encodeKVPayload("k", []byte(v))
		return &CommittedEntry{Height: h + 1, Epoch: epoch, Payload: p,
			Cert: QuasarCert{Epoch: epoch, Height: h + 1, PrevHash: last, ValueHash: computeEntryHash(last, h+1, 0, p, nil)}}
	}
	if err := w.appendProposal(mk(ep+1, "q")); err != nil {
		t.Fatal(err)
	}
	if err := w.appendProposal(mk(ep, "p")); err != nil {
		t.Fatal(err)
	}
	_ = w.close()

	e := r.build(fi)
	e.mu.RLock()
	got := e.pending
	e.mu.RUnlock()
	if got == nil || got.Epoch != ep+1 {
		var ge uint64
		if got != nil {
			ge = got.Epoch
		}
		t.Fatalf("logged a proposal of epoch %d after one of epoch %d, replay restored epoch %d", ep, ep+1, ge)
	}
}

// Re-recording the accepted proposal for a compaction is one step with the
// promises: it waits for a proposal being accepted and then records that one.
func TestCompactionCarryWaitsForPromises(t *testing.T) {
	r := newRig(t, 3)
	e := r.build(0)
	e.promiseMu.Lock()
	done := make(chan error, 1)
	go func() { done <- e.carryPending() }()
	select {
	case <-done:
		t.Fatal("carryPending read the accepted proposal while a promise was being made")
	case <-time.After(100 * time.Millisecond):
	}
	e.promiseMu.Unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("carryPending never ran")
	}
}

// Installing a snapshot puts it on disk before the new height is visible, so no
// proposal or entry above the snapshot can be logged ahead of the snapshot that
// anchors it. A refused snapshot write leaves the node's memory as it was.
func TestSnapshotInstallPersistsBeforeMemoryAdvances(t *testing.T) {
	r := newRig(t, 3)
	r.startAll()
	lead := r.leader(10 * time.Second)
	li := r.index(lead)
	r.put("base", 10*time.Second)
	r.converge(10 * time.Second)
	fi := (li + 1) % 3
	f := r.ms[fi].eng

	// A directory where the snapshot's temporary file goes refuses the write.
	if err := os.Mkdir(filepath.Join(r.ms[fi].dir, snapFileName+".tmp"), 0o750); err != nil {
		t.Fatal(err)
	}
	f.mu.RLock()
	before := len(f.log.entries)
	f.mu.RUnlock()
	if before == 0 {
		t.Fatal("follower retains no entries to compare")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := f.syncFromPeerForce(ctx, r.ms[li].id); err == nil || !f.halted() {
		t.Fatalf("install with an unwritable snapshot: err=%v halted=%v, want an error and a halt", err, f.halted())
	}
	f.mu.RLock()
	after := len(f.log.entries)
	f.mu.RUnlock()
	if after != before {
		t.Fatalf("install changed the node's memory (%d -> %d retained entries) before its snapshot was on disk", before, after)
	}
}

// A forwarded write whose acknowledgement is not read in time (the follower's
// connection is busy inside a slow durable write) has been handed to the leader,
// which commits it. The follower must report the outcome unknown and never
// forward it again.
func TestForwardAckTimeoutNeverDuplicatesWrite(t *testing.T) {
	r := newRig(t, 3)
	r.startAll()
	lead := r.leader(10 * time.Second)
	li := r.index(lead)
	r.put("base", 10*time.Second)
	r.converge(10 * time.Second)
	fi := (li + 1) % 3
	f := r.ms[fi].eng

	var slow atomic.Bool
	f.zapNode.Handle(ZAPOpPropose, func(ctx context.Context, from string, msg *zap.Message) (*zap.Message, error) {
		if slow.CompareAndSwap(true, false) {
			time.Sleep(4 * time.Second)
		}
		return f.handleZAPPropose(ctx, from, msg)
	})

	needle := encodeKVPayload("dup-target", []byte("1"))
	var applies atomic.Int32
	r.ms[li].eng.SetOnApply(func(ce CommittedEntry) {
		if bytes.Equal(ce.Payload, needle) {
			applies.Add(1)
		}
		for _, b := range ce.Batch {
			if bytes.Equal(b, needle) {
				applies.Add(1)
			}
		}
	})

	slow.Store(true)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_, _ = lead.Submit(ctx, encodeKVPayload("w0", []byte("1")))
	}()
	time.Sleep(150 * time.Millisecond) // f is now inside the stalled Propose
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	_, err := f.Submit(ctx, needle)
	cancel()
	if err != nil && !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("forward with no acknowledgement: %v, want ErrOutcomeUnknown", err)
	}
	time.Sleep(6 * time.Second)
	if n := applies.Load(); n != 1 {
		t.Fatalf("one client write was applied %d times (client saw err=%v)", n, err)
	}
}

// A leader that is gone was never sent the request: the write is retried
// against the next leader instead of being reported unknown.
func TestForwardToUnreachableLeaderIsNotUnknown(t *testing.T) {
	r := newRig(t, 3)
	r.startAll()
	lead := r.leader(10 * time.Second)
	li := r.index(lead)
	r.put("base", 10*time.Second)
	r.converge(10 * time.Second)
	f := r.ms[(li+1)%3].eng
	id := r.ms[li].id
	r.stop(li)
	deadline := time.Now().Add(10 * time.Second)
	for slices.Contains(f.zapNode.Peers(), id) {
		if time.Now().After(deadline) {
			t.Fatal("follower still holds a connection to the stopped leader")
		}
		time.Sleep(10 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _, err := f.forwardToLeader(ctx, id, [][]byte{encodeKVPayload("never", []byte("1"))})
	if err == nil || errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("forward to a stopped leader: %v, want a plain error", err)
	}
}

// putKeys commits each key and waits until the live members agree.
func (r *rig) putKeys(keys ...string) {
	r.t.Helper()
	for _, k := range keys {
		r.put(k, 10*time.Second)
	}
	r.converge(10 * time.Second)
}

// staleSnapshot makes the leader hold a snapshot of its current state that its
// sync handler still counts as fresh, and returns its height.
func staleSnapshot(t *testing.T, lead *Quasar) uint64 {
	t.Helper()
	lead.buildSnapshotAsync()
	deadline := time.Now().Add(10 * time.Second)
	for {
		lead.cachedSnapMu.Lock()
		h := lead.latestSnapHeight
		lead.cachedSnapMu.Unlock()
		if h > 0 {
			return h
		}
		if time.Now().After(deadline) {
			t.Fatal("leader never cached a snapshot")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func freshenSnapshot(lead *Quasar, h uint64) {
	lead.cachedSnapMu.Lock()
	lead.cachedSnaps[h].createdAt = time.Now()
	lead.cachedSnapMu.Unlock()
}

// A forced resync asks for the leader's snapshot at or above the height the
// member holds. The leader's cached snapshot of an older state is not served;
// a new one is built.
func TestSyncServesNoCachedSnapshotBelowRequester(t *testing.T) {
	r := newRig(t, 3)
	r.startAll()
	lead := r.leader(10 * time.Second)
	r.putKeys("base")
	old := staleSnapshot(t, lead)
	r.putKeys("k1", "k2")
	freshenSnapshot(lead, old)
	h := lead.Status().Height
	if h <= old {
		t.Fatalf("leader height %d did not pass its cached snapshot at %d", h, old)
	}

	ask := func() syncResp {
		resp, err := lead.handleZAPSyncReq(context.Background(), "q-x", mustMsg(t, ZAPOpSyncReq, encodeSyncReq(&syncReq{FromHeight: h, ForceSnapshot: true})))
		if err != nil {
			t.Fatal(err)
		}
		return decodeResp(t, resp, decodeSyncResp)
	}
	if got := ask(); !got.Building {
		t.Fatalf("leader answered a request at height %d with its cached snapshot at %d (building=%v)", h, got.SnapHeight, got.Building)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		got := ask()
		if !got.Building {
			if got.SnapHeight < h {
				t.Fatalf("leader served a snapshot at %d to a requester at %d", got.SnapHeight, h)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("leader never built a fresh snapshot")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A member whose state hash disagrees with the leader's heals from a snapshot
// at or above its own height. It never installs the leader's older cached one:
// that would drop entries the member has signed.
func TestForcedResyncNeverInstallsBelowOwnHeight(t *testing.T) {
	r := newRig(t, 3)
	r.startAll()
	lead := r.leader(10 * time.Second)
	li := r.index(lead)
	r.putKeys("base")
	old := staleSnapshot(t, lead)
	r.putKeys("k1", "k2", "k3")
	freshenSnapshot(lead, old)

	fi := (li + 1) % 3
	f, sm := r.ms[fi].eng, r.ms[fi].sm
	if f.Status().Height <= old {
		t.Fatalf("follower height %d did not pass the cached snapshot at %d", f.Status().Height, old)
	}
	sm.Apply(Entry{Payload: encodeKVPayload("poison", []byte("1"))})
	f.RefreshStateHash()

	deadline := time.Now().Add(15 * time.Second)
	for {
		_, poisoned := sm.Get("poison")
		if !poisoned && f.Status().StateHash == lead.Status().StateHash {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("follower did not heal its diverged state")
		}
		time.Sleep(20 * time.Millisecond)
	}
	got := sm.restores()
	if len(got) == 0 {
		t.Fatal("follower healed without installing a snapshot")
	}
	for _, n := range got {
		if n < 4 {
			t.Fatalf("follower installed a snapshot of %d keys while it held 4 and had signed them", n)
		}
	}
}

// A forced resync refuses a peer's snapshot below the member's own height and
// leaves the member as it was.
func TestForcedResyncRefusesPeerBelowOwnHeight(t *testing.T) {
	r := newRig(t, 3)
	r.startAll()
	lead := r.leader(10 * time.Second)
	li := r.index(lead)
	r.putKeys("base", "k1", "k2")

	fi, gi := (li+1)%3, (li+2)%3
	f, g := r.ms[fi].eng, r.ms[gi].eng
	// g is a peer that is two entries behind f and does not catch up.
	g.syncInFlight.Store(true)
	g.mu.Lock()
	g.height -= 2
	g.mu.Unlock()

	height, restored := f.Status().Height, r.ms[fi].sm.restores()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := f.syncFromPeerForce(ctx, r.ms[gi].id); !errors.Is(err, errSnapshotBehind) {
		t.Fatalf("forced resync from a peer two entries behind: err=%v, want errSnapshotBehind", err)
	}
	if got := f.Status().Height; got != height {
		t.Fatalf("member height moved from %d to %d", height, got)
	}
	if got := r.ms[fi].sm.restores(); len(got) != len(restored) {
		t.Fatalf("member installed a snapshot it refused: %v -> %v", restored, got)
	}
	if f.halted() {
		t.Fatal("refusing a snapshot halted the member")
	}
}

// A peer's answer to a read or a forwarded write names the leader that peer
// follows, and that can be the asking node: a candidate that lost the leader's
// epoch, whose one voter still follows it. The answer never makes a node its own
// leader; only winning an election does. A node that took it for one would
// heartbeat the epoch it lost, and the equal-epoch rule would move every voter.
func TestHintNeverMakesAMemberItsOwnLeader(t *testing.T) {
	r := newRig(t, 5)
	r.startAll()
	w := r.leader(15 * time.Second)
	wi := r.index(w)
	r.put("base", 10*time.Second)
	r.converge(10 * time.Second)

	xi, li := (wi+1)%5, (wi+2)%5
	x, l := r.ms[xi].eng, r.ms[li].eng
	xid, lid := x.cfg.NodeID, l.cfg.NodeID
	stage := func() {
		// X lost the epoch W won; L is X's only voter and still follows it; X
		// still names L, its previous leader, when its call starts.
		l.mu.Lock()
		l.votedFor, l.leaderID, l.lastLeaderPing = xid, xid, time.Now()
		l.mu.Unlock()
		x.mu.Lock()
		x.votedFor, x.leaderID = xid, lid
		x.mu.Unlock()
	}
	t.Run("read", func(t *testing.T) {
		for try := 0; try < 40; try++ {
			stage()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = x.EnsureLinearizableRead(ctx)
			cancel()
			if x.Status().LeaderID == xid {
				t.Fatalf("a read hint made %s its own leader (try %d)", xid, try)
			}
			time.Sleep(5 * time.Millisecond)
		}
	})
	t.Run("forward", func(t *testing.T) {
		for try := 0; try < 40; try++ {
			stage()
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			_, _ = x.Submit(ctx, encodeKVPayload("fwd", []byte("1")))
			cancel()
			if x.Status().LeaderID == xid {
				t.Fatalf("a forward hint made %s its own leader (try %d)", xid, try)
			}
			time.Sleep(5 * time.Millisecond)
		}
	})

	end := time.Now().Add(3 * time.Second)
	for time.Now().Before(end) {
		ws, xs := w.Status(), x.Status()
		if ws.IsLeader && xs.IsLeader && ws.Epoch == xs.Epoch {
			t.Fatalf("%s and %s both lead epoch %d", w.cfg.NodeID, xid, ws.Epoch)
		}
		time.Sleep(50 * time.Millisecond)
	}
	for i := 0; i < 20; i++ {
		k := fmt.Sprintf("k%d", i)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := w.Submit(ctx, encodeKVPayload(k, []byte("1")))
		cancel()
		if err != nil {
			continue
		}
		ctx, cancel = context.WithTimeout(context.Background(), time.Second)
		rerr := x.EnsureLinearizableRead(ctx)
		cancel()
		if _, has := r.ms[xi].sm.Get(k); rerr == nil && !has {
			t.Fatalf("a linearizable read on %s missed %s, which %s acknowledged", xid, k, w.cfg.NodeID)
		}
	}
}

// Leadership belongs to the (epoch, vote) the node won. Whatever moves either,
// a higher epoch learned from an entry or a snapshot included, ends it, so a
// node never heartbeats an epoch it did not win.
func TestLeadershipEndsWhenTheTermMoves(t *testing.T) {
	r := newRig(t, 3)
	r.startAll()
	lead := r.leader(10 * time.Second)
	for name, move := range map[string]func(epoch uint64) error{
		"higher epoch, no vote": func(ep uint64) error { return lead.setTerm(ep+1, "") },
		"same epoch, other vote": func(ep uint64) error {
			return lead.setTerm(ep, r.ms[(r.index(lead)+1)%3].id)
		},
	} {
		if !lead.Status().IsLeader {
			lead = r.leader(10 * time.Second)
		}
		ep := lead.Status().Epoch
		lead.promiseMu.Lock()
		err := move(ep)
		lead.promiseMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if st := lead.Status(); st.IsLeader {
			t.Fatalf("%s: node still leads after its term moved (epoch %d)", name, st.Epoch)
		}
	}
}

// Under a steady stream of writes a diverged member still heals. It applies
// nothing while it resyncs, so the snapshot it asks for is never below its own
// height, and until it has healed it answers no read and reports not ready.
func TestForcedResyncConvergesUnderWrites(t *testing.T) {
	r := newRig(t, 3)
	r.startAll()
	lead := r.leader(10 * time.Second)
	li := r.index(lead)
	for i := 0; i < 3000; i += 100 {
		batch := make([][]byte, 100)
		for j := range batch {
			batch[j] = encodeKVPayload(fmt.Sprintf("pre%05d", i+j), make([]byte, 256))
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, _ = lead.SubmitBatch(ctx, batch)
		cancel()
	}
	r.converge(15 * time.Second)

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			_, _ = lead.Submit(ctx, encodeKVPayload(fmt.Sprintf("w%d", i%500), []byte("v")))
			cancel()
			time.Sleep(3 * time.Millisecond)
		}
	}()

	fi := (li + 1) % 3
	f, sm := r.ms[fi].eng, r.ms[fi].sm
	sm.Apply(Entry{Payload: encodeKVPayload("poison", []byte("1"))})
	f.RefreshStateHash()

	healed := false
	served := false
	end := time.Now().Add(30 * time.Second)
	for time.Now().Before(end) {
		before := f.diverged.Load()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		err := f.EnsureLinearizableRead(ctx)
		cancel()
		if before && f.diverged.Load() && (err == nil || f.Status().Ready) {
			served = true
		}
		if _, p := sm.Get("poison"); !p {
			healed = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	close(stop)
	<-done
	if served {
		t.Fatal("a diverged member answered a linearizable read or reported ready")
	}
	if !healed {
		t.Fatalf("diverged member never healed in 30s under a steady write rate (restores=%v, leader height=%d)", sm.restores(), lead.Status().Height)
	}
	if f.diverged.Load() {
		t.Fatal("member healed but is still marked diverged")
	}
}
