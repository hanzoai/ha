// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasar

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"lux.network/zap"

	"hanzo.ai/ha/quasarha"
)

// A leader whose proposal no follower signs cannot tell whether it will
// commit, so it says so. The error must not match the "not sent" errors that
// callers retry on, and the cluster must settle on one outcome.
func TestLeaderReportsOutcomeUnknown(t *testing.T) {
	r := newRig(t, 3)
	r.startAll()
	lead := r.leader(10 * time.Second)
	li := r.index(lead)
	r.put("base", 10*time.Second)
	r.converge(10 * time.Second)

	refuse := func(_ context.Context, _ string, _ *zap.Message) (*zap.Message, error) {
		return encodeZAPRaw(ZAPOpPropose, encodeProposeResp(&proposeResp{Err: "refused"}))
	}
	for i, m := range r.ms {
		if i != li {
			m.eng.zapNode.Handle(ZAPOpPropose, refuse)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	_, err := lead.Submit(ctx, encodeKVPayload("maybe", []byte("1")))
	cancel()
	if !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("got %v, want ErrOutcomeUnknown", err)
	}
	if errors.Is(err, ErrNotLeader) || errors.Is(err, ErrQuorumLost) {
		t.Fatalf("an unknown outcome must not read as a proposal that was never sent: %v", err)
	}

	for i, m := range r.ms {
		if i != li {
			m.eng.zapNode.Handle(ZAPOpPropose, m.eng.handleZAPPropose)
		}
	}
	r.converge(20 * time.Second)
	r.put("after", 15*time.Second)
	r.converge(20 * time.Second)
	var holds int
	for i := range r.ms {
		if _, ok := r.ms[i].sm.Get("maybe"); ok {
			holds++
		}
	}
	if holds != 0 && holds != 3 {
		t.Fatalf("members disagree on the unknown write: %d of 3 hold it", holds)
	}
}

// C1: a follower's signature is a promise that the proposal is on its disk.
func TestFollowerRecordsProposalBeforeSigning(t *testing.T) {
	r := newRig(t, 3)
	r.startAll()
	lead := r.leader(10 * time.Second)
	li := r.index(lead)
	r.put("base", 10*time.Second)
	r.converge(10 * time.Second)

	fi := (li + 1) % 3
	f := r.ms[fi].eng
	f.mu.RLock()
	epoch, h, prev := f.epoch, f.height, f.lastHash
	f.mu.RUnlock()
	before := f.wal.syncs.Load()
	resp, err := f.handleZAPPropose(context.Background(), r.ms[li].id,
		mustMsg(t, ZAPOpPropose, proposePayload(r.ms[li].id, epoch, h+1, prev, encodeKVPayload("promised", []byte("1")))))
	if err != nil {
		t.Fatal(err)
	}
	if !decodeResp(t, resp, decodeProposeResp).OK {
		t.Fatal("follower refused a well-formed proposal from its leader")
	}
	if f.wal.syncs.Load() == before {
		t.Fatal("follower signed without an fsync")
	}

	r.stop(fi)
	w, err := openWAL(r.ms[fi].dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()
	_, recs, err := w.load()
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, rec := range recs {
		if rec.proposal && rec.entry.Height == h+1 && string(rec.entry.Payload) == string(encodeKVPayload("promised", []byte("1"))) {
			found = true
		}
	}
	if !found {
		t.Fatal("the signed proposal is not in the follower's log")
	}
}

// M3: a compaction sealed before a replacing install can never write, even
// when its snapshot is the higher one.
func TestStaleTicketAfterReplacingInstall(t *testing.T) {
	w, err := openWAL(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()
	old, err := w.rotate(false)
	if err != nil {
		t.Fatal(err)
	}
	install, err := w.rotate(true)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.saveSnapshot(SnapshotMeta{LastHeight: 100, Data: []byte("installed")}, install, nil); err != nil {
		t.Fatal(err)
	}
	if err := w.saveSnapshot(SnapshotMeta{LastHeight: 200, Data: []byte("stale")}, old, nil); !errors.Is(err, errStaleSnapshot) {
		t.Fatalf("got %v, want errStaleSnapshot", err)
	}
	snap, _, err := w.load()
	if err != nil {
		t.Fatal(err)
	}
	if snap.LastHeight != 100 {
		t.Fatalf("snapshot height %d after a stale save", snap.LastHeight)
	}
}

// C2: the v1.2.4 wire is JSON. A peer that speaks it is refused without effect
// and the node stops reporting ready, so the two generations never form a quorum.
func TestLegacyWirePeerIsRefusedAndBlocksReady(t *testing.T) {
	r := newRig(t, 3)
	r.startAll()
	lead := r.leader(10 * time.Second)
	li := r.index(lead)
	r.put("base", 10*time.Second)
	r.converge(10 * time.Second)

	f := r.ms[(li+1)%3].eng
	legacy := func(op uint16) *zap.Message {
		b := zap.GetBuilder()
		ob := b.StartObject(zapObjectSize)
		ob.SetBytes(zapPayloadField, []byte(`{"epoch":9,"height":99,"leader_id":"q-x"}`))
		ob.FinishAsRoot()
		frame := b.FinishWithFlags(op << 8)
		owned := append([]byte(nil), frame...)
		zap.PutBuilder(b)
		msg, err := zap.Parse(owned)
		if err != nil {
			t.Fatal(err)
		}
		return msg
	}
	before := f.Status()
	if !before.Ready {
		t.Fatal("follower not ready before the legacy message")
	}
	resp, _ := f.handleZAPPropose(context.Background(), r.ms[li].id, legacy(ZAPOpPropose))
	if decodeResp(t, resp, decodeProposeResp).OK {
		t.Fatal("signed a legacy-wire proposal")
	}
	_, _ = f.handleZAPHeartbeat(context.Background(), r.ms[li].id, legacy(ZAPOpHeartbeat))
	after := f.Status()
	if after.Ready || len(after.LegacyPeers) != 1 {
		t.Fatalf("ready=%v legacy=%v", after.Ready, after.LegacyPeers)
	}
	if after.Epoch != before.Epoch || after.Height != before.Height {
		t.Fatalf("a legacy message moved the node: epoch %d->%d height %d->%d", before.Epoch, after.Epoch, before.Height, after.Height)
	}
}

// M6: a storage failure stops the node; nothing is acknowledged afterwards.
func TestWALFailureHaltsNode(t *testing.T) {
	kp, err := GenerateValidatorKeyPair("solo", "")
	if err != nil {
		t.Fatal(err)
	}
	eng, err := New(Config{
		NodeID: "solo", Domain: quasarha.DomainDataSQL, AnchorChainID: HanzoNetworkChainID,
		Keys: kp, StateMachine: newKVSM(), DataDir: t.TempDir(),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Start(); err != nil {
		t.Fatal(err)
	}
	defer eng.Stop()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := eng.Submit(ctx, encodeKVPayload("ok", []byte("1"))); err != nil {
		t.Fatal(err)
	}
	eng.wal.fail(errors.New("disk gone"))
	if _, err := eng.Submit(ctx, encodeKVPayload("lost", []byte("1"))); err == nil {
		t.Fatal("write acknowledged after the log failed")
	}
	if !eng.Status().Halted {
		t.Fatal("node did not halt")
	}
	if _, err := eng.Submit(ctx, encodeKVPayload("also-lost", []byte("1"))); !errors.Is(err, ErrHalted) {
		t.Fatalf("got %v, want ErrHalted", err)
	}
}

// M7: a certificate binds the entry it extends.
func TestCertBindsPreviousEntry(t *testing.T) {
	r := newRig(t, 3)
	r.startAll()
	lead := r.leader(10 * time.Second)
	r.put("a", 10*time.Second)
	r.put("b", 10*time.Second)
	r.converge(10 * time.Second)
	ent, ok := lead.LastCommittedEntry()
	if !ok {
		t.Fatal("no committed entry")
	}
	if err := lead.VerifyCert(ent); err != nil {
		t.Fatalf("genuine entry rejected: %v", err)
	}
	ent.Cert.PrevHash[0] ^= 1
	if err := lead.VerifyCert(ent); err == nil {
		t.Fatal("certificate accepted with a different previous hash")
	}
}

// A candidate that lost its election has voted for itself in that epoch for
// good, but the member that won still leads it: the loser follows the winner
// instead of standing outside the cluster until the next epoch.
func TestLostCandidateFollowsWinner(t *testing.T) {
	r := newRig(t, 3)
	r.startAll()
	lead := r.leader(10 * time.Second)
	li := r.index(lead)
	r.put("base", 10*time.Second)
	r.converge(10 * time.Second)

	f := r.ms[(li+1)%3].eng
	f.mu.Lock()
	f.votedFor = f.cfg.NodeID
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
	r.put("after", 10*time.Second)
	r.converge(10 * time.Second)
}
