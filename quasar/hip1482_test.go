// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"hanzo.ai/ha/quasarha"
)

func makeTestAnchorEvent(height uint64) AnchorEvent {
	var stateHash [32]byte
	binary.BigEndian.PutUint64(stateHash[:8], height)
	stateHash = sha256.Sum256(stateHash[:])
	dig := sha256.Sum256(append([]byte("finality:"), stateHash[:]...))
	return AnchorEvent{
		TargetChainID: HanzoNetworkChainID,
		Domain:        quasarha.DomainChain,
		Epoch:         1,
		Height:        height,
		StateHash:     stateHash,
		Cert: QuasarCert{
			ChainID:        uint32(HanzoNetworkChainID),
			Epoch:          1,
			Height:         height,
			ValueHash:      stateHash,
			FinalityDigest: dig[:],
			AggregateBLS:   []byte("bls-agg-sig"),
			MLDSASigs: map[string][]byte{
				"v1": []byte("mldsa-sig-v1"),
				"v2": []byte("mldsa-sig-v2"),
			},
		},
	}
}

// TestDurableAnchorOutbox_ZeroDropsUnderHeavySaturation verifies that 1,200+
// rapid events pushed while the settlement sink is blocked suffer ZERO drops
// and are delivered strictly in order once the sink unblocks.
func TestDurableAnchorOutbox_ZeroDropsUnderHeavySaturation(t *testing.T) {
	const total = 1200

	gate := make(chan struct{})
	var (
		mu       sync.Mutex
		received []uint64
		seenIDs  = make(map[[32]byte]int)
	)

	dir := t.TempDir()
	outbox, err := NewDurableAnchorOutbox(DurableOutboxConfig{
		Dir: dir,
		Settler: AnchorSettlerFunc(func(ctx context.Context, receiptID [32]byte, ev AnchorEvent) error {
			select {
			case <-gate:
			case <-ctx.Done():
				return ctx.Err()
			}
			mu.Lock()
			received = append(received, ev.Height)
			seenIDs[receiptID]++
			mu.Unlock()
			return nil
		}),
		InitialBackoff: 2 * time.Millisecond,
		MaxBackoff:     20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewDurableAnchorOutbox: %v", err)
	}
	defer outbox.Close()

	// Blast 1,200 events while sink is completely blocked.
	for h := uint64(1); h <= total; h++ {
		if err := outbox.Enqueue(makeTestAnchorEvent(h)); err != nil {
			t.Fatalf("Enqueue(%d): %v", h, err)
		}
	}

	// Re-enqueue duplicates while saturated — must be deduplicated cleanly.
	for h := uint64(1); h <= 25; h++ {
		if err := outbox.Enqueue(makeTestAnchorEvent(h)); err != nil {
			t.Fatalf("dup Enqueue(%d): %v", h, err)
		}
	}

	stBefore := outbox.Stats()
	if stBefore.Dropped != 0 || stBefore.Pending != total || stBefore.Deduplicated != 25 {
		t.Fatalf("unexpected pre-resume stats: %+v", stBefore)
	}

	// Verify pure binary ZAP WAL on disk contains ZERO JSON framing.
	walBytes, err := os.ReadFile(filepath.Join(dir, outboxWALFileName))
	if err != nil {
		t.Fatalf("ReadFile WAL: %v", err)
	}
	if len(walBytes) < 12 || binary.BigEndian.Uint32(walBytes[0:4]) != outboxWALMagic {
		t.Fatalf("WAL missing binary QZAO magic header")
	}
	if bytes.Contains(walBytes, []byte(`"target_chain_id"`)) || bytes.Contains(walBytes, []byte(`"state_hash"`)) {
		t.Fatalf("WAL must be pure binary ZAP, found JSON field names")
	}

	// Unblock settlement sink and wait for complete drain.
	close(gate)
	drainCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := outbox.WaitDrained(drainCtx); err != nil {
		t.Fatalf("WaitDrained: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != total {
		t.Fatalf("received %d events, want %d (dropped=%d)", len(received), total, total-len(received))
	}
	for i, h := range received {
		want := uint64(i + 1)
		if h != want {
			t.Fatalf("out-of-order delivery at idx %d: got height %d, want %d", i, h, want)
		}
	}
	for rid, cnt := range seenIDs {
		if cnt != 1 {
			t.Fatalf("receipt %x settled %d times, want 1", rid, cnt)
		}
	}
	stAfter := outbox.Stats()
	if stAfter.Dropped != 0 || stAfter.Settled != total || stAfter.Pending != 0 {
		t.Fatalf("unexpected post-drain stats: %+v", stAfter)
	}
}

// TestAsyncAnchorDispatcher_ZeroDropsUnderSaturation ensures the drop-in
// AsyncAnchorDispatcher wrapper also never drops under saturation.
func TestAsyncAnchorDispatcher_ZeroDropsUnderSaturation(t *testing.T) {
	const total = 1000
	gate := make(chan struct{})
	var count atomic.Int64

	disp := NewAsyncAnchorDispatcher(AnchorObserverFunc(func(ev AnchorEvent) {
		<-gate
		count.Add(1)
	}), 4) // tiny legacy bufSize hint — still zero drops!

	for h := uint64(1); h <= total; h++ {
		disp.OnFinalized(makeTestAnchorEvent(h))
	}
	close(gate)
	disp.Close()

	if got := count.Load(); got != total {
		t.Fatalf("AsyncAnchorDispatcher delivered %d/%d events (drops forbidden)", got, total)
	}
	if st := disp.Stats(); st.Dropped != 0 {
		t.Fatalf("expected Dropped=0, got %+v", st)
	}
}

// TestDurableAnchorOutbox_CrashRestartIdempotentReplay proves that:
//  1. Receipts settled before crash are NOT re-settled on restart.
//  2. Receipts persisted before crash while sink was failing ARE replayed in
//     order after restart.
//  3. Re-enqueuing already-settled receipts after restart is idempotently deduplicated.
//  4. Transient settlement failures retry with backoff and never drop.
func TestDurableAnchorOutbox_CrashRestartIdempotentReplay(t *testing.T) {
	dir := t.TempDir()

	var (
		mu       sync.Mutex
		settledA []uint64
		failFrom atomic.Uint64
	)
	failFrom.Store(6) // heights 1..5 succeed; heights 6..15 fail until "restart"

	out1, err := NewDurableAnchorOutbox(DurableOutboxConfig{
		Dir: dir,
		Settler: AnchorSettlerFunc(func(_ context.Context, _ [32]byte, ev AnchorEvent) error {
			if ev.Height >= failFrom.Load() {
				return errors.New("rpc unavailable")
			}
			mu.Lock()
			settledA = append(settledA, ev.Height)
			mu.Unlock()
			return nil
		}),
		InitialBackoff: 5 * time.Millisecond,
		MaxBackoff:     20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewDurableAnchorOutbox(1): %v", err)
	}

	for h := uint64(1); h <= 15; h++ {
		if err := out1.Enqueue(makeTestAnchorEvent(h)); err != nil {
			t.Fatalf("Enqueue(%d): %v", h, err)
		}
	}

	// Wait until 1..5 are settled and 6 has retried at least once.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		st := out1.Stats()
		if st.Settled >= 5 && st.Retries >= 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if st := out1.Stats(); st.Settled != 5 || st.Pending != 10 {
		t.Fatalf("pre-crash state unexpected: %+v", st)
	}

	// Simulate process crash/stop while heights 6..15 are still pending.
	if err := out1.Close(); err != nil {
		t.Fatalf("out1.Close: %v", err)
	}

	// Simulate a torn trailing record appended right before power loss.
	f, err := os.OpenFile(filepath.Join(dir, outboxWALFileName), os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		t.Fatalf("open WAL for torn tail: %v", err)
	}
	_, _ = f.Write([]byte{0x51, 0x5A, 0x41, 0x4F, 0x00, 0x00, 0x01})
	_ = f.Close()

	// Restart outbox against the same directory with a healthy sink (fail once then succeed).
	var (
		muB       sync.Mutex
		settledB  []uint64
		firstFail atomic.Bool
	)
	out2, err := NewDurableAnchorOutbox(DurableOutboxConfig{
		Dir: dir,
		Settler: AnchorSettlerFunc(func(_ context.Context, _ [32]byte, ev AnchorEvent) error {
			if ev.Height == 6 && firstFail.CompareAndSwap(false, true) {
				return errors.New("transient startup error")
			}
			muB.Lock()
			settledB = append(settledB, ev.Height)
			muB.Unlock()
			return nil
		}),
		InitialBackoff: 5 * time.Millisecond,
		MaxBackoff:     20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewDurableAnchorOutbox(2): %v", err)
	}
	defer out2.Close()

	// Re-enqueue heights 1..5 (already settled before crash) + new height 16.
	for h := uint64(1); h <= 5; h++ {
		if err := out2.Enqueue(makeTestAnchorEvent(h)); err != nil {
			t.Fatalf("post-restart dup Enqueue(%d): %v", h, err)
		}
	}
	if err := out2.Enqueue(makeTestAnchorEvent(16)); err != nil {
		t.Fatalf("post-restart Enqueue(16): %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := out2.WaitDrained(ctx); err != nil {
		t.Fatalf("out2.WaitDrained: %v", err)
	}

	muB.Lock()
	defer muB.Unlock()
	// Expect EXACTLY 6..16 settled after restart (zero re-settlement of 1..5, zero drops).
	if len(settledB) != 11 {
		t.Fatalf("post-restart settled=%v, want heights 6..16 (11 items)", settledB)
	}
	for i, h := range settledB {
		want := uint64(6 + i)
		if h != want {
			t.Fatalf("post-restart idx %d: got height %d, want %d", i, h, want)
		}
	}
	if st := out2.Stats(); st.Deduplicated != 5 || st.Dropped != 0 || st.Pending != 0 {
		t.Fatalf("post-restart stats unexpected: %+v", st)
	}
}

// TestSlashGate_NonSlashableLivenessAndVerifiedFaultProofs proves:
//  1. Network partition, missed heartbeat, and timeout NEVER trigger slashing.
//  2. Forged/unsigned/identical-hash equivocation proofs are rejected fail-closed.
//  3. Valid FIPS 204 ML-DSA-65 equivocation proof triggers slash (idempotently once).
//  4. Valid FIPS 204 ML-DSA-65 invalid computation proof (with quorum verifiers
//     and ZAP binary round-trip) triggers slash (idempotently once).
func TestSlashGate_NonSlashableLivenessAndVerifiedFaultProofs(t *testing.T) {
	k1, err := GenerateValidatorKeyPair("op-1", "127.0.0.1:9101")
	if err != nil {
		t.Fatalf("GenerateValidatorKeyPair(1): %v", err)
	}
	k2, err := GenerateValidatorKeyPair("op-2", "127.0.0.1:9102")
	if err != nil {
		t.Fatalf("GenerateValidatorKeyPair(2): %v", err)
	}
	k3, err := GenerateValidatorKeyPair("op-3", "127.0.0.1:9103")
	if err != nil {
		t.Fatalf("GenerateValidatorKeyPair(3): %v", err)
	}

	gate, err := NewSlashGate(SlashGateConfig{
		Validators: []ValidatorIdentity{
			k1.Identity(),
			k2.Identity(),
			k3.Identity(),
		},
		VerifierThreshold: 2,
	})
	if err != nil {
		t.Fatalf("NewSlashGate: %v", err)
	}

	// 1. Liveness/network incidents MUST NEVER slash.
	for _, kind := range []OperatorIncidentKind{
		IncidentNetworkPartition,
		IncidentMissedHeartbeat,
		IncidentTimeout,
	} {
		if _, err := gate.VerifyAndSlash(&FaultProof{Kind: kind, NodeID: "op-1"}); !errors.Is(err, ErrNonSlashableIncident) {
			t.Fatalf("kind %d: got err=%v, want ErrNonSlashableIncident", kind, err)
		}
	}
	if got := len(gate.Decisions()); got != 0 {
		t.Fatalf("non-slashable incidents produced %d slash decisions, want 0", got)
	}

	// 2. Same hash signed twice is NOT equivocation.
	hashA := sha256.Sum256([]byte("block-A"))
	hashB := sha256.Sum256([]byte("block-B"))
	sigA, err := SignEquivocationVote(k1, quasarha.DomainChain, 3, 42, hashA)
	if err != nil {
		t.Fatalf("SignEquivocationVote(A): %v", err)
	}
	sigB, err := SignEquivocationVote(k1, quasarha.DomainChain, 3, 42, hashB)
	if err != nil {
		t.Fatalf("SignEquivocationVote(B): %v", err)
	}
	if _, err := gate.VerifyAndSlash(&FaultProof{
		Kind:   FaultEquivocation,
		NodeID: "op-1",
		Equivocation: &EquivocationProof{
			NodeID:     "op-1",
			Domain:     quasarha.DomainChain,
			Epoch:      3,
			Height:     42,
			ValueHashA: hashA,
			SigA:       sigA,
			ValueHashB: hashA,
			SigB:       sigA,
		},
	}); !errors.Is(err, ErrInvalidFaultProof) {
		t.Fatalf("identical hash equivocation: got %v, want ErrInvalidFaultProof", err)
	}

	// 3. Forged signature (signed by k2, attributed to op-1) MUST be rejected.
	forgedB, err := SignEquivocationVote(k2, quasarha.DomainChain, 3, 42, hashB)
	if err != nil {
		t.Fatalf("SignEquivocationVote(forged): %v", err)
	}
	if _, err := gate.VerifyAndSlash(&FaultProof{
		Kind:   FaultEquivocation,
		NodeID: "op-1",
		Equivocation: &EquivocationProof{
			NodeID:     "op-1",
			Domain:     quasarha.DomainChain,
			Epoch:      3,
			Height:     42,
			ValueHashA: hashA,
			SigA:       sigA,
			ValueHashB: hashB,
			SigB:       forgedB,
		},
	}); !errors.Is(err, ErrInvalidFaultProof) {
		t.Fatalf("forged equivocation sig: got %v, want ErrInvalidFaultProof", err)
	}

	// 4. Genuine ML-DSA-65 equivocation proof round-tripped via pure binary ZAP succeeds!
	eqProof := &FaultProof{
		Kind:   FaultEquivocation,
		NodeID: "op-1",
		Equivocation: &EquivocationProof{
			NodeID:     "op-1",
			Domain:     quasarha.DomainChain,
			Epoch:      3,
			Height:     42,
			ValueHashA: hashA,
			SigA:       sigA,
			ValueHashB: hashB,
			SigB:       sigB,
		},
	}
	eqZAP, err := EncodeFaultProofZAP(eqProof)
	if err != nil {
		t.Fatalf("EncodeFaultProofZAP(eq): %v", err)
	}
	eqDecoded, err := DecodeFaultProofZAP(eqZAP)
	if err != nil {
		t.Fatalf("DecodeFaultProofZAP(eq): %v", err)
	}
	dec, err := gate.VerifyAndSlash(eqDecoded)
	if err != nil {
		t.Fatalf("valid equivocation proof rejected: %v", err)
	}
	if dec.NodeID != "op-1" || dec.Kind != FaultEquivocation || dec.Height != 42 {
		t.Fatalf("unexpected equivocation slash decision: %+v", dec)
	}

	// Replaying the same proof (even with A/B swapped) is idempotently rejected with ErrAlreadySlashed.
	swapped := &FaultProof{
		Kind:   FaultEquivocation,
		NodeID: "op-1",
		Equivocation: &EquivocationProof{
			NodeID:     "op-1",
			Domain:     quasarha.DomainChain,
			Epoch:      3,
			Height:     42,
			ValueHashA: hashB,
			SigA:       sigB,
			ValueHashB: hashA,
			SigB:       sigA,
		},
	}
	if _, err := gate.VerifyAndSlash(swapped); !errors.Is(err, ErrAlreadySlashed) {
		t.Fatalf("replayed equivocation proof: got %v, want ErrAlreadySlashed", err)
	}

	// 5. Invalid computation proof requires >= Threshold independent verifier signatures.
	inHash := sha256.Sum256([]byte("poai-job-input-77"))
	badOut := sha256.Sum256([]byte("fraudulent-output"))
	goodOut := sha256.Sum256([]byte("verified-output"))

	opSig, err := SignComputationAttestation(k2, quasarha.DomainChain, "poai-77", 4, 99, inHash, badOut)
	if err != nil {
		t.Fatalf("SignComputationAttestation(op): %v", err)
	}
	v1Sig, err := SignComputationAttestation(k1, quasarha.DomainChain, "poai-77", 4, 99, inHash, goodOut)
	if err != nil {
		t.Fatalf("SignComputationAttestation(v1): %v", err)
	}
	v3Sig, err := SignComputationAttestation(k3, quasarha.DomainChain, "poai-77", 4, 99, inHash, goodOut)
	if err != nil {
		t.Fatalf("SignComputationAttestation(v3): %v", err)
	}

	// Single verifier (< threshold 2) MUST be rejected.
	if _, err := gate.VerifyAndSlash(&FaultProof{
		Kind:   FaultInvalidComputation,
		NodeID: "op-2",
		InvalidComputation: &InvalidComputationProof{
			NodeID:             "op-2",
			Domain:             quasarha.DomainChain,
			TaskID:             "poai-77",
			Epoch:              4,
			Height:             99,
			InputHash:          inHash,
			ClaimedOutputHash:  badOut,
			OperatorSig:        opSig,
			ExpectedOutputHash: goodOut,
			VerifierSigs:       map[string][]byte{"op-1": v1Sig},
		},
	}); !errors.Is(err, ErrInvalidFaultProof) {
		t.Fatalf("under-threshold invalid computation proof: got %v, want ErrInvalidFaultProof", err)
	}

	// Quorum (2 distinct non-accused verifiers) round-tripped via ZAP MUST slash op-2.
	icProof := &FaultProof{
		Kind:   FaultInvalidComputation,
		NodeID: "op-2",
		InvalidComputation: &InvalidComputationProof{
			NodeID:             "op-2",
			Domain:             quasarha.DomainChain,
			TaskID:             "poai-77",
			Epoch:              4,
			Height:             99,
			InputHash:          inHash,
			ClaimedOutputHash:  badOut,
			OperatorSig:        opSig,
			ExpectedOutputHash: goodOut,
			VerifierSigs: map[string][]byte{
				"op-1": v1Sig,
				"op-3": v3Sig,
			},
		},
	}
	icZAP, err := EncodeFaultProofZAP(icProof)
	if err != nil {
		t.Fatalf("EncodeFaultProofZAP(ic): %v", err)
	}
	icDecoded, err := DecodeFaultProofZAP(icZAP)
	if err != nil {
		t.Fatalf("DecodeFaultProofZAP(ic): %v", err)
	}
	decIC, err := gate.VerifyAndSlash(icDecoded)
	if err != nil {
		t.Fatalf("valid invalid-computation proof rejected: %v", err)
	}
	if decIC.NodeID != "op-2" || decIC.Kind != FaultInvalidComputation || decIC.Height != 99 {
		t.Fatalf("unexpected invalid-computation slash decision: %+v", decIC)
	}
	if _, err := gate.VerifyAndSlash(icDecoded); !errors.Is(err, ErrAlreadySlashed) {
		t.Fatalf("replayed invalid-computation proof: got %v, want ErrAlreadySlashed", err)
	}
	if got := len(gate.Decisions()); got != 2 {
		t.Fatalf("total verified slash decisions = %d, want 2", got)
	}
}
