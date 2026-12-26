// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"hanzo.ai/ha/quasarha"
)

func makeTestAnchorEvent(height uint64) AnchorEvent {
	sh := sha256.Sum256([]byte(fmt.Sprintf("state-hash-%d", height)))
	vh := sha256.Sum256([]byte(fmt.Sprintf("val-hash-%d", height)))
	return AnchorEvent{
		TargetChainID: HanzoNetworkChainID,
		Domain:        quasarha.DomainDataSQL,
		Epoch:         1,
		Height:        height,
		StateHash:     sh,
		Cert: QuasarCert{
			ChainID:        quasarha.DomainDataSQL.ChainID(),
			Epoch:          1,
			Height:         height,
			ValueHash:      vh,
			FinalityDigest: vh[:],
			AggregateBLS:   []byte("bls-agg-test"),
			MLDSASigs: map[string][]byte{
				"q-0": []byte("sig-q0"),
				"q-1": []byte("sig-q1"),
			},
		},
	}
}

func TestAnchorEventIdempotencyKey(t *testing.T) {
	ev := makeTestAnchorEvent(42)
	wantRaw := fmt.Sprintf("%d|%s|%d|%d|%x", ev.TargetChainID, ev.Domain, ev.Epoch, ev.Height, ev.StateHash)
	wantSum := sha256.Sum256([]byte(wantRaw))
	want := hex.EncodeToString(wantSum[:])

	if got := ev.IdempotencyKey(); got != want {
		t.Fatalf("IdempotencyKey() = %q, want %q", got, want)
	}
	if ev.IdempotencyKey() != ev.IdempotencyKey() {
		t.Fatal("IdempotencyKey is not deterministic")
	}

	// Mutating any component must change the key.
	mutChain := ev
	mutChain.TargetChainID++
	mutDomain := ev
	mutDomain.Domain = quasarha.DomainBridge
	mutEpoch := ev
	mutEpoch.Epoch++
	mutHeight := ev
	mutHeight.Height++
	mutState := ev
	mutState.StateHash[0] ^= 0xff

	for name, other := range map[string]AnchorEvent{
		"chain":  mutChain,
		"domain": mutDomain,
		"epoch":  mutEpoch,
		"height": mutHeight,
		"state":  mutState,
	} {
		if other.IdempotencyKey() == want {
			t.Fatalf("mutating %s produced identical IdempotencyKey", name)
		}
	}
}

func TestAsyncAnchorDispatcherSaturationBurstZeroDrops(t *testing.T) {
	const total = 500
	gate := make(chan struct{})

	var (
		mu       sync.Mutex
		received []uint64
		firstHit atomic.Bool
	)
	obs := AnchorObserverFunc(func(ev AnchorEvent) {
		if firstHit.CompareAndSwap(false, true) {
			// Hold the worker until the full burst has overflowed the initial capacity.
			<-gate
		} else {
			time.Sleep(50 * time.Microsecond)
		}
		mu.Lock()
		received = append(received, ev.Height)
		mu.Unlock()
	})

	// Deliberately tiny initial capacity (4) to prove overflow backlog never drops.
	disp := NewAsyncAnchorDispatcher(obs, 4)

	for i := uint64(1); i <= total; i++ {
		disp.OnFinalized(makeTestAnchorEvent(i))
	}

	if pending := disp.Pending(); pending < total-1 {
		t.Fatalf("expected overflow backlog >= %d while observer blocked, got %d", total-1, pending)
	}

	close(gate)
	disp.Close()

	if got := disp.Delivered(); got != total {
		t.Fatalf("Delivered() = %d, want %d (dropped=%d)", got, total, total-got)
	}
	if pending := disp.Pending(); pending != 0 {
		t.Fatalf("Pending() after Close = %d, want 0", pending)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != total {
		t.Fatalf("received %d events, want %d", len(received), total)
	}
	for i := 0; i < total; i++ {
		if received[i] != uint64(i+1) {
			t.Fatalf("FIFO mismatch at index %d: got height %d, want %d", i, received[i], i+1)
		}
	}
}

func TestDurableAnchorDispatcherBackoffDeduplicationAndBurst(t *testing.T) {
	const total = 60
	dir := t.TempDir()

	var (
		mu       sync.Mutex
		attempts = make(map[uint64]int)
		settled  []uint64
	)
	deliver := func(ev AnchorEvent) error {
		mu.Lock()
		defer mu.Unlock()
		attempts[ev.Height]++
		// Simulate transient RPC failure for every 10th height on first 2 tries.
		if ev.Height%10 == 0 && attempts[ev.Height] <= 2 {
			return errors.New("transient anchor rpc timeout")
		}
		settled = append(settled, ev.Height)
		return nil
	}

	d, err := NewDurableAnchorDispatcher(dir, deliver)
	if err != nil {
		t.Fatalf("NewDurableAnchorDispatcher: %v", err)
	}
	d.SetBackoff(2*time.Millisecond, 20*time.Millisecond)
	defer func() { _ = d.Close() }()

	// Enqueue every event twice to verify idempotency deduplication.
	for i := uint64(1); i <= total; i++ {
		ev := makeTestAnchorEvent(i)
		if err := d.Enqueue(ev); err != nil {
			t.Fatalf("Enqueue(%d): %v", i, err)
		}
		d.OnFinalized(ev) // duplicate must be ignored idempotently
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := d.WaitIdle(ctx); err != nil {
		t.Fatalf("WaitIdle: %v", err)
	}

	if d.Delivered() != total {
		t.Fatalf("Delivered() = %d, want %d", d.Delivered(), total)
	}
	if d.Pending() != 0 {
		t.Fatalf("Pending() = %d, want 0", d.Pending())
	}
	if d.AckedWatermark() != total {
		t.Fatalf("AckedWatermark() = %d, want %d", d.AckedWatermark(), total)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(settled) != total {
		t.Fatalf("settled count = %d, want %d", len(settled), total)
	}
	for i := 0; i < total; i++ {
		if settled[i] != uint64(i+1) {
			t.Fatalf("FIFO order violated at %d: got %d want %d", i, settled[i], i+1)
		}
	}
	if attempts[10] != 3 {
		t.Fatalf("expected 3 attempts for height 10 (2 failures + 1 success), got %d", attempts[10])
	}
}

func TestDurableAnchorDispatcherCrashRestartReplay(t *testing.T) {
	dir := t.TempDir()

	// Phase 1: Deliver and ack heights 1..3, then fail on height >= 4 to simulate
	// downstream outage followed by process crash before remaining events ack.
	var (
		phase1Mu      sync.Mutex
		phase1Settled []uint64
	)
	d1, err := NewDurableAnchorDispatcher(dir, func(ev AnchorEvent) error {
		if ev.Height > 3 {
			return errors.New("anchor chain unavailable")
		}
		phase1Mu.Lock()
		phase1Settled = append(phase1Settled, ev.Height)
		phase1Mu.Unlock()
		return nil
	})
	if err != nil {
		t.Fatalf("open d1: %v", err)
	}
	d1.SetBackoff(5*time.Millisecond, 25*time.Millisecond)

	for h := uint64(1); h <= 10; h++ {
		if err := d1.Enqueue(makeTestAnchorEvent(h)); err != nil {
			t.Fatalf("d1.Enqueue(%d): %v", h, err)
		}
	}

	deadline := time.Now().Add(5 * time.Second)
	for d1.Delivered() < 3 || d1.AckedWatermark() < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for first 3 acks: delivered=%d watermark=%d pending=%d",
				d1.Delivered(), d1.AckedWatermark(), d1.Pending())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if d1.Pending() != 7 {
		t.Fatalf("expected 7 unacked events before crash, got %d", d1.Pending())
	}

	// Simulate crash/shutdown with 7 unacknowledged events durably persisted.
	if err := d1.Close(); err != nil {
		t.Fatalf("d1.Close: %v", err)
	}

	// Append torn garbage bytes to both WAL files to simulate mid-write power loss.
	for _, name := range []string{outboxEventsFileName, outboxAcksFileName} {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_APPEND, 0o640)
		if err != nil {
			t.Fatalf("open %s for torn tail test: %v", name, err)
		}
		_, _ = f.Write([]byte{0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03})
		_ = f.Close()
	}

	// Phase 2: Restart dispatcher against the same directory with healthy delivery.
	var (
		phase2Mu      sync.Mutex
		phase2Settled []uint64
	)
	d2, err := NewDurableAnchorDispatcher(dir, func(ev AnchorEvent) error {
		phase2Mu.Lock()
		phase2Settled = append(phase2Settled, ev.Height)
		phase2Mu.Unlock()
		return nil
	})
	if err != nil {
		t.Fatalf("reopen d2: %v", err)
	}
	defer func() { _ = d2.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := d2.WaitIdle(ctx); err != nil {
		t.Fatalf("d2.WaitIdle: %v", err)
	}

	// Re-submitting an event already acked BEFORE crash must be skipped idempotently.
	if err := d2.Enqueue(makeTestAnchorEvent(2)); err != nil {
		t.Fatalf("d2.Enqueue(already-acked 2): %v", err)
	}
	// Appending a brand-new event after torn-tail recovery must persist and deliver cleanly.
	if err := d2.Enqueue(makeTestAnchorEvent(11)); err != nil {
		t.Fatalf("d2.Enqueue(11): %v", err)
	}
	if err := d2.WaitIdle(ctx); err != nil {
		t.Fatalf("d2.WaitIdle(11): %v", err)
	}

	phase2Mu.Lock()
	got := append([]uint64(nil), phase2Settled...)
	phase2Mu.Unlock()

	want := []uint64{4, 5, 6, 7, 8, 9, 10, 11}
	if len(got) != len(want) {
		t.Fatalf("replayed heights = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("replayed[%d] = %d, want %d (all=%v)", i, got[i], want[i], got)
		}
	}
	if d2.AckedWatermark() != 11 {
		t.Fatalf("d2.AckedWatermark() = %d, want 11", d2.AckedWatermark())
	}
	if err := d2.Close(); err != nil {
		t.Fatalf("d2.Close: %v", err)
	}

	// Phase 3: Third restart sees zero pending events and replays nothing.
	var phase3Count atomic.Int64
	d3, err := NewDurableAnchorDispatcher(dir, func(ev AnchorEvent) error {
		phase3Count.Add(1)
		return nil
	})
	if err != nil {
		t.Fatalf("reopen d3: %v", err)
	}
	defer func() { _ = d3.Close() }()
	if d3.Pending() != 0 {
		t.Fatalf("d3.Pending() = %d, want 0", d3.Pending())
	}
	if d3.AckedWatermark() != 11 {
		t.Fatalf("d3.AckedWatermark() = %d, want 11", d3.AckedWatermark())
	}
	time.Sleep(30 * time.Millisecond)
	if phase3Count.Load() != 0 {
		t.Fatalf("d3 unexpectedly replayed %d already-acked events", phase3Count.Load())
	}
}

func TestDurableAnchorDispatcherInMemoryOverflowBurst(t *testing.T) {
	const total = 500
	var count atomic.Uint64
	d, err := NewDurableAnchorDispatcher("", func(ev AnchorEvent) error {
		time.Sleep(20 * time.Microsecond)
		count.Add(1)
		return nil
	})
	if err != nil {
		t.Fatalf("NewDurableAnchorDispatcher in-memory: %v", err)
	}
	defer func() { _ = d.Close() }()

	for i := uint64(1); i <= total; i++ {
		d.OnFinalized(makeTestAnchorEvent(i))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := d.WaitIdle(ctx); err != nil {
		t.Fatalf("WaitIdle: %v", err)
	}
	if count.Load() != total || d.Delivered() != total {
		t.Fatalf("in-memory durable dispatcher delivered=%d count=%d, want %d", d.Delivered(), count.Load(), total)
	}
}
