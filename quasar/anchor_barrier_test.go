// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"hanzo.ai/ha/quasarha"
)

func startPersistentSingleNode(t *testing.T, dataDir string, snapInterval uint64, anchor AnchorObserver) (*Quasar, *kvSM) {
	t.Helper()
	ids := []string{"q-0"}
	pki, err := GeneratePurePQClusterPKI(ids, "")
	if err != nil {
		t.Fatalf("GeneratePurePQClusterPKI: %v", err)
	}
	tlsCfg, err := pki.NodeTLSConfig("q-0")
	if err != nil {
		t.Fatalf("NodeTLSConfig: %v", err)
	}
	kp, err := DeriveValidatorKeyPair([]byte("anchor-barrier-test-seed"), "q-0", reservePort(t))
	if err != nil {
		t.Fatalf("DeriveValidatorKeyPair: %v", err)
	}
	sm := newKVSM()
	eng, err := New(Config{
		NodeID:           "q-0",
		Domain:           quasarha.DomainDataSQL,
		AnchorChainID:    HanzoNetworkChainID,
		Keys:             kp,
		Validators:       []ValidatorIdentity{kp.Identity()},
		StateMachine:     sm,
		TLSConfig:        tlsCfg,
		PurePQ:           true,
		DataDir:          dataDir,
		SnapshotInterval: snapInterval,
		WALSyncInterval:  5 * time.Millisecond,
		MaxBatchSize:     1, // 1 proposal = 1 height for deterministic height assertions
		AnchorObserver:   anchor,
		Logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("New Quasar: %v", err)
	}
	if err := eng.Start(); err != nil {
		t.Fatalf("Start Quasar: %v", err)
	}
	return eng, sm
}

// TestQuasarWALCompactionBarrier_BlocksUntilDurablyAcked verifies that neither
// automatic WAL compaction nor explicit ForceCompact() compacts past the lowest
// durably acknowledged anchor height, and that compaction succeeds immediately
// once pending anchors are durably settled.
func TestQuasarWALCompactionBarrier_BlocksUntilDurablyAcked(t *testing.T) {
	walDir := t.TempDir()
	outboxDir := t.TempDir()

	var (
		allowUpTo atomic.Uint64
		mu        sync.Mutex
		settled   []uint64
	)
	allowUpTo.Store(3) // heights 1..3 settle; heights 4..10 retry until unblocked

	outbox, err := NewDurableAnchorOutbox(DurableOutboxConfig{
		Dir: outboxDir,
		Settler: AnchorSettlerFunc(func(_ context.Context, _ [32]byte, ev AnchorEvent) error {
			if ev.Height > allowUpTo.Load() {
				return errors.New("anchor rpc temporarily unavailable")
			}
			mu.Lock()
			settled = append(settled, ev.Height)
			mu.Unlock()
			return nil
		}),
		InitialBackoff: 5 * time.Millisecond,
		MaxBackoff:     20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewDurableAnchorOutbox: %v", err)
	}
	defer outbox.Close()

	// SnapshotInterval=4 would normally trigger automatic compaction at heights 4 and 8.
	eng, _ := startPersistentSingleNode(t, walDir, 4, outbox)
	defer eng.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	for i := 1; i <= 10; i++ {
		if _, err := eng.Submit(ctx, encodeKVPayload(fmt.Sprintf("k-%d", i), []byte(fmt.Sprintf("v-%d", i)))); err != nil {
			t.Fatalf("Submit(%d): %v", i, err)
		}
	}

	// Wait until heights 1..3 are durably acknowledged and height 4 has retried.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		ackH, ok := eng.AcknowledgedAnchorHeight()
		if ok && ackH == 3 && outbox.Stats().Retries > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	ackH, ok := eng.AcknowledgedAnchorHeight()
	if !ok || ackH != 3 {
		t.Fatalf("AcknowledgedAnchorHeight() = (%d, %v), want (3, true)", ackH, ok)
	}

	// Automatic compaction MUST NOT have created a snapshot past height 3.
	if _, statErr := os.Stat(filepath.Join(walDir, snapFileName)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected no snapshot past acked height 3, stat err=%v", statErr)
	}

	// Explicit ForceCompact MUST fail closed with ErrAnchorCompactionBarrier.
	if err := eng.ForceCompact(); !errors.Is(err, ErrAnchorCompactionBarrier) {
		t.Fatalf("ForceCompact() with unacked anchors: got %v, want ErrAnchorCompactionBarrier", err)
	}

	// Unblock remaining anchors 4..10 and wait for durable settlement.
	allowUpTo.Store(10)
	if err := outbox.WaitDrained(ctx); err != nil {
		t.Fatalf("outbox.WaitDrained: %v", err)
	}
	ackH, ok = eng.AcknowledgedAnchorHeight()
	if !ok || ackH != 10 {
		t.Fatalf("post-drain AcknowledgedAnchorHeight() = (%d, %v), want (10, true)", ackH, ok)
	}

	// Now ForceCompact MUST succeed and write quasar.snap at height 10.
	if err := eng.ForceCompact(); err != nil {
		t.Fatalf("ForceCompact() after full anchor ack: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(walDir, snapFileName)); statErr != nil {
		t.Fatalf("expected snapshot after ForceCompact, stat err=%v", statErr)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(settled) != 10 {
		t.Fatalf("settled=%v, want [1..10]", settled)
	}
	for i, h := range settled {
		if h != uint64(i+1) {
			t.Fatalf("settled[%d]=%d, want %d", i, h, i+1)
		}
	}
}

// TestQuasarWALCompactionBarrier_OutOfOrderAckHoldsLowestWatermark verifies that
// out-of-order Ack(height 5, 6) while height 4 is still pending holds the
// compaction barrier at 3 (both before and after crash/restart) and never drops
// height 4 on recovery.
func TestQuasarWALCompactionBarrier_OutOfOrderAckHoldsLowestWatermark(t *testing.T) {
	dir := t.TempDir()

	var (
		allowUpTo atomic.Uint64
		mu        sync.Mutex
		settled   []uint64
	)
	allowUpTo.Store(3)

	o1, err := NewDurableAnchorOutbox(DurableOutboxConfig{
		Dir: dir,
		Settler: AnchorSettlerFunc(func(_ context.Context, _ [32]byte, ev AnchorEvent) error {
			if ev.Height > allowUpTo.Load() {
				return errors.New("stalled on height 4")
			}
			mu.Lock()
			settled = append(settled, ev.Height)
			mu.Unlock()
			return nil
		}),
		InitialBackoff: 5 * time.Millisecond,
		MaxBackoff:     20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewDurableAnchorOutbox(1): %v", err)
	}

	events := make([]AnchorEvent, 7)
	for h := uint64(1); h <= 6; h++ {
		events[h] = makeTestAnchorEvent(h)
		if err := o1.Enqueue(events[h]); err != nil {
			t.Fatalf("Enqueue(%d): %v", h, err)
		}
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if o1.AcknowledgedAnchorHeight() == 3 && o1.Stats().Retries > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := o1.AcknowledgedAnchorHeight(); got != 3 {
		t.Fatalf("pre-ack watermark = %d, want 3", got)
	}

	// Externally Ack heights 5 and 6 out of order while height 4 is still pending.
	if err := o1.Ack(events[5].ReceiptID()); err != nil {
		t.Fatalf("Ack(5): %v", err)
	}
	if err := o1.Ack(events[6].ReceiptID()); err != nil {
		t.Fatalf("Ack(6): %v", err)
	}
	// Watermark MUST stay pinned at 3 because height 4 is unacknowledged.
	if got := o1.AcknowledgedAnchorHeight(); got != 3 {
		t.Fatalf("out-of-order Ack watermark = %d, want 3 (height 4 still pending)", got)
	}
	if err := o1.Close(); err != nil {
		t.Fatalf("o1.Close: %v", err)
	}

	// Crash/restart from disk: height 4 MUST be recovered & replayed, heights 5 and 6
	// MUST NOT be re-settled, and watermark MUST jump from 3 -> 6 only after height 4 settles.
	var (
		mu2      sync.Mutex
		settled2 []uint64
	)
	gate := make(chan struct{})
	o2, err := NewDurableAnchorOutbox(DurableOutboxConfig{
		Dir: dir,
		Settler: AnchorSettlerFunc(func(ctx context.Context, _ [32]byte, ev AnchorEvent) error {
			select {
			case <-gate:
			case <-ctx.Done():
				return ctx.Err()
			}
			mu2.Lock()
			settled2 = append(settled2, ev.Height)
			mu2.Unlock()
			return nil
		}),
		InitialBackoff: 5 * time.Millisecond,
		MaxBackoff:     20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewDurableAnchorOutbox(2): %v", err)
	}
	defer o2.Close()

	if got := o2.AcknowledgedAnchorHeight(); got != 3 {
		t.Fatalf("post-restart watermark before height 4 settles = %d, want 3", got)
	}
	close(gate)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := o2.WaitDrained(ctx); err != nil {
		t.Fatalf("o2.WaitDrained: %v", err)
	}
	if got := o2.AcknowledgedAnchorHeight(); got != 6 {
		t.Fatalf("post-drain watermark = %d, want 6", got)
	}
	mu2.Lock()
	defer mu2.Unlock()
	if len(settled2) != 1 || settled2[0] != 4 {
		t.Fatalf("post-restart settled = %v, want [4] (1..3,5,6 already durably acked)", settled2)
	}
}

// TestQuasarWALCompactionBarrier_CrashRestartReplaysUnackedWAL proves that if a
// node crashes after appending committed entries to quasar.wal but before those
// entries reached the anchor outbox, restarting replays every unacknowledged
// WAL entry into the outbox in height order with idempotent deduplication.
func TestQuasarWALCompactionBarrier_CrashRestartReplaysUnackedWAL(t *testing.T) {
	walDir := t.TempDir()
	outboxDir := t.TempDir()

	var (
		allowUpTo atomic.Uint64
		mu        sync.Mutex
		settled   []uint64
	)
	allowUpTo.Store(4)

	out1, err := NewDurableAnchorOutbox(DurableOutboxConfig{
		Dir: outboxDir,
		Settler: AnchorSettlerFunc(func(_ context.Context, _ [32]byte, ev AnchorEvent) error {
			if ev.Height > allowUpTo.Load() {
				return errors.New("anchor sink offline")
			}
			mu.Lock()
			settled = append(settled, ev.Height)
			mu.Unlock()
			return nil
		}),
		InitialBackoff: 5 * time.Millisecond,
		MaxBackoff:     20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewDurableAnchorOutbox(1): %v", err)
	}

	eng1, _ := startPersistentSingleNode(t, walDir, 3, out1)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Commit heights 1..6; 1..4 settle, 5..6 remain pending in outbox + WAL.
	for i := 1; i <= 6; i++ {
		if _, err := eng1.Submit(ctx, encodeKVPayload(fmt.Sprintf("k-%d", i), []byte("val"))); err != nil {
			t.Fatalf("Submit(%d): %v", i, err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if out1.AcknowledgedAnchorHeight() == 4 && out1.Stats().Pending == 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := eng1.ForceCompact(); !errors.Is(err, ErrAnchorCompactionBarrier) {
		t.Fatalf("expected ErrAnchorCompactionBarrier before crash, got %v", err)
	}

	// Simulate crash where heights 7..8 were committed to quasar.wal, while out1
	// was already closed (so 7..8 never made it into anchor.outbox.wal).
	if err := out1.Close(); err != nil {
		t.Fatalf("out1.Close: %v", err)
	}
	for i := 7; i <= 8; i++ {
		if _, err := eng1.Submit(ctx, encodeKVPayload(fmt.Sprintf("k-%d", i), []byte("val"))); err != nil {
			t.Fatalf("Submit(%d) after outbox closed: %v", i, err)
		}
	}
	eng1.Stop()

	// Restart both outbox and Quasar from disk with healthy anchor sink.
	var (
		mu2      sync.Mutex
		settled2 []uint64
	)
	out2, err := NewDurableAnchorOutbox(DurableOutboxConfig{
		Dir: outboxDir,
		Settler: AnchorSettlerFunc(func(_ context.Context, _ [32]byte, ev AnchorEvent) error {
			mu2.Lock()
			settled2 = append(settled2, ev.Height)
			mu2.Unlock()
			return nil
		}),
		InitialBackoff: 5 * time.Millisecond,
		MaxBackoff:     20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewDurableAnchorOutbox(2): %v", err)
	}
	defer out2.Close()

	eng2, sm2 := startPersistentSingleNode(t, walDir, 3, out2)
	defer eng2.Stop()

	if err := out2.WaitDrained(ctx); err != nil {
		t.Fatalf("out2.WaitDrained: %v", err)
	}

	// Verify state machine recovered all 8 keys and anchors 5..8 settled exactly once.
	for i := 1; i <= 8; i++ {
		if _, ok := sm2.Get(fmt.Sprintf("k-%d", i)); !ok {
			t.Fatalf("missing key k-%d after WAL recovery", i)
		}
	}
	mu2.Lock()
	defer mu2.Unlock()
	want := []uint64{5, 6, 7, 8}
	if len(settled2) != len(want) {
		t.Fatalf("post-crash settled=%v, want %v (1..4 must not re-settle, 5..8 must all settle)", settled2, want)
	}
	for i, h := range want {
		if settled2[i] != h {
			t.Fatalf("settled2[%d]=%d, want %d", i, settled2[i], h)
		}
	}

	// Barrier has now reached height 8, so ForceCompact MUST succeed.
	if err := eng2.ForceCompact(); err != nil {
		t.Fatalf("ForceCompact() post-recovery: %v", err)
	}
}

// TestWALStoreSegmentBarrier_RetainsUnackedSegments directly verifies the
// segment-level WAL compaction barrier inside walStore.saveSnapshotWithBarrier.
func TestWALStoreSegmentBarrier_RetainsUnackedSegments(t *testing.T) {
	dir := t.TempDir()
	w, err := openWAL(dir, 5*time.Millisecond)
	if err != nil {
		t.Fatalf("openWAL: %v", err)
	}
	defer w.close()

	// Segment 1: heights 1..3.
	for h := uint64(1); h <= 3; h++ {
		if err := w.append(&CommittedEntry{Height: h, Epoch: 1, Payload: []byte("a")}); err != nil {
			t.Fatalf("append(%d): %v", h, err)
		}
	}
	seg1, err := w.rotate()
	if err != nil {
		t.Fatalf("rotate(1): %v", err)
	}

	// Segment 2: heights 4..6.
	for h := uint64(4); h <= 6; h++ {
		if err := w.append(&CommittedEntry{Height: h, Epoch: 1, Payload: []byte("b")}); err != nil {
			t.Fatalf("append(%d): %v", h, err)
		}
	}
	seg2, err := w.rotate()
	if err != nil {
		t.Fatalf("rotate(2): %v", err)
	}

	// Attempting to snapshot at height 6 when barrier is 3 MUST fail closed.
	if err := w.saveSnapshotWithBarrier(SnapshotMeta{LastHeight: 6, LastEpoch: 1}, seg2, true, 3); !errors.Is(err, ErrAnchorCompactionBarrier) {
		t.Fatalf("saveSnapshotWithBarrier(6, barrier=3) = %v, want ErrAnchorCompactionBarrier", err)
	}
	if _, err := os.Stat(walSegmentPath(dir, seg1)); err != nil {
		t.Fatalf("seg1 should still exist after failed compaction: %v", err)
	}
	if _, err := os.Stat(walSegmentPath(dir, seg2)); err != nil {
		t.Fatalf("seg2 should still exist after failed compaction: %v", err)
	}

	// Snapshotting at height 3 with barrier=3 and sealedSeq=seg2 MUST delete seg1
	// (maxHeight 3 <= 3) while RETAINING seg2 (maxHeight 6 > 3)!
	if err := w.saveSnapshotWithBarrier(SnapshotMeta{LastHeight: 3, LastEpoch: 1}, seg2, true, 3); err != nil {
		t.Fatalf("saveSnapshotWithBarrier(3, barrier=3): %v", err)
	}
	if _, err := os.Stat(walSegmentPath(dir, seg1)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("seg1 (heights 1..3) should have been pruned, stat err=%v", err)
	}
	if _, err := os.Stat(walSegmentPath(dir, seg2)); err != nil {
		t.Fatalf("seg2 (heights 4..6 > barrier 3) MUST be retained on disk: %v", err)
	}

	// Once barrier advances to 6, compacting at height 6 prunes seg2 cleanly.
	if err := w.saveSnapshotWithBarrier(SnapshotMeta{LastHeight: 6, LastEpoch: 1}, seg2, true, 6); err != nil {
		t.Fatalf("saveSnapshotWithBarrier(6, barrier=6): %v", err)
	}
	if _, err := os.Stat(walSegmentPath(dir, seg2)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("seg2 (heights 4..6) should be pruned once barrier=6, stat err=%v", err)
	}
}

// TestDurableAsyncAnchorDispatcher_SaturationAndBarrier tests the disk-backed
// AsyncAnchorDispatcher wrapper under heavy saturation with zero drops and
// monotonic AcknowledgedAnchorHeight tracking.
func TestDurableAsyncAnchorDispatcher_SaturationAndBarrier(t *testing.T) {
	const total = 400
	dir := t.TempDir()
	gate := make(chan struct{})
	var count atomic.Int64

	disp, err := NewDurableAsyncAnchorDispatcher(dir, AnchorObserverFunc(func(_ AnchorEvent) {
		<-gate
		count.Add(1)
	}), 4)
	if err != nil {
		t.Fatalf("NewDurableAsyncAnchorDispatcher: %v", err)
	}

	for h := uint64(1); h <= total; h++ {
		disp.OnFinalized(makeTestAnchorEvent(h))
	}
	if got := disp.AcknowledgedAnchorHeight(); got != 0 {
		t.Fatalf("expected acked height 0 while blocked, got %d", got)
	}
	if !disp.Saturated() {
		t.Fatal("expected dispatcher Saturated()==true under 400-event burst")
	}

	close(gate)
	disp.Close()

	if got := count.Load(); got != total {
		t.Fatalf("delivered %d/%d events (0 drops required)", got, total)
	}
	if got := disp.AcknowledgedAnchorHeight(); got != total {
		t.Fatalf("final AcknowledgedAnchorHeight() = %d, want %d", got, total)
	}
	if st := disp.Stats(); st.Dropped != 0 || st.AckedHeight != total {
		t.Fatalf("unexpected stats: %+v", st)
	}
}
