// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"hanzo.ai/ha/quasarha"
)

func reactiveAnchorEvent(height uint64) AnchorEvent {
	sh := sha256.Sum256([]byte(fmt.Sprintf("reactive-state-%d", height)))
	fd := sha256.Sum256([]byte(fmt.Sprintf("reactive-finality-%d", height)))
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
			FinalityDigest: fd[:],
		},
	}
}

func TestDurableAnchorOutbox_ReactiveReconnectFlushAndBackpressure(t *testing.T) {
	dir := t.TempDir()
	var (
		healthy    atomic.Bool
		bpHits     atomic.Int64
		failSeen   = make(chan struct{}, 1)
		mu         sync.Mutex
		delivered  []uint64
		allDrained = make(chan struct{}, 1)
	)

	outbox, err := NewDurableAnchorOutbox(DurableOutboxConfig{
		Dir:          dir,
		SoftCapacity: 2,
		ReactiveOnly: true, // Zero retry timers; wakes purely on reactive notify.
		OnBackpressure: func(pending, softCap int) {
			if pending >= softCap {
				bpHits.Add(1)
			}
		},
		Settler: AnchorSettlerFunc(func(_ context.Context, _ [32]byte, ev AnchorEvent) error {
			if !healthy.Load() {
				select {
				case failSeen <- struct{}{}:
				default:
				}
				return errors.New("l1 partitioned")
			}
			mu.Lock()
			delivered = append(delivered, ev.Height)
			if len(delivered) == 6 {
				select {
				case allDrained <- struct{}{}:
				default:
				}
			}
			mu.Unlock()
			return nil
		}),
	})
	if err != nil {
		t.Fatalf("NewDurableAnchorOutbox: %v", err)
	}
	defer outbox.Close()

	for h := uint64(1); h <= 6; h++ {
		if err := outbox.Enqueue(reactiveAnchorEvent(h)); err != nil {
			t.Fatalf("Enqueue %d: %v", h, err)
		}
	}

	select {
	case <-failSeen:
	case <-time.After(5 * time.Second):
		t.Fatal("expected initial partition error")
	}
	if !outbox.Saturated() || bpHits.Load() == 0 {
		t.Fatalf("expected backpressure signal: saturated=%v bpHits=%d", outbox.Saturated(), bpHits.Load())
	}

	// Heal partition and fire reactive reconnect notification (no polling timers!).
	healthy.Store(true)
	outbox.NotifyReconnected()

	select {
	case <-allDrained:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for reactive reconnect drain")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := outbox.WaitDrained(ctx); err != nil {
		t.Fatalf("WaitDrained: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(delivered) != 6 {
		t.Fatalf("delivered=%v, want [1..6]", delivered)
	}
	for i, h := range delivered {
		if h != uint64(i+1) {
			t.Fatalf("delivered[%d]=%d, want %d", i, h, i+1)
		}
	}
	st := outbox.Stats()
	if st.Dropped != 0 || st.Pending != 0 || st.BackpressureHits == 0 {
		t.Fatalf("unexpected stats: %+v", st)
	}
}

func TestDurableAnchorOutbox_IdempotentDuplicateAcksAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	var settled atomic.Int64
	ev := reactiveAnchorEvent(77)
	rid := ev.ReceiptID()

	o1, err := NewDurableAnchorOutbox(DurableOutboxConfig{
		Dir:          dir,
		ReactiveOnly: true,
		Settler: AnchorSettlerFunc(func(_ context.Context, _ [32]byte, _ AnchorEvent) error {
			settled.Add(1)
			return nil
		}),
	})
	if err != nil {
		t.Fatalf("open o1: %v", err)
	}
	if err := o1.Enqueue(ev); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := o1.WaitDrained(ctx); err != nil {
		t.Fatalf("WaitDrained: %v", err)
	}
	for i := 0; i < 4; i++ {
		if err := o1.Ack(rid); err != nil {
			t.Fatalf("duplicate Ack[%d]: %v", i, err)
		}
	}
	if st := o1.Stats(); st.DuplicateAcks != 4 || settled.Load() != 1 {
		t.Fatalf("expected 4 duplicate acks & 1 settlement, got stats=%+v settled=%d", st, settled.Load())
	}
	if err := o1.Close(); err != nil {
		t.Fatalf("Close o1: %v", err)
	}

	// Reopen after restart and re-enqueue + re-ack same ReceiptID -> idempotent no-op.
	o2, err := NewDurableAnchorOutbox(DurableOutboxConfig{
		Dir:          dir,
		ReactiveOnly: true,
		Settler: AnchorSettlerFunc(func(_ context.Context, _ [32]byte, _ AnchorEvent) error {
			settled.Add(1)
			return nil
		}),
	})
	if err != nil {
		t.Fatalf("open o2: %v", err)
	}
	defer o2.Close()

	if err := o2.Enqueue(ev); err != nil {
		t.Fatalf("re-Enqueue: %v", err)
	}
	if err := o2.Ack(rid); err != nil {
		t.Fatalf("re-Ack: %v", err)
	}
	if settled.Load() != 1 {
		t.Fatalf("re-settled after restart: got %d, want 1", settled.Load())
	}
	if st := o2.Stats(); st.Deduplicated != 1 || st.DuplicateAcks != 1 {
		t.Fatalf("unexpected restart idempotency stats: %+v", st)
	}
}
