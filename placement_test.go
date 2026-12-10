// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package ha

import (
	"errors"
	"sync"
	"testing"
)

func TestPlacementPreferenceIsNonAuthoritativeDuringPartition(t *testing.T) {
	// Simulate a network partition where two sides hold divergent membership views.
	// Both sides can elect themselves via HRW, proving HRW alone is non-authoritative.
	sideA := []Member{{ID: "evo", Addr: "10.0.0.1:5432"}, {ID: "dgx", Addr: "10.0.0.2:5432"}}
	sideB := []Member{{ID: "van", Addr: "10.0.0.3:5432"}}

	prefA, okA := RankPreferences("pg/primary", sideA, 0)
	prefB, okB := RankPreferences("pg/primary", sideB, 0)
	if !okA || !okB {
		t.Fatal("expected non-empty placement preferences on both partition sides")
	}
	if prefA.Authoritative || prefB.Authoritative {
		t.Fatal("placement preferences MUST always mark Authoritative=false")
	}
	if prefA.Preferred.ID == prefB.Preferred.ID {
		t.Fatalf("expected divergent preferred owners across partition, both got %q", prefA.Preferred.ID)
	}
	if err := prefA.RequireWriteAuthority(); !errors.Is(err, ErrUnfencedPlacement) {
		t.Fatalf("expected ErrUnfencedPlacement, got %v", err)
	}
	if _, ok := RankPreferences("pg/primary", nil, 3); ok {
		t.Fatal("empty membership must fail closed")
	}
}

func TestEpochFenceMonotonicAndSplitBrainSafe(t *testing.T) {
	fence := NewEpochFence()

	if err := fence.Admit(Lease{Key: "", Owner: Member{ID: "evo"}, Round: 1}); !errors.Is(err, ErrInvalidLease) {
		t.Fatalf("expected ErrInvalidLease for empty key, got %v", err)
	}
	if err := fence.Admit(Lease{Key: "pg", Owner: Member{ID: "evo"}, Round: 0}); !errors.Is(err, ErrInvalidLease) {
		t.Fatalf("expected ErrInvalidLease for zero round, got %v", err)
	}

	// Epoch 1 admitted for evo.
	l1 := Lease{Key: "pg", Owner: Member{ID: "evo"}, Round: 1}
	if err := fence.Admit(l1); err != nil {
		t.Fatalf("Admit(epoch=1): %v", err)
	}
	// Renewal at same epoch by same owner succeeds.
	if err := fence.Admit(l1); err != nil {
		t.Fatalf("Admit(renewal epoch=1): %v", err)
	}
	// Conflicting owner at same epoch is rejected (split-brain guard).
	if err := fence.Admit(Lease{Key: "pg", Owner: Member{ID: "dgx"}, Round: 1}); !errors.Is(err, ErrStaleRound) {
		t.Fatalf("expected ErrStaleRound for conflicting owner at same epoch, got %v", err)
	}

	// Takeover at epoch 2 by dgx succeeds and permanently fences evo at epoch 1.
	l2 := Lease{Key: "pg", Owner: Member{ID: "dgx"}, Round: 2}
	if err := fence.Admit(l2); err != nil {
		t.Fatalf("Admit(epoch=2): %v", err)
	}
	if err := fence.Validate(l1); !errors.Is(err, ErrStaleRound) {
		t.Fatalf("expected stale epoch 1 to be rejected after epoch 2, got %v", err)
	}
	if err := fence.Admit(l1); !errors.Is(err, ErrStaleRound) {
		t.Fatalf("expected stale epoch 1 admit to fail, got %v", err)
	}

	hw, ok := fence.HighWater("pg")
	if !ok || hw.Round != 2 || hw.Owner.ID != "dgx" {
		t.Fatalf("HighWater = %+v (ok=%t), want dgx@2", hw, ok)
	}
}

func TestEpochFenceConcurrentSafety(t *testing.T) {
	fence := NewEpochFence()
	var wg sync.WaitGroup
	for i := 1; i <= 32; i++ {
		epoch := Round(i)
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = fence.Admit(Lease{
				Key:   "concurrent-key",
				Owner: Member{ID: "node"},
				Round: epoch,
			})
			_, _ = fence.HighWater("concurrent-key")
		}()
	}
	wg.Wait()
	hw, ok := fence.HighWater("concurrent-key")
	if !ok || hw.Round != 32 {
		t.Fatalf("expected final high-water round 32, got %+v (ok=%t)", hw, ok)
	}
}
