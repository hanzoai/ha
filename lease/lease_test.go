// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package lease

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/hanzoai/ha"
	"github.com/hanzoai/ha/quasarha"
	"github.com/hanzoai/ha/topology"
)

func TestQuorumStoreCFT3PartitionAndFailClosed(t *testing.T) {
	p1 := NewMemoryStore("evo")
	p2 := NewMemoryStore("dgx")
	p3 := NewMemoryStore("van")

	qs, err := NewQuorumStore(topology.ProfileCFT3, p1, p2, p3)
	if err != nil {
		t.Fatalf("NewQuorumStore: %v", err)
	}

	ctx := context.Background()
	now := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)

	// Bootstrap epoch 1 with all 3 peers available.
	l1 := WriterLease{Key: "/hanzo/ha/pg/writer", Node: "evo", Addr: "10.0.0.1:5432", Epoch: 1, UpdatedAt: now, ExpiresAt: now.Add(15 * time.Second)}
	ok, rec, err := qs.Create(ctx, l1.Key, l1)
	if err != nil || !ok || rec.Lease.Epoch != 1 {
		t.Fatalf("Create: ok=%t rec=%+v err=%v", ok, rec, err)
	}

	// Partition p3 (2/3 CFT quorum remains) -> takeover to epoch 2 succeeds.
	p3.SetAvailable(false)
	l2 := WriterLease{Key: l1.Key, Node: "dgx", Addr: "10.0.0.2:5432", Epoch: 2, UpdatedAt: now.Add(20 * time.Second), ExpiresAt: now.Add(35 * time.Second)}
	ok, rec2, err := qs.CompareAndSwap(ctx, l1.Key, rec.ModRev, l2)
	if err != nil || !ok || rec2.Lease.Epoch != 2 {
		t.Fatalf("CAS(2/3): ok=%t rec=%+v err=%v", ok, rec2, err)
	}

	// Attempt stale epoch 1 write (regressive) -> rejected with ErrStaleEpoch.
	_, _, err = qs.CompareAndSwap(ctx, l1.Key, rec2.ModRev, l1)
	if !errors.Is(err, ErrStaleEpoch) {
		t.Fatalf("expected ErrStaleEpoch on regressive write, got %v", err)
	}

	// Partition p2 as well (only 1/3 peer available -> quorum lost) -> MUST FAIL CLOSED.
	p2.SetAvailable(false)
	if _, err := qs.Get(ctx, l1.Key); !errors.Is(err, ErrQuorumLost) {
		t.Fatalf("expected ErrQuorumLost on 1/3 Get, got %v", err)
	}
	l3 := WriterLease{Key: l1.Key, Node: "evo", Addr: "10.0.0.1:5432", Epoch: 3, UpdatedAt: now.Add(40 * time.Second), ExpiresAt: now.Add(55 * time.Second)}
	if _, _, err := qs.CompareAndSwap(ctx, l1.Key, rec2.ModRev, l3); !errors.Is(err, ErrQuorumLost) {
		t.Fatalf("expected ErrQuorumLost on 1/3 CAS, got %v", err)
	}

	// Heal p3 + p2 -> quorum restored; p3 catches up on epoch 3!
	p2.SetAvailable(true)
	p3.SetAvailable(true)
	ok, rec3, err := qs.CompareAndSwap(ctx, l1.Key, rec2.ModRev, l3)
	if err != nil || !ok || rec3.Lease.Epoch != 3 {
		t.Fatalf("CAS after heal: ok=%t rec=%+v err=%v", ok, rec3, err)
	}
}

func TestElectorWithQuasarCertificationAndSplitBrainPrevention(t *testing.T) {
	// Build a 3-node CFT QuorumStore + 3-voter Quasar ML-DSA-65 Authority.
	peers := []Peer{NewMemoryStore("evo"), NewMemoryStore("dgx"), NewMemoryStore("van")}
	qs, err := NewQuorumStore(topology.ProfileCFT3, peers...)
	if err != nil {
		t.Fatalf("NewQuorumStore: %v", err)
	}

	voters := make([]*quasarha.LocalVoter, 3)
	signers := make([]quasarha.VoterSigner, 3)
	for i, name := range []string{"evo", "dgx", "van"} {
		v, err := quasarha.GenerateVoter(name, "host-"+name, 1)
		if err != nil {
			t.Fatalf("GenerateVoter(%s): %v", name, err)
		}
		voters[i] = v
		signers[i] = v
	}
	auth, err := quasarha.NewAuthority(quasarha.AuthorityConfig{
		Domain:  quasarha.DomainDataSQL,
		Profile: topology.ProfileCFT3,
		Voters:  signers,
	})
	if err != nil {
		t.Fatalf("NewAuthority: %v", err)
	}

	now := time.Date(2026, 12, 9, 16, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	health := map[string]bool{"evo": true, "dgx": true, "van": true}
	probe := func(_ context.Context, m ha.Member) bool {
		mu.Lock()
		defer mu.Unlock()
		return health[m.ID]
	}
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	members := []ha.Member{
		{ID: "evo", Addr: "10.0.0.1:5432"},
		{ID: "dgx", Addr: "10.0.0.2:5432"},
		{ID: "van", Addr: "10.0.0.3:5432"},
	}
	makeElector := func(self ha.Member) *Elector {
		el, err := NewElector(ElectorConfig{
			Store:          qs,
			Key:            "/hanzo/ha/pg/writer",
			Self:           self,
			Peers:          members,
			LeaseTTL:       15 * time.Second,
			RenewInterval:  4 * time.Second,
			TakeoverJitter: 0,
			Authority:      auth,
			ProbeHealth:    probe,
			Now:            nowFn,
		})
		if err != nil {
			t.Fatalf("NewElector(%s): %v", self.ID, err)
		}
		return el
	}

	electors := []*Elector{makeElector(members[0]), makeElector(members[1]), makeElector(members[2])}
	ctx := context.Background()

	// All 3 race to bootstrap concurrently -> exactly ONE node becomes writer at epoch 1 with valid Quasar cert.
	var wg sync.WaitGroup
	decisions := make([]Decision, 3)
	errs := make([]error, 3)
	for i := range electors {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			decisions[idx], errs[idx] = electors[idx].Reconcile(ctx)
		}(i)
	}
	wg.Wait()

	winners := 0
	var firstOwner string
	for i, d := range decisions {
		if errs[i] != nil {
			t.Fatalf("elector %d reconcile err: %v", i, errs[i])
		}
		if d.Lease.Epoch != 1 {
			t.Fatalf("elector %d got epoch %d, want 1", i, d.Lease.Epoch)
		}
		if err := auth.VerifyLeaseCert(d.Lease.QuasarCert); err != nil {
			t.Fatalf("elector %d Quasar cert invalid: %v", i, err)
		}
		if d.WriteAuthorized {
			winners++
			firstOwner = d.Lease.Node
		}
	}
	if winners != 1 {
		t.Fatalf("expected exactly 1 bootstrap writer, got %d", winners)
	}

	// Owner renews after RenewInterval -> epoch stays 1 (no unnecessary churn).
	mu.Lock()
	now = now.Add(5 * time.Second)
	mu.Unlock()
	for _, el := range electors {
		d, err := el.Reconcile(ctx)
		if err != nil {
			t.Fatalf("renewal reconcile(%s): %v", el.Self().ID, err)
		}
		if d.Lease.Epoch != 1 || d.Lease.Node != firstOwner {
			t.Fatalf("expected pinned owner %s@1, got %s@%d", firstOwner, d.Lease.Node, d.Lease.Epoch)
		}
	}

	// Mark firstOwner unhealthy and advance past TTL -> healthy peer takes over at strictly higher epoch 2!
	mu.Lock()
	health[firstOwner] = false
	now = now.Add(20 * time.Second)
	mu.Unlock()

	winners = 0
	var secondOwner string
	for _, el := range electors {
		d, err := el.Reconcile(ctx)
		if err != nil {
			t.Fatalf("takeover reconcile(%s): %v", el.Self().ID, err)
		}
		if d.WriteAuthorized {
			winners++
			secondOwner = d.Lease.Node
			if d.Lease.Epoch != 2 {
				t.Fatalf("expected takeover epoch 2, got %d", d.Lease.Epoch)
			}
			if err := auth.VerifyLeaseCert(d.Lease.QuasarCert); err != nil {
				t.Fatalf("takeover Quasar cert invalid: %v", err)
			}
		}
	}
	if winners != 1 || secondOwner == firstOwner {
		t.Fatalf("expected exactly 1 new writer != %s, got winners=%d owner=%s", firstOwner, winners, secondOwner)
	}

	// Former owner recovers -> MUST NOT preempt active epoch 2 lease!
	mu.Lock()
	health[firstOwner] = true
	mu.Unlock()
	for _, el := range electors {
		if el.Self().ID == firstOwner {
			_, err := el.Acquire(ctx, "/hanzo/ha/pg/writer")
			if !errors.Is(err, ErrNotLeaseHolder) {
				t.Fatalf("former owner must not acquire while %s holds epoch 2; got err=%v", secondOwner, err)
			}
		}
	}

	// Lose Quasar voter quorum (2/3 voters offline) -> renewal/takeover MUST FAIL CLOSED!
	voters[1].SetOnline(false)
	voters[2].SetOnline(false)
	mu.Lock()
	now = now.Add(20 * time.Second)
	mu.Unlock()
	for _, el := range electors {
		if el.Self().ID == secondOwner {
			d, err := el.Reconcile(ctx)
			if !errors.Is(err, ErrQuorumLost) || d.WriteAuthorized {
				t.Fatalf("expected ErrQuorumLost + WriteAuthorized=false on Quasar quorum loss, got d=%+v err=%v", d, err)
			}
		}
	}
}

func TestQuorumStoreHIP0125BFT7(t *testing.T) {
	peers := make([]Peer, 7)
	stores := make([]*MemoryStore, 7)
	for i := 0; i < 7; i++ {
		stores[i] = NewMemoryStore(fmt.Sprintf("voter-%d", i+1))
		peers[i] = stores[i]
	}
	qs, err := NewQuorumStore(topology.ProfileBFT7HIP0125, peers...)
	if err != nil {
		t.Fatalf("NewQuorumStore(HIP-0125): %v", err)
	}
	ctx := context.Background()
	now := time.Now().UTC()

	// Lose 2 voters (5/7 remaining) -> still meets HIP-0125 quorum!
	stores[5].SetAvailable(false)
	stores[6].SetAvailable(false)
	ok, rec, err := qs.Create(ctx, "chain/checkpoint", WriterLease{
		Key: "chain/checkpoint", Node: "voter-1", Epoch: 1, UpdatedAt: now, ExpiresAt: now.Add(time.Minute),
	})
	if err != nil || !ok || rec.Lease.Epoch != 1 {
		t.Fatalf("HIP-0125 5/7 create failed: ok=%t err=%v", ok, err)
	}

	// Lose a 3rd voter (4/7 < 5/7) -> MUST FAIL CLOSED.
	stores[4].SetAvailable(false)
	if _, err := qs.Get(ctx, "chain/checkpoint"); !errors.Is(err, ErrQuorumLost) {
		t.Fatalf("expected ErrQuorumLost at 4/7, got %v", err)
	}
}
