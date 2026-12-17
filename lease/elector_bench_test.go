// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package lease

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"hanzo.ai/ha"
	"hanzo.ai/ha/quasarha"
	"hanzo.ai/ha/topology"
)

func makeBenchQuasarAuth(b *testing.B) *quasarha.Authority {
	b.Helper()
	locals := make([]*quasarha.LocalVoter, 4)
	signers := make([]quasarha.VoterSigner, 4)
	for i := 0; i < 4; i++ {
		v, err := quasarha.GenerateVoter(fmt.Sprintf("q-node-%d", i+1), fmt.Sprintf("zone-%d", i+1), 1)
		if err != nil {
			b.Fatalf("GenerateVoter(%d): %v", i+1, err)
		}
		locals[i] = v
		signers[i] = v
	}
	locals[3].SetOnline(false) // 3-of-4 BFT quorum
	auth, err := quasarha.NewAuthority(quasarha.AuthorityConfig{
		Domain:  quasarha.DomainDataSQL,
		Profile: topology.ProfileBFT4,
		Voters:  signers,
	})
	if err != nil {
		b.Fatalf("NewAuthority: %v", err)
	}
	return auth
}

func makeBenchQuorumStore(b *testing.B) *QuorumStore {
	b.Helper()
	qs, err := NewQuorumStore(topology.ProfileCFT3,
		NewMemoryStore("evo"),
		NewMemoryStore("dgx"),
		NewMemoryStore("van"),
	)
	if err != nil {
		b.Fatalf("NewQuorumStore: %v", err)
	}
	return qs
}

// BenchmarkElector_Acquire measures initial writer-lease acquisition (bootstrap
// Create) over an in-memory CFT3 QuorumStore, both CAS-only and with 3-of-4
// Quasar ML-DSA-65 certification.
func BenchmarkElector_Acquire(b *testing.B) {
	ctx := context.Background()
	self := ha.Member{ID: "evo", Addr: "10.0.0.1:5432"}
	peers := []ha.Member{self, {ID: "dgx", Addr: "10.0.0.2:5432"}, {ID: "van", Addr: "10.0.0.3:5432"}}
	now := time.Date(2026, 12, 17, 8, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name     string
		withCert bool
	}{
		{"CASOnly", false},
		{"QuasarMLDSA65_3of4", true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			var auth *quasarha.Authority
			if tc.withCert {
				auth = makeBenchQuasarAuth(b)
			}
			qs := makeBenchQuorumStore(b)
			keys := make([]string, b.N)
			for i := 0; i < b.N; i++ {
				keys[i] = fmt.Sprintf("/hanzo/ha/bench/acquire/%d", i)
			}

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				el, err := NewElector(ElectorConfig{
					Store:     qs,
					Key:       keys[i],
					Self:      self,
					Peers:     peers,
					LeaseTTL:  15 * time.Second,
					Authority: auth,
					Now:       func() time.Time { return now },
				})
				if err != nil {
					b.Fatalf("NewElector: %v", err)
				}
				dec, err := el.Reconcile(ctx)
				if err != nil || dec.Source != "quorum-bootstrap" {
					b.Fatalf("Reconcile bootstrap: dec=%+v err=%v", dec, err)
				}
			}
		})
	}
}

// BenchmarkElector_Renew measures steady-state writer-lease renewal via atomic
// CAS on QuorumStore, both CAS-only and with 3-of-4 Quasar ML-DSA-65 certification.
func BenchmarkElector_Renew(b *testing.B) {
	ctx := context.Background()
	self := ha.Member{ID: "evo", Addr: "10.0.0.1:5432"}
	peers := []ha.Member{self}

	for _, tc := range []struct {
		name     string
		withCert bool
	}{
		{"CASOnly", false},
		{"QuasarMLDSA65_3of4", true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			var auth *quasarha.Authority
			if tc.withCert {
				auth = makeBenchQuasarAuth(b)
			}
			qs := makeBenchQuorumStore(b)
			var mu sync.Mutex
			curTime := time.Date(2026, 12, 17, 8, 0, 0, 0, time.UTC)
			nowFn := func() time.Time {
				mu.Lock()
				defer mu.Unlock()
				return curTime
			}

			el, err := NewElector(ElectorConfig{
				Store:         qs,
				Key:           "/hanzo/ha/bench/renew",
				Self:          self,
				Peers:         peers,
				LeaseTTL:      15 * time.Second,
				RenewInterval: 4 * time.Second,
				Authority:     auth,
				Now:           nowFn,
			})
			if err != nil {
				b.Fatalf("NewElector: %v", err)
			}
			dec, err := el.Reconcile(ctx)
			if err != nil || !dec.WriteAuthorized {
				b.Fatalf("bootstrap: dec=%+v err=%v", dec, err)
			}

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				mu.Lock()
				curTime = curTime.Add(5 * time.Second)
				mu.Unlock()
				dec, err := el.Reconcile(ctx)
				if err != nil || !dec.WriteAuthorized || dec.Source != "quorum-renew" {
					b.Fatalf("renew[%d]: dec=%+v err=%v", i, dec, err)
				}
			}
		})
	}
}

// BenchmarkElector_Failover measures monotonic epoch failover handoff between
// two electors after TTL expiry (epoch N -> epoch N+1), both CAS-only and with
// 3-of-4 Quasar ML-DSA-65 certification.
func BenchmarkElector_Failover(b *testing.B) {
	ctx := context.Background()
	mA := ha.Member{ID: "evo", Addr: "10.0.0.1:5432"}
	mB := ha.Member{ID: "dgx", Addr: "10.0.0.2:5432"}
	peers := []ha.Member{mA, mB}

	for _, tc := range []struct {
		name     string
		withCert bool
	}{
		{"CASOnly", false},
		{"QuasarMLDSA65_3of4", true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			var auth *quasarha.Authority
			if tc.withCert {
				auth = makeBenchQuasarAuth(b)
			}
			qs := makeBenchQuorumStore(b)
			var mu sync.Mutex
			curTime := time.Date(2026, 12, 17, 8, 0, 0, 0, time.UTC)
			nowFn := func() time.Time {
				mu.Lock()
				defer mu.Unlock()
				return curTime
			}

			elA, err := NewElector(ElectorConfig{
				Store:          qs,
				Key:            "/hanzo/ha/bench/failover",
				Self:           mA,
				Peers:          peers,
				LeaseTTL:       15 * time.Second,
				TakeoverJitter: 0,
				Authority:      auth,
				Now:            nowFn,
			})
			if err != nil {
				b.Fatalf("NewElector(A): %v", err)
			}
			elB, err := NewElector(ElectorConfig{
				Store:          qs,
				Key:            "/hanzo/ha/bench/failover",
				Self:           mB,
				Peers:          peers,
				LeaseTTL:       15 * time.Second,
				TakeoverJitter: 0,
				Authority:      auth,
				Now:            nowFn,
			})
			if err != nil {
				b.Fatalf("NewElector(B): %v", err)
			}

			// Initial bootstrap on whichever node is preferred.
			dec, err := elA.Reconcile(ctx)
			if err != nil || dec.Lease.Epoch != 1 {
				b.Fatalf("bootstrap: dec=%+v err=%v", dec, err)
			}
			electors := []*Elector{elA, elB}
			nextIdx := 1
			if dec.Lease.Node == mB.ID {
				nextIdx = 0
			}

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				mu.Lock()
				curTime = curTime.Add(20 * time.Second) // expire active lease
				mu.Unlock()
				target := electors[nextIdx]
				dec, err := target.Reconcile(ctx)
				if err != nil || !dec.WriteAuthorized || dec.Source != "quorum-takeover" {
					b.Fatalf("failover[%d]: dec=%+v err=%v", i, dec, err)
				}
				nextIdx ^= 1
			}
		})
	}
}
