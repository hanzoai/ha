// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package kine

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"hanzo.ai/ha"
	"hanzo.ai/ha/lease"
	"hanzo.ai/ha/quasarha"
	"hanzo.ai/ha/topology"
)

func makeBenchKineQuasarAuth(b *testing.B) *quasarha.Authority {
	b.Helper()
	locals := make([]*quasarha.LocalVoter, 4)
	signers := make([]quasarha.VoterSigner, 4)
	for i := 0; i < 4; i++ {
		v, err := quasarha.GenerateVoter(fmt.Sprintf("kine-q-%d", i+1), fmt.Sprintf("zone-%d", i+1), 1)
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

func makeBenchKineStore(b *testing.B) *Store {
	b.Helper()
	fk := newFakeKineClient()
	st := NewStore(Config{
		Endpoints: []string{"127.0.0.1:2379"},
		Dial: func([]string, time.Duration) (KVClient, error) {
			return fk, nil
		},
	})
	b.Cleanup(st.Close)
	return st
}

// BenchmarkKineElector_Acquire measures lease.Elector bootstrap acquisition
// through kine.Store (JSON marshal + etcd v3 KV.Txn ModRevision CAS), both
// plain and with 3-of-4 Quasar ML-DSA-65 certification.
func BenchmarkKineElector_Acquire(b *testing.B) {
	ctx := context.Background()
	self := ha.Member{ID: "evo", Addr: "10.0.0.1:5432"}
	peers := []ha.Member{self}
	now := time.Date(2026, 12, 17, 8, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name     string
		withCert bool
	}{
		{"TxnCASOnly", false},
		{"QuasarMLDSA65_3of4", true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			var auth *quasarha.Authority
			if tc.withCert {
				auth = makeBenchKineQuasarAuth(b)
			}
			st := makeBenchKineStore(b)
			keys := make([]string, b.N)
			for i := 0; i < b.N; i++ {
				keys[i] = fmt.Sprintf("/hanzo/ha/kine/acquire/%d", i)
			}

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				el, err := lease.NewElector(lease.ElectorConfig{
					Store:     st,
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
				if err != nil || !dec.WriteAuthorized || dec.Source != "quorum-bootstrap" {
					b.Fatalf("Reconcile bootstrap: dec=%+v err=%v", dec, err)
				}
			}
		})
	}
}

// BenchmarkKineElector_Renew measures steady-state lease renewal through
// kine.Store (Get + JSON unmarshal + optional Quasar ML-DSA-65 verify/sign +
// JSON marshal + etcd v3 KV.Txn ModRevision CAS).
func BenchmarkKineElector_Renew(b *testing.B) {
	ctx := context.Background()
	self := ha.Member{ID: "evo", Addr: "10.0.0.1:5432"}
	peers := []ha.Member{self}

	for _, tc := range []struct {
		name     string
		withCert bool
	}{
		{"TxnCASOnly", false},
		{"QuasarMLDSA65_3of4", true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			var auth *quasarha.Authority
			if tc.withCert {
				auth = makeBenchKineQuasarAuth(b)
			}
			st := makeBenchKineStore(b)
			var mu sync.Mutex
			curTime := time.Date(2026, 12, 17, 8, 0, 0, 0, time.UTC)
			nowFn := func() time.Time {
				mu.Lock()
				defer mu.Unlock()
				return curTime
			}

			el, err := lease.NewElector(lease.ElectorConfig{
				Store:         st,
				Key:           "/hanzo/ha/kine/renew",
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
			if dec, err := el.Reconcile(ctx); err != nil || !dec.WriteAuthorized {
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

// BenchmarkKineElector_Failover measures monotonic epoch failover through
// kine.Store after TTL expiry, both plain and with 3-of-4 Quasar ML-DSA-65 cert.
func BenchmarkKineElector_Failover(b *testing.B) {
	ctx := context.Background()
	mA := ha.Member{ID: "evo", Addr: "10.0.0.1:5432"}
	mB := ha.Member{ID: "dgx", Addr: "10.0.0.2:5432"}
	peers := []ha.Member{mA, mB}

	for _, tc := range []struct {
		name     string
		withCert bool
	}{
		{"TxnCASOnly", false},
		{"QuasarMLDSA65_3of4", true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			var auth *quasarha.Authority
			if tc.withCert {
				auth = makeBenchKineQuasarAuth(b)
			}
			st := makeBenchKineStore(b)
			var mu sync.Mutex
			curTime := time.Date(2026, 12, 17, 8, 0, 0, 0, time.UTC)
			nowFn := func() time.Time {
				mu.Lock()
				defer mu.Unlock()
				return curTime
			}

			elA, err := lease.NewElector(lease.ElectorConfig{
				Store:          st,
				Key:            "/hanzo/ha/kine/failover",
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
			elB, err := lease.NewElector(lease.ElectorConfig{
				Store:          st,
				Key:            "/hanzo/ha/kine/failover",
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

			dec, err := elA.Reconcile(ctx)
			if err != nil || dec.Lease.Epoch != 1 {
				b.Fatalf("bootstrap: dec=%+v err=%v", dec, err)
			}
			electors := []*lease.Elector{elA, elB}
			nextIdx := 1
			if dec.Lease.Node == mB.ID {
				nextIdx = 0
			}

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				mu.Lock()
				curTime = curTime.Add(20 * time.Second)
				mu.Unlock()
				dec, err := electors[nextIdx].Reconcile(ctx)
				if err != nil || !dec.WriteAuthorized || dec.Source != "quorum-takeover" {
					b.Fatalf("failover[%d]: dec=%+v err=%v", i, dec, err)
				}
				nextIdx ^= 1
			}
		})
	}
}
