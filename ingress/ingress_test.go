// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package ingress

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"hanzo.ai/ha"
	"hanzo.ai/ha/lease"
	"hanzo.ai/ha/quasarha"
	"hanzo.ai/ha/topology"
)

type trackedConn struct {
	closed atomic.Bool
}

func (c *trackedConn) Close() error {
	c.closed.Store(true)
	return nil
}

func TestDynamicProviderReplacesHAProxyWithQuasarFencingAndDrain(t *testing.T) {
	// 3-node CFT QuorumStore + Quasar ML-DSA-65 Authority.
	p1 := lease.NewMemoryStore("evo")
	p2 := lease.NewMemoryStore("dgx")
	p3 := lease.NewMemoryStore("van")
	qs, err := lease.NewQuorumStore(topology.ProfileCFT3, p1, p2, p3)
	if err != nil {
		t.Fatalf("NewQuorumStore: %v", err)
	}

	voters := make([]*quasarha.LocalVoter, 3)
	signers := make([]quasarha.VoterSigner, 3)
	for i, name := range []string{"evo", "dgx", "van"} {
		v, err := quasarha.GenerateVoter(name, "host-"+name, 1)
		if err != nil {
			t.Fatalf("GenerateVoter: %v", err)
		}
		voters[i] = v
		signers[i] = v
	}
	auth, err := quasarha.NewAuthority(quasarha.AuthorityConfig{
		Domain:  quasarha.DomainIngress,
		Profile: topology.ProfileCFT3,
		Voters:  signers,
	})
	if err != nil {
		t.Fatalf("NewAuthority: %v", err)
	}

	now := time.Date(2026, 12, 9, 18, 0, 0, 0, time.UTC)
	members := []ha.Member{
		{ID: "evo", Addr: "10.0.0.1:5432"},
		{ID: "dgx", Addr: "10.0.0.2:5432"},
		{ID: "van", Addr: "10.0.0.3:5432"},
	}
	health := map[string]bool{"evo": true, "dgx": true, "van": true}
	probeHealth := func(_ context.Context, m ha.Member) bool { return health[m.ID] }

	elEvo, err := lease.NewElector(lease.ElectorConfig{
		Store: qs, Key: "/hanzo/ha/pg/writer", Self: members[0], Peers: members,
		LeaseTTL: 15 * time.Second, RenewInterval: 4 * time.Second, TakeoverJitter: 0,
		Authority: auth, ProbeHealth: probeHealth, Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewElector(evo): %v", err)
	}
	elDgx, err := lease.NewElector(lease.ElectorConfig{
		Store: qs, Key: "/hanzo/ha/pg/writer", Self: members[1], Peers: members,
		LeaseTTL: 15 * time.Second, RenewInterval: 4 * time.Second, TakeoverJitter: 0,
		Authority: auth, ProbeHealth: probeHealth, Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewElector(dgx): %v", err)
	}

	tracker := NewEpochConnectionTracker()
	prov := NewDynamicProvider(tracker, func() time.Time { return now })
	if err := prov.RegisterPinnedWriter(PinnedWriterSpec{
		Name:       "pg-primary",
		Protocol:   ProtocolTCP,
		EntryPoint: ":15432",
		Elector:    elEvo,
		Authority:  auth,
		Probe:      func(addr string) bool { return true },
	}); err != nil {
		t.Fatalf("RegisterPinnedWriter: %v", err)
	}
	localPG := ha.Member{ID: "evo-local", Addr: "127.0.0.1:5432"}
	if err := prov.RegisterPool(PoolSpec{
		Name:        "pg-read",
		Protocol:    ProtocolTCP,
		EntryPoint:  ":15433",
		LocalMember: &localPG,
		Members:     members,
		Probe:       func(addr string) bool { return addr != "10.0.0.3:5432" },
	}); err != nil {
		t.Fatalf("RegisterPool: %v", err)
	}

	ctx := context.Background()
	snap1 := prov.Reconcile(ctx)
	pgRoute := snap1.Routes["pg-primary"]
	if pgRoute.FencedClosed || pgRoute.WriterEpoch != 1 || len(pgRoute.Backends) != 1 {
		t.Fatalf("unexpected snap1 pg-primary: %+v", pgRoute)
	}
	if err := auth.VerifyLeaseCert(pgRoute.QuasarCert); err != nil {
		t.Fatalf("pg-primary Quasar cert invalid: %v", err)
	}
	readRoute := snap1.Routes["pg-read"]
	if len(readRoute.Backends) != 3 || readRoute.Backends[0].Address != "127.0.0.1:5432" {
		t.Fatalf("expected local-first read pool with 3 healthy backends, got %+v", readRoute.Backends)
	}

	// Register an active TCP connection at epoch 1.
	conn1 := &trackedConn{}
	if err := tracker.Register("pg-primary", 1, conn1); err != nil {
		t.Fatalf("Register conn1: %v", err)
	}

	// Fail current writer and let dgx take over at epoch 2.
	firstWriter := pgRoute.Backends[0].NodeID
	health[firstWriter] = false
	now = now.Add(20 * time.Second)
	if firstWriter == "dgx" {
		if _, err := elEvo.Reconcile(ctx); err != nil {
			t.Fatalf("elEvo takeover: %v", err)
		}
	} else {
		if _, err := elDgx.Reconcile(ctx); err != nil {
			t.Fatalf("elDgx takeover: %v", err)
		}
	}

	// Reconcile ingress provider -> advances to epoch 2 and IMMEDIATELY closes stale epoch-1 connection!
	snap2 := prov.Reconcile(ctx)
	pgRoute2 := snap2.Routes["pg-primary"]
	if pgRoute2.FencedClosed || pgRoute2.WriterEpoch != 2 || len(pgRoute2.Backends) != 1 {
		t.Fatalf("unexpected snap2 pg-primary: %+v", pgRoute2)
	}
	if !conn1.closed.Load() {
		t.Fatal("stale epoch-1 connection MUST be closed on epoch-2 failover")
	}

	// Attempting to register a stale epoch-1 connection now MUST be rejected.
	if err := tracker.Register("pg-primary", 1, &trackedConn{}); !errors.Is(err, ha.ErrStaleRound) {
		t.Fatalf("expected ErrStaleRound for stale connection, got %v", err)
	}

	// Lose quorum (2/3 peers down) -> pg-primary MUST FAIL CLOSED (0 backends) and drain active epoch-2 conns!
	conn2 := &trackedConn{}
	if err := tracker.Register("pg-primary", 2, conn2); err != nil {
		t.Fatalf("Register conn2: %v", err)
	}
	p2.SetAvailable(false)
	p3.SetAvailable(false)
	snap3 := prov.Reconcile(ctx)
	pgRoute3 := snap3.Routes["pg-primary"]
	if !pgRoute3.FencedClosed || len(pgRoute3.Backends) != 0 {
		t.Fatalf("expected FencedClosed with 0 backends on quorum loss, got %+v", pgRoute3)
	}
	if !conn2.closed.Load() {
		t.Fatal("active epoch-2 connection MUST be drained on quorum loss")
	}
	if !tracker.IsFenced("pg-primary") {
		t.Fatal("pg-primary tracker MUST be marked fenced closed on quorum loss")
	}
	// BUG-HA-1 regression: registering a new epoch-2 conn while fenced closed MUST fail!
	if err := tracker.Register("pg-primary", 2, &trackedConn{}); !errors.Is(err, ha.ErrStaleRound) {
		t.Fatalf("expected ErrStaleRound registering while fenced closed, got %v", err)
	}
}

func TestEpochConnectionTracker_FenceRejectsNewRegistrationsAndConcurrentRace(t *testing.T) {
	tracker := NewEpochConnectionTracker()
	tracker.AdvanceEpoch("pg-rw", 5)

	c1 := &trackedConn{}
	if err := tracker.Register("pg-rw", 5, c1); err != nil {
		t.Fatalf("Register epoch 5: %v", err)
	}

	// Fence drains active connections and rejects new registrations at epoch 5.
	if closed := tracker.Fence("pg-rw"); closed != 1 {
		t.Fatalf("expected 1 closed connection on Fence, got %d", closed)
	}
	if !c1.closed.Load() {
		t.Fatal("c1 must be closed on Fence")
	}
	if !tracker.IsFenced("pg-rw") {
		t.Fatal("route must report IsFenced=true after Fence")
	}
	if err := tracker.Register("pg-rw", 5, &trackedConn{}); !errors.Is(err, ha.ErrStaleRound) {
		t.Fatalf("expected ErrStaleRound on Register while fenced, got %v", err)
	}

	// Stale epoch (< 5) MUST NOT unfence the route.
	tracker.AdvanceEpoch("pg-rw", 4)
	if !tracker.IsFenced("pg-rw") {
		t.Fatal("stale AdvanceEpoch(4) must not clear fenced state")
	}
	if err := tracker.Register("pg-rw", 4, &trackedConn{}); !errors.Is(err, ha.ErrStaleRound) {
		t.Fatalf("expected ErrStaleRound for stale epoch 4, got %v", err)
	}

	// Strictly higher epoch (6) unfences and accepts epoch-6 connections.
	tracker.AdvanceEpoch("pg-rw", 6)
	if tracker.IsFenced("pg-rw") {
		t.Fatal("AdvanceEpoch(6) should unfence route")
	}
	c6 := &trackedConn{}
	if err := tracker.Register("pg-rw", 6, c6); err != nil {
		t.Fatalf("Register epoch 6: %v", err)
	}

	// Concurrent stress for -race detector.
	done := make(chan struct{})
	for i := 0; i < 4; i++ {
		go func(id int) {
			for j := 0; j < 50; j++ {
				conn := &trackedConn{}
				_ = tracker.Register("pg-rw", uint64(6+j%3), conn)
				if j%7 == 0 {
					tracker.Fence("pg-rw")
				} else if j%5 == 0 {
					tracker.AdvanceEpoch("pg-rw", uint64(6+j/5))
				}
				tracker.Unregister("pg-rw", conn)
			}
			done <- struct{}{}
		}(i)
	}
	for i := 0; i < 4; i++ {
		<-done
	}
}

func TestDynamicProvider_ReadOnlyStoreObserver_ExpiresAtAndCertBinding(t *testing.T) {
	ctx := context.Background()
	p1 := lease.NewMemoryStore("s1")
	p2 := lease.NewMemoryStore("s2")
	p3 := lease.NewMemoryStore("s3")
	qs, err := lease.NewQuorumStore(topology.ProfileCFT3, p1, p2, p3)
	if err != nil {
		t.Fatalf("NewQuorumStore: %v", err)
	}

	signers := make([]quasarha.VoterSigner, 3)
	pubVoters := make([]quasarha.PublicVoter, 3)
	for i, name := range []string{"evo", "dgx", "van"} {
		v, err := quasarha.GenerateVoter(name, "az-"+name, 1)
		if err != nil {
			t.Fatalf("GenerateVoter: %v", err)
		}
		signers[i] = v
		pubVoters[i] = quasarha.PublicVoterFromSigner(v)
	}

	sqlSigner, err := quasarha.NewAuthority(quasarha.AuthorityConfig{
		Domain:  quasarha.DomainDataSQL,
		Profile: topology.ProfileCFT3,
		Voters:  signers,
	})
	if err != nil {
		t.Fatalf("NewAuthority(SQL): %v", err)
	}
	// Ingress uses a verify-only authority (no private keys).
	sqlVerifier, err := quasarha.NewVerifier(pubVoters, quasarha.DomainDataSQL)
	if err != nil {
		t.Fatalf("NewVerifier(SQL): %v", err)
	}

	now := time.Date(2026, 12, 10, 7, 0, 0, 0, time.UTC)
	const pgKey = "/hanzo/ha/pg/writer"

	wl1 := lease.WriterLease{
		Key:       pgKey,
		Node:      "pg-1",
		Addr:      "10.0.0.11:5432",
		Epoch:     1,
		TTLSec:    15,
		UpdatedAt: now,
		ExpiresAt: now.Add(15 * time.Second),
	}
	cert1, err := sqlSigner.CertifyLease(ctx, wl1.ToHaLease())
	if err != nil {
		t.Fatalf("CertifyLease(1): %v", err)
	}
	wl1.QuasarCert = cert1
	ok, created, err := qs.Create(ctx, pgKey, wl1)
	if err != nil || !ok {
		t.Fatalf("qs.Create: ok=%v err=%v", ok, err)
	}

	tracker := NewEpochConnectionTracker()
	prov := NewDynamicProvider(tracker, func() time.Time { return now })
	// Both pg-rw (:5435) and pg-zap (:9655) share the single /hanzo/ha/pg/writer lease!
	if err := prov.RegisterPinnedWriter(PinnedWriterSpec{
		Name:       "pg-rw",
		Protocol:   ProtocolTCP,
		EntryPoint: "pg-rw",
		Store:      qs,
		LeaseKey:   pgKey,
		Authority:  sqlVerifier,
		Probe:      func(string) bool { return true },
	}); err != nil {
		t.Fatalf("RegisterPinnedWriter(pg-rw): %v", err)
	}
	if err := prov.RegisterPinnedWriter(PinnedWriterSpec{
		Name:       "pg-zap",
		Protocol:   ProtocolTCP,
		EntryPoint: "pg-zap",
		Store:      qs,
		LeaseKey:   pgKey,
		TargetPort: 9652,
		Authority:  sqlVerifier,
		Probe:      func(string) bool { return true },
	}); err != nil {
		t.Fatalf("RegisterPinnedWriter(pg-zap): %v", err)
	}

	snap := prov.Reconcile(ctx)
	rw := snap.Routes["pg-rw"]
	zap := snap.Routes["pg-zap"]
	if rw.FencedClosed || len(rw.Backends) != 1 || rw.Backends[0].Address != "10.0.0.11:5432" {
		t.Fatalf("unexpected pg-rw route: %+v", rw)
	}
	if zap.FencedClosed || len(zap.Backends) != 1 || zap.Backends[0].Address != "10.0.0.11:9652" {
		t.Fatalf("unexpected pg-zap route (expected port rewrite to 9652): %+v", zap)
	}
	if !rw.ExpiresAt.Equal(wl1.ExpiresAt) {
		t.Fatalf("expected ExpiresAt %v, got %v", wl1.ExpiresAt, rw.ExpiresAt)
	}

	// Verify read-only observer did NOT mutate the store.
	afterRead, err := qs.Get(ctx, pgKey)
	if err != nil || afterRead.ModRev != created.ModRev {
		t.Fatalf("read-only observer mutated store ModRev %d -> %d (err=%v)", created.ModRev, afterRead.ModRev, err)
	}

	// Register live conns, then expire the lease: BOTH routes MUST fail closed and drain!
	connRW := &trackedConn{}
	connZAP := &trackedConn{}
	if err := tracker.Register("pg-rw", 1, connRW); err != nil {
		t.Fatalf("Register pg-rw: %v", err)
	}
	if err := tracker.Register("pg-zap", 1, connZAP); err != nil {
		t.Fatalf("Register pg-zap: %v", err)
	}

	now = now.Add(20 * time.Second) // past 15s TTL
	expiredSnap := prov.Reconcile(ctx)
	if !expiredSnap.Routes["pg-rw"].FencedClosed || len(expiredSnap.Routes["pg-rw"].Backends) != 0 {
		t.Fatalf("pg-rw MUST fail closed on expired lease, got %+v", expiredSnap.Routes["pg-rw"])
	}
	if !expiredSnap.Routes["pg-zap"].FencedClosed || len(expiredSnap.Routes["pg-zap"].Backends) != 0 {
		t.Fatalf("pg-zap MUST fail closed on expired lease, got %+v", expiredSnap.Routes["pg-zap"])
	}
	if !connRW.closed.Load() || !connZAP.closed.Load() {
		t.Fatal("active connections MUST be drained when lease expires")
	}

	// BUG-HA-3 regression: valid cert for a DIFFERENT lease (substitution) MUST fail closed.
	wl2BadCert := lease.WriterLease{
		Key:        pgKey,
		Node:       "pg-2",
		Addr:       "10.0.0.12:5432",
		Epoch:      2,
		TTLSec:     15,
		UpdatedAt:  now,
		ExpiresAt:  now.Add(15 * time.Second),
		QuasarCert: cert1, // valid ML-DSA-65 cert, but bound to pg-1 epoch 1!
	}
	ok, rec2, err := qs.CompareAndSwap(ctx, pgKey, created.ModRev, wl2BadCert)
	if err != nil || !ok {
		t.Fatalf("CAS wl2BadCert: ok=%v err=%v", ok, err)
	}
	badCertSnap := prov.Reconcile(ctx)
	if !badCertSnap.Routes["pg-rw"].FencedClosed || len(badCertSnap.Routes["pg-rw"].Backends) != 0 {
		t.Fatalf("substituted cert MUST fail closed, got %+v", badCertSnap.Routes["pg-rw"])
	}

	// BUG-HA-3 regression: QCTypeChainCheckpoint cert MUST be rejected.
	ckptCert, err := sqlSigner.CertifyCheckpoint(ctx, wl2BadCert.ToHaLease())
	if err != nil {
		t.Fatalf("CertifyCheckpoint: %v", err)
	}
	wl2Ckpt := wl2BadCert
	wl2Ckpt.QuasarCert = ckptCert
	ok, _, err = qs.CompareAndSwap(ctx, pgKey, rec2.ModRev, wl2Ckpt)
	if err != nil || !ok {
		t.Fatalf("CAS wl2Ckpt: ok=%v err=%v", ok, err)
	}
	ckptSnap := prov.Reconcile(ctx)
	if !ckptSnap.Routes["pg-rw"].FencedClosed || len(ckptSnap.Routes["pg-rw"].Backends) != 0 {
		t.Fatalf("checkpoint cert MUST fail closed for writer route, got %+v", ckptSnap.Routes["pg-rw"])
	}
}

func TestDynamicProvider_ElectorExpiredYieldFailsClosed(t *testing.T) {
	ctx := context.Background()
	store := lease.NewMemoryStore("single")
	now := time.Date(2026, 12, 10, 7, 0, 0, 0, time.UTC)

	self := ha.Member{ID: "ingress-node", Addr: "10.0.0.99:5435"}
	pg1 := ha.Member{ID: "pg-1", Addr: "10.0.0.11:5432"}
	// Seed an already-active lease held by pg-1.
	_, _, err := store.Create(ctx, "/hanzo/ha/pg/writer", lease.WriterLease{
		Key:       "/hanzo/ha/pg/writer",
		Node:      pg1.ID,
		Addr:      pg1.Addr,
		Epoch:     1,
		TTLSec:    15,
		UpdatedAt: now,
		ExpiresAt: now.Add(15 * time.Second),
	})
	if err != nil {
		t.Fatalf("store.Create: %v", err)
	}

	// Elector whose self is unhealthy (returns err==nil with Source="self-unhealthy-cannot-takeover" on expiry).
	el, err := lease.NewElector(lease.ElectorConfig{
		Store:       store,
		Key:         "/hanzo/ha/pg/writer",
		Self:        self,
		Peers:       []ha.Member{pg1, self},
		LeaseTTL:    15 * time.Second,
		ProbeHealth: func(_ context.Context, m ha.Member) bool { return m.ID != self.ID },
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewElector: %v", err)
	}

	tracker := NewEpochConnectionTracker()
	prov := NewDynamicProvider(tracker, func() time.Time { return now })
	if err := prov.RegisterPinnedWriter(PinnedWriterSpec{
		Name:       "pg-rw",
		Protocol:   ProtocolTCP,
		EntryPoint: "pg-rw",
		Elector:    el,
		Probe:      func(string) bool { return true },
	}); err != nil {
		t.Fatalf("RegisterPinnedWriter: %v", err)
	}

	// Unexpired -> open.
	s1 := prov.Reconcile(ctx)
	if s1.Routes["pg-rw"].FencedClosed || len(s1.Routes["pg-rw"].Backends) != 1 {
		t.Fatalf("expected open route before expiry, got %+v", s1.Routes["pg-rw"])
	}
	conn := &trackedConn{}
	if err := tracker.Register("pg-rw", 1, conn); err != nil {
		t.Fatalf("Register: %v", err)
	}

	// Expire lease -> Elector returns err==nil with expired lease; DynamicProvider MUST fail closed!
	now = now.Add(20 * time.Second)
	s2 := prov.Reconcile(ctx)
	if !s2.Routes["pg-rw"].FencedClosed || len(s2.Routes["pg-rw"].Backends) != 0 {
		t.Fatalf("BUG-HA-2: expired elector yield MUST fail closed, got %+v", s2.Routes["pg-rw"])
	}
	if !conn.closed.Load() || !tracker.IsFenced("pg-rw") {
		t.Fatal("BUG-HA-2: active connection MUST be drained and route fenced closed on expiry")
	}
}

type flakyReadStore struct {
	inner lease.Store
	err   error
	reads atomic.Int64
}

func (f *flakyReadStore) Get(ctx context.Context, key string) (lease.Record, error) {
	f.reads.Add(1)
	if f.err != nil {
		return lease.Record{}, f.err
	}
	return f.inner.Get(ctx, key)
}
func (f *flakyReadStore) Create(ctx context.Context, key string, wl lease.WriterLease) (bool, lease.Record, error) {
	return f.inner.Create(ctx, key, wl)
}
func (f *flakyReadStore) CompareAndSwap(ctx context.Context, key string, expectedModRev int64, wl lease.WriterLease) (bool, lease.Record, error) {
	return f.inner.CompareAndSwap(ctx, key, expectedModRev, wl)
}

func TestDynamicProvider_TransientStoreErrorHoldsUnexpiredLeaseThenFencesAtExpiry(t *testing.T) {
	ctx := context.Background()
	mem := lease.NewMemoryStore("s1")
	flaky := &flakyReadStore{inner: mem}

	signers := make([]quasarha.VoterSigner, 3)
	pubVoters := make([]quasarha.PublicVoter, 3)
	for i, name := range []string{"dgx", "evo", "van"} {
		v, err := quasarha.GenerateVoter(name, "az-"+name, 1)
		if err != nil {
			t.Fatalf("GenerateVoter: %v", err)
		}
		signers[i] = v
		pubVoters[i] = quasarha.PublicVoterFromSigner(v)
	}
	signer, err := quasarha.NewAuthority(quasarha.AuthorityConfig{
		Domain:  quasarha.DomainDataSQL,
		Profile: topology.ProfileCFT3,
		Voters:  signers,
	})
	if err != nil {
		t.Fatalf("NewAuthority: %v", err)
	}
	verifier, err := quasarha.NewVerifier(pubVoters, quasarha.DomainDataSQL)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	now := time.Date(2026, 12, 11, 22, 0, 0, 0, time.UTC)
	const pgKey = "/hanzo/ha/pg/writer"
	wl := lease.WriterLease{
		Key:       pgKey,
		Node:      "dgx",
		Addr:      "10.0.0.19:5432",
		Epoch:     81,
		TTLSec:    15,
		UpdatedAt: now,
		ExpiresAt: now.Add(15 * time.Second),
	}
	cert, err := signer.CertifyLease(ctx, wl.ToHaLease())
	if err != nil {
		t.Fatalf("CertifyLease: %v", err)
	}
	wl.QuasarCert = cert
	if ok, _, err := mem.Create(ctx, pgKey, wl); err != nil || !ok {
		t.Fatalf("Create: ok=%v err=%v", ok, err)
	}

	probeOK := true
	tracker := NewEpochConnectionTracker()
	prov := NewDynamicProvider(tracker, func() time.Time { return now })
	if err := prov.RegisterPinnedWriter(PinnedWriterSpec{
		Name:       "pg-rw",
		Protocol:   ProtocolTCP,
		EntryPoint: "pg-rw",
		Store:      flaky,
		LeaseKey:   pgKey,
		Authority:  verifier,
		Probe:      func(string) bool { return probeOK },
	}); err != nil {
		t.Fatalf("RegisterPinnedWriter: %v", err)
	}

	// 1. Initial healthy reconcile admits epoch 81 and tracks an active SQL conn.
	snap := prov.Reconcile(ctx)
	if snap.Routes["pg-rw"].FencedClosed || len(snap.Routes["pg-rw"].Backends) != 1 {
		t.Fatalf("expected open route on healthy reconcile: %+v", snap.Routes["pg-rw"])
	}
	conn := &trackedConn{}
	if err := tracker.Register("pg-rw", 81, conn); err != nil {
		t.Fatalf("Register conn: %v", err)
	}

	// 2. Transient Kine RPC timeout while lease still has 10s left MUST NOT
	// sever active SQL connections or fence closed.
	now = now.Add(5 * time.Second)
	flaky.err = context.DeadlineExceeded
	snap = prov.Reconcile(ctx)
	if snap.Routes["pg-rw"].FencedClosed || len(snap.Routes["pg-rw"].Backends) != 1 {
		t.Fatalf("transient store timeout before ExpiresAt wrongly fenced route: %+v", snap.Routes["pg-rw"])
	}
	if conn.closed.Load() {
		t.Fatalf("transient store timeout before ExpiresAt wrongly killed active SQL connection")
	}

	// 3. Advancing past ExpiresAt during store outage MUST immediately fail closed and drain!
	now = wl.ExpiresAt
	snap = prov.Reconcile(ctx)
	if !snap.Routes["pg-rw"].FencedClosed || len(snap.Routes["pg-rw"].Backends) != 0 {
		t.Fatalf("expected fail-closed at ExpiresAt during store outage: %+v", snap.Routes["pg-rw"])
	}
	if !conn.closed.Load() {
		t.Fatalf("expected active SQL connection to be drained at hard ExpiresAt boundary")
	}

	// 4. Recovery succeeds, then writer probe failure during transient store error MUST fail closed immediately.
	flaky.err = nil
	now = wl.ExpiresAt.Add(1 * time.Second)
	wl2 := wl
	wl2.Epoch = 82
	wl2.UpdatedAt = now
	wl2.ExpiresAt = now.Add(15 * time.Second)
	wl2.QuasarCert, err = signer.CertifyLease(ctx, wl2.ToHaLease())
	if err != nil {
		t.Fatalf("CertifyLease(82): %v", err)
	}
	rec, _ := mem.Get(ctx, pgKey)
	if ok, _, err := mem.CompareAndSwap(ctx, pgKey, rec.ModRev, wl2); err != nil || !ok {
		t.Fatalf("CAS(82): ok=%v err=%v", ok, err)
	}
	snap = prov.Reconcile(ctx)
	if snap.Routes["pg-rw"].FencedClosed {
		t.Fatalf("expected recovery on epoch 82: %+v", snap.Routes["pg-rw"])
	}
	conn2 := &trackedConn{}
	if err := tracker.Register("pg-rw", 82, conn2); err != nil {
		t.Fatalf("Register conn2: %v", err)
	}
	flaky.err = context.DeadlineExceeded
	probeOK = false
	snap = prov.Reconcile(ctx)
	if !snap.Routes["pg-rw"].FencedClosed || !conn2.closed.Load() {
		t.Fatalf("expected fail-closed and drain when writer probe fails during store error: route=%+v closed=%v", snap.Routes["pg-rw"], conn2.closed.Load())
	}
}

func TestDynamicProvider_CoalescesSharedStoreReadsPerReconcile(t *testing.T) {
	ctx := context.Background()
	mem := lease.NewMemoryStore("s1")
	counted := &flakyReadStore{inner: mem}

	signers := make([]quasarha.VoterSigner, 3)
	pubVoters := make([]quasarha.PublicVoter, 3)
	for i, name := range []string{"dgx", "evo", "van"} {
		v, err := quasarha.GenerateVoter(name, "az-"+name, 1)
		if err != nil {
			t.Fatalf("GenerateVoter: %v", err)
		}
		signers[i] = v
		pubVoters[i] = quasarha.PublicVoterFromSigner(v)
	}
	signer, err := quasarha.NewAuthority(quasarha.AuthorityConfig{
		Domain:  quasarha.DomainDataSQL,
		Profile: topology.ProfileCFT3,
		Voters:  signers,
	})
	if err != nil {
		t.Fatalf("NewAuthority: %v", err)
	}
	verifier, err := quasarha.NewVerifier(pubVoters, quasarha.DomainDataSQL)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	now := time.Date(2026, 12, 11, 22, 0, 0, 0, time.UTC)
	const pgKey = "/hanzo/ha/pg/writer"
	wl := lease.WriterLease{
		Key:       pgKey,
		Node:      "dgx",
		Addr:      "10.0.0.19:5432",
		Epoch:     81,
		TTLSec:    15,
		UpdatedAt: now,
		ExpiresAt: now.Add(15 * time.Second),
	}
	cert, err := signer.CertifyLease(ctx, wl.ToHaLease())
	if err != nil {
		t.Fatalf("CertifyLease: %v", err)
	}
	wl.QuasarCert = cert
	if ok, _, err := mem.Create(ctx, pgKey, wl); err != nil || !ok {
		t.Fatalf("Create: ok=%v err=%v", ok, err)
	}

	prov := NewDynamicProvider(NewEpochConnectionTracker(), func() time.Time { return now })
	for _, spec := range []PinnedWriterSpec{
		{
			Name:       "pg-rw",
			Protocol:   ProtocolTCP,
			EntryPoint: "pg-rw",
			Store:      counted,
			LeaseKey:   pgKey,
			Authority:  verifier,
			Probe:      func(string) bool { return true },
		},
		{
			Name:       "pg-zap",
			Protocol:   ProtocolTCP,
			EntryPoint: "pg-zap",
			Store:      counted,
			LeaseKey:   pgKey,
			TargetPort: 9651,
			Authority:  verifier,
			Probe:      func(string) bool { return true },
		},
	} {
		if err := prov.RegisterPinnedWriter(spec); err != nil {
			t.Fatalf("RegisterPinnedWriter(%s): %v", spec.Name, err)
		}
	}

	snap := prov.Reconcile(ctx)
	if snap.Routes["pg-rw"].FencedClosed || snap.Routes["pg-zap"].FencedClosed {
		t.Fatalf("expected both pg-rw and pg-zap open: %+v", snap.Routes)
	}
	if got := counted.reads.Load(); got != 1 {
		t.Fatalf("expected Reconcile to coalesce shared (Store, LeaseKey) reads to 1, got %d", got)
	}
}

// A pass costs one probe timeout however many backends are down, so a lease
// reaches its route well before it expires.
func TestDynamicProvider_DeadBackendsDoNotDelayLeases(t *testing.T) {
	const timeout = 100 * time.Millisecond
	dead := func(string) bool { time.Sleep(timeout); return false }

	ctx := context.Background()
	mem := lease.NewMemoryStore("s1")
	now := time.Now()
	prov := NewDynamicProvider(NewEpochConnectionTracker(), nil)
	for i := range 8 {
		name := fmt.Sprintf("writer-%d", i)
		wl := lease.WriterLease{
			Key: name, Node: "evo", Addr: "10.0.0.57:1280",
			Epoch: 1, TTLSec: 30, UpdatedAt: now, ExpiresAt: now.Add(30 * time.Second),
		}
		if ok, _, err := mem.Create(ctx, name, wl); err != nil || !ok {
			t.Fatalf("Create: ok=%v err=%v", ok, err)
		}
		probe := dead
		if i == 0 {
			probe = func(string) bool { return true }
		}
		if err := prov.RegisterPinnedWriter(PinnedWriterSpec{
			Name: name, Protocol: ProtocolTCP, EntryPoint: name, Store: mem, LeaseKey: name, Probe: probe,
		}); err != nil {
			t.Fatalf("RegisterPinnedWriter: %v", err)
		}
		if err := prov.RegisterPool(PoolSpec{
			Name: fmt.Sprintf("pool-%d", i), Protocol: ProtocolHTTP, EntryPoint: "pool",
			Members: []ha.Member{{ID: "dgx", Addr: "10.0.0.19:1"}, {ID: "evo", Addr: "10.0.0.57:1"}},
			Probe:   dead,
		}); err != nil {
			t.Fatalf("RegisterPool: %v", err)
		}
	}

	start := time.Now()
	snap := prov.Reconcile(ctx)
	if took := time.Since(start); took > 5*timeout {
		t.Fatalf("a pass over 23 dead backends took %s, want about %s", took, timeout)
	}
	if r := snap.Routes["writer-0"]; r.FencedClosed || len(r.Backends) != 1 {
		t.Fatalf("live writer: %+v", r)
	}
	if r := snap.Routes["writer-1"]; !r.FencedClosed {
		t.Fatalf("dead writer still routed: %+v", r)
	}
}
