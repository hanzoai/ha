// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package ingress

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hanzoai/ha"
	"github.com/hanzoai/ha/lease"
	"github.com/hanzoai/ha/quasarha"
	"github.com/hanzoai/ha/topology"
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
}
