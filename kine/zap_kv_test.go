// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package kine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"

	"hanzo.ai/ha"
	"hanzo.ai/ha/lease"
)

func reserveFreeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestKineZAPEndToEndPurePQAndElectorFailover(t *testing.T) {
	srvCert, srvLeaf := makeSelfSignedMLDSA65Cert(t, "kine-zap.hanzo.internal")
	cliCert, cliLeaf := makeSelfSignedMLDSA65Cert(t, "kine-cli.hanzo.internal")

	roots := x509.NewCertPool()
	roots.AddCert(srvLeaf)
	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(cliLeaf)

	addr := reserveFreeLoopbackAddr(t)
	srv, err := NewZAPKVServer(ZAPKVServerConfig{
		NodeID:  "kine-zap-test-srv",
		Address: addr,
		PurePQ:  true,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{srvCert},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    clientCAs,
		},
	})
	if err != nil {
		t.Fatalf("NewZAPKVServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("ZAPKVServer.Start: %v", err)
	}
	defer srv.Stop()

	store := NewStore(Config{
		Endpoints:   []string{"zap://" + addr},
		DialTimeout: 3 * time.Second,
		RPCTimeout:  3 * time.Second,
		PurePQ:      true,
		TLSConfig: &tls.Config{
			ServerName:   "kine-zap.hanzo.internal",
			Certificates: []tls.Certificate{cliCert},
			RootCAs:      roots,
		},
	})
	defer store.Close()

	ctx := context.Background()
	now := time.Date(2026, 12, 25, 16, 0, 0, 0, time.UTC)

	// Missing key returns Exists=false cleanly over native Pure-PQ ZAP.
	rec, err := store.Get(ctx, "/hanzo/ha/sql/writer")
	if err != nil || rec.Exists {
		t.Fatalf("initial Get: rec=%+v err=%v", rec, err)
	}

	elA, err := lease.NewElector(lease.ElectorConfig{
		Store: store,
		Key:   "/hanzo/ha/sql/writer",
		Self:  ha.Member{ID: "evo", Addr: "10.0.0.1:5432"},
		Peers: []ha.Member{
			{ID: "evo", Addr: "10.0.0.1:5432"},
			{ID: "dgx", Addr: "10.0.0.2:5432"},
		},
		LeaseTTL:       15 * time.Second,
		RenewInterval:  4 * time.Second,
		TakeoverJitter: 0,
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewElector(A): %v", err)
	}
	elB, err := lease.NewElector(lease.ElectorConfig{
		Store: store,
		Key:   "/hanzo/ha/sql/writer",
		Self:  ha.Member{ID: "dgx", Addr: "10.0.0.2:5432"},
		Peers: []ha.Member{
			{ID: "evo", Addr: "10.0.0.1:5432"},
			{ID: "dgx", Addr: "10.0.0.2:5432"},
		},
		LeaseTTL:       15 * time.Second,
		RenewInterval:  4 * time.Second,
		TakeoverJitter: 0,
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewElector(B): %v", err)
	}

	// Bootstrap over live Pure-PQ ZAP Create.
	dec1, err := elA.Reconcile(ctx)
	if err != nil || !dec1.WriteAuthorized || dec1.Lease.Epoch != 1 {
		t.Fatalf("bootstrap reconcile: dec=%+v err=%v", dec1, err)
	}

	// Stale ModRevision CAS fails cleanly and returns the authoritative record.
	ok, latest, err := store.CompareAndSwap(ctx, "/hanzo/ha/sql/writer", 999, lease.WriterLease{
		Node: "dgx", Addr: "10.0.0.2:5432", Epoch: 2, UpdatedAt: now, ExpiresAt: now.Add(15 * time.Second),
	})
	if err != nil || ok || !latest.Exists || latest.Lease.Epoch != 1 {
		t.Fatalf("stale CAS: ok=%t latest=%+v err=%v", ok, latest, err)
	}

	// Advance clock past TTL and verify atomic failover over live Pure-PQ ZAP CAS.
	now = now.Add(20 * time.Second)
	dec2, err := elB.Reconcile(ctx)
	if err != nil || !dec2.WriteAuthorized || dec2.Lease.Epoch != 2 || dec2.Lease.Node != "dgx" {
		t.Fatalf("failover reconcile: dec=%+v err=%v", dec2, err)
	}
}

func TestKineZAPEndpointRotationOverLiveSockets(t *testing.T) {
	deadAddr := reserveFreeLoopbackAddr(t)
	liveAddr := reserveFreeLoopbackAddr(t)

	srv, err := NewZAPKVServer(ZAPKVServerConfig{
		NodeID:  "kine-zap-live",
		Address: liveAddr,
	})
	if err != nil {
		t.Fatalf("NewZAPKVServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Stop()

	store := NewStore(Config{
		Endpoints:   []string{deadAddr, liveAddr},
		DialTimeout: 500 * time.Millisecond,
		RPCTimeout:  2 * time.Second,
	})
	defer store.Close()

	ctx := context.Background()
	now := time.Date(2026, 12, 25, 16, 5, 0, 0, time.UTC)
	wl := lease.WriterLease{
		Key:       "/hanzo/ha/kv/master",
		Node:      "evo",
		Addr:      "10.0.0.1:6379",
		Epoch:     1,
		UpdatedAt: now,
		ExpiresAt: now.Add(15 * time.Second),
	}

	// Get rotates past deadAddr and pins liveAddr.
	rec, err := store.Get(ctx, wl.Key)
	if err != nil || rec.Exists {
		t.Fatalf("Get across failover: rec=%+v err=%v", rec, err)
	}
	created, rec2, err := store.Create(ctx, wl.Key, wl)
	if err != nil || !created || rec2.ModRev != 1 {
		t.Fatalf("Create on live ZAP peer: created=%t rec=%+v err=%v", created, rec2, err)
	}
	got, err := store.Get(ctx, wl.Key)
	if err != nil || !got.Exists || got.Lease.Node != "evo" || got.ModRev != 1 {
		t.Fatalf("Get after Create: got=%+v err=%v", got, err)
	}
}
