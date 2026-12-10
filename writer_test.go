// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package ha

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

type memWatchStore struct {
	mu          sync.Mutex
	rev         int64
	records     map[string]LeaseRecord
	unavailable bool
	staleRead   *LeaseRecord
	watchers    map[string][]chan WatchEvent
}

func newMemWatchStore() *memWatchStore {
	return &memWatchStore{
		records:  make(map[string]LeaseRecord),
		watchers: make(map[string][]chan WatchEvent),
	}
}

func (m *memWatchStore) setUnavailable(down bool) {
	m.mu.Lock()
	m.unavailable = down
	if down {
		for prefix, chs := range m.watchers {
			for _, ch := range chs {
				select {
				case ch <- WatchEvent{Err: errors.New("kine quorum unavailable")}:
				default:
				}
			}
			delete(m.watchers, prefix)
		}
	}
	m.mu.Unlock()
}

func (m *memWatchStore) setStaleRead(rec *LeaseRecord) {
	m.mu.Lock()
	m.staleRead = rec
	m.mu.Unlock()
}

func (m *memWatchStore) Get(_ context.Context, key string) (LeaseRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.unavailable {
		return LeaseRecord{}, errors.New("kine quorum unavailable")
	}
	if m.staleRead != nil {
		return *m.staleRead, nil
	}
	rec, ok := m.records[key]
	if !ok {
		return LeaseRecord{Exists: false}, nil
	}
	return rec, nil
}

func (m *memWatchStore) Create(ctx context.Context, key string, lease WriterLease) (bool, LeaseRecord, error) {
	return m.CompareAndSwap(ctx, key, 0, lease)
}

func (m *memWatchStore) CompareAndSwap(_ context.Context, key string, expectedModRev int64, next WriterLease) (bool, LeaseRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.unavailable {
		return false, LeaseRecord{}, errors.New("kine quorum unavailable")
	}
	cur, exists := m.records[key]
	curRev := int64(0)
	if exists {
		curRev = cur.ModRev
	}
	if curRev != expectedModRev {
		return false, cur, nil
	}
	m.rev++
	rec := LeaseRecord{Lease: next, ModRev: m.rev, Exists: true}
	m.records[key] = rec
	for prefix, chs := range m.watchers {
		if strings.HasPrefix(key, prefix) {
			for _, ch := range chs {
				select {
				case ch <- WatchEvent{Key: key, Record: rec}:
				default:
				}
			}
		}
	}
	return true, rec, nil
}

func (m *memWatchStore) WatchPrefix(ctx context.Context, prefix string) (<-chan WatchEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.unavailable {
		return nil, errors.New("kine quorum unavailable")
	}
	ch := make(chan WatchEvent, 16)
	m.watchers[prefix] = append(m.watchers[prefix], ch)
	go func() {
		<-ctx.Done()
		m.mu.Lock()
		defer m.mu.Unlock()
		list := m.watchers[prefix]
		for i, c := range list {
			if c == ch {
				m.watchers[prefix] = append(list[:i], list[i+1:]...)
				break
			}
		}
	}()
	return ch, nil
}

func TestParsePeersCustomPort(t *testing.T) {
	peers := ParsePeers("evo=10.0.0.57,dgx=10.0.0.19,van=10.0.0.235:5433")
	if len(peers) != 3 {
		t.Fatalf("expected 3 peers, got %d", len(peers))
	}
	if peers[0].Addr("5432") != "10.0.0.57:5432" || peers[2].Addr("5432") != "10.0.0.235:5433" {
		t.Fatalf("unexpected peer addrs: %+v", peers)
	}
}

func TestWriterElectorFailClosedAndStorageGuard(t *testing.T) {
	store := newMemWatchStore()
	now := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	peers := ParsePeers("evo=10.0.0.57,dgx=10.0.0.19,van=10.0.0.235:5433")

	writable := true
	dgx := NewWriterElector(ElectorConfig{
		Store:           store,
		Key:             "/hanzo/ha/pg/writer",
		SelfNode:        "dgx",
		SelfIP:          "10.0.0.19",
		DefaultPort:     "5432",
		SecondaryPort:   "9651",
		UsePeerPorts:    true,
		PreferredNode:   "dgx",
		WriterCandidate: true,
		Peers:           peers,
		WritableProbe:   func(string) bool { return writable },
		Now:             func() time.Time { return now },
	})

	// 1. Healthy writable candidate acquires lease at epoch 1 via ha.Leases.Acquire.
	lease, err := dgx.Acquire(context.Background(), "/hanzo/ha/pg/writer")
	if err != nil || lease.Round != 1 || lease.Owner.ID != "dgx" {
		t.Fatalf("unexpected Acquire: lease=%+v err=%v", lease, err)
	}

	// 2. Storage boundary turns read-only / stale -> MUST fence self even with active lease!
	writable = false
	if _, err := dgx.Acquire(context.Background(), "/hanzo/ha/pg/writer"); !errors.Is(err, ErrFenced) {
		t.Fatalf("expected ErrFenced when local storage fails writable guard, got %v", err)
	}

	// 3. Quorum loss -> MUST fail closed.
	writable = true
	store.setUnavailable(true)
	dec := dgx.Reconcile(context.Background())
	if !dec.Fenced || !dec.QuorumLost || dec.TargetAddr != "" {
		t.Fatalf("expected strict fail-closed on quorum loss, got %+v", dec)
	}

	// 4. Stale epoch regression -> MUST fail closed.
	store.setUnavailable(false)
	store.setStaleRead(&LeaseRecord{
		Exists: true,
		ModRev: 1,
		Lease: WriterLease{
			Node:      "evo",
			IP:        "10.0.0.57",
			Epoch:     2,
			UpdatedAt: now,
			ExpiresAt: now.Add(15 * time.Second),
		},
	})
	dec = dgx.Reconcile(context.Background())
	if dec.Fenced || dec.Epoch != 2 {
		t.Fatalf("expected admission at epoch 2, got %+v", dec)
	}
	store.setStaleRead(&LeaseRecord{
		Exists: true,
		ModRev: 1,
		Lease: WriterLease{
			Node:      "dgx",
			IP:        "10.0.0.19",
			Epoch:     1,
			UpdatedAt: now,
			ExpiresAt: now.Add(15 * time.Second),
		},
	})
	dec = dgx.Reconcile(context.Background())
	if !dec.Fenced || dec.Source != "fenced-stale-epoch" {
		t.Fatalf("expected stale epoch rejection, got %+v", dec)
	}
}

func TestCoordinatorSharedWatchInstantFailover(t *testing.T) {
	store := newMemWatchStore()
	now := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	peers := ParsePeers("evo=10.0.0.57,dgx=10.0.0.19,van=10.0.0.235:5433")

	// Seed PG and S3 leases on dgx (epoch 1).
	_, _, _ = store.Create(context.Background(), "/hanzo/ha/pg/writer", WriterLease{
		Node: "dgx", IP: "10.0.0.19", Epoch: 1, UpdatedAt: now, ExpiresAt: now.Add(30 * time.Second),
	})
	_, _, _ = store.Create(context.Background(), "/hanzo/ha/s3/writer", WriterLease{
		Node: "evo", IP: "10.0.0.57", Epoch: 1, UpdatedAt: now, ExpiresAt: now.Add(30 * time.Second),
	})

	pgUpdates := make(chan ElectorDecision, 8)
	s3Updates := make(chan ElectorDecision, 8)

	// Very long renewInterval (1h) proves updates come purely from the shared
	// Watch stream, NOT from periodic polling!
	coord := NewCoordinator(CoordinatorConfig{
		Prefix:        "/hanzo/ha/",
		Store:         store,
		RenewInterval: time.Hour,
	})
	coord.Register(ServiceBinding{
		Elector: NewWriterElector(ElectorConfig{
			Store: store, Key: "/hanzo/ha/pg/writer", SelfNode: "van", SelfIP: "10.0.0.235",
			DefaultPort: "5432", SecondaryPort: "9651", UsePeerPorts: true,
			WriterCandidate: false, Peers: peers, Now: func() time.Time { return now },
		}),
		OnApply: func(d ElectorDecision) { pgUpdates <- d },
	})
	coord.Register(ServiceBinding{
		Elector: NewWriterElector(ElectorConfig{
			Store: store, Key: "/hanzo/ha/s3/writer", SelfNode: "van", SelfIP: "10.0.0.235",
			DefaultPort: "9000", SecondaryPort: "18901",
			WriterCandidate: false, Peers: peers, Now: func() time.Time { return now },
		}),
		OnApply: func(d ElectorDecision) { s3Updates <- d },
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go coord.Run(ctx)

	// Initial bootstrap decisions.
	dPG := <-pgUpdates
	dS3 := <-s3Updates
	if dPG.Node != "dgx" || dS3.Node != "evo" {
		t.Fatalf("unexpected initial decisions: pg=%+v s3=%+v", dPG, dS3)
	}

	// Mutate /hanzo/ha/pg/writer to evo at epoch 2 -> must wake instantly via watch!
	ok, _, err := store.CompareAndSwap(context.Background(), "/hanzo/ha/pg/writer", 1, WriterLease{
		Node: "evo", IP: "10.0.0.57", Epoch: 2, UpdatedAt: now, ExpiresAt: now.Add(30 * time.Second),
	})
	if err != nil || !ok {
		t.Fatalf("CAS failed: ok=%v err=%v", ok, err)
	}
	select {
	case d2 := <-pgUpdates:
		if d2.Fenced || d2.Node != "evo" || d2.Epoch != 2 || d2.TargetAddr != "10.0.0.57:5432" {
			t.Fatalf("unexpected watch failover decision: %+v", d2)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for watch-driven PG failover")
	}

	// Quorum loss must immediately fence BOTH services via watch error.
	store.setUnavailable(true)
	select {
	case df := <-pgUpdates:
		if !df.Fenced {
			t.Fatalf("expected PG fenced on quorum loss, got %+v", df)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for PG fence on quorum loss")
	}
}

func TestFencedForwarderTerminatesConns(t *testing.T) {
	echo := func(tag string) (string, func()) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					buf := make([]byte, 32)
					for {
						n, err := conn.Read(buf)
						if err != nil {
							return
						}
						_, _ = conn.Write([]byte(tag + ":" + string(buf[:n])))
					}
				}(c)
			}
		}()
		return ln.Addr().String(), func() { _ = ln.Close() }
	}
	a, stopA := echo("A")
	defer stopA()
	b, stopB := echo("B")
	defer stopB()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fwd := NewFencedForwarder("pg-writer", ln.Addr().String(), "", 0, nil)
	go func() { _ = fwd.ServeListener(ctx, ln) }()

	// Fail-closed initially.
	c0, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c0.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 16)
	if n, err := c0.Read(buf); err != io.EOF || n != 0 {
		t.Fatalf("expected immediate EOF while fenced, got n=%d err=%v", n, err)
	}
	_ = c0.Close()

	// Route to A at epoch 1, verify active conn is severed on fence and failover.
	fwd.SetTarget(a, 1)
	c1, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	_, _ = c1.Write([]byte("hi"))
	_ = c1.SetReadDeadline(time.Now().Add(time.Second))
	n, err := c1.Read(buf)
	if err != nil || string(buf[:n]) != "A:hi" {
		t.Fatalf("expected A:hi, got %q err=%v", string(buf[:n]), err)
	}

	// Switch to B at epoch 2 -> c1 must close immediately.
	fwd.SetTarget(b, 2)
	_ = c1.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c1.Read(buf); err == nil {
		t.Fatal("expected c1 closed on failover")
	}

	// Stale epoch 1 rejected -> proxy fenced.
	fwd.SetTarget(a, 1)
	if target, _ := fwd.State(); target != "" {
		t.Fatalf("expected stale epoch rejection to fence, got target=%q", target)
	}
}
