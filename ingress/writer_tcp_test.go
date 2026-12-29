// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package ingress

import (
	"context"
	"errors"
	"syscall"
	"testing"
	"time"

	"hanzo.ai/ha/lease"
)

type probeReadStore struct {
	lease.Store
	read func() (lease.Record, error)
}

func (s *probeReadStore) Get(context.Context, string) (lease.Record, error) { return s.read() }

func TestWriterTCPProbeLeaseAndBudget(t *testing.T) {
	for _, tc := range []struct {
		name  string
		dials int
		live  bool
	}{
		{"healthy", 1, true}, {"reset", 2, true}, {"refused", 2, true},
		{"persistent", 2, false}, {"permanent", 1, false}, {"expired", 1, false},
		{"owner", 1, false}, {"revision", 1, false}, {"quorum", 1, false},
		{"new-epoch-during-retry", 2, false}, {"expired-during-retry", 2, false},
		{"fence", 1, false}, {"cancel", 1, false}, {"cached", 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			p := NewDynamicProvider(nil, func() time.Time { return now })
			wl := lease.WriterLease{Key: "writer", Node: "active", Addr: "127.0.0.1:3030", Epoch: 3, ExpiresAt: now.Add(time.Minute)}
			rec := lease.Record{Exists: true, Lease: wl, ModRev: 5}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			reads, dials := 0, 0
			store := &probeReadStore{read: func() (lease.Record, error) {
				reads++
				if tc.name == "cached" {
					return lease.Record{}, context.DeadlineExceeded
				}
				if tc.name == "quorum" && reads > 1 {
					return lease.Record{}, lease.ErrQuorumLost
				}
				return rec, nil
			}}
			if tc.name == "cached" {
				p.lastLease["git"] = wl
			}
			spec := PinnedWriterSpec{Name: "git", Store: store, LeaseKey: wl.Key}
			spec.UseWriterTCPProbe()
			var deadline time.Time
			spec.tcpDial = func(attempt context.Context, addr string) error {
				dials++
				end, ok := attempt.Deadline()
				if !ok || end.After(time.Now().Add(defaultTCPProbeTimeout)) || (!deadline.IsZero() && !deadline.Equal(end)) {
					t.Errorf("attempt %d extended deadline", dials)
				}
				deadline = end
				if addr != wl.Addr {
					t.Errorf("unexpected target %s", addr)
				}
				if dials == 1 {
					switch tc.name {
					case "healthy":
						return nil
					case "permanent":
						return errors.New("malformed address")
					case "reset":
						return syscall.ECONNRESET
					case "expired":
						now = wl.ExpiresAt
					case "owner":
						rec.Lease.Node = "standby"
					case "revision":
						rec.ModRev++
					case "cancel":
						cancel()
					case "fence":
						next := wl.ToHaLease()
						next.Round++
						if err := p.fences.Admit(next); err != nil {
							t.Error(err)
						}
					}
					return syscall.ECONNREFUSED
				}
				switch tc.name {
				case "persistent":
					return syscall.ECONNREFUSED
				case "new-epoch-during-retry":
					rec.Lease.Epoch++
				case "expired-during-retry":
					now = wl.ExpiresAt
				}
				return nil
			}
			if err := p.RegisterPinnedWriter(spec); err != nil {
				t.Fatal(err)
			}
			r := p.Reconcile(ctx).Routes["git"]
			if dials != tc.dials || r.FencedClosed == tc.live || (len(r.Backends) == 1) != tc.live {
				t.Fatalf("dials=%d reads=%d closed=%v backends=%d reason=%q", dials, reads, r.FencedClosed, len(r.Backends), r.Error)
			}
		})
	}
}

func TestWriterTCPReadCannotExtendProbeDeadline(t *testing.T) {
	blocked := make(chan struct{})
	started := make(chan struct{})
	defer close(blocked)
	s := PinnedWriterSpec{Store: &probeReadStore{read: func() (lease.Record, error) {
		close(started)
		<-blocked // A transport waiting on a lock does not observe cancellation.
		return lease.Record{}, nil
	}}}
	s.UseWriterTCPProbe()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	result := make(chan bool, 1)
	go func() { result <- s.sameLease(ctx, "writer", lease.Record{}) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("read did not start")
	}
	select {
	case ok := <-result:
		if ok || ctx.Err() != context.DeadlineExceeded {
			t.Fatalf("unexpected result %v err=%v", ok, ctx.Err())
		}
	case <-time.After(time.Second):
		t.Fatal("read held past deadline")
	}
	if s.sameLease(context.Background(), "writer", lease.Record{}) {
		t.Fatal("second outstanding read")
	}
}
