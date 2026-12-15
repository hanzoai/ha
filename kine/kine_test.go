// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package kine

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	pb "go.etcd.io/etcd/api/v3/etcdserverpb"
	mvccpb "go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"hanzo.ai/ha"
	"hanzo.ai/ha/lease"
)

// fakeKineClient simulates hanzoai/kine's etcd v3 KV.Txn ModRevision CAS semantics in-memory.
type fakeKineClient struct {
	mu      sync.Mutex
	rev     int64
	kvs     map[string]*mvccpb.KeyValue
	failErr error
}

func newFakeKineClient() *fakeKineClient {
	return &fakeKineClient{kvs: make(map[string]*mvccpb.KeyValue)}
}

func (f *fakeKineClient) Close() error { return nil }

func (f *fakeKineClient) Get(_ context.Context, key string, _ ...clientv3.OpOption) (*clientv3.GetResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failErr != nil {
		return nil, f.failErr
	}
	kv, ok := f.kvs[key]
	if !ok {
		return &clientv3.GetResponse{Header: &pb.ResponseHeader{Revision: f.rev}}, nil
	}
	cp := *kv
	return &clientv3.GetResponse{
		Header: &pb.ResponseHeader{Revision: f.rev},
		Kvs:    []*mvccpb.KeyValue{&cp},
	}, nil
}

func (f *fakeKineClient) Txn(_ context.Context) clientv3.Txn {
	return &fakeTxn{c: f}
}

type fakeTxn struct {
	c      *fakeKineClient
	cmps   []clientv3.Cmp
	thenOp []clientv3.Op
	elseOp []clientv3.Op
}

func (t *fakeTxn) If(cs ...clientv3.Cmp) clientv3.Txn { t.cmps = append(t.cmps, cs...); return t }
func (t *fakeTxn) Then(ops ...clientv3.Op) clientv3.Txn {
	t.thenOp = append(t.thenOp, ops...)
	return t
}
func (t *fakeTxn) Else(ops ...clientv3.Op) clientv3.Txn {
	t.elseOp = append(t.elseOp, ops...)
	return t
}

func (t *fakeTxn) Commit() (*clientv3.TxnResponse, error) {
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	if t.c.failErr != nil {
		return nil, t.c.failErr
	}
	matched := true
	for _, cmp := range t.cmps {
		key := string(cmp.Key)
		var modRev int64
		if kv, ok := t.c.kvs[key]; ok {
			modRev = kv.ModRevision
		}
		expectedMod := int64(0)
		if u, ok := cmp.TargetUnion.(*pb.Compare_ModRevision); ok && u != nil {
			expectedMod = u.ModRevision
		}
		if modRev != expectedMod {
			matched = false
			break
		}
	}
	resp := &clientv3.TxnResponse{
		Header:    &pb.ResponseHeader{Revision: t.c.rev},
		Succeeded: matched,
	}
	if matched {
		for _, op := range t.thenOp {
			if op.IsPut() {
				t.c.rev++
				key := string(op.KeyBytes())
				t.c.kvs[key] = &mvccpb.KeyValue{
					Key:         []byte(key),
					Value:       append([]byte(nil), op.ValueBytes()...),
					ModRevision: t.c.rev,
				}
				resp.Header.Revision = t.c.rev
			}
		}
		return resp, nil
	}
	for _, op := range t.elseOp {
		if op.IsGet() {
			key := string(op.KeyBytes())
			rr := &pb.RangeResponse{}
			if kv, ok := t.c.kvs[key]; ok {
				cp := *kv
				rr.Kvs = []*mvccpb.KeyValue{&cp}
			}
			resp.Responses = append(resp.Responses, &pb.ResponseOp{
				Response: &pb.ResponseOp_ResponseRange{ResponseRange: rr},
			})
		}
	}
	return resp, nil
}

func TestKineStoreCreateCASAndElectorIntegration(t *testing.T) {
	fk := newFakeKineClient()
	store := NewStore(Config{
		Endpoints: []string{"127.0.0.1:2379"},
		Dial: func([]string, time.Duration) (KVClient, error) {
			return fk, nil
		},
	})
	defer store.Close()

	ctx := context.Background()
	now := time.Date(2026, 12, 9, 17, 0, 0, 0, time.UTC)

	el, err := lease.NewElector(lease.ElectorConfig{
		Store: store,
		Key:   "/hanzo/ha/pg/writer",
		Self:  ha.Member{ID: "evo", Addr: "10.0.0.1:5432"},
		Peers: []ha.Member{
			{ID: "evo", Addr: "10.0.0.1:5432"},
			{ID: "dgx", Addr: "10.0.0.2:5432"},
			{ID: "van", Addr: "10.0.0.3:5432"},
		},
		LeaseTTL:      15 * time.Second,
		RenewInterval: 4 * time.Second,
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewElector: %v", err)
	}

	// Bootstrap via kine Create Txn.
	dec, err := el.Reconcile(ctx)
	if err != nil || dec.Lease.Epoch != 1 {
		t.Fatalf("bootstrap reconcile: dec=%+v err=%v", dec, err)
	}

	// Competing CAS with stale ModRevision must fail and return authoritative record.
	ok, latest, err := store.CompareAndSwap(ctx, "/hanzo/ha/pg/writer", 999, lease.WriterLease{
		Node: "van", Addr: "10.0.0.3:5432", Epoch: 2, UpdatedAt: now, ExpiresAt: now.Add(15 * time.Second),
	})
	if err != nil || ok || !latest.Exists || latest.Lease.Epoch != 1 {
		t.Fatalf("expected stale CAS to lose and return epoch 1, got ok=%t latest=%+v err=%v", ok, latest, err)
	}

	// Simulate kine outage -> Elector must fail closed with ErrQuorumLost.
	fk.mu.Lock()
	fk.failErr = errors.New("kine unavailable")
	fk.mu.Unlock()
	if _, err := el.Reconcile(ctx); !errors.Is(err, lease.ErrQuorumLost) {
		t.Fatalf("expected lease.ErrQuorumLost on kine outage, got %v", err)
	}
}

type failoverKVClient struct {
	endpoint string
	fail     bool
	val      []byte
}

func (f *failoverKVClient) Get(ctx context.Context, key string, opts ...clientv3.OpOption) (*clientv3.GetResponse, error) {
	if f.fail {
		return nil, context.DeadlineExceeded
	}
	return &clientv3.GetResponse{
		Kvs: []*mvccpb.KeyValue{{
			Key:         []byte(key),
			Value:       f.val,
			ModRevision: 7,
		}},
	}, nil
}
func (f *failoverKVClient) Txn(ctx context.Context) clientv3.Txn { return nil }
func (f *failoverKVClient) Close() error                         { return nil }

func TestKineStoreGetRotatesPastStalledEndpoint(t *testing.T) {
	wl := lease.WriterLease{
		Key:   "/hanzo/ha/pg/writer",
		Node:  "dgx",
		Addr:  "10.0.0.19:5432",
		Epoch: 81,
	}
	raw, _ := json.Marshal(wl)
	var dialed [][]string
	st := NewStore(Config{
		Endpoints: []string{"127.0.0.1:2379", "10.0.0.19:2379", "10.0.0.57:2379"},
		Dial: func(endpoints []string, dt time.Duration) (KVClient, error) {
			cp := append([]string(nil), endpoints...)
			dialed = append(dialed, cp)
			return &failoverKVClient{
				endpoint: endpoints[0],
				fail:     endpoints[0] == "127.0.0.1:2379",
				val:      raw,
			}, nil
		},
	})
	rec, err := st.Get(context.Background(), "/hanzo/ha/pg/writer")
	if err != nil {
		t.Fatalf("expected failover to healthy peer on Get, got err: %v", err)
	}
	if !rec.Exists || rec.Lease.Epoch != 81 || rec.Lease.Node != "dgx" {
		t.Fatalf("unexpected lease after failover: %+v", rec)
	}
	if len(dialed) != 2 || len(dialed[0]) != 1 || len(dialed[1]) != 1 || dialed[0][0] != "127.0.0.1:2379" || dialed[1][0] != "10.0.0.19:2379" {
		t.Fatalf("expected single-endpoint rotation [127.0.0.1:2379 -> 10.0.0.19:2379], got %v", dialed)
	}
	// A subsequent read must stay pinned to the healthy endpoint without re-dialing.
	if rec2, err := st.Get(context.Background(), "/hanzo/ha/pg/writer"); err != nil || rec2.Lease.Epoch != 81 {
		t.Fatalf("subsequent Get failed after pinning healthy endpoint: rec=%+v err=%v", rec2, err)
	}
	if len(dialed) != 2 {
		t.Fatalf("expected sticky client reuse without additional dials, got %v", dialed)
	}
}
