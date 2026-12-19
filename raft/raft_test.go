// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package raft

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"hanzo.ai/ha/quasar"
	"hanzo.ai/ha/quasarha"
)

type kvCmd struct {
	K string `json:"k"`
	V string `json:"v"`
}

type kvFSM struct {
	mu sync.RWMutex
	m  map[string]string
}

func newKVFSM() *kvFSM { return &kvFSM{m: make(map[string]string)} }

func (f *kvFSM) Apply(l *Log) any {
	var c kvCmd
	if err := json.Unmarshal(l.Data, &c); err != nil {
		return err
	}
	f.mu.Lock()
	f.m[c.K] = c.V
	f.mu.Unlock()
	return c.V
}

type kvSnapshot struct{ data []byte }

func (s *kvSnapshot) Persist(sink SnapshotSink) error {
	if _, err := sink.Write(s.data); err != nil {
		_ = sink.Cancel()
		return err
	}
	return sink.Close()
}
func (s *kvSnapshot) Release() {}

func (f *kvFSM) Snapshot() (FSMSnapshot, error) {
	f.mu.RLock()
	raw, err := json.Marshal(f.m)
	f.mu.RUnlock()
	if err != nil {
		return nil, err
	}
	return &kvSnapshot{data: raw}, nil
}

func (f *kvFSM) Restore(rc io.ReadCloser) error {
	defer rc.Close()
	raw, err := io.ReadAll(rc)
	if err != nil {
		return err
	}
	next := make(map[string]string)
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &next); err != nil {
			return err
		}
	}
	f.mu.Lock()
	f.m = next
	f.mu.Unlock()
	return nil
}

func (f *kvFSM) Get(k string) (string, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	v, ok := f.m[k]
	return v, ok
}

func reservePort(t testing.TB) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestRaftDropInAdaptorThreeNodeFailoverAndSnapshot(t *testing.T) {
	ids := []string{"r-0", "r-1", "r-2"}
	pki, err := quasar.GeneratePurePQClusterPKI(ids, "")
	if err != nil {
		t.Fatal(err)
	}
	addrs := make([]string, 3)
	kps := make([]*quasar.ValidatorKeyPair, 3)
	vals := make([]quasar.ValidatorIdentity, 3)
	for i, id := range ids {
		addrs[i] = reservePort(t)
		kp, err := quasar.GenerateValidatorKeyPair(id, addrs[i])
		if err != nil {
			t.Fatal(err)
		}
		kps[i] = kp
		vals[i] = kp.Identity()
	}

	nodes := make([]*Node, 3)
	fsms := make([]*kvFSM, 3)
	for i, id := range ids {
		tlsCfg, err := pki.NodeTLSConfig(id)
		if err != nil {
			t.Fatal(err)
		}
		fsms[i] = newKVFSM()
		n, err := NewNode(Config{
			FSM: fsms[i],
			Engine: quasar.Config{
				NodeID:            id,
				ZAPAddr:           addrs[i],
				Domain:            quasarha.DomainPubSub,
				Keys:              kps[i],
				Validators:        vals,
				TLSConfig:         tlsCfg,
				PurePQ:            true,
				DataDir:           t.TempDir(),
				HeartbeatInterval: 80 * time.Millisecond,
				ElectionTimeout:   350 * time.Millisecond,
				Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := n.Start(); err != nil {
			t.Fatal(err)
		}
		nodes[i] = n
	}
	defer func() {
		for _, n := range nodes {
			if n != nil {
				_ = n.Shutdown()
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, n := range nodes {
		if _, err := n.WaitForLeader(ctx); err != nil {
			t.Fatalf("WaitForLeader: %v", err)
		}
	}

	// Single Apply + ApplyBatch(16).
	raw0, _ := json.Marshal(kvCmd{K: "alpha", V: "one"})
	if fut := nodes[0].Apply(raw0, 5*time.Second); fut.Error() != nil || fut.Index() == 0 {
		t.Fatalf("Apply failed: err=%v idx=%d", fut.Error(), fut.Index())
	}

	cmds := make([][]byte, 16)
	for i := range cmds {
		cmds[i], _ = json.Marshal(kvCmd{K: fmt.Sprintf("k-%02d", i), V: fmt.Sprintf("v-%02d", i)})
	}
	futs, err := nodes[1].ApplyBatch(cmds, 5*time.Second)
	if err != nil || len(futs) != 16 {
		t.Fatalf("ApplyBatch(16): len=%d err=%v", len(futs), err)
	}

	// Barrier linearizes follower reads.
	for i, n := range nodes {
		if err := n.Barrier(5 * time.Second).Error(); err != nil {
			t.Fatalf("Barrier node %d: %v", i, err)
		}
		if v, ok := fsms[i].Get("k-15"); !ok || v != "v-15" {
			t.Fatalf("node %d missing k-15: ok=%v v=%q", i, ok, v)
		}
	}

	// Snapshot + Stats check.
	if err := nodes[0].Snapshot().Error(); err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if st := nodes[0].Stats(); st["consensus"] != "quasar" || st["anchor_chain_id"] != "36963" {
		t.Fatalf("unexpected Stats: %+v", st)
	}

	// Kill active leader and verify failover + continued writes on remaining 2/3 quorum.
	leaderIdx := -1
	for i, n := range nodes {
		if n.State() == Leader {
			leaderIdx = i
			break
		}
	}
	if leaderIdx < 0 {
		t.Fatal("no leader found")
	}
	_ = nodes[leaderIdx].Shutdown()
	nodes[leaderIdx] = nil

	survivor := (leaderIdx + 1) % 3
	failStart := time.Now()
	rawPost, _ := json.Marshal(kvCmd{K: "post-failover", V: "survived"})
	var postFut ApplyFuture
	for time.Since(failStart) < 5*time.Second {
		postFut = nodes[survivor].Apply(rawPost, 2*time.Second)
		if postFut.Error() == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if postFut == nil || postFut.Error() != nil {
		t.Fatalf("post-failover Apply failed: %v", postFut)
	}
}
