// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package quasar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"hanzo.ai/ha/lease"
	"hanzo.ai/ha/quasarha"
	"hanzo.ai/ha/topology"
	"hanzo.ai/ha/transport"
)

func TestZAPSQLLease(t *testing.T) {
	engines, _, pki := startThreeNodeEngineCluster(t, func() StateMachine {
		return NewLeaseStateMachine()
	}, false, nil)
	var leader, follower *Quasar
	for _, e := range engines {
		if e.Status().IsLeader {
			leader = e
		} else {
			follower = e
		}
	}
	if leader == nil || follower == nil {
		t.Fatal("missing consensus roles")
	}
	dial := func(e *Quasar, id string) *LeaseStore {
		t.Helper()
		tlsCfg, err := pki.NodeTLSConfig("sql-supervisor")
		if err != nil {
			t.Fatal(err)
		}
		c, err := DialZAPClient(ZAPClientConfig{
			ClientID: id, TargetAddr: e.cfg.ZAPAddr, TLSConfig: tlsCfg,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		return c.Leases()
	}
	a := dial(leader, "sql-0")
	b := dial(follower, "sql-1")
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	key := "/hanzo/ha/pg/writer"
	if r, err := a.Get(ctx, key); err != nil || r.Exists {
		t.Fatalf("initial read: %+v %v", r, err)
	}
	now := time.Now().UTC()
	first := lease.WriterLease{
		Key: key, Node: "sql-0", Addr: "sql-0:5432", Epoch: 1,
		UpdatedAt: now, ExpiresAt: now.Add(time.Second), TTLSec: 1,
	}
	ok, r, err := a.Create(ctx, key, first)
	if err != nil || !ok || !r.Exists || r.ModRev <= 0 {
		t.Fatalf("create: %+v %v", r, err)
	}
	seen, err := b.Get(ctx, key)
	if err != nil || !seen.Exists || seen.Lease.Node != first.Node || seen.ModRev != r.ModRev {
		t.Fatalf("replica: %+v %v", seen, err)
	}
	if ok, _, err := a.Create(ctx, key, first); err != nil || ok {
		t.Fatalf("duplicate creation: %v %v", ok, err)
	}
	next := first
	next.Epoch, next.Node, next.Addr = 2, "sql-1", "sql-1:5432"
	next.UpdatedAt = first.ExpiresAt
	next.ExpiresAt = next.UpdatedAt.Add(time.Second)
	ok, promoted, err := b.CompareAndSwap(ctx, key, r.ModRev, next)
	if err != nil || !ok || promoted.Lease.Epoch != 2 {
		t.Fatalf("handoff: %+v %v", promoted, err)
	}
	if ok, _, err := a.CompareAndSwap(ctx, key, r.ModRev, first); ok || !errors.Is(err, lease.ErrStaleEpoch) {
		t.Fatalf("stale writer: ok=%v err=%v", ok, err)
	}
	if r, err := a.Get(ctx, key); err != nil || r.Lease.Node != next.Node || r.ModRev != promoted.ModRev {
		t.Fatalf("new owner: %+v %v", r, err)
	}

	entry, ok := leader.LastCommittedEntry()
	if !ok || entry.Cert.Version != 4 || leader.VerifyCert(entry) != nil {
		t.Fatal("missing v4 finality")
	}
	for _, change := range []func(*CommittedEntry){
		func(e *CommittedEntry) { e.Cert.Version = 1 },
		func(e *CommittedEntry) { e.Cert.PrevHash[0] ^= 1 },
		func(e *CommittedEntry) { e.Cert.MLDSASigs = nil },
		func(e *CommittedEntry) { e.Epoch++ },
		func(e *CommittedEntry) { e.Cert.Height++ },
	} {
		bad := entry
		change(&bad)
		if !errors.Is(leader.VerifyCert(bad), ErrCertInvalid) {
			t.Fatal("accepted invalid certificate")
		}
	}

	for _, e := range engines {
		if e != leader {
			e.Stop()
		}
	}
	if _, err := a.Get(ctx, key); !errors.Is(err, lease.ErrQuorumLost) {
		t.Fatalf("answered a lease read after losing both peers: %v", err)
	}
}

func TestQuasarIdentity(t *testing.T) {
	if _, err := DialZAPClient(ZAPClientConfig{TargetAddr: "127.0.0.1:1"}); !errors.Is(err, transport.ErrPQConfigRequired) {
		t.Fatalf("client with no identity: %v", err)
	}
	var validators []ValidatorIdentity
	var local *ValidatorKeyPair
	ids := make([]string, topology.ProfileBFT7HIP0125.Voters)
	for i := range ids {
		ids[i] = fmt.Sprintf("sql-%d", i)
		kp, err := GenerateValidatorKeyPair(ids[i], reservePort(t))
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			local = kp
		}
		validators = append(validators, kp.Identity())
	}
	cfg := Config{NodeID: ids[0], Keys: local, Validators: validators, Domain: quasarha.DomainDataSQL, StateMachine: NewLeaseStateMachine()}
	if _, err := New(cfg); !errors.Is(err, transport.ErrPQConfigRequired) {
		t.Fatalf("server with no identity: %v", err)
	}
	pki, err := GeneratePurePQClusterPKI(ids, "")
	if err != nil {
		t.Fatal(err)
	}
	cfg.TLSConfig, err = pki.NodeTLSConfig(ids[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, profile := range []topology.QuorumProfile{topology.ProfileCFT3, topology.ProfileBFT5, topology.ProfileBFT7HIP0125} {
		cfg.Validators = validators[:profile.Voters]
		e, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if e.Status().Threshold != profile.Quorum || !e.Status().PurePQ {
			t.Fatalf("wrong quorum or transport for %s", profile.Name)
		}
		e.Stop()
	}
	validators[1].MLDSAPubKey = validators[0].MLDSAPubKey
	if _, err := New(cfg); err == nil {
		t.Fatal("one key counted as two voters")
	}
}

func TestLeaseReply(t *testing.T) {
	for _, body := range []string{
		`{"version":4,"key":"sql"}`,
		`{"version":4,"key":"sql","record":null}`,
		`{"version":4,"key":"sql","record":{}}`,
	} {
		var result leaseRead
		if decodeLease([]byte(body), &result) {
			t.Fatal("incomplete lease reply accepted")
		}
	}
	sm := NewLeaseStateMachine()
	next := lease.WriterLease{Key: "sql", Node: "writer", Epoch: 1}
	request := leaseMutation{Op: 1, Key: next.Key, Next: next}
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	res, _ := sm.Apply(Entry{Payload: body})
	var reply leaseReply
	if !decodeLease(res.Data, &reply) || reply.ErrCode != "invalid" || sm.GetLocal(next.Key).Exists {
		t.Fatal("accepted obsolete mutation")
	}
	next.ExpiresAt = time.Now().Add(time.Minute)
	if sameLease(request, next) {
		t.Fatal("accepted a changed lease deadline")
	}
}

func TestValidatorKeyIsolation(t *testing.T) {
	a, err := GenerateValidatorKeyPair("a", reservePort(t))
	if err != nil {
		t.Fatal(err)
	}
	b, err := GenerateValidatorKeyPair("b", reservePort(t))
	if err != nil {
		t.Fatal(err)
	}
	roster := []ValidatorIdentity{a.Identity(), b.Identity()}
	if _, err := LoadValidator("a", a.MLDSAPriv.Bytes(), roster); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadValidator("a", b.MLDSAPriv.Bytes(), roster); err == nil {
		t.Fatal("wrong validator's key accepted")
	}
	if _, err := LoadValidator("a", a.MLDSAPriv.Bytes(), append(roster, a.Identity())); err == nil {
		t.Fatal("ambiguous voter accepted")
	}
}
