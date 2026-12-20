// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package adapters

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"hanzo.ai/ha"
	"hanzo.ai/ha/lease"
	"hanzo.ai/ha/ledger"
	"hanzo.ai/ha/quasarha"
	"hanzo.ai/ha/topology"
)

func buildTestAuthority(t *testing.T, domain quasarha.Domain, profile topology.QuorumProfile) ([]*quasarha.LocalVoter, *quasarha.Authority) {
	t.Helper()
	locals := make([]*quasarha.LocalVoter, profile.Voters)
	signers := make([]quasarha.VoterSigner, profile.Voters)
	for i := 0; i < profile.Voters; i++ {
		v, err := quasarha.GenerateVoter(fmt.Sprintf("node-%d", i+1), fmt.Sprintf("dom-%d", i+1), 1)
		if err != nil {
			t.Fatalf("GenerateVoter: %v", err)
		}
		locals[i] = v
		signers[i] = v
	}
	auth, err := quasarha.NewAuthority(quasarha.AuthorityConfig{
		Domain:  domain,
		Profile: profile,
		Voters:  signers,
	})
	if err != nil {
		t.Fatalf("NewAuthority(%s): %v", domain, err)
	}
	return locals, auth
}

type fakeRow struct {
	val any
	err error
}

func (r fakeRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	switch d := dest[0].(type) {
	case *bool:
		*d = r.val.(bool)
	case *int:
		*d = r.val.(int)
	case *string:
		*d = r.val.(string)
	}
	return nil
}

type fakeSQLExec struct {
	readOnly bool
}

func (e *fakeSQLExec) ExecContext(_ context.Context, query string, _ ...any) (sql.Result, error) {
	switch query {
	case sqlAlterSystemReadOnly:
		e.readOnly = true
		return nil, nil
	case sqlWriteProbeTempTbl:
		if e.readOnly {
			return nil, errors.New("ERROR: cannot execute CREATE TABLE in a read-only transaction (SQLSTATE 25006)")
		}
		return nil, nil
	default:
		return nil, nil
	}
}

func (e *fakeSQLExec) QueryRowContext(_ context.Context, query string, _ ...any) SQLRow {
	switch query {
	case sqlReloadConf:
		return fakeRow{val: true}
	case sqlTerminateNonSuper:
		return fakeRow{val: 4}
	case sqlShowReadOnly:
		if e.readOnly {
			return fakeRow{val: "on"}
		}
		return fakeRow{val: "off"}
	default:
		return fakeRow{err: errors.New("unknown query")}
	}
}

type fakePromoter struct {
	promoted []string
}

func (p *fakePromoter) PromoteStandby(_ context.Context, nodeID string, _ uint64, _ DurabilityDecision) error {
	p.promoted = append(p.promoted, nodeID)
	return nil
}

func TestSQLCoordinatorFinancialSyncStrictFenceAndQuasarCert(t *testing.T) {
	qs, err := lease.NewQuorumStore(topology.ProfileCFT3,
		lease.NewMemoryStore("evo"), lease.NewMemoryStore("dgx"), lease.NewMemoryStore("van"))
	if err != nil {
		t.Fatalf("NewQuorumStore: %v", err)
	}
	_, auth := buildTestAuthority(t, quasarha.DomainDataSQL, topology.ProfileCFT3)

	now := time.Date(2026, 12, 9, 19, 0, 0, 0, time.UTC)
	var auditEvents []OverrideAuditEvent
	pgExec := &fakeSQLExec{}
	fencer := &PostgresFencer{
		Connect: func(_ context.Context, _ string) (SQLExecutor, SQLExecutor, func(), error) {
			return pgExec, pgExec, nil, nil
		},
		Now: func() time.Time { return now },
	}
	promoter := &fakePromoter{}

	coord, err := NewSQLCoordinator(SQLCoordinatorConfig{
		ServiceKey: "/hanzo/ha/pg/writer",
		Store:      qs,
		Authority:  auth,
		Fencer:     fencer,
		Promoter:   promoter,
		Durability: DurabilityPolicy{
			Mode:            FinancialSyncStrict,
			MinSyncStandbys: 1,
			AuditSink:       func(ev OverrideAuditEvent) { auditEvents = append(auditEvents, ev) },
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewSQLCoordinator: %v", err)
	}

	ctx := context.Background()
	healthySync := ReplicationStatus{SynchronousCommitEnabled: true, SyncStandbysHealthy: 1}

	// Bootstrap evo at epoch 1.
	res1, err := coord.Promote(ctx, ha.Member{ID: "evo", Addr: "10.0.0.1:5432"}, healthySync, nil)
	if err != nil || res1.Lease.Epoch != 1 {
		t.Fatalf("bootstrap Promote: res=%+v err=%v", res1, err)
	}

	// Refuse promotion if no healthy sync standby and no audited override (FinancialSyncStrict fail-closed).
	_, err = coord.Promote(ctx, ha.Member{ID: "dgx", Addr: "10.0.0.2:5432"}, ReplicationStatus{SynchronousCommitEnabled: true, SyncStandbysHealthy: 0}, nil)
	if !errors.Is(err, ErrDurabilityViolation) {
		t.Fatalf("expected ErrDurabilityViolation without override, got %v", err)
	}

	// Controlled promotion to dgx with audited override fences evo first, verifies 25006 write rejection, and commits epoch 2.
	ov := &OperatorOverride{
		OperatorID: "ops-1",
		Reason:     "emergency-failover",
		TicketID:   "INC-42",
		IssuedAt:   now,
		ExpiresAt:  now.Add(30 * time.Minute),
	}
	res2, err := coord.Promote(ctx, ha.Member{ID: "dgx", Addr: "10.0.0.2:5432"}, ReplicationStatus{SyncStandbysHealthy: 0}, ov)
	if err != nil || res2.Lease.Epoch != 2 || res2.FencingProof == nil || !res2.FencingProof.Verified || len(auditEvents) != 1 {
		t.Fatalf("override Promote: res=%+v audit=%d err=%v", res2, len(auditEvents), err)
	}

	// Mutation boundary rejects stale epoch-1 lease from evo and accepts epoch-2 from dgx.
	if err := coord.CheckMutation(res1.Lease); !errors.Is(err, ha.ErrStaleRound) {
		t.Fatalf("expected ErrStaleRound for stale epoch 1 SQL mutation, got %v", err)
	}
	if err := coord.CheckMutation(res2.Lease); err != nil {
		t.Fatalf("expected epoch 2 SQL mutation to pass, got %v", err)
	}
}

type fakeKVHandoff struct {
	demoted  []string
	promoted []string
}

func (h *fakeKVHandoff) DemoteFormerMaster(_ context.Context, former, _ string) error {
	h.demoted = append(h.demoted, former)
	return nil
}

func (h *fakeKVHandoff) PromoteMaster(_ context.Context, cand string, _ int) error {
	h.promoted = append(h.promoted, cand)
	return nil
}

func TestKVCoordinatorSentinelQuorumAndFencedHandoff(t *testing.T) {
	qs, err := lease.NewQuorumStore(topology.ProfileCFT3,
		lease.NewMemoryStore("evo"), lease.NewMemoryStore("dgx"), lease.NewMemoryStore("van"))
	if err != nil {
		t.Fatalf("NewQuorumStore: %v", err)
	}
	_, auth := buildTestAuthority(t, quasarha.DomainDataKV, topology.ProfileCFT3)
	hook := &fakeKVHandoff{}

	kv, err := NewKVCoordinator(KVCoordinatorConfig{
		ServiceKey:         "/hanzo/ha/kv/master",
		MasterName:         "hanzo-kv",
		Sentinels:          []string{"10.0.0.1:26379", "10.0.0.2:26379", "10.0.0.3:26379"},
		Store:              qs,
		Authority:          auth,
		MinReplicasToWrite: 1,
		QuerySentinel: func(addr, _ string) string {
			if addr == "10.0.0.3:26379" {
				return ""
			}
			return "10.0.0.1:6379"
		},
		PingKV:      func(addr string) bool { return addr != "" },
		HandoffHook: hook,
	})
	if err != nil {
		t.Fatalf("NewKVCoordinator: %v", err)
	}

	// 2/3 Sentinels agree on healthy master -> succeeds.
	master, votes, err := kv.DiscoverSentinelMaster()
	if err != nil || master != "10.0.0.1:6379" || votes != 2 {
		t.Fatalf("DiscoverSentinelMaster = (%q, %d, %v)", master, votes, err)
	}

	ctx := context.Background()
	// Enforce min-replicas-to-write.
	if _, err := kv.HandoffMaster(ctx, ha.Member{ID: "evo", Addr: "10.0.0.1:6379"}, 0); !errors.Is(err, ErrKVReplicationUnsafe) {
		t.Fatalf("expected ErrKVReplicationUnsafe with 0 replicas, got %v", err)
	}
	l1, err := kv.HandoffMaster(ctx, ha.Member{ID: "evo", Addr: "10.0.0.1:6379"}, 2)
	if err != nil || l1.Epoch != 1 {
		t.Fatalf("HandoffMaster(1): %+v err=%v", l1, err)
	}
	l2, err := kv.HandoffMaster(ctx, ha.Member{ID: "dgx", Addr: "10.0.0.2:6379"}, 1)
	if err != nil || l2.Epoch != 2 || len(hook.demoted) != 1 {
		t.Fatalf("HandoffMaster(2): %+v demoted=%v err=%v", l2, hook.demoted, err)
	}
	if err := kv.VerifyMasterEpoch(l1); !errors.Is(err, ha.ErrStaleRound) {
		t.Fatalf("expected stale KV master epoch 1 to be fenced, got %v", err)
	}
	if err := kv.VerifyMasterEpoch(l2); err != nil {
		t.Fatalf("expected KV master epoch 2 to pass, got %v", err)
	}
}

type captureEmitter struct {
	mu     sync.Mutex
	events []ProvenanceAttestation
}

func (e *captureEmitter) Enqueue(att ProvenanceAttestation) bool {
	e.mu.Lock()
	e.events = append(e.events, att)
	e.mu.Unlock()
	return true
}

func TestS3DatastoreBaseAndCloudCoordinators(t *testing.T) {
	ctx := context.Background()
	members := []ha.Member{
		{ID: "evo", Addr: "10.0.0.1:9000"},
		{ID: "dgx", Addr: "10.0.0.2:9000"},
		{ID: "van", Addr: "10.0.0.3:9000"},
	}
	store := lease.NewMemoryStore("shared")
	_, s3Auth := buildTestAuthority(t, quasarha.DomainDataS3, topology.ProfileCFT3)
	s3El, err := lease.NewElector(lease.ElectorConfig{
		Store: store, Key: "/hanzo/ha/s3/filer", Self: members[0], Peers: []ha.Member{members[0]}, Authority: s3Auth,
	})
	if err != nil {
		t.Fatalf("s3 elector: %v", err)
	}
	s3Coord, err := NewS3Coordinator(s3El, s3Auth)
	if err != nil {
		t.Fatalf("NewS3Coordinator: %v", err)
	}
	if l, err := s3Coord.AcquireFilerLease(ctx); err != nil || l.Round != 1 {
		t.Fatalf("AcquireFilerLease: %+v err=%v", l, err)
	}
	if pref, ok := s3Coord.ErasurePlacement("wal-archives", members, 3); !ok || pref.Authoritative || len(pref.Ordered) != 3 {
		t.Fatalf("unexpected S3 erasure placement: %+v ok=%t", pref, ok)
	}

	// Datastore shard leader + DDL fence + placement.
	_, dsAuth := buildTestAuthority(t, quasarha.DomainDataDatastore, topology.ProfileCFT3)
	dsEl, err := lease.NewElector(lease.ElectorConfig{
		Store: store, Key: "/hanzo/ha/ds/shard-0", Self: members[0], Peers: []ha.Member{members[0]}, Authority: dsAuth,
	})
	if err != nil {
		t.Fatalf("ds elector: %v", err)
	}
	dsCoord, err := NewDatastoreCoordinator(dsEl, dsAuth)
	if err != nil {
		t.Fatalf("NewDatastoreCoordinator: %v", err)
	}
	if l, err := dsCoord.AcquireShardLeader(ctx); err != nil || l.Round != 1 {
		t.Fatalf("AcquireShardLeader: %+v err=%v", l, err)
	}
	if pref, ok := dsCoord.ShardPlacement("shard-0", members, 2); !ok || pref.Authoritative || len(pref.Ordered) != 2 {
		t.Fatalf("unexpected Datastore placement: %+v", pref)
	}

	// Base per-org writer backed by Quasar LeaseProvider + Cluster Membership.
	_, baseAuth := buildTestAuthority(t, quasarha.DomainDataBase, topology.ProfileCFT3)
	baseLP := quasarha.NewLeaseProvider(baseAuth, members[0])
	baseCoord, err := NewBaseCoordinator(ha.Static("evo"), baseLP)
	if err != nil {
		t.Fatalf("NewBaseCoordinator: %v", err)
	}
	orgLease, err := baseCoord.AcquireOrgWriter(ctx, "acme")
	if err != nil || orgLease.Round != 1 {
		t.Fatalf("AcquireOrgWriter: %+v err=%v", orgLease, err)
	}

	// Cloud control-plane singleton + async provenance emitter.
	_, cloudAuth := buildTestAuthority(t, quasarha.DomainCloud, topology.ProfileCFT3)
	cloudEl, err := lease.NewElector(lease.ElectorConfig{
		Store: store, Key: "/hanzo/ha/cloud/billing", Self: members[0], Peers: []ha.Member{members[0]}, Authority: cloudAuth,
	})
	if err != nil {
		t.Fatalf("cloud elector: %v", err)
	}
	emitter := &captureEmitter{}
	cloudCoord := NewCloudCoordinator(cloudAuth, emitter, nil)
	if err := cloudCoord.RegisterSingleton("billing-sweep", cloudEl); err != nil {
		t.Fatalf("RegisterSingleton: %v", err)
	}
	if l, err := cloudCoord.AcquireSingleton(ctx, "billing-sweep"); err != nil || l.Round != 1 || len(emitter.events) != 1 {
		t.Fatalf("AcquireSingleton: l=%+v events=%d err=%v", l, len(emitter.events), err)
	}
}

func TestChainCoordinatorBFTPlacementAndHIP0125QuasarCheckpoints(t *testing.T) {
	// Reject CFT profile on blockchain chain coordinator.
	if _, err := NewChainCoordinator(ChainCoordinatorConfig{
		Kind: ChainHanzo, ChainID: "hanzo-mainnet", SelfID: "node-1", Profile: topology.ProfileCFT3,
	}); !errors.Is(err, ErrBFTProfileRequired) {
		t.Fatalf("expected ErrBFTProfileRequired for CFT3 chain, got %v", err)
	}

	// HIP-0125 7-voter 5/7 BFT finality for hanzod.
	voters, auth := buildTestAuthority(t, quasarha.DomainChain, topology.ProfileBFT7HIP0125)
	chain, err := NewChainCoordinator(ChainCoordinatorConfig{
		Kind:      ChainHanzo,
		ChainID:   "hanzo-mainnet",
		SelfID:    "node-1",
		Profile:   topology.ProfileBFT7HIP0125,
		Authority: auth,
	})
	if err != nil {
		t.Fatalf("NewChainCoordinator(HIP-0125): %v", err)
	}

	for i := 1; i <= 7; i++ {
		if err := chain.AdmitValidator(ValidatorNode{
			ID:          fmt.Sprintf("node-%d", i),
			Addr:        fmt.Sprintf("10.1.0.%d:9650", i),
			FaultDomain: fmt.Sprintf("dom-%d", i),
			Weight:      1,
		}); err != nil {
			t.Fatalf("AdmitValidator(%d): %v", i, err)
		}
	}

	// Co-locating a second validator in dom-1 MUST fail with ErrFaultDomainViolation.
	if err := chain.AdmitValidator(ValidatorNode{
		ID: "node-8", Addr: "10.1.0.8:9650", FaultDomain: "dom-1", Weight: 1,
	}); !errors.Is(err, topology.ErrFaultDomainViolation) {
		t.Fatalf("expected ErrFaultDomainViolation, got %v", err)
	}

	// Key era rotation monotonically increments.
	era, err := chain.RotateKeyEra("node-1")
	if err != nil || era != 2 {
		t.Fatalf("RotateKeyEra = (%d, %v), want (2, nil)", era, err)
	}

	// Deterministic RPC placement preferences across 7 live validators.
	ctx := context.Background()
	pref, err := chain.RPCPlacement(ctx, "rpc-archive", 3)
	if err != nil || pref.Authoritative || len(pref.Ordered) != 3 {
		t.Fatalf("RPCPlacement = (%+v, %v)", pref, err)
	}

	// Certify & verify HIP-0125 5/7 Quasar PQ checkpoint with 2 validators offline.
	voters[5].SetOnline(false)
	voters[6].SetOnline(false)
	cert, err := chain.CertifyCheckpoint(ctx, ha.Member{ID: "node-1", Addr: "10.1.0.1:9650"}, 10)
	if err != nil {
		t.Fatalf("CertifyCheckpoint(5/7): %v", err)
	}
	if err := chain.VerifyCheckpoint(cert); err != nil {
		t.Fatalf("VerifyCheckpoint: %v", err)
	}

	// Stale checkpoint epoch (9 < 10) MUST be rejected by epoch fence.
	if _, err := chain.CertifyCheckpoint(ctx, ha.Member{ID: "node-2", Addr: "10.1.0.2:9650"}, 9); !errors.Is(err, ha.ErrStaleRound) {
		t.Fatalf("expected ErrStaleRound on stale checkpoint epoch 9, got %v", err)
	}

	// Lose a 3rd validator (4/7 < 5/7) -> checkpoint MUST fail closed.
	voters[4].SetOnline(false)
	if _, err := chain.CertifyCheckpoint(ctx, ha.Member{ID: "node-1", Addr: "10.1.0.1:9650"}, 11); !errors.Is(err, quasarha.ErrQuorumNotReached) {
		t.Fatalf("expected ErrQuorumNotReached at 4/7, got %v", err)
	}
}

func TestSQLMutationRejectsStaleLeaseAfterRestartAndUnavailableStore(t *testing.T) {
	ctx := context.Background()
	store := lease.NewMemoryStore("test")
	_, auth := buildTestAuthority(t, quasarha.DomainDataSQL, topology.ProfileCFT3)
	now := time.Date(2026, 12, 9, 20, 0, 0, 0, time.UTC)
	const key = "/hanzo/ha/sql/writer"
	current := lease.WriterLease{Key: key, Node: "evo", Addr: "evo:5432", Epoch: 2, ExpiresAt: now.Add(time.Minute)}
	var err error
	current.QuasarCert, err = auth.CertifyLease(ctx, current.ToHaLease())
	if err != nil {
		t.Fatal(err)
	}
	if ok, _, err := store.Create(ctx, key, current); err != nil || !ok {
		t.Fatalf("seed lease: %t %v", ok, err)
	}
	coord, err := NewSQLCoordinator(SQLCoordinatorConfig{ServiceKey: key, Store: store, Authority: auth, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if err := coord.CheckMutation(current); err != nil {
		t.Fatalf("current lease rejected: %v", err)
	}
	stale := current
	stale.Epoch = 1
	if !errors.Is(coord.CheckMutation(stale), ha.ErrStaleRound) {
		t.Fatal("stale epoch admitted")
	}
	future := current
	future.Epoch = 3
	if coord.CheckMutation(future) == nil {
		t.Fatal("uncommitted future epoch admitted")
	}
	other := current
	other.Node = "dgx"
	if coord.CheckMutation(other) == nil {
		t.Fatal("other owner admitted")
	}
	wrongCert := current
	wrongCert.QuasarCert, err = auth.CertifyLease(ctx, ha.Lease{Key: "another-service", Owner: ha.Member{ID: current.Node, Addr: current.Addr}, Round: 2})
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(coord.CheckMutation(wrongCert), quasarha.ErrCertInvalid) {
		t.Fatal("unrelated certificate admitted")
	}
	checkpoint := current
	checkpoint.QuasarCert, err = auth.CertifyCheckpoint(ctx, current.ToHaLease())
	if err != nil {
		t.Fatal(err)
	}
	if coord.CheckMutation(checkpoint) == nil {
		t.Fatal("checkpoint used as lease grant")
	}
	extended := current
	extended.ExpiresAt = now.Add(2 * time.Minute)
	if coord.CheckMutation(extended) == nil {
		t.Fatal("caller extended authoritative expiry")
	}
	store.SetAvailable(false)
	if coord.CheckMutation(current) == nil {
		t.Fatal("mutation admitted during store outage")
	}
	store.SetAvailable(true)
	now = current.ExpiresAt
	if coord.CheckMutation(current) == nil {
		t.Fatal("expired lease admitted")
	}
}

type fakeFenceRow struct {
	vals []any
	err  error
}

func (r fakeFenceRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	for i, d := range dest {
		switch p := d.(type) {
		case *uint64:
			*p = r.vals[i].(uint64)
		case *string:
			*p = r.vals[i].(string)
		case *int:
			*p = r.vals[i].(int)
		}
	}
	return nil
}

type fakeFenceDB struct {
	mu     sync.Mutex
	fences map[string]struct {
		epoch uint64
		owner string
	}
	lastFencedApp   string
	terminatedCount int
}

func newFakeFenceDB() *fakeFenceDB {
	return &fakeFenceDB{
		fences: make(map[string]struct {
			epoch uint64
			owner string
		}),
		terminatedCount: 3,
	}
}

func (db *fakeFenceDB) ExecContext(_ context.Context, _ string, _ ...any) (sql.Result, error) {
	return nil, nil
}

func (db *fakeFenceDB) QueryRowContext(_ context.Context, query string, args ...any) SQLRow {
	db.mu.Lock()
	defer db.mu.Unlock()

	switch query {
	case AdvanceFenceSQL():
		svc := args[0].(string)
		epoch := args[1].(uint64)
		owner := args[2].(string)
		cur, exists := db.fences[svc]
		if exists && cur.epoch >= epoch {
			return fakeFenceRow{err: sql.ErrNoRows}
		}
		db.fences[svc] = struct {
			epoch uint64
			owner string
		}{epoch: epoch, owner: owner}
		return fakeFenceRow{vals: []any{epoch, owner}}
	case AssertFenceEpochSQL():
		svc := args[0].(string)
		cur, exists := db.fences[svc]
		if !exists {
			return fakeFenceRow{err: sql.ErrNoRows}
		}
		return fakeFenceRow{vals: []any{cur.epoch, cur.owner}}
	case TerminateStaleWritersSQL():
		db.lastFencedApp = args[0].(string)
		return fakeFenceRow{vals: []any{db.terminatedCount}}
	default:
		return fakeFenceRow{err: fmt.Errorf("unexpected query: %s", query)}
	}
}

func TestSQLMutationBoundaryEpochFencing(t *testing.T) {
	var _ SQLMutationFencer = (*SQLCoordinator)(nil)

	// Verify DDL and SQL helper clauses.
	for _, want := range []string{"CREATE TABLE IF NOT EXISTS hanzo_ha_fence", "service TEXT PRIMARY KEY", "epoch BIGINT NOT NULL", "owner TEXT NOT NULL", "updated_at TIMESTAMPTZ NOT NULL"} {
		if !strings.Contains(FenceSchemaDDL, want) {
			t.Fatalf("FenceSchemaDDL missing %q", want)
		}
	}
	if !strings.Contains(AdvanceFenceSQL(), "WHERE hanzo_ha_fence.epoch < EXCLUDED.epoch") {
		t.Fatalf("AdvanceFenceSQL missing monotonic guard: %s", AdvanceFenceSQL())
	}
	if !strings.Contains(AssertFenceEpochSQL(), "FOR SHARE") {
		t.Fatalf("AssertFenceEpochSQL missing FOR SHARE lock: %s", AssertFenceEpochSQL())
	}
	if !strings.Contains(TerminateStaleWritersSQL(), "pg_terminate_backend(pid)") || !strings.Contains(TerminateStaleWritersSQL(), "application_name <> $1") {
		t.Fatalf("TerminateStaleWritersSQL missing termination predicate: %s", TerminateStaleWritersSQL())
	}

	ctx := context.Background()
	store := lease.NewMemoryStore("quorum")
	_, auth := buildTestAuthority(t, quasarha.DomainDataSQL, topology.ProfileCFT3)
	now := time.Date(2026, 12, 10, 6, 0, 0, 0, time.UTC)
	const service = "pg18-cloud"
	const key = "/hanzo/ha/pg/writer"

	coord, err := NewSQLCoordinator(SQLCoordinatorConfig{
		ServiceKey: key,
		Store:      store,
		Authority:  auth,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewSQLCoordinator: %v", err)
	}

	makeLease := func(node, addr string, epoch uint64) lease.WriterLease {
		wl := lease.WriterLease{
			Key:       key,
			Node:      node,
			Addr:      addr,
			Epoch:     epoch,
			ExpiresAt: now.Add(time.Minute),
		}
		cert, err := auth.CertifyLease(ctx, wl.ToHaLease())
		if err != nil {
			t.Fatalf("CertifyLease: %v", err)
		}
		wl.QuasarCert = cert
		return wl
	}

	db := newFakeFenceDB()
	l1 := makeLease("dgx", "10.0.0.19:5432", 1)
	ok, rev, err := store.Create(ctx, key, l1)
	if err != nil || !ok {
		t.Fatalf("seed lease epoch 1: ok=%t err=%v", ok, err)
	}

	// Uninitialized DB fence row must fail closed.
	if err := coord.EnforceMutationFence(ctx, db, service, l1); !errors.Is(err, ErrFenceEpochNotFound) {
		t.Fatalf("expected ErrFenceEpochNotFound before AdvanceFence, got %v", err)
	}

	// Monotonic advance to epoch 1 succeeds; duplicate advance to epoch 1 fails closed.
	if err := coord.AdvanceFence(ctx, db, service, l1); err != nil {
		t.Fatalf("AdvanceFence(1): %v", err)
	}
	if err := coord.AdvanceFence(ctx, db, service, l1); !errors.Is(err, ha.ErrStaleRound) {
		t.Fatalf("expected ErrStaleRound on duplicate epoch 1 advance, got %v", err)
	}

	// Mutation boundary admits valid epoch 1.
	if err := coord.EnforceMutationFence(ctx, db, service, l1); err != nil {
		t.Fatalf("EnforceMutationFence(1): %v", err)
	}

	// Store outage fails closed at the mutation boundary even while DB fence matches.
	store.SetAvailable(false)
	if err := coord.EnforceMutationFence(ctx, db, service, l1); err == nil {
		t.Fatal("expected EnforceMutationFence to fail closed during store outage")
	}
	store.SetAvailable(true)

	// Failover to epoch 2 on evo: DB fence advances monotonically to 2.
	l2 := makeLease("evo", "10.0.0.57:5432", 2)
	ok, _, err = store.CompareAndSwap(ctx, key, rev.ModRev, l2)
	if err != nil || !ok {
		t.Fatalf("CAS lease epoch 2: ok=%t err=%v", ok, err)
	}
	if err := coord.AdvanceFence(ctx, db, service, l2); err != nil {
		t.Fatalf("AdvanceFence(2): %v", err)
	}

	// Stale epoch 1 writer is rejected at mutation boundary; epoch 2 writer is admitted.
	if err := coord.EnforceMutationFence(ctx, db, service, l1); !errors.Is(err, ha.ErrStaleRound) {
		t.Fatalf("expected ErrStaleRound for stale epoch 1, got %v", err)
	}
	if err := coord.EnforceMutationFence(ctx, db, service, l2); err != nil {
		t.Fatalf("EnforceMutationFence(2): %v", err)
	}

	// Simulate DB already advanced ahead of lease store (e.g. out-of-band promotion to epoch 3).
	db.fences[service] = struct {
		epoch uint64
		owner string
	}{epoch: 3, owner: "van"}
	if err := coord.EnforceMutationFence(ctx, db, service, l2); !errors.Is(err, ha.ErrStaleRound) {
		t.Fatalf("expected ErrStaleRound when lease epoch 2 < DB fence epoch 3, got %v", err)
	}

	// Stale backend termination SQL executes with fenced application_name.
	n, err := coord.TerminateStaleBackends(ctx, db, "hanzo-writer-epoch-2")
	if err != nil || n != 3 || db.lastFencedApp != "hanzo-writer-epoch-2" {
		t.Fatalf("TerminateStaleBackends = (%d, %v) app=%q", n, err, db.lastFencedApp)
	}
	if _, err := coord.TerminateStaleBackends(ctx, db, ""); !errors.Is(err, lease.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for empty fencedAppName, got %v", err)
	}
}

type simKVCluster struct {
	mu    sync.RWMutex
	roles map[string]string
	alive map[string]bool
	hook  fakeKVHandoff
}

func (s *simKVCluster) ping(addr string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.alive[addr]
}

func (s *simKVCluster) roleCheck(addr string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.alive[addr] {
		return "", false
	}
	r, ok := s.roles[addr]
	return r, ok
}

func (s *simKVCluster) DemoteFormerMaster(_ context.Context, former, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hook.demoted = append(s.hook.demoted, former)
	if s.alive[former] {
		s.roles[former] = "replica"
	}
	return nil
}

func (s *simKVCluster) PromoteMaster(_ context.Context, cand string, _ int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hook.promoted = append(s.hook.promoted, cand)
	s.roles[cand] = "master"
	return nil
}

func TestKVCoordinatorNativeQuasarZeroSentinelFailoverAndLedger(t *testing.T) {
	ctx := context.Background()
	qs, err := lease.NewQuorumStore(topology.ProfileCFT3,
		lease.NewMemoryStore("evo"),
		lease.NewMemoryStore("dgx"),
		lease.NewMemoryStore("van"),
	)
	if err != nil {
		t.Fatalf("NewQuorumStore: %v", err)
	}
	voters, kvAuth := buildTestAuthority(t, quasarha.DomainDataKV, topology.ProfileCFT3)

	now := time.Date(2026, 12, 14, 15, 0, 0, 0, time.UTC)
	stateLedger, err := ledger.New(ledger.Config{
		Store: qs,
		Authorities: map[quasarha.Domain]*quasarha.Authority{
			quasarha.DomainDataKV: kvAuth,
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("ledger.New: %v", err)
	}

	sim := &simKVCluster{
		roles: map[string]string{
			"10.0.0.1:6379": "master",
			"10.0.0.2:6379": "replica",
			"10.0.0.3:6379": "replica",
		},
		alive: map[string]bool{
			"10.0.0.1:6379": true,
			"10.0.0.2:6379": true,
			"10.0.0.3:6379": true,
		},
	}

	candidates := []ha.Member{
		{ID: "evo", Addr: "10.0.0.1:6379"},
		{ID: "dgx", Addr: "10.0.0.2:6379"},
		{ID: "van", Addr: "10.0.0.3:6379"},
	}

	// Zero Redis Sentinels configured: strictly native Quasar + immutable ledger.
	kv, err := NewKVCoordinator(KVCoordinatorConfig{
		ServiceKey:         "/hanzo/ha/kv/native-master",
		MasterName:         "hanzo-kv-prod",
		Sentinels:          nil,
		NativeQuasar:       true,
		Candidates:         candidates,
		RoleCheckFn:        sim.roleCheck,
		PingKV:             sim.ping,
		Store:              qs,
		Authority:          kvAuth,
		Ledger:             stateLedger,
		MinReplicasToWrite: 1,
		HandoffHook:        sim,
		Now:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewKVCoordinator(NativeQuasar): %v", err)
	}
	if !kv.IsNativeQuasar() {
		t.Fatal("expected IsNativeQuasar() == true")
	}
	if _, _, err := kv.DiscoverSentinelMaster(); !errors.Is(err, ErrKVSentinelQuorumLost) {
		t.Fatalf("expected ErrKVSentinelQuorumLost with zero Sentinels, got %v", err)
	}

	// 1. Initial bootstrap election adopts live master evo at epoch 1 with Quasar ML-DSA-65 cert.
	l1, err := kv.ElectMaster(ctx, 2)
	if err != nil {
		t.Fatalf("ElectMaster(bootstrap): %v", err)
	}
	if l1.Node != "evo" || l1.Epoch != 1 || l1.QuasarCert == nil {
		t.Fatalf("unexpected bootstrap KV lease: %+v", l1)
	}

	// DiscoverNativeMaster confirms evo@1 without any Sentinel.
	m1, disc1, err := kv.DiscoverNativeMaster(ctx)
	if err != nil || m1.ID != "evo" || disc1.Epoch != 1 {
		t.Fatalf("DiscoverNativeMaster(1) = (%+v, %+v, %v)", m1, disc1, err)
	}

	// Re-running ElectMaster while evo is healthy & unexpired does not churn epoch.
	same, err := kv.ElectMaster(ctx, 2)
	if err != nil || same.Epoch != 1 || same.Node != "evo" {
		t.Fatalf("expected stable epoch 1 on healthy ElectMaster, got %+v err=%v", same, err)
	}

	// 2. Kill evo: DiscoverNativeMaster fails closed, ElectMaster fails over to healthy replica at epoch 2.
	sim.mu.Lock()
	sim.alive["10.0.0.1:6379"] = false
	sim.mu.Unlock()
	now = now.Add(5 * time.Second)

	if _, _, err := kv.DiscoverNativeMaster(ctx); !errors.Is(err, ErrKVNoHealthyMaster) {
		t.Fatalf("expected ErrKVNoHealthyMaster after master outage, got %v", err)
	}

	l2, err := kv.ElectMaster(ctx, 1)
	if err != nil {
		t.Fatalf("ElectMaster(failover): %v", err)
	}
	if l2.Node == "evo" || l2.Epoch != 2 || l2.QuasarCert == nil {
		t.Fatalf("unexpected failover KV lease: %+v", l2)
	}
	if len(sim.hook.demoted) != 1 || sim.hook.demoted[0] != "10.0.0.1:6379" {
		t.Fatalf("expected former master demotion, got %v", sim.hook.demoted)
	}

	// DiscoverNativeMaster now returns the newly promoted epoch-2 master.
	m2, disc2, err := kv.DiscoverNativeMaster(ctx)
	if err != nil || m2.ID != l2.Node || disc2.Epoch != 2 {
		t.Fatalf("DiscoverNativeMaster(2) = (%+v, %+v, %v)", m2, disc2, err)
	}

	// Stale epoch-1 master is fenced; epoch-2 master passes.
	if err := kv.VerifyMasterEpoch(l1); !errors.Is(err, ha.ErrStaleRound) {
		t.Fatalf("expected stale epoch 1 KV master rejected, got %v", err)
	}
	if err := kv.VerifyMasterEpoch(l2); err != nil {
		t.Fatalf("expected epoch 2 KV master admitted, got %v", err)
	}

	// 3. Lose Quasar voter quorum (only 1/3 voters online): next failover MUST fail closed!
	sim.mu.Lock()
	sim.alive[l2.Addr] = false
	sim.mu.Unlock()
	voters[1].SetOnline(false)
	voters[2].SetOnline(false)
	now = now.Add(5 * time.Second)

	if _, err := kv.ElectMaster(ctx, 1); !errors.Is(err, quasarha.ErrQuorumNotReached) {
		t.Fatalf("expected ErrQuorumNotReached under minority Quasar partition, got %v", err)
	}

	// 4. Verify the immutable Quasar ledger contains exact grant -> demote -> failover history.
	rep, err := stateLedger.Verify(ctx)
	if err != nil {
		t.Fatalf("stateLedger.Verify: %v", err)
	}
	if rep.Height != 3 || rep.BlocksVerified != 3 || rep.CertsVerified != 2 {
		t.Fatalf("unexpected KV ledger report: %+v", rep)
	}
	blocks, err := stateLedger.List(ctx, 1, 0)
	if err != nil || len(blocks) != 3 {
		t.Fatalf("stateLedger.List: len=%d err=%v", len(blocks), err)
	}
	if blocks[0].Action != ledger.ActionGrant || blocks[1].Action != ledger.ActionDemote || blocks[2].Action != ledger.ActionFailover {
		t.Fatalf("unexpected KV ledger actions: [%s, %s, %s]", blocks[0].Action, blocks[1].Action, blocks[2].Action)
	}
	if blocks[2].Metadata["mode"] != "native-quasar" {
		t.Fatalf("expected mode=native-quasar metadata, got %+v", blocks[2].Metadata)
	}

	st1, _, err := stateLedger.StateAt(ctx, 1)
	if err != nil || st1["/hanzo/ha/kv/native-master"].Owner != "evo" || st1["/hanzo/ha/kv/native-master"].Epoch != 1 {
		t.Fatalf("StateAt(1) = (%+v, %v)", st1, err)
	}
	st3, _, err := stateLedger.StateAt(ctx, 3)
	if err != nil || st3["/hanzo/ha/kv/native-master"].Owner != l2.Node || st3["/hanzo/ha/kv/native-master"].Epoch != 2 {
		t.Fatalf("StateAt(3) = (%+v, %v)", st3, err)
	}
}

type fakeSQLRejoiner struct {
	rejoined []string
}

func (r *fakeSQLRejoiner) ConfigureStandby(_ context.Context, nodeID string, _ lease.WriterLease) error {
	r.rejoined = append(r.rejoined, nodeID)
	return nil
}

func TestSQLCoordinatorRecordsCertifiedTransitionsInQuasarLedger(t *testing.T) {
	ctx := context.Background()
	qs, err := lease.NewQuorumStore(topology.ProfileCFT3,
		lease.NewMemoryStore("evo"),
		lease.NewMemoryStore("dgx"),
		lease.NewMemoryStore("van"),
	)
	if err != nil {
		t.Fatalf("NewQuorumStore: %v", err)
	}
	_, sqlAuth := buildTestAuthority(t, quasarha.DomainDataSQL, topology.ProfileCFT3)

	now := time.Date(2026, 12, 14, 16, 0, 0, 0, time.UTC)
	stateLedger, err := ledger.New(ledger.Config{
		Store: qs,
		Authorities: map[quasarha.Domain]*quasarha.Authority{
			quasarha.DomainDataSQL: sqlAuth,
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("ledger.New: %v", err)
	}

	pgExec := &fakeSQLExec{}
	fencer := &PostgresFencer{
		Connect: func(_ context.Context, _ string) (SQLExecutor, SQLExecutor, func(), error) {
			return pgExec, pgExec, nil, nil
		},
		Now: func() time.Time { return now },
	}
	promoter := &fakePromoter{}
	rejoiner := &fakeSQLRejoiner{}

	const key = "/hanzo/ha/pg/ledger-writer"
	coord, err := NewSQLCoordinator(SQLCoordinatorConfig{
		ServiceKey: key,
		Store:      qs,
		Authority:  sqlAuth,
		Ledger:     stateLedger,
		Fencer:     fencer,
		Promoter:   promoter,
		Durability: DurabilityPolicy{Mode: FinancialSyncStrict, MinSyncStandbys: 1},
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewSQLCoordinator: %v", err)
	}

	healthySync := ReplicationStatus{SynchronousCommitEnabled: true, SyncStandbysHealthy: 1}

	// 1. Bootstrap primary evo@1 -> appends certified grant block (height 1).
	res1, err := coord.Promote(ctx, ha.Member{ID: "evo", Addr: "10.0.0.1:5432"}, healthySync, nil)
	if err != nil || res1.Lease.Epoch != 1 {
		t.Fatalf("Promote(1): res=%+v err=%v", res1, err)
	}

	// 2. Failover to dgx@2 -> fences evo (height 2) and appends certified failover block (height 3).
	now = now.Add(5 * time.Second)
	res2, err := coord.Promote(ctx, ha.Member{ID: "dgx", Addr: "10.0.0.2:5432"}, healthySync, nil)
	if err != nil || res2.Lease.Epoch != 2 || res2.FencingProof == nil {
		t.Fatalf("Promote(2): res=%+v err=%v", res2, err)
	}

	// 3. Rejoin former primary evo as standby -> appends demote block (height 4) while preserving dgx@2 active.
	now = now.Add(5 * time.Second)
	cur, err := coord.RejoinAsStandby(ctx, ha.Member{ID: "evo", Addr: "10.0.0.1:5432"}, rejoiner)
	if err != nil || cur.Node != "dgx" || cur.Epoch != 2 || len(rejoiner.rejoined) != 1 {
		t.Fatalf("RejoinAsStandby: cur=%+v rejoined=%v err=%v", cur, rejoiner.rejoined, err)
	}

	// 4. Full fail-closed ledger verification and historical replay.
	rep, err := stateLedger.Verify(ctx)
	if err != nil {
		t.Fatalf("stateLedger.Verify: %v", err)
	}
	if rep.Height != 4 || rep.BlocksVerified != 4 || rep.CertsVerified != 2 {
		t.Fatalf("unexpected SQL ledger VerifyReport: %+v", rep)
	}
	if st := rep.CommittedStates[key]; st.Owner != "dgx" || st.Epoch != 2 {
		t.Fatalf("expected active SQL owner dgx@2 after standby rejoin, got %+v", st)
	}

	blocks, err := stateLedger.List(ctx, 1, 0)
	if err != nil || len(blocks) != 4 {
		t.Fatalf("stateLedger.List: len=%d err=%v", len(blocks), err)
	}
	wantActions := []string{ledger.ActionGrant, ledger.ActionFence, ledger.ActionFailover, ledger.ActionDemote}
	for i, want := range wantActions {
		if blocks[i].Action != want {
			t.Fatalf("block %d action = %q, want %q", i+1, blocks[i].Action, want)
		}
	}
	if blocks[1].Metadata["fencing_proof_hash"] != res2.FencingProof.ProofHash {
		t.Fatalf("fence block missing fencing_proof_hash: %+v", blocks[1].Metadata)
	}

	// Historical replay at height 1 -> evo@1; height 2 -> fenced (empty); height 3 & 4 -> dgx@2.
	st1, _, err := stateLedger.StateAt(ctx, 1)
	if err != nil || st1[key].Owner != "evo" || st1[key].Epoch != 1 {
		t.Fatalf("StateAt(1) = (%+v, %v)", st1, err)
	}
	st2, _, err := stateLedger.StateAt(ctx, 2)
	if err != nil || len(st2) != 0 {
		t.Fatalf("StateAt(2) expected fenced empty state, got (%+v, %v)", st2, err)
	}
	st4, _, err := stateLedger.StateAt(ctx, 4)
	if err != nil || st4[key].Owner != "dgx" || st4[key].Epoch != 2 {
		t.Fatalf("StateAt(4) = (%+v, %v)", st4, err)
	}
}
