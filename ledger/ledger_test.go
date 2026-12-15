// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package ledger

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"hanzo.ai/ha"
	"hanzo.ai/ha/lease"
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

// tamperStore wraps a lease.Store to allow tests to inject raw storage corruption
// (simulating Byzantine or disk-level tampering) and prove Verify fails closed.
type tamperStore struct {
	mu      sync.RWMutex
	records map[string]lease.Record
	rev     int64
}

func newTamperStore() *tamperStore {
	return &tamperStore{records: make(map[string]lease.Record)}
}

func (s *tamperStore) Get(_ context.Context, key string) (lease.Record, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.records[key]
	if !ok {
		return lease.Record{Exists: false}, nil
	}
	return rec, nil
}

func (s *tamperStore) Create(_ context.Context, key string, next lease.WriterLease) (bool, lease.Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, exists := s.records[key]; exists {
		return false, cur, nil
	}
	s.rev++
	next.Key = key
	rec := lease.Record{Lease: next, ModRev: s.rev, Exists: true}
	s.records[key] = rec
	return true, rec, nil
}

func (s *tamperStore) CompareAndSwap(_ context.Context, key string, expectedModRev int64, next lease.WriterLease) (bool, lease.Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, exists := s.records[key]
	if !exists {
		if expectedModRev != 0 {
			return false, lease.Record{Exists: false}, nil
		}
		s.rev++
		next.Key = key
		rec := lease.Record{Lease: next, ModRev: s.rev, Exists: true}
		s.records[key] = rec
		return true, rec, nil
	}
	if cur.ModRev != expectedModRev {
		return false, cur, nil
	}
	s.rev++
	next.Key = key
	rec := lease.Record{Lease: next, ModRev: s.rev, Exists: true}
	s.records[key] = rec
	return true, rec, nil
}

func (s *tamperStore) forceSetPayload(key, payload string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.records[key]
	rec.Lease.Payload = payload
	rec.Exists = true
	s.records[key] = rec
}

func (s *tamperStore) forceDelete(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.records, key)
}

func (s *tamperStore) clone() *tamperStore {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := &tamperStore{
		records: make(map[string]lease.Record, len(s.records)),
		rev:     s.rev,
	}
	for k, v := range s.records {
		cp.records[k] = v
	}
	return cp
}

func TestLedgerGenesisMultiDomainAndCreateOnlyImmutability(t *testing.T) {
	ctx := context.Background()
	store := lease.NewMemoryStore("ledger-test")
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	l, err := New(Config{
		Store: store,
		Now:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Empty ledger head & verification.
	head, err := l.Head(ctx)
	if err != nil || head.Height != 0 || head.BlockHash != GenesisPrevHash {
		t.Fatalf("empty Head = (%+v, %v)", head, err)
	}
	rep, err := l.Verify(ctx)
	if err != nil || rep.Height != 0 || rep.BlocksVerified != 0 {
		t.Fatalf("empty Verify = (%+v, %v)", rep, err)
	}

	// Block 1: Genesis SQL writer grant.
	b1, err := l.Append(ctx, Entry{
		Domain:   quasarha.DomainDataSQL,
		Key:      "/hanzo/ha/pg/writer",
		Action:   ActionGrant,
		Epoch:    1,
		Owner:    "evo",
		Addr:     "10.0.0.1:5432",
		Metadata: map[string]string{"cluster": "pg18-prod"},
	}, nil)
	if err != nil {
		t.Fatalf("Append(1): %v", err)
	}
	if b1.Height != 1 || b1.PrevHash != GenesisPrevHash || len(b1.BlockHash) != 64 || len(b1.StateRoot) != 64 {
		t.Fatalf("unexpected genesis block: %+v", b1)
	}
	if got, want := l.BlockKey(1), "/hanzo/ha/ledger/blocks/00000000000000000001"; got != want {
		t.Fatalf("BlockKey(1) = %q, want %q", got, want)
	}

	// Verify create-only immutability: attempting to Create block 1 again MUST fail.
	created, _, err := store.Create(ctx, l.BlockKey(1), lease.WriterLease{
		Key:     l.BlockKey(1),
		Node:    "attacker",
		Epoch:   1,
		Payload: `{"tampered":true}`,
	})
	if err != nil {
		t.Fatalf("store.Create unexpected error: %v", err)
	}
	if created {
		t.Fatal("expected create-only CAS to reject overwriting committed block 1")
	}

	// Block 2: KV master grant in a separate domain.
	now = now.Add(5 * time.Second)
	b2, err := l.Append(ctx, Entry{
		Domain: quasarha.DomainDataKV,
		Key:    "/hanzo/ha/kv/master",
		Action: ActionGrant,
		Epoch:  1,
		Owner:  "dgx",
		Addr:   "10.0.0.2:6379",
	}, nil)
	if err != nil {
		t.Fatalf("Append(2): %v", err)
	}
	if b2.Height != 2 || b2.PrevHash != b1.BlockHash {
		t.Fatalf("block 2 linkage mismatch: prev=%s want=%s", b2.PrevHash, b1.BlockHash)
	}

	// Block 3: Cloud singleton membership event.
	now = now.Add(5 * time.Second)
	b3, err := l.Append(ctx, Entry{
		Domain: quasarha.DomainCloud,
		Key:    "/hanzo/ha/cloud/billing",
		Action: ActionMembership,
		Epoch:  1,
		Owner:  "van",
		Addr:   "10.0.0.3:8080",
	}, nil)
	if err != nil {
		t.Fatalf("Append(3): %v", err)
	}
	if b3.Height != 3 || b3.PrevHash != b2.BlockHash {
		t.Fatalf("block 3 linkage mismatch: %+v", b3)
	}

	// Verify full chain.
	rep, err = l.Verify(ctx)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if rep.Height != 3 || rep.BlocksVerified != 3 || rep.ActiveKeys != 3 || rep.HeadHash != b3.BlockHash || rep.StateRoot != b3.StateRoot {
		t.Fatalf("unexpected VerifyReport: %+v", rep)
	}

	// List pagination.
	page, err := l.List(ctx, 2, 1)
	if err != nil || len(page) != 1 || page[0].Height != 2 || page[0].BlockHash != b2.BlockHash {
		t.Fatalf("List(2,1) = (%+v, %v)", page, err)
	}
	all, err := l.List(ctx, 0, 0)
	if err != nil || len(all) != 3 {
		t.Fatalf("List(0,0) len=%d err=%v", len(all), err)
	}
}

func TestLedgerQuasarMLDSA65CertVerificationAndEpochRules(t *testing.T) {
	ctx := context.Background()
	store := lease.NewMemoryStore("quasar-ledger")
	_, sqlAuth := buildTestAuthority(t, quasarha.DomainDataSQL, topology.ProfileCFT3)
	_, kvAuth := buildTestAuthority(t, quasarha.DomainDataKV, topology.ProfileCFT3)

	l, err := New(Config{
		Store: store,
		Authorities: map[quasarha.Domain]*quasarha.Authority{
			quasarha.DomainDataSQL: sqlAuth,
			quasarha.DomainDataKV:  kvAuth,
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Missing cert for configured domain MUST fail closed.
	if _, err := l.Append(ctx, Entry{
		Domain: quasarha.DomainDataSQL,
		Key:    "/hanzo/ha/pg/writer",
		Action: ActionGrant,
		Epoch:  1,
		Owner:  "evo",
		Addr:   "10.0.0.1:5432",
	}, nil); !errors.Is(err, ErrCertRequired) {
		t.Fatalf("expected ErrCertRequired, got %v", err)
	}

	// Certify valid SQL epoch 1 lease.
	sqlLease1 := ha.Lease{Key: "/hanzo/ha/pg/writer", Owner: ha.Member{ID: "evo", Addr: "10.0.0.1:5432"}, Round: 1}
	sqlCert1, err := sqlAuth.CertifyLease(ctx, sqlLease1)
	if err != nil {
		t.Fatalf("CertifyLease(sql1): %v", err)
	}

	// Cross-domain cert replay MUST fail closed.
	kvLease1 := ha.Lease{Key: "/hanzo/ha/pg/writer", Owner: ha.Member{ID: "evo", Addr: "10.0.0.1:5432"}, Round: 1}
	kvWrongDomainCert, err := kvAuth.CertifyLease(ctx, kvLease1)
	if err != nil {
		t.Fatalf("CertifyLease(kv): %v", err)
	}
	if _, err := l.Append(ctx, Entry{
		Domain: quasarha.DomainDataSQL,
		Key:    sqlLease1.Key,
		Action: ActionGrant,
		Epoch:  1,
		Owner:  "evo",
		Addr:   "10.0.0.1:5432",
	}, kvWrongDomainCert); !errors.Is(err, quasarha.ErrCertInvalid) {
		t.Fatalf("expected ErrCertInvalid on cross-domain cert, got %v", err)
	}

	// Checkpoint cert substituted for lease grant MUST fail closed.
	cpCert, err := sqlAuth.CertifyCheckpoint(ctx, sqlLease1)
	if err != nil {
		t.Fatalf("CertifyCheckpoint: %v", err)
	}
	if _, err := l.Append(ctx, Entry{
		Domain: quasarha.DomainDataSQL,
		Key:    sqlLease1.Key,
		Action: ActionGrant,
		Epoch:  1,
		Owner:  "evo",
		Addr:   "10.0.0.1:5432",
	}, cpCert); !errors.Is(err, quasarha.ErrCertInvalid) {
		t.Fatalf("expected ErrCertInvalid on checkpoint substitution, got %v", err)
	}

	// Valid SQL epoch 1 grant succeeds.
	if _, err := l.Append(ctx, Entry{
		Domain: quasarha.DomainDataSQL,
		Key:    sqlLease1.Key,
		Action: ActionGrant,
		Epoch:  1,
		Owner:  "evo",
		Addr:   "10.0.0.1:5432",
	}, sqlCert1); err != nil {
		t.Fatalf("Append(sql1): %v", err)
	}

	// Same-owner renewal at epoch 1 succeeds.
	if _, err := l.Append(ctx, Entry{
		Domain: quasarha.DomainDataSQL,
		Key:    sqlLease1.Key,
		Action: ActionRenew,
		Epoch:  1,
		Owner:  "evo",
		Addr:   "10.0.0.1:5432",
	}, sqlCert1); err != nil {
		t.Fatalf("Append(sql1 renew): %v", err)
	}

	// Owner change at same epoch 1 MUST be rejected as ErrEpochRegression.
	dgxEpoch1 := ha.Lease{Key: sqlLease1.Key, Owner: ha.Member{ID: "dgx", Addr: "10.0.0.2:5432"}, Round: 1}
	dgxCert1, err := sqlAuth.CertifyLease(ctx, dgxEpoch1)
	if err != nil {
		t.Fatalf("CertifyLease(dgx1): %v", err)
	}
	if _, err := l.Append(ctx, Entry{
		Domain: quasarha.DomainDataSQL,
		Key:    sqlLease1.Key,
		Action: ActionFailover,
		Epoch:  1,
		Owner:  "dgx",
		Addr:   "10.0.0.2:5432",
	}, dgxCert1); !errors.Is(err, ErrEpochRegression) {
		t.Fatalf("expected ErrEpochRegression on same-epoch owner change, got %v", err)
	}

	// Fence evo (allowed without cert), then failover to dgx at epoch 2 with cert.
	if _, err := l.Append(ctx, Entry{
		Domain:   quasarha.DomainDataSQL,
		Key:      sqlLease1.Key,
		Action:   ActionFence,
		Epoch:    1,
		Owner:    "evo",
		Addr:     "10.0.0.1:5432",
		Metadata: map[string]string{"proof": "sha256:abc"},
	}, nil); err != nil {
		t.Fatalf("Append(fence): %v", err)
	}

	sqlLease2 := ha.Lease{Key: sqlLease1.Key, Owner: ha.Member{ID: "dgx", Addr: "10.0.0.2:5432"}, Round: 2}
	sqlCert2, err := sqlAuth.CertifyLease(ctx, sqlLease2)
	if err != nil {
		t.Fatalf("CertifyLease(sql2): %v", err)
	}
	if _, err := l.Append(ctx, Entry{
		Domain: quasarha.DomainDataSQL,
		Key:    sqlLease2.Key,
		Action: ActionFailover,
		Epoch:  2,
		Owner:  "dgx",
		Addr:   "10.0.0.2:5432",
	}, sqlCert2); err != nil {
		t.Fatalf("Append(sql2 failover): %v", err)
	}

	// Regressive epoch 1 grant after epoch 2 MUST be rejected.
	if _, err := l.Append(ctx, Entry{
		Domain: quasarha.DomainDataSQL,
		Key:    sqlLease1.Key,
		Action: ActionGrant,
		Epoch:  1,
		Owner:  "evo",
		Addr:   "10.0.0.1:5432",
	}, sqlCert1); !errors.Is(err, ErrEpochRegression) {
		t.Fatalf("expected ErrEpochRegression on regressive epoch 1 < 2, got %v", err)
	}

	// Demote former primary evo (epoch 1 < active epoch 2) MUST be allowed and preserve dgx as active!
	if _, err := l.Append(ctx, Entry{
		Domain: quasarha.DomainDataSQL,
		Key:    sqlLease1.Key,
		Action: ActionDemote,
		Epoch:  1,
		Owner:  "evo",
		Addr:   "10.0.0.1:5432",
	}, nil); err != nil {
		t.Fatalf("Append(demote former primary): %v", err)
	}

	rep, err := l.Verify(ctx)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if rep.BlocksVerified != 5 || rep.CertsVerified != 3 {
		t.Fatalf("unexpected verify counts: %+v", rep)
	}
	if st := rep.CommittedStates[sqlLease2.Key]; st.Owner != "dgx" || st.Epoch != 2 {
		t.Fatalf("expected active SQL owner dgx@2 after demoting evo, got %+v", st)
	}
}

func TestLedgerTamperDetectionFailClosed(t *testing.T) {
	ctx := context.Background()
	baseStore := newTamperStore()
	_, sqlAuth := buildTestAuthority(t, quasarha.DomainDataSQL, topology.ProfileCFT3)
	auths := map[quasarha.Domain]*quasarha.Authority{quasarha.DomainDataSQL: sqlAuth}

	l, err := New(Config{Store: baseStore, Authorities: auths})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	l1 := ha.Lease{Key: "/hanzo/ha/pg/writer", Owner: ha.Member{ID: "evo", Addr: "10.0.0.1:5432"}, Round: 1}
	c1, err := sqlAuth.CertifyLease(ctx, l1)
	if err != nil {
		t.Fatal(err)
	}
	b1, err := l.Append(ctx, Entry{
		Domain: quasarha.DomainDataSQL, Key: l1.Key, Action: ActionGrant, Epoch: 1, Owner: "evo", Addr: "10.0.0.1:5432",
	}, c1)
	if err != nil {
		t.Fatal(err)
	}

	l2 := ha.Lease{Key: "/hanzo/ha/pg/writer", Owner: ha.Member{ID: "dgx", Addr: "10.0.0.2:5432"}, Round: 2}
	c2, err := sqlAuth.CertifyLease(ctx, l2)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := l.Append(ctx, Entry{
		Domain: quasarha.DomainDataSQL, Key: l2.Key, Action: ActionFailover, Epoch: 2, Owner: "dgx", Addr: "10.0.0.2:5432",
	}, c2)
	if err != nil {
		t.Fatal(err)
	}

	// Sanity check clean chain passes.
	if _, err := l.Verify(ctx); err != nil {
		t.Fatalf("clean Verify failed: %v", err)
	}

	// 1. Modified BlockHash on block 1.
	t.Run("modified_block_hash", func(t *testing.T) {
		ts := baseStore.clone()
		tampered := b1
		tampered.BlockHash = "deadbeef" + b1.BlockHash[8:]
		raw, _ := json.Marshal(tampered)
		ts.forceSetPayload(l.BlockKey(1), string(raw))

		v, _ := New(Config{Store: ts, Authorities: auths})
		if _, err := v.Verify(ctx); !errors.Is(err, ErrIntegrityFailure) {
			t.Fatalf("expected ErrIntegrityFailure for modified block hash, got %v", err)
		}
	})

	// 2. Modified PrevHash on block 2.
	t.Run("modified_prev_hash", func(t *testing.T) {
		ts := baseStore.clone()
		tampered := b2
		tampered.PrevHash = GenesisPrevHash
		tampered.BlockHash = ComputeBlockHash(tampered)
		raw, _ := json.Marshal(tampered)
		ts.forceSetPayload(l.BlockKey(2), string(raw))

		v, _ := New(Config{Store: ts, Authorities: auths})
		if _, err := v.Verify(ctx); !errors.Is(err, ErrIntegrityFailure) {
			t.Fatalf("expected ErrIntegrityFailure for modified prev hash, got %v", err)
		}
	})

	// 3. Modified StateRoot on block 2.
	t.Run("modified_state_root", func(t *testing.T) {
		ts := baseStore.clone()
		tampered := b2
		tampered.StateRoot = "ffffffff" + b2.StateRoot[8:]
		tampered.BlockHash = ComputeBlockHash(tampered)
		raw, _ := json.Marshal(tampered)
		ts.forceSetPayload(l.BlockKey(2), string(raw))

		headRaw, _ := json.Marshal(Head{Height: 2, BlockHash: tampered.BlockHash, StateRoot: tampered.StateRoot})
		ts.forceSetPayload(l.HeadKey(), string(headRaw))

		v, _ := New(Config{Store: ts, Authorities: auths})
		if _, err := v.Verify(ctx); !errors.Is(err, ErrIntegrityFailure) {
			t.Fatalf("expected ErrIntegrityFailure for modified state root, got %v", err)
		}
	})

	// 4. Forged ML-DSA-65 signature inside QuasarCert (even after attacker recomputes BlockHash + Head!).
	t.Run("forged_quasar_cert", func(t *testing.T) {
		ts := baseStore.clone()
		// Deep-copy b2 via JSON so we don't mutate b2's cert in place.
		origBytes, _ := json.Marshal(b2)
		var tampered Block
		_ = json.Unmarshal(origBytes, &tampered)
		tampered.QuasarCert.Cert.Signers[0].Signature[0] ^= 0xFF
		tampered.BlockHash = ComputeBlockHash(tampered)
		raw, _ := json.Marshal(tampered)
		ts.forceSetPayload(l.BlockKey(2), string(raw))

		headRaw, _ := json.Marshal(Head{Height: 2, BlockHash: tampered.BlockHash, StateRoot: tampered.StateRoot})
		ts.forceSetPayload(l.HeadKey(), string(headRaw))

		v, _ := New(Config{Store: ts, Authorities: auths})
		if _, err := v.Verify(ctx); !errors.Is(err, quasarha.ErrCertInvalid) {
			t.Fatalf("expected ErrCertInvalid for forged ML-DSA-65 cert, got %v", err)
		}
	})

	// 5. Missing block in chain.
	t.Run("missing_block", func(t *testing.T) {
		ts := baseStore.clone()
		ts.forceDelete(l.BlockKey(1))

		v, _ := New(Config{Store: ts, Authorities: auths})
		if _, err := v.Verify(ctx); !errors.Is(err, ErrMissingBlock) {
			t.Fatalf("expected ErrMissingBlock, got %v", err)
		}
	})

	// 6. Tampered head pointer.
	t.Run("tampered_head", func(t *testing.T) {
		ts := baseStore.clone()
		headRaw, _ := json.Marshal(Head{Height: 2, BlockHash: GenesisPrevHash, StateRoot: b2.StateRoot})
		ts.forceSetPayload(l.HeadKey(), string(headRaw))

		v, _ := New(Config{Store: ts, Authorities: auths})
		if _, err := v.Verify(ctx); !errors.Is(err, ErrIntegrityFailure) {
			t.Fatalf("expected ErrIntegrityFailure for tampered head, got %v", err)
		}
	})
}

func TestLedgerHistoricalStateAtReplay(t *testing.T) {
	ctx := context.Background()
	store := lease.NewMemoryStore("history")
	l, err := New(Config{Store: store})
	if err != nil {
		t.Fatal(err)
	}

	b1, err := l.Append(ctx, Entry{Domain: quasarha.DomainDataSQL, Key: "/pg", Action: ActionGrant, Epoch: 1, Owner: "evo", Addr: "10.0.0.1:5432"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := l.Append(ctx, Entry{Domain: quasarha.DomainDataKV, Key: "/kv", Action: ActionGrant, Epoch: 1, Owner: "dgx", Addr: "10.0.0.2:6379"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	b3, err := l.Append(ctx, Entry{Domain: quasarha.DomainDataSQL, Key: "/pg", Action: ActionFence, Epoch: 1, Owner: "evo", Addr: "10.0.0.1:5432"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	b4, err := l.Append(ctx, Entry{Domain: quasarha.DomainDataSQL, Key: "/pg", Action: ActionFailover, Epoch: 2, Owner: "van", Addr: "10.0.0.3:5432"}, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Height 0: empty state.
	st0, root0, err := l.StateAt(ctx, 0)
	if err != nil || len(st0) != 0 || root0 != ComputeStateRoot(nil) {
		t.Fatalf("StateAt(0) = (%+v, %s, %v)", st0, root0, err)
	}

	// Height 1: only /pg -> evo@1.
	st1, root1, err := l.StateAt(ctx, 1)
	if err != nil || len(st1) != 1 || st1["/pg"].Owner != "evo" || root1 != b1.StateRoot {
		t.Fatalf("StateAt(1) = (%+v, %s, %v) want root %s", st1, root1, err, b1.StateRoot)
	}

	// Height 2: /pg -> evo@1, /kv -> dgx@1.
	st2, root2, err := l.StateAt(ctx, 2)
	if err != nil || len(st2) != 2 || st2["/kv"].Owner != "dgx" || root2 != b2.StateRoot {
		t.Fatalf("StateAt(2) = (%+v, %s, %v) want root %s", st2, root2, err, b2.StateRoot)
	}

	// Height 3: /pg fenced (removed from active writers), /kv -> dgx@1.
	st3, root3, err := l.StateAt(ctx, 3)
	if err != nil || len(st3) != 1 {
		t.Fatalf("StateAt(3) = (%+v, %s, %v)", st3, root3, err)
	}
	if _, hasPG := st3["/pg"]; hasPG || root3 != b3.StateRoot {
		t.Fatalf("expected /pg removed at height 3 and root=%s, got st=%+v root=%s", b3.StateRoot, st3, root3)
	}

	// Height 4: /pg -> van@2, /kv -> dgx@1.
	st4, root4, err := l.StateAt(ctx, 4)
	if err != nil || len(st4) != 2 || st4["/pg"].Owner != "van" || st4["/pg"].Epoch != 2 || root4 != b4.StateRoot {
		t.Fatalf("StateAt(4) = (%+v, %s, %v) want root %s", st4, root4, err, b4.StateRoot)
	}

	// Out-of-range height fails closed.
	if _, _, err := l.StateAt(ctx, 5); !errors.Is(err, ErrInvalidHeight) {
		t.Fatalf("expected ErrInvalidHeight for height 5, got %v", err)
	}
}

func TestLedgerConcurrentAppendSerialization(t *testing.T) {
	ctx := context.Background()
	qs, err := lease.NewQuorumStore(topology.ProfileCFT3,
		lease.NewMemoryStore("evo"),
		lease.NewMemoryStore("dgx"),
		lease.NewMemoryStore("van"),
	)
	if err != nil {
		t.Fatalf("NewQuorumStore: %v", err)
	}

	// Use 3 independent Ledger instances sharing the same QuorumStore AND
	// multiple goroutines per Ledger to test both in-process mutex serialization
	// and cross-instance CAS conflict resolution under -race.
	ledgers := make([]*Ledger, 3)
	for i := range ledgers {
		l, err := New(Config{Store: qs})
		if err != nil {
			t.Fatalf("New(%d): %v", i, err)
		}
		ledgers[i] = l
	}

	const workers = 6
	const perWorker = 8
	var (
		wg      sync.WaitGroup
		errMu   sync.Mutex
		errs    []error
		heights sync.Map
	)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			l := ledgers[workerID%len(ledgers)]
			key := fmt.Sprintf("/hanzo/ha/svc/worker-%d", workerID)
			for i := 1; i <= perWorker; i++ {
				blk, err := l.Append(ctx, Entry{
					Domain: quasarha.DomainCloud,
					Key:    key,
					Action: ActionGrant,
					Epoch:  uint64(i),
					Owner:  fmt.Sprintf("node-%d", workerID),
					Addr:   fmt.Sprintf("10.0.0.%d:8080", workerID+1),
				}, nil)
				if err != nil {
					errMu.Lock()
					errs = append(errs, fmt.Errorf("worker %d iter %d: %w", workerID, i, err))
					errMu.Unlock()
					return
				}
				if _, dup := heights.LoadOrStore(blk.Height, true); dup {
					errMu.Lock()
					errs = append(errs, fmt.Errorf("duplicate committed height %d", blk.Height))
					errMu.Unlock()
					return
				}
			}
		}(w)
	}
	wg.Wait()

	if len(errs) > 0 {
		t.Fatalf("concurrent append errors (%d): %v", len(errs), errs[0])
	}

	wantTotal := uint64(workers * perWorker)
	rep, err := ledgers[0].Verify(ctx)
	if err != nil {
		t.Fatalf("Verify after concurrent appends: %v", err)
	}
	if rep.Height != wantTotal || rep.BlocksVerified != wantTotal || rep.ActiveKeys != workers {
		t.Fatalf("unexpected report after concurrent appends: %+v (want height=%d keys=%d)", rep, wantTotal, workers)
	}
}
