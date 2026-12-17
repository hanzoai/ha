// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package adapters

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"hanzo.ai/ha"
	"hanzo.ai/ha/lease"
	"hanzo.ai/ha/quasarha"
	"hanzo.ai/ha/topology"
)

func buildSharedVoterSet(t *testing.T, profile topology.QuorumProfile) ([]*quasarha.LocalVoter, []quasarha.VoterSigner) {
	t.Helper()
	locals := make([]*quasarha.LocalVoter, profile.Voters)
	signers := make([]quasarha.VoterSigner, profile.Voters)
	for i := 0; i < profile.Voters; i++ {
		v, err := quasarha.GenerateVoter(fmt.Sprintf("quasar-node-%d", i+1), fmt.Sprintf("zone-%d", i+1), 1)
		if err != nil {
			t.Fatalf("GenerateVoter(%d): %v", i+1, err)
		}
		locals[i] = v
		signers[i] = v
	}
	return locals, signers
}

func TestCanonicalDataPlanesRegistryAndDomainIsolation(t *testing.T) {
	planes := CanonicalDataPlanes()
	if len(planes) != 4 {
		t.Fatalf("expected 4 canonical data planes, got %d", len(planes))
	}

	want := []DataPlaneSpec{
		{Name: "sql", Domain: quasarha.DomainDataSQL, LeaseKey: "/hanzo/ha/pg/writer", ZAPPort: 9651},
		{Name: "kv", Domain: quasarha.DomainDataKV, LeaseKey: "/hanzo/ha/kv/master", ZAPPort: 9653},
		{Name: "s3", Domain: quasarha.DomainDataS3, LeaseKey: "/hanzo/ha/s3/master", ZAPPort: 18901},
		{Name: "datastore", Domain: quasarha.DomainDataDatastore, LeaseKey: "/hanzo/ha/datastore/writer", ZAPPort: 9996},
	}

	seenChainIDs := make(map[uint32]string, len(planes))
	seenKeys := make(map[string]string, len(planes))
	seenPorts := make(map[int]string, len(planes))

	for i, w := range want {
		got := planes[i]
		if got != w {
			t.Fatalf("plane[%d] = %+v, want %+v", i, got, w)
		}
		cid := got.ChainID()
		if cid == 0 {
			t.Fatalf("plane %q has zero ChainID", got.Name)
		}
		if prev, dup := seenChainIDs[cid]; dup {
			t.Fatalf("ChainID collision %#x between %q and %q", cid, prev, got.Name)
		}
		seenChainIDs[cid] = got.Name

		if prev, dup := seenKeys[got.LeaseKey]; dup {
			t.Fatalf("LeaseKey collision %q between %q and %q", got.LeaseKey, prev, got.Name)
		}
		seenKeys[got.LeaseKey] = got.Name

		if prev, dup := seenPorts[got.ZAPPort]; dup {
			t.Fatalf("ZAPPort collision %d between %q and %q", got.ZAPPort, prev, got.Name)
		}
		seenPorts[got.ZAPPort] = got.Name

		byName, ok := DataPlaneByName(got.Name)
		if !ok || byName != w {
			t.Fatalf("DataPlaneByName(%q) = (%+v, %t), want (%+v, true)", got.Name, byName, ok, w)
		}
		byDom, ok := DataPlaneByDomain(got.Domain)
		if !ok || byDom != w {
			t.Fatalf("DataPlaneByDomain(%q) = (%+v, %t), want (%+v, true)", got.Domain, byDom, ok, w)
		}
	}

	// Verify CanonicalDataPlanes returns a defensive copy.
	planes[0].Name = "mutated"
	if again, ok := DataPlaneByName("sql"); !ok || again.Name != "sql" {
		t.Fatalf("CanonicalDataPlanes returned mutable internal slice: %+v", again)
	}
}

func TestCanonicalNetworkPlanesAllNineDistinctAndCrossDomainNoReplay(t *testing.T) {
	ctx := context.Background()
	planes := CanonicalNetworkPlanes()
	if len(planes) != 9 {
		t.Fatalf("expected 9 canonical network planes, got %d", len(planes))
	}

	want := []struct {
		spec    DataPlaneSpec
		chainID uint32
	}{
		{DataPlaneSpec{Name: "sql", Domain: quasarha.DomainDataSQL, LeaseKey: "/hanzo/ha/pg/writer", ZAPPort: 9651}, 0x48410003},
		{DataPlaneSpec{Name: "kv", Domain: quasarha.DomainDataKV, LeaseKey: "/hanzo/ha/kv/master", ZAPPort: 9653}, 0x48410004},
		{DataPlaneSpec{Name: "s3", Domain: quasarha.DomainDataS3, LeaseKey: "/hanzo/ha/s3/master", ZAPPort: 18901}, 0x48410005},
		{DataPlaneSpec{Name: "datastore", Domain: quasarha.DomainDataDatastore, LeaseKey: "/hanzo/ha/datastore/writer", ZAPPort: 9996}, 0x48410006},
		{DataPlaneSpec{Name: "pubsub", Domain: quasarha.DomainPubSub, LeaseKey: "/hanzo/ha/pubsub/leader", ZAPPort: 4222}, 0x4841000B},
		{DataPlaneSpec{Name: "git", Domain: quasarha.DomainGit, LeaseKey: "/hanzo/ha/git/writer", ZAPPort: 3030}, 0x48410009},
		{DataPlaneSpec{Name: "zt", Domain: quasarha.DomainZT, LeaseKey: "/hanzo/ha/zt/controller", ZAPPort: 1280}, 0x4841000A},
		{DataPlaneSpec{Name: "cd", Domain: quasarha.DomainCD, LeaseKey: "/hanzo/ha/cd/controller", ZAPPort: 8081}, 0x4841000C},
		{DataPlaneSpec{Name: "bridge", Domain: quasarha.DomainBridge, LeaseKey: "/hanzo/ha/bridge/writer", ZAPPort: 9658}, 0x4841000D},
	}

	seenChainIDs := make(map[uint32]string, len(planes))
	seenKeys := make(map[string]string, len(planes))
	seenPorts := make(map[int]string, len(planes))
	seenDomains := make(map[quasarha.Domain]string, len(planes))

	for i, w := range want {
		got := planes[i]
		if got != w.spec {
			t.Fatalf("networkPlane[%d] = %+v, want %+v", i, got, w.spec)
		}
		cid := got.ChainID()
		if cid != w.chainID {
			t.Fatalf("plane %q ChainID = %#x, want %#x", got.Name, cid, w.chainID)
		}
		if prev, dup := seenChainIDs[cid]; dup {
			t.Fatalf("ChainID collision %#x between %q and %q", cid, prev, got.Name)
		}
		seenChainIDs[cid] = got.Name

		if prev, dup := seenKeys[got.LeaseKey]; dup {
			t.Fatalf("LeaseKey collision %q between %q and %q", got.LeaseKey, prev, got.Name)
		}
		seenKeys[got.LeaseKey] = got.Name

		if prev, dup := seenPorts[got.ZAPPort]; dup {
			t.Fatalf("ZAPPort collision %d between %q and %q", got.ZAPPort, prev, got.Name)
		}
		seenPorts[got.ZAPPort] = got.Name

		if prev, dup := seenDomains[got.Domain]; dup {
			t.Fatalf("Domain collision %q between %q and %q", got.Domain, prev, got.Name)
		}
		seenDomains[got.Domain] = got.Name

		byName, ok := NetworkPlaneByName("  " + got.Name + " ")
		if !ok || byName != w.spec {
			t.Fatalf("NetworkPlaneByName(%q) = (%+v, %t), want (%+v, true)", got.Name, byName, ok, w.spec)
		}
		byDom, ok := NetworkPlaneByDomain(got.Domain)
		if !ok || byDom != w.spec {
			t.Fatalf("NetworkPlaneByDomain(%q) = (%+v, %t), want (%+v, true)", got.Domain, byDom, ok, w.spec)
		}
	}

	// Backward compatibility: DataPlaneByName remains scoped to the 4 core data planes.
	for _, nonCore := range []string{"pubsub", "git", "zt", "cd", "bridge"} {
		if _, ok := DataPlaneByName(nonCore); ok {
			t.Fatalf("DataPlaneByName(%q) unexpectedly matched non-core plane", nonCore)
		}
	}

	// Verify defensive copy immutability.
	planes[4].Name = "mutated"
	if again, ok := NetworkPlaneByName("pubsub"); !ok || again.Name != "pubsub" {
		t.Fatalf("CanonicalNetworkPlanes returned mutable internal slice: %+v", again)
	}

	// Shared Quasar ML-DSA-65 voter set across all 9 network planes on one QuorumStore:
	// certify all 9 planes concurrently under -race and verify full 9x9 cross-domain non-replay.
	_, signers := buildSharedVoterSet(t, topology.ProfileCFT3)
	qs, err := lease.NewQuorumStore(topology.ProfileCFT3,
		lease.NewMemoryStore("evo"),
		lease.NewMemoryStore("dgx"),
		lease.NewMemoryStore("van"),
	)
	if err != nil {
		t.Fatalf("NewQuorumStore: %v", err)
	}

	freshPlanes := CanonicalNetworkPlanes()
	auths := make(map[string]*quasarha.Authority, len(freshPlanes))
	for _, p := range freshPlanes {
		auth, err := quasarha.NewAuthority(quasarha.AuthorityConfig{
			Domain:  p.Domain,
			Profile: topology.ProfileCFT3,
			Voters:  signers,
		})
		if err != nil {
			t.Fatalf("NewAuthority(%s): %v", p.Name, err)
		}
		auths[p.Name] = auth
	}

	// Cross-domain wiring into NewElector must fail closed on new planes too.
	gitSpec, _ := NetworkPlaneByName("git")
	if _, err := gitSpec.NewElector(qs, ha.Member{ID: "evo", Addr: "10.0.0.1:3030"}, nil, auths["bridge"]); !errors.Is(err, quasarha.ErrCertInvalid) {
		t.Fatalf("expected ErrCertInvalid on git elector with bridge authority, got %v", err)
	}

	var (
		mu    sync.Mutex
		certs = make(map[string]*quasarha.LeaseCertificate, len(freshPlanes))
		wg    sync.WaitGroup
	)
	for _, p := range freshPlanes {
		wg.Add(1)
		go func(spec DataPlaneSpec) {
			defer wg.Done()
			self := ha.Member{ID: "evo", Addr: fmt.Sprintf("10.0.0.1:%d", spec.ZAPPort)}
			el, err := spec.NewElector(qs, self, []ha.Member{self}, auths[spec.Name])
			if err != nil {
				t.Errorf("NewElector(%s): %v", spec.Name, err)
				return
			}
			dec, err := el.Reconcile(ctx)
			if err != nil || !dec.WriteAuthorized || dec.Lease.Epoch != 1 || dec.Lease.QuasarCert == nil {
				t.Errorf("Reconcile(%s): dec=%+v err=%v", spec.Name, dec, err)
				return
			}
			mu.Lock()
			certs[spec.Name] = dec.Lease.QuasarCert
			mu.Unlock()
		}(p)
	}
	wg.Wait()

	if len(certs) != len(freshPlanes) {
		t.Fatalf("expected %d certified network plane leases, got %d", len(freshPlanes), len(certs))
	}

	// 9x9 matrix: every cert verifies ONLY under its own domain and FAILS CLOSED under all 8 other domains.
	for _, src := range freshPlanes {
		for _, dst := range freshPlanes {
			err := auths[dst.Name].VerifyLeaseCert(certs[src.Name])
			if src.Name == dst.Name {
				if err != nil {
					t.Fatalf("same-domain VerifyLeaseCert(%s) failed: %v", src.Name, err)
				}
			} else if !errors.Is(err, quasarha.ErrCertInvalid) {
				t.Fatalf("cross-domain replay %s -> %s was NOT rejected: got %v", src.Name, dst.Name, err)
			}
		}
	}
}

func TestUnifiedFourDataPlanesSharedQuasarAuthorityAndCrossDomainNoReplay(t *testing.T) {
	ctx := context.Background()
	_, signers := buildSharedVoterSet(t, topology.ProfileCFT3)

	qs, err := lease.NewQuorumStore(topology.ProfileCFT3,
		lease.NewMemoryStore("evo"),
		lease.NewMemoryStore("dgx"),
		lease.NewMemoryStore("van"),
	)
	if err != nil {
		t.Fatalf("NewQuorumStore: %v", err)
	}

	planes := CanonicalDataPlanes()
	auths := make(map[string]*quasarha.Authority, len(planes))
	for _, p := range planes {
		auth, err := quasarha.NewAuthority(quasarha.AuthorityConfig{
			Domain:  p.Domain,
			Profile: topology.ProfileCFT3,
			Voters:  signers,
		})
		if err != nil {
			t.Fatalf("NewAuthority(%s): %v", p.Name, err)
		}
		auths[p.Name] = auth
	}

	// Verify DataPlaneSpec.NewElector rejects cross-domain authority wiring.
	sqlSpec, _ := DataPlaneByName("sql")
	if _, err := sqlSpec.NewElector(qs, ha.Member{ID: "evo", Addr: "10.0.0.1:5432"}, nil, auths["kv"]); !errors.Is(err, quasarha.ErrCertInvalid) {
		t.Fatalf("expected ErrCertInvalid on mismatched domain in DataPlaneSpec.NewElector, got %v", err)
	}

	// Certify a lease for each of the 4 canonical data planes using the shared voter set.
	certs := make(map[string]*quasarha.LeaseCertificate, len(planes))
	leases := make(map[string]lease.WriterLease, len(planes))
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)

	for _, p := range planes {
		self := ha.Member{ID: "evo", Addr: fmt.Sprintf("10.0.0.1:%d", p.ZAPPort)}
		el, err := p.NewElector(qs, self, []ha.Member{self}, auths[p.Name])
		if err != nil {
			t.Fatalf("NewElector(%s): %v", p.Name, err)
		}
		dec, err := el.Reconcile(ctx)
		if err != nil || !dec.WriteAuthorized || dec.Lease.Epoch != 1 || dec.Lease.QuasarCert == nil {
			t.Fatalf("Reconcile(%s): dec=%+v err=%v", p.Name, dec, err)
		}
		certs[p.Name] = dec.Lease.QuasarCert
		leases[p.Name] = dec.Lease
	}

	// Every cert MUST verify under its own domain and FAIL under all 3 other domains!
	for _, src := range planes {
		for _, dst := range planes {
			err := auths[dst.Name].VerifyLeaseCert(certs[src.Name])
			if src.Name == dst.Name {
				if err != nil {
					t.Fatalf("same-domain VerifyLeaseCert(%s) failed: %v", src.Name, err)
				}
			} else {
				if !errors.Is(err, quasarha.ErrCertInvalid) {
					t.Fatalf("cross-domain replay %s -> %s was NOT rejected: got %v", src.Name, dst.Name, err)
				}
			}
		}
	}

	// Wire all 4 coordinators and verify coordinator-level cross-domain replay rejection.
	sqlCoord, err := NewSQLCoordinator(SQLCoordinatorConfig{
		ServiceKey: sqlSpec.LeaseKey,
		Store:      qs,
		Authority:  auths["sql"],
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewSQLCoordinator: %v", err)
	}
	kvSpec, _ := DataPlaneByName("kv")
	kvCoord, err := NewKVCoordinator(KVCoordinatorConfig{
		ServiceKey:   kvSpec.LeaseKey,
		StrictQuasar: true,
		Store:        qs,
		Authority:    auths["kv"],
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewKVCoordinator: %v", err)
	}
	s3Spec, _ := DataPlaneByName("s3")
	s3El, err := s3Spec.NewElector(qs, ha.Member{ID: "evo", Addr: "10.0.0.1:18901"}, nil, auths["s3"])
	if err != nil {
		t.Fatalf("s3 elector: %v", err)
	}
	s3Coord, err := NewS3Coordinator(s3El, auths["s3"])
	if err != nil {
		t.Fatalf("NewS3Coordinator: %v", err)
	}
	dsSpec, _ := DataPlaneByName("datastore")
	dsEl, err := dsSpec.NewElector(qs, ha.Member{ID: "evo", Addr: "10.0.0.1:9996"}, nil, auths["datastore"])
	if err != nil {
		t.Fatalf("ds elector: %v", err)
	}
	dsCoord, err := NewDatastoreCoordinator(dsEl, auths["datastore"])
	if err != nil {
		t.Fatalf("NewDatastoreCoordinator: %v", err)
	}

	// Cross-domain cert injection into each coordinator must fail closed.
	forgedSQL := leases["sql"]
	forgedSQL.QuasarCert = certs["kv"]
	if err := sqlCoord.CheckMutationContext(ctx, forgedSQL); !errors.Is(err, quasarha.ErrCertInvalid) {
		t.Fatalf("SQLCoordinator accepted KV cert: %v", err)
	}
	forgedKV := leases["kv"]
	forgedKV.QuasarCert = certs["s3"]
	if err := kvCoord.VerifyMasterEpoch(forgedKV); !errors.Is(err, quasarha.ErrCertInvalid) {
		t.Fatalf("KVCoordinator accepted S3 cert: %v", err)
	}
	forgedS3 := leases["s3"]
	forgedS3.QuasarCert = certs["datastore"]
	if err := s3Coord.VerifyMetadataWrite(forgedS3); !errors.Is(err, quasarha.ErrCertInvalid) {
		t.Fatalf("S3Coordinator accepted Datastore cert: %v", err)
	}
	forgedDS := leases["datastore"]
	forgedDS.QuasarCert = certs["sql"]
	if err := dsCoord.FenceDDL(forgedDS); !errors.Is(err, quasarha.ErrCertInvalid) {
		t.Fatalf("DatastoreCoordinator accepted SQL cert: %v", err)
	}
}

func TestKVCoordinatorStrictQuasarRejectsSentinelAndFailsOverCleanly(t *testing.T) {
	ctx := context.Background()
	qs, err := lease.NewQuorumStore(topology.ProfileCFT3,
		lease.NewMemoryStore("evo"),
		lease.NewMemoryStore("dgx"),
		lease.NewMemoryStore("van"),
	)
	if err != nil {
		t.Fatalf("NewQuorumStore: %v", err)
	}
	_, kvAuth := buildTestAuthority(t, quasarha.DomainDataKV, topology.ProfileCFT3)
	_, sqlAuth := buildTestAuthority(t, quasarha.DomainDataSQL, topology.ProfileCFT3)
	kvSpec, _ := DataPlaneByName("kv")

	// Missing Store must fail closed.
	if _, err := NewKVCoordinator(KVCoordinatorConfig{
		ServiceKey:   kvSpec.LeaseKey,
		StrictQuasar: true,
	}); !errors.Is(err, lease.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil Store, got %v", err)
	}

	// StrictQuasar with Sentinels MUST fail closed with ErrLegacyConsensusForbidden.
	if _, err := NewKVCoordinator(KVCoordinatorConfig{
		ServiceKey:   kvSpec.LeaseKey,
		StrictQuasar: true,
		Sentinels:    []string{"10.0.0.1:26379"},
		Store:        qs,
		Authority:    kvAuth,
	}); !errors.Is(err, ErrLegacyConsensusForbidden) {
		t.Fatalf("expected ErrLegacyConsensusForbidden when Sentinels configured, got %v", err)
	}

	// StrictQuasar with QuerySentinel callback MUST fail closed with ErrLegacyConsensusForbidden.
	if _, err := NewKVCoordinator(KVCoordinatorConfig{
		ServiceKey:    kvSpec.LeaseKey,
		StrictQuasar:  true,
		QuerySentinel: func(string, string) string { return "10.0.0.1:6379" },
		Store:         qs,
		Authority:     kvAuth,
	}); !errors.Is(err, ErrLegacyConsensusForbidden) {
		t.Fatalf("expected ErrLegacyConsensusForbidden when QuerySentinel configured, got %v", err)
	}

	// StrictQuasar with wrong domain Authority MUST fail closed.
	if _, err := NewKVCoordinator(KVCoordinatorConfig{
		ServiceKey:   kvSpec.LeaseKey,
		StrictQuasar: true,
		Store:        qs,
		Authority:    sqlAuth,
	}); !errors.Is(err, quasarha.ErrCertInvalid) {
		t.Fatalf("expected ErrCertInvalid for non-KV authority in StrictQuasar mode, got %v", err)
	}

	// Default NativeQuasar=true whenever len(Sentinels) == 0, even without Candidates/RoleCheckFn.
	defaultNative, err := NewKVCoordinator(KVCoordinatorConfig{
		ServiceKey: kvSpec.LeaseKey,
		Store:      qs,
		Authority:  kvAuth,
	})
	if err != nil {
		t.Fatalf("NewKVCoordinator(default native): %v", err)
	}
	if !defaultNative.IsNativeQuasar() {
		t.Fatal("expected NativeQuasar to default to true when Sentinels is empty")
	}
	if _, err := defaultNative.ElectMaster(ctx, 1); !errors.Is(err, lease.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig when Candidates empty on ElectMaster, got %v", err)
	}

	// Full StrictQuasar failover test.
	now := time.Date(2026, 12, 17, 1, 0, 0, 0, time.UTC)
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
	strictKV, err := NewKVCoordinator(KVCoordinatorConfig{
		ServiceKey:   kvSpec.LeaseKey,
		StrictQuasar: true,
		Candidates: []ha.Member{
			{ID: "evo", Addr: "10.0.0.1:6379"},
			{ID: "dgx", Addr: "10.0.0.2:6379"},
			{ID: "van", Addr: "10.0.0.3:6379"},
		},
		RoleCheckFn:        sim.roleCheck,
		PingKV:             sim.ping,
		Store:              qs,
		Authority:          kvAuth,
		MinReplicasToWrite: 1,
		HandoffHook:        sim,
		Now:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewKVCoordinator(StrictQuasar): %v", err)
	}
	if !strictKV.IsStrictQuasar() || !strictKV.IsNativeQuasar() {
		t.Fatal("expected IsStrictQuasar() && IsNativeQuasar()")
	}
	if _, _, err := strictKV.DiscoverSentinelMaster(); !errors.Is(err, ErrLegacyConsensusForbidden) {
		t.Fatalf("DiscoverSentinelMaster in StrictQuasar: got %v, want ErrLegacyConsensusForbidden", err)
	}

	l1, err := strictKV.ElectMaster(ctx, 2)
	if err != nil || l1.Epoch != 1 || l1.Node != "evo" {
		t.Fatalf("StrictQuasar ElectMaster(1): %+v err=%v", l1, err)
	}

	// Kill evo -> clean failover to epoch 2 via Quasar lease + epoch fence.
	sim.mu.Lock()
	sim.alive["10.0.0.1:6379"] = false
	sim.mu.Unlock()
	now = now.Add(5 * time.Second)

	l2, err := strictKV.ElectMaster(ctx, 1)
	if err != nil || l2.Epoch != 2 || l2.Node == "evo" {
		t.Fatalf("StrictQuasar ElectMaster(2): %+v err=%v", l2, err)
	}
	if err := strictKV.VerifyMasterEpoch(l1); !errors.Is(err, ha.ErrStaleRound) {
		t.Fatalf("expected stale epoch 1 rejected, got %v", err)
	}
	if err := strictKV.VerifyMasterEpoch(l2); err != nil {
		t.Fatalf("expected epoch 2 admitted, got %v", err)
	}
}

type fakeDatastoreHook struct {
	mu           sync.Mutex
	status       DatastoreReplicationStatus
	statusErr    error
	advanceErr   error
	readOnlyErr  error
	readOnly     bool
	fencedEpoch  uint64
	fencedOwner  string
	readOnlyLog  []bool
	advanceCalls int
}

func (h *fakeDatastoreHook) AdvanceFence(_ context.Context, _ string, epoch uint64, owner string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.advanceCalls++
	if h.advanceErr != nil {
		return h.advanceErr
	}
	if epoch <= h.fencedEpoch {
		return fmt.Errorf("%w: engine epoch %d >= %d", ha.ErrStaleRound, h.fencedEpoch, epoch)
	}
	h.fencedEpoch = epoch
	h.fencedOwner = owner
	return nil
}

func (h *fakeDatastoreHook) SetReadOnly(_ context.Context, readOnly bool) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.readOnlyErr != nil {
		return h.readOnlyErr
	}
	h.readOnly = readOnly
	h.status.ReadOnly = readOnly
	h.readOnlyLog = append(h.readOnlyLog, readOnly)
	return nil
}

func (h *fakeDatastoreHook) ReplicationStatus(_ context.Context) (DatastoreReplicationStatus, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.statusErr != nil {
		return DatastoreReplicationStatus{}, h.statusErr
	}
	return h.status, nil
}

func (h *fakeDatastoreHook) isReadOnly() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.readOnly
}

func (h *fakeDatastoreHook) epoch() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.fencedEpoch
}

func TestDatastoreCoordinatorReplicationLagGateFencingAndDemotion(t *testing.T) {
	ctx := context.Background()
	dsSpec, _ := DataPlaneByName("datastore")

	p1 := lease.NewMemoryStore("evo")
	p2 := lease.NewMemoryStore("dgx")
	p3 := lease.NewMemoryStore("van")
	qs, err := lease.NewQuorumStore(topology.ProfileCFT3, p1, p2, p3)
	if err != nil {
		t.Fatalf("NewQuorumStore: %v", err)
	}
	voters, dsAuth := buildTestAuthority(t, dsSpec.Domain, topology.ProfileCFT3)

	now := time.Date(2026, 12, 17, 2, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	nowFn := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}

	mEvo := ha.Member{ID: "evo", Addr: "10.0.0.1:9996"}
	mDgx := ha.Member{ID: "dgx", Addr: "10.0.0.2:9996"}
	peers := []ha.Member{mEvo, mDgx}

	evoEl, err := lease.NewElector(lease.ElectorConfig{
		Store:     qs,
		Key:       dsSpec.LeaseKey,
		Self:      mEvo,
		Peers:     []ha.Member{mEvo},
		LeaseTTL:  15 * time.Second,
		Authority: dsAuth,
		Now:       nowFn,
	})
	if err != nil {
		t.Fatalf("evo elector: %v", err)
	}
	dsEvo, err := NewDatastoreCoordinator(evoEl, dsAuth)
	if err != nil {
		t.Fatalf("NewDatastoreCoordinator(evo): %v", err)
	}

	// Without hook, VerifyPromotionReady / PromoteWriter / DemoteWriter must fail closed.
	if err := dsEvo.VerifyPromotionReady(ctx, 5.0); !errors.Is(err, ErrDatastoreFenceHookRequired) {
		t.Fatalf("expected ErrDatastoreFenceHookRequired, got %v", err)
	}
	if _, err := dsEvo.PromoteWriter(ctx, 5.0); !errors.Is(err, ErrDatastoreFenceHookRequired) {
		t.Fatalf("expected ErrDatastoreFenceHookRequired on PromoteWriter, got %v", err)
	}
	if err := dsEvo.DemoteWriter(ctx); !errors.Is(err, ErrDatastoreFenceHookRequired) {
		t.Fatalf("expected ErrDatastoreFenceHookRequired on DemoteWriter, got %v", err)
	}

	hook := &fakeDatastoreHook{
		readOnly: true,
		status: DatastoreReplicationStatus{
			ReplicaID:  "evo",
			LagSeconds: 12.5,
			QueueSize:  420,
			Healthy:    true,
			ReadOnly:   true,
		},
	}
	dsEvo.WithFenceHook(hook)

	// 1. Replication lag > threshold (12.5s > 5.0s) MUST block promotion!
	if err := dsEvo.VerifyPromotionReady(ctx, 5.0); !errors.Is(err, ErrDatastoreReplicationLag) {
		t.Fatalf("expected ErrDatastoreReplicationLag for 12.5s lag, got %v", err)
	}
	if _, err := dsEvo.PromoteWriter(ctx, 5.0); !errors.Is(err, ErrDatastoreReplicationLag) {
		t.Fatalf("PromoteWriter should block when lag > threshold, got %v", err)
	}
	if !hook.isReadOnly() || dsEvo.CurrentEpoch() != 0 || dsEvo.IsWriteAuthorized() {
		t.Fatalf("expected read-only=true, epoch=0, active=false after blocked promotion")
	}

	// Unhealthy replica with 0 lag MUST also block promotion!
	hook.mu.Lock()
	hook.status.LagSeconds = 0.0
	hook.status.Healthy = false
	hook.mu.Unlock()
	if err := dsEvo.VerifyPromotionReady(ctx, 5.0); !errors.Is(err, ErrDatastoreReplicationLag) {
		t.Fatalf("expected ErrDatastoreReplicationLag for unhealthy replica, got %v", err)
	}

	// 2. Replica caught up & healthy -> PromoteWriter acquires Quasar lease, advances epoch 1, enables writes!
	hook.mu.Lock()
	hook.status.Healthy = true
	hook.status.LagSeconds = 0.4
	hook.status.QueueSize = 2
	hook.mu.Unlock()

	l1, err := dsEvo.PromoteWriter(ctx, 5.0)
	if err != nil || l1.Round != 1 || l1.Owner.ID != "evo" {
		t.Fatalf("PromoteWriter(1): l=%+v err=%v", l1, err)
	}
	if hook.isReadOnly() || hook.epoch() != 1 || dsEvo.CurrentEpoch() != 1 || !dsEvo.IsWriteAuthorized() {
		t.Fatalf("expected writable epoch 1 after PromoteWriter: ro=%t hookEp=%d coordEp=%d active=%t",
			hook.isReadOnly(), hook.epoch(), dsEvo.CurrentEpoch(), dsEvo.IsWriteAuthorized())
	}

	// Capture certified epoch-1 WriterLease for stale DDL test.
	rec1, err := qs.Get(ctx, dsSpec.LeaseKey)
	if err != nil || !rec1.Exists || rec1.Lease.Epoch != 1 {
		t.Fatalf("store Get(1): rec=%+v err=%v", rec1, err)
	}

	// 3. Explicit DemoteWriter sets read_only=true and revokes write authorization.
	if err := dsEvo.DemoteWriter(ctx); err != nil {
		t.Fatalf("DemoteWriter: %v", err)
	}
	if !hook.isReadOnly() || dsEvo.IsWriteAuthorized() {
		t.Fatalf("expected read_only=true and active=false after DemoteWriter")
	}

	// 4. Advance time past TTL and failover to dgx at epoch 2.
	nowMu.Lock()
	now = now.Add(20 * time.Second)
	nowMu.Unlock()

	dgxEl, err := lease.NewElector(lease.ElectorConfig{
		Store:     qs,
		Key:       dsSpec.LeaseKey,
		Self:      mDgx,
		Peers:     peers,
		LeaseTTL:  15 * time.Second,
		Authority: dsAuth,
		Now:       nowFn,
	})
	if err != nil {
		t.Fatalf("dgx elector: %v", err)
	}
	dgxHook := &fakeDatastoreHook{
		readOnly: true,
		status: DatastoreReplicationStatus{
			ReplicaID:  "dgx",
			LagSeconds: 0.1,
			QueueSize:  0,
			Healthy:    true,
			ReadOnly:   true,
		},
	}
	dsDgx, err := NewDatastoreCoordinator(dgxEl, dsAuth)
	if err != nil {
		t.Fatalf("NewDatastoreCoordinator(dgx): %v", err)
	}
	dsDgx.WithFenceHook(dgxHook)

	l2, err := dsDgx.PromoteWriter(ctx, 2.0)
	if err != nil || l2.Round != 2 || l2.Owner.ID != "dgx" {
		t.Fatalf("PromoteWriter(2 on dgx): l=%+v err=%v", l2, err)
	}
	if dgxHook.isReadOnly() || dgxHook.epoch() != 2 || dsDgx.CurrentEpoch() != 2 {
		t.Fatalf("expected dgx writable at epoch 2: ro=%t hookEp=%d coordEp=%d",
			dgxHook.isReadOnly(), dgxHook.epoch(), dsDgx.CurrentEpoch())
	}

	rec2, err := qs.Get(ctx, dsSpec.LeaseKey)
	if err != nil || !rec2.Exists || rec2.Lease.Epoch != 2 {
		t.Fatalf("store Get(2): rec=%+v err=%v", rec2, err)
	}

	// Stale epoch-1 writer MUST be rejected by FenceDDL; epoch-2 passes!
	if err := dsDgx.FenceDDL(rec1.Lease); !errors.Is(err, ha.ErrStaleRound) {
		t.Fatalf("expected ErrStaleRound for stale epoch-1 DDL, got %v", err)
	}
	if err := dsDgx.FenceDDL(rec2.Lease); err != nil {
		t.Fatalf("expected epoch-2 DDL admitted, got %v", err)
	}

	// 5. Simulate quorum loss on dgx -> PromoteWriter MUST fail closed AND set read_only=true!
	voters[1].SetOnline(false)
	voters[2].SetOnline(false)
	nowMu.Lock()
	now = now.Add(10 * time.Second) // triggers renewal against degraded Quasar voters
	nowMu.Unlock()

	if _, err := dsDgx.PromoteWriter(ctx, 2.0); !errors.Is(err, lease.ErrQuorumLost) {
		t.Fatalf("expected ErrQuorumLost on PromoteWriter during voter partition, got %v", err)
	}
	if !dgxHook.isReadOnly() || dsDgx.IsWriteAuthorized() {
		t.Fatalf("expected fail-closed SetReadOnly(true) on quorum loss: ro=%t active=%t",
			dgxHook.isReadOnly(), dsDgx.IsWriteAuthorized())
	}

	// Restore voters, inject AdvanceFence error -> PromoteWriter MUST fail closed and keep read_only=true.
	voters[1].SetOnline(true)
	voters[2].SetOnline(true)
	dgxHook.mu.Lock()
	dgxHook.advanceErr = errors.New("engine fence table locked")
	dgxHook.mu.Unlock()
	if _, err := dsDgx.PromoteWriter(ctx, 2.0); !errors.Is(err, ErrDatastoreFenceFailed) {
		t.Fatalf("expected ErrDatastoreFenceFailed on AdvanceFence error, got %v", err)
	}
	if !dgxHook.isReadOnly() || dsDgx.IsWriteAuthorized() {
		t.Fatalf("expected read_only=true after AdvanceFence failure")
	}
}

func TestS3CoordinatorDemoteOnQuorumLossAndCurrentEpoch(t *testing.T) {
	ctx := context.Background()
	s3Spec, _ := DataPlaneByName("s3")

	p1 := lease.NewMemoryStore("evo")
	p2 := lease.NewMemoryStore("dgx")
	p3 := lease.NewMemoryStore("van")
	qs, err := lease.NewQuorumStore(topology.ProfileCFT3, p1, p2, p3)
	if err != nil {
		t.Fatalf("NewQuorumStore: %v", err)
	}
	_, s3Auth := buildTestAuthority(t, s3Spec.Domain, topology.ProfileCFT3)

	mEvo := ha.Member{ID: "evo", Addr: "10.0.0.1:18901"}
	s3El, err := s3Spec.NewElector(qs, mEvo, []ha.Member{mEvo}, s3Auth)
	if err != nil {
		t.Fatalf("s3 NewElector: %v", err)
	}

	var demoteCount atomic.Int32
	s3Coord, err := NewS3Coordinator(s3El, s3Auth)
	if err != nil {
		t.Fatalf("NewS3Coordinator: %v", err)
	}
	s3Coord.WithDemoteHook(func() {
		demoteCount.Add(1)
	})

	if s3Coord.CurrentEpoch() != 0 || s3Coord.IsWriteAuthorized() {
		t.Fatalf("initial state: epoch=%d active=%t, want 0/false", s3Coord.CurrentEpoch(), s3Coord.IsWriteAuthorized())
	}

	l1, err := s3Coord.AcquireFilerLease(ctx)
	if err != nil || l1.Round != 1 {
		t.Fatalf("AcquireFilerLease(1): l=%+v err=%v", l1, err)
	}
	if s3Coord.CurrentEpoch() != 1 || !s3Coord.IsWriteAuthorized() {
		t.Fatalf("post-acquire state: epoch=%d active=%t, want 1/true", s3Coord.CurrentEpoch(), s3Coord.IsWriteAuthorized())
	}

	// Explicit DemoteOnQuorumLoss transitions active -> demoted and fires hook.
	if !s3Coord.DemoteOnQuorumLoss() {
		t.Fatal("expected DemoteOnQuorumLoss to report transition true")
	}
	if s3Coord.IsWriteAuthorized() || demoteCount.Load() != 1 {
		t.Fatalf("post-demote state: active=%t demotes=%d", s3Coord.IsWriteAuthorized(), demoteCount.Load())
	}
	if s3Coord.DemoteOnQuorumLoss() {
		t.Fatal("expected second DemoteOnQuorumLoss to report transition false")
	}

	// Re-acquire while quorum is healthy, then partition store peers -> AcquireFilerLease fails closed & demotes.
	if _, err := s3Coord.AcquireFilerLease(ctx); err != nil {
		t.Fatalf("re-acquire: %v", err)
	}
	p2.SetAvailable(false)
	p3.SetAvailable(false)
	beforeDemotes := demoteCount.Load()
	if _, err := s3Coord.AcquireFilerLease(ctx); !errors.Is(err, lease.ErrQuorumLost) {
		t.Fatalf("expected ErrQuorumLost under store partition, got %v", err)
	}
	if s3Coord.IsWriteAuthorized() || demoteCount.Load() <= beforeDemotes {
		t.Fatalf("expected automatic DemoteOnQuorumLoss on AcquireFilerLease failure: active=%t demotes=%d",
			s3Coord.IsWriteAuthorized(), demoteCount.Load())
	}

	// Concurrent race-safety check on CurrentEpoch / IsWriteAuthorized / DemoteOnQuorumLoss.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = s3Coord.CurrentEpoch()
			_ = s3Coord.IsWriteAuthorized()
			_ = s3Coord.DemoteOnQuorumLoss()
		}()
	}
	wg.Wait()
}
