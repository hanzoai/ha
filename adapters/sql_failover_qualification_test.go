// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package adapters_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hanzoai/ha"
	"github.com/hanzoai/ha/adapters"
	"github.com/hanzoai/ha/ingress"
	"github.com/hanzoai/ha/lease"
	"github.com/hanzoai/ha/quasarha"
	"github.com/hanzoai/ha/topology"
	"github.com/luxfi/consensus/protocol/quasar"
)

// simPGNode models one PostgreSQL 18 instance's read/write state, replication
// topology, WAL LSN, timeline, and hanzo_ha_fence epoch table for race-checked
// failover qualification.
type simPGNode struct {
	id              string
	addr            string
	alive           bool
	writable        bool
	inRecovery      bool
	readOnly        bool
	standbySignal   bool
	primaryConnInfo string
	timelineID      uint32
	replayLSN       string
	fenceEpoch      uint64
	fenceOwner      string
	activeBackends  int
}

// simPGCluster enforces the strict single-writable-primary invariant across all
// nodes under concurrent failover, partition, host loss, and failback tests.
type simPGCluster struct {
	mu                 sync.Mutex
	nodes              map[string]*simPGNode
	dualPrimaryEvents  int
	promoteCalls       []string
	rejoinCalls        []string
	failOnDualPrimary  bool
}

func newSimPGCluster(members []ha.Member) *simPGCluster {
	nodes := make(map[string]*simPGNode, len(members))
	for _, m := range members {
		nodes[m.ID] = &simPGNode{
			id:             m.ID,
			addr:           m.Addr,
			alive:          true,
			writable:       false,
			inRecovery:     true,
			readOnly:       true,
			standbySignal:  true,
			timelineID:     1,
			replayLSN:      "47/00000000",
			activeBackends: 4,
		}
	}
	return &simPGCluster{
		nodes:             nodes,
		failOnDualPrimary: true,
	}
}

func (c *simPGCluster) writablePrimariesLocked() []string {
	var out []string
	for id, n := range c.nodes {
		if n.alive && n.writable && !n.readOnly && !n.inRecovery {
			out = append(out, id)
		}
	}
	return out
}

func (c *simPGCluster) assertAtMostOneWritableLocked() error {
	w := c.writablePrimariesLocked()
	if len(w) > 1 {
		c.dualPrimaryEvents++
		if c.failOnDualPrimary {
			return fmt.Errorf("SPLIT-BRAIN VIOLATION: %d simultaneous writable primaries: %v", len(w), w)
		}
	}
	return nil
}

func (c *simPGCluster) WritablePrimaries() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.writablePrimariesLocked()
}

func (c *simPGCluster) DualPrimaryEvents() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dualPrimaryEvents
}

func (c *simPGCluster) PromoteCalls() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.promoteCalls...)
}

// PromoteStandby implements adapters.SQLPromoter.
func (c *simPGCluster) PromoteStandby(_ context.Context, nodeID string, epoch uint64, _ adapters.DurabilityDecision) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	n, ok := c.nodes[nodeID]
	if !ok || !n.alive {
		return fmt.Errorf("simPG: cannot promote offline node %s", nodeID)
	}
	c.promoteCalls = append(c.promoteCalls, fmt.Sprintf("%s@%d", nodeID, epoch))
	n.writable = true
	n.inRecovery = false
	n.readOnly = false
	n.standbySignal = false
	n.primaryConnInfo = ""
	return c.assertAtMostOneWritableLocked()
}

// ConfigureStandby implements adapters.SQLStandbyRejoiner.
func (c *simPGCluster) ConfigureStandby(_ context.Context, nodeID string, primary lease.WriterLease) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	n, ok := c.nodes[nodeID]
	if !ok || !n.alive {
		return fmt.Errorf("simPG: cannot reconfigure offline node %s", nodeID)
	}
	n.writable = false
	n.readOnly = true
	n.inRecovery = true
	n.standbySignal = true
	n.primaryConnInfo = fmt.Sprintf("host=%s application_name=%s_standby", primary.Addr, nodeID)
	c.rejoinCalls = append(c.rejoinCalls, fmt.Sprintf("%s->%s@%d", nodeID, primary.Node, primary.Epoch))
	return c.assertAtMostOneWritableLocked()
}

type simSQLRow struct {
	vals []any
	err  error
}

func (r simSQLRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	for i, d := range dest {
		switch p := d.(type) {
		case *bool:
			*p = r.vals[i].(bool)
		case *int:
			*p = r.vals[i].(int)
		case *uint64:
			*p = r.vals[i].(uint64)
		case *string:
			*p = r.vals[i].(string)
		default:
			return fmt.Errorf("unsupported scan dest %T", d)
		}
	}
	return nil
}

type simPGNodeExec struct {
	cluster *simPGCluster
	nodeID  string
}

func (e *simPGNodeExec) ExecContext(_ context.Context, query string, _ ...any) (sql.Result, error) {
	e.cluster.mu.Lock()
	defer e.cluster.mu.Unlock()
	n, ok := e.cluster.nodes[e.nodeID]
	if !ok || !n.alive {
		return nil, fmt.Errorf("connection refused: node %s unreachable", e.nodeID)
	}
	switch {
	case strings.Contains(query, "ALTER SYSTEM SET default_transaction_read_only = on"):
		n.readOnly = true
		n.writable = false
		return nil, e.cluster.assertAtMostOneWritableLocked()
	case strings.Contains(query, "CREATE TEMP TABLE _hanzo_fence_probe"):
		if n.readOnly || n.inRecovery || !n.writable {
			return nil, errors.New("ERROR: cannot execute CREATE TABLE in a read-only transaction (SQLSTATE 25006)")
		}
		return nil, nil
	default:
		return nil, nil
	}
}

func (e *simPGNodeExec) QueryRowContext(_ context.Context, query string, args ...any) adapters.SQLRow {
	e.cluster.mu.Lock()
	defer e.cluster.mu.Unlock()
	n, ok := e.cluster.nodes[e.nodeID]
	if !ok || !n.alive {
		return simSQLRow{err: fmt.Errorf("connection refused: node %s unreachable", e.nodeID)}
	}
	switch {
	case query == "SELECT pg_reload_conf()":
		return simSQLRow{vals: []any{true}}
	case strings.Contains(query, "pg_terminate_backend") && len(args) == 0:
		terminated := n.activeBackends
		n.activeBackends = 0
		return simSQLRow{vals: []any{terminated}}
	case query == adapters.TerminateStaleWritersSQL():
		terminated := n.activeBackends
		n.activeBackends = 0
		return simSQLRow{vals: []any{terminated}}
	case query == "SHOW default_transaction_read_only":
		if n.readOnly {
			return simSQLRow{vals: []any{"on"}}
		}
		return simSQLRow{vals: []any{"off"}}
	case query == adapters.AdvanceFenceSQL():
		if n.readOnly || n.inRecovery || !n.writable {
			return simSQLRow{err: errors.New("ERROR: cannot execute INSERT in a read-only transaction (SQLSTATE 25006)")}
		}
		epoch := args[1].(uint64)
		owner := args[2].(string)
		if n.fenceEpoch >= epoch {
			return simSQLRow{err: sql.ErrNoRows}
		}
		n.fenceEpoch = epoch
		n.fenceOwner = owner
		return simSQLRow{vals: []any{n.fenceEpoch, n.fenceOwner}}
	case query == adapters.AssertFenceEpochSQL():
		if n.fenceEpoch == 0 {
			return simSQLRow{err: sql.ErrNoRows}
		}
		return simSQLRow{vals: []any{n.fenceEpoch, n.fenceOwner}}
	default:
		return simSQLRow{err: fmt.Errorf("unexpected query: %s", query)}
	}
}

func (c *simPGCluster) ExecFor(nodeID string) adapters.SQLExecutor {
	return &simPGNodeExec{cluster: c, nodeID: nodeID}
}

func (c *simPGCluster) Connect(_ context.Context, nodeID string) (adapters.SQLExecutor, adapters.SQLExecutor, func(), error) {
	c.mu.Lock()
	n, ok := c.nodes[nodeID]
	alive := ok && n.alive
	c.mu.Unlock()
	if !alive {
		return nil, nil, nil, fmt.Errorf("node %s unreachable", nodeID)
	}
	ex := c.ExecFor(nodeID)
	return ex, ex, nil, nil
}

// partitionablePeer wraps a lease.MemoryStore with per-caller reachability so
// minority and majority partitions observe realistic asymmetric visibility
// against the same underlying 3-node Quasar QuorumStore.
type partitionablePeer struct {
	inner     *lease.MemoryStore
	reachable *atomic.Bool
}

func (p *partitionablePeer) ID() string { return p.inner.ID() }

func (p *partitionablePeer) Get(ctx context.Context, key string) (lease.Record, error) {
	if !p.reachable.Load() {
		return lease.Record{}, fmt.Errorf("%w: peer %s partitioned", lease.ErrQuorumLost, p.inner.ID())
	}
	return p.inner.Get(ctx, key)
}

func (p *partitionablePeer) Create(ctx context.Context, key string, next lease.WriterLease) (bool, lease.Record, error) {
	if !p.reachable.Load() {
		return false, lease.Record{}, fmt.Errorf("%w: peer %s partitioned", lease.ErrQuorumLost, p.inner.ID())
	}
	return p.inner.Create(ctx, key, next)
}

func (p *partitionablePeer) CompareAndSwap(ctx context.Context, key string, expectedModRev int64, next lease.WriterLease) (bool, lease.Record, error) {
	if !p.reachable.Load() {
		return false, lease.Record{}, fmt.Errorf("%w: peer %s partitioned", lease.ErrQuorumLost, p.inner.ID())
	}
	return p.inner.CompareAndSwap(ctx, key, expectedModRev, next)
}

// partitionableVoter wraps a real ML-DSA-65 LocalVoter with per-partition
// reachability so minority vs majority authorities use identical validator keys
// and Merkle roots while experiencing genuine quorum separation.
type partitionableVoter struct {
	inner     *quasarha.LocalVoter
	reachable *atomic.Bool
}

func (v *partitionableVoter) NodeID() string               { return v.inner.NodeID() }
func (v *partitionableVoter) FaultDomain() string          { return v.inner.FaultDomain() }
func (v *partitionableVoter) ValidatorID() [32]byte        { return v.inner.ValidatorID() }
func (v *partitionableVoter) PublicKey() []byte            { return v.inner.PublicKey() }
func (v *partitionableVoter) Weight() uint64               { return v.inner.Weight() }
func (v *partitionableVoter) KeyVersion() uint32           { return v.inner.KeyVersion() }
func (v *partitionableVoter) Scheme() quasar.QuorumSchemeID { return v.inner.Scheme() }
func (v *partitionableVoter) Sign(ctx context.Context, message, fipsCtx []byte) ([]byte, error) {
	if !v.reachable.Load() {
		return nil, fmt.Errorf("voter %s partitioned", v.inner.NodeID())
	}
	return v.inner.Sign(ctx, message, fipsCtx)
}

func makeQuasarCFT3Voters(t *testing.T, names []string) []*quasarha.LocalVoter {
	t.Helper()
	voters := make([]*quasarha.LocalVoter, len(names))
	for i, name := range names {
		v, err := quasarha.GenerateVoter(name, "host-"+name, 1)
		if err != nil {
			t.Fatalf("GenerateVoter(%s): %v", name, err)
		}
		voters[i] = v
	}
	return voters
}

// TestQuasarPGFailover_NetworkPartitionZeroDualWritablePrimaries proves that
// under a 1-vs-2 network partition:
//  1. The isolated minority primary (evo) fails closed on mutations and cannot
//     renew or self-promote (PromoteStandby is NEVER called on minority).
//  2. The 2/3 majority partition (dgx + van) fences evo with a verified
//     FencingProof, certifies epoch 2 with real ML-DSA-65 Quasar consensus,
//     commits CAS, promotes dgx, and advances hanzo_ha_fence.
//  3. Stale epoch-1 leases are rejected at CheckMutation, AdvanceFence, and
//     EnforceMutationFence.
//  4. At NO instant do two writable primaries coexist.
func TestQuasarPGFailover_NetworkPartitionZeroDualWritablePrimaries(t *testing.T) {
	ctx := context.Background()
	members := []ha.Member{
		{ID: "evo", Addr: "10.0.0.57:5432"},
		{ID: "dgx", Addr: "10.0.0.19:5432"},
		{ID: "van", Addr: "10.0.0.235:5432"},
	}
	pg := newSimPGCluster(members)

	// Shared underlying 3-node store peers and 3 ML-DSA-65 Quasar voters.
	rawPeers := []*lease.MemoryStore{
		lease.NewMemoryStore("evo"),
		lease.NewMemoryStore("dgx"),
		lease.NewMemoryStore("van"),
	}
	rawVoters := makeQuasarCFT3Voters(t, []string{"evo", "dgx", "van"})

	// Reachability flags for majority view vs evo minority view.
	majReach := [3]atomic.Bool{}
	minReach := [3]atomic.Bool{}
	for i := 0; i < 3; i++ {
		majReach[i].Store(true)
		minReach[i].Store(true)
	}

	makeStoreView := func(flags *[3]atomic.Bool) *lease.QuorumStore {
		peers := make([]lease.Peer, 3)
		for i := 0; i < 3; i++ {
			peers[i] = &partitionablePeer{inner: rawPeers[i], reachable: &flags[i]}
		}
		qs, err := lease.NewQuorumStore(topology.ProfileCFT3, peers...)
		if err != nil {
			t.Fatalf("NewQuorumStore: %v", err)
		}
		return qs
	}

	makeAuthView := func(flags *[3]atomic.Bool) *quasarha.Authority {
		signers := make([]quasarha.VoterSigner, 3)
		for i := 0; i < 3; i++ {
			signers[i] = &partitionableVoter{inner: rawVoters[i], reachable: &flags[i]}
		}
		auth, err := quasarha.NewAuthority(quasarha.AuthorityConfig{
			Domain:  quasarha.DomainDataSQL,
			Profile: topology.ProfileCFT3,
			Voters:  signers,
		})
		if err != nil {
			t.Fatalf("NewAuthority: %v", err)
		}
		return auth
	}

	majStore := makeStoreView(&majReach)
	minStore := makeStoreView(&minReach)
	majAuth := makeAuthView(&majReach)
	minAuth := makeAuthView(&minReach)

	now := time.Date(2026, 12, 10, 23, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	fencer := &adapters.PostgresFencer{Connect: pg.Connect, Now: nowFn}

	const key = "/hanzo/ha/pg/writer"
	const service = "pg18-cloud"
	healthySync := adapters.ReplicationStatus{SynchronousCommitEnabled: true, SyncStandbysHealthy: 1}

	majCoord, err := adapters.NewSQLCoordinator(adapters.SQLCoordinatorConfig{
		ServiceKey: key,
		Store:      majStore,
		Authority:  majAuth,
		Fencer:     fencer,
		Promoter:   pg,
		Durability: adapters.DurabilityPolicy{Mode: adapters.FinancialSyncStrict, MinSyncStandbys: 1},
		LeaseTTL:   15 * time.Second,
		Now:        nowFn,
	})
	if err != nil {
		t.Fatalf("NewSQLCoordinator(majority): %v", err)
	}
	minCoord, err := adapters.NewSQLCoordinator(adapters.SQLCoordinatorConfig{
		ServiceKey: key,
		Store:      minStore,
		Authority:  minAuth,
		Fencer:     fencer,
		Promoter:   pg,
		Durability: adapters.DurabilityPolicy{Mode: adapters.FinancialSyncStrict, MinSyncStandbys: 1},
		LeaseTTL:   15 * time.Second,
		Now:        nowFn,
	})
	if err != nil {
		t.Fatalf("NewSQLCoordinator(minority): %v", err)
	}

	// Step 1: Bootstrap evo as primary at epoch 1 across healthy 3/3 cluster.
	res1, err := majCoord.Promote(ctx, members[0], healthySync, nil)
	if err != nil || res1.Lease.Epoch != 1 || res1.Lease.Node != "evo" {
		t.Fatalf("bootstrap evo: res=%+v err=%v", res1, err)
	}
	if err := majCoord.AdvanceFence(ctx, pg.ExecFor("evo"), service, res1.Lease); err != nil {
		t.Fatalf("AdvanceFence(evo, 1): %v", err)
	}
	if err := majCoord.EnforceMutationFence(ctx, pg.ExecFor("evo"), service, res1.Lease); err != nil {
		t.Fatalf("EnforceMutationFence(evo, 1): %v", err)
	}
	if got := pg.WritablePrimaries(); len(got) != 1 || got[0] != "evo" {
		t.Fatalf("expected sole writable primary evo, got %v", got)
	}

	// Step 2: Inject asymmetric network partition:
	//   - Minority side (evo): can only see evo (1/3 -> NO quorum).
	//   - Majority side (dgx, van): can see dgx + van (2/3 -> HAS quorum).
	minReach[1].Store(false)
	minReach[2].Store(false)
	majReach[0].Store(false)

	// Minority primary evo MUST fail closed on mutations and promotion attempts.
	if err := minCoord.CheckMutation(res1.Lease); !errors.Is(err, lease.ErrQuorumLost) {
		t.Fatalf("expected minority CheckMutation to fail closed with ErrQuorumLost, got %v", err)
	}
	if err := minCoord.EnforceMutationFence(ctx, pg.ExecFor("evo"), service, res1.Lease); !errors.Is(err, lease.ErrQuorumLost) {
		t.Fatalf("expected minority EnforceMutationFence to fail closed with ErrQuorumLost, got %v", err)
	}
	callsBeforeMinPromote := len(pg.PromoteCalls())
	if _, err := minCoord.Promote(ctx, members[0], healthySync, nil); !errors.Is(err, lease.ErrQuorumLost) {
		t.Fatalf("expected minority Promote to fail closed with ErrQuorumLost, got %v", err)
	}
	if len(pg.PromoteCalls()) != callsBeforeMinPromote {
		t.Fatalf("minority partition must NEVER invoke PromoteStandby")
	}

	// Step 3: Even if store read succeeded on a stale view, Quasar quorum loss
	// MUST block Promote BEFORE PromoteStandby is ever invoked!
	minReach[1].Store(true) // simulate store reachable momentarily while Quasar voters still < 2/3
	rawVoters[1].SetOnline(false)
	rawVoters[2].SetOnline(false)
	callsBeforeQuasarLoss := len(pg.PromoteCalls())
	if _, err := minCoord.Promote(ctx, members[0], healthySync, nil); !errors.Is(err, quasarha.ErrQuorumNotReached) {
		t.Fatalf("expected ErrQuorumNotReached when Quasar voters < 2/3, got %v", err)
	}
	if len(pg.PromoteCalls()) != callsBeforeQuasarLoss {
		t.Fatalf("Quasar quorum loss must abort BEFORE PromoteStandby is called")
	}
	// Restore dgx/van voters & keep partition active (min only sees evo; maj sees dgx+van).
	rawVoters[1].SetOnline(true)
	rawVoters[2].SetOnline(true)
	minReach[1].Store(false)

	// Step 4: Majority (dgx + van, 2/3) fences evo (verified 25006 write rejection)
	// and promotes dgx to epoch 2 with real ML-DSA-65 Quasar cert.
	now = now.Add(5 * time.Second)
	res2, err := majCoord.Promote(ctx, members[1], healthySync, nil)
	if err != nil {
		t.Fatalf("majority Promote(dgx): %v", err)
	}
	if res2.Lease.Epoch != 2 || res2.Lease.Node != "dgx" {
		t.Fatalf("expected dgx@epoch=2, got %+v", res2.Lease)
	}
	if res2.FencingProof == nil || !res2.FencingProof.Verified || !res2.FencingProof.WritesRejected {
		t.Fatalf("expected verified fencing proof for outgoing primary evo, got %+v", res2.FencingProof)
	}
	if err := majAuth.VerifyBoundLeaseGrant(res2.Lease.QuasarCert, res2.Lease.ToHaLease()); err != nil {
		t.Fatalf("majority epoch-2 Quasar cert invalid: %v", err)
	}
	if err := majCoord.AdvanceFence(ctx, pg.ExecFor("dgx"), service, res2.Lease); err != nil {
		t.Fatalf("AdvanceFence(dgx, 2): %v", err)
	}

	// Verify sole writable primary is dgx and zero dual-primary events occurred.
	if got := pg.WritablePrimaries(); len(got) != 1 || got[0] != "dgx" {
		t.Fatalf("expected sole writable primary dgx, got %v", got)
	}
	if pg.DualPrimaryEvents() != 0 {
		t.Fatalf("expected 0 dual-primary events, got %d", pg.DualPrimaryEvents())
	}

	// Step 5: Stale epoch-1 lease from evo is rejected everywhere.
	if err := majCoord.CheckMutation(res1.Lease); !errors.Is(err, ha.ErrStaleRound) {
		t.Fatalf("expected ErrStaleRound on stale epoch-1 CheckMutation, got %v", err)
	}
	if err := majCoord.EnforceMutationFence(ctx, pg.ExecFor("dgx"), service, res1.Lease); !errors.Is(err, ha.ErrStaleRound) {
		t.Fatalf("expected ErrStaleRound on stale epoch-1 EnforceMutationFence, got %v", err)
	}
	if err := majCoord.AdvanceFence(ctx, pg.ExecFor("dgx"), service, res1.Lease); !errors.Is(err, ha.ErrStaleRound) {
		t.Fatalf("expected ErrStaleRound on stale epoch-1 AdvanceFence, got %v", err)
	}
	if err := majCoord.EnforceMutationFence(ctx, pg.ExecFor("dgx"), service, res2.Lease); err != nil {
		t.Fatalf("epoch-2 EnforceMutationFence failed: %v", err)
	}
}

// stonithHostLossFencer simulates out-of-band power/network fencing when a
// primary host suffers total host loss and SQL connections cannot reach it.
type stonithHostLossFencer struct {
	sqlFencer       adapters.SQLFencer
	cluster         *simPGCluster
	allowOutOfBand  bool
	now             func() time.Time
}

func (f *stonithHostLossFencer) Fence(ctx context.Context, nodeID string) (adapters.FencingProof, error) {
	// Prefer live SQL read-only + 25006 probe when the host is reachable.
	if proof, err := f.sqlFencer.Fence(ctx, nodeID); err == nil {
		return proof, nil
	}
	if !f.allowOutOfBand {
		return adapters.FencingProof{}, fmt.Errorf("%w: host %s unreachable and STONITH fencing not verified", adapters.ErrFenceFailed, nodeID)
	}
	// Out-of-band STONITH confirms host is down and cannot serve writes.
	f.cluster.mu.Lock()
	if n, ok := f.cluster.nodes[nodeID]; ok {
		n.alive = false
		n.writable = false
		n.readOnly = true
	}
	f.cluster.mu.Unlock()
	p := adapters.FencingProof{
		NodeID:         nodeID,
		FencedAt:       f.now().UTC(),
		Method:         "stonith_host_power_off",
		WritesRejected: true,
		ProbeError:     "host fenced offline via out-of-band STONITH",
		Verified:       true,
	}
	p.ProofHash = p.ComputeHash()
	return p, nil
}

// TestQuasarPGFailover_ProcessFailureAndHostLossPromotesHighestLSN proves:
//  1. ParsePGWALSN and SelectPromotionCandidate deterministically choose the
//     highest-LSN healthy standby on the expected timeline (excluding divergent
//     timelines and unhealthy nodes, preferring sync on equal LSN).
//  2. On process failure (primary crashes/restarts read-only), PromoteBestStandby
//     fences the failed primary and automatically promotes the highest-LSN standby.
//  3. On total host loss (primary host dies unreachable), promotion fails closed
//     without verified fencing, and once STONITH fencing is verified, automatically
//     promotes the highest-LSN remaining standby with zero dual-writable primaries.
func TestQuasarPGFailover_ProcessFailureAndHostLossPromotesHighestLSN(t *testing.T) {
	// Verify LSN parsing.
	lsnA, err := adapters.ParsePGWALSN("47/2BEFF1F0")
	if err != nil {
		t.Fatalf("ParsePGWALSN(47/2BEFF1F0): %v", err)
	}
	lsnB, err := adapters.ParsePGWALSN("47/801F31F0")
	if err != nil {
		t.Fatalf("ParsePGWALSN(47/801F31F0): %v", err)
	}
	if lsnB <= lsnA {
		t.Fatalf("expected 47/801F31F0 > 47/2BEFF1F0, got %x <= %x", lsnB, lsnA)
	}
	for _, bad := range []string{"", "invalid", "47/", "/1234", "GGGG/0000", "123456789/0"} {
		if _, err := adapters.ParsePGWALSN(bad); !errors.Is(err, adapters.ErrInvalidLSN) {
			t.Fatalf("expected ErrInvalidLSN for %q, got %v", bad, err)
		}
	}

	// Verify tie-breaking prefers synchronous standby at equal LSN.
	tieBest, err := adapters.SelectPromotionCandidate([]adapters.StandbyCandidate{
		{Member: ha.Member{ID: "async-a"}, TimelineID: 1, ReplayLSN: "47/801F31F0", Healthy: true, InRecovery: true, Synchronous: false},
		{Member: ha.Member{ID: "sync-z"}, TimelineID: 1, ReplayLSN: "47/801F31F0", Healthy: true, InRecovery: true, Synchronous: true},
	}, 1)
	if err != nil || tieBest.Member.ID != "sync-z" {
		t.Fatalf("expected synchronous standby sync-z on LSN tie, got %+v err=%v", tieBest, err)
	}

	ctx := context.Background()
	members := []ha.Member{
		{ID: "evo", Addr: "10.0.0.57:5432"},
		{ID: "dgx", Addr: "10.0.0.19:5432"},
		{ID: "van", Addr: "10.0.0.235:5432"},
	}
	pg := newSimPGCluster(members)
	qs, err := lease.NewQuorumStore(topology.ProfileCFT3,
		lease.NewMemoryStore("evo"), lease.NewMemoryStore("dgx"), lease.NewMemoryStore("van"))
	if err != nil {
		t.Fatalf("NewQuorumStore: %v", err)
	}
	rawVoters := makeQuasarCFT3Voters(t, []string{"evo", "dgx", "van"})
	signers := []quasarha.VoterSigner{rawVoters[0], rawVoters[1], rawVoters[2]}
	auth, err := quasarha.NewAuthority(quasarha.AuthorityConfig{
		Domain:  quasarha.DomainDataSQL,
		Profile: topology.ProfileCFT3,
		Voters:  signers,
	})
	if err != nil {
		t.Fatalf("NewAuthority: %v", err)
	}

	now := time.Date(2026, 12, 10, 23, 15, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	sqlFencer := &adapters.PostgresFencer{Connect: pg.Connect, Now: nowFn}
	fencer := &stonithHostLossFencer{sqlFencer: sqlFencer, cluster: pg, allowOutOfBand: false, now: nowFn}

	coord, err := adapters.NewSQLCoordinator(adapters.SQLCoordinatorConfig{
		ServiceKey: "/hanzo/ha/pg/writer",
		Store:      qs,
		Authority:  auth,
		Fencer:     fencer,
		Promoter:   pg,
		Durability: adapters.DurabilityPolicy{Mode: adapters.FinancialSyncStrict, MinSyncStandbys: 1},
		LeaseTTL:   15 * time.Second,
		Now:        nowFn,
	})
	if err != nil {
		t.Fatalf("NewSQLCoordinator: %v", err)
	}

	// Bootstrap evo at epoch 1.
	healthySync := adapters.ReplicationStatus{SynchronousCommitEnabled: true, SyncStandbysHealthy: 1}
	res1, err := coord.Promote(ctx, members[0], healthySync, nil)
	if err != nil || res1.Lease.Epoch != 1 {
		t.Fatalf("bootstrap evo: res=%+v err=%v", res1, err)
	}

	// Scenario A: Process failure on evo (PG process crashes and comes back read-only).
	// Candidates include:
	//  - dgx at 47/801F31F0 (TLI 1, healthy) -> MUST WIN (highest valid LSN!)
	//  - van at 47/2BEFF1F0 (TLI 1, healthy) -> lagging standby
	//  - rogue-tli at BE/6D000028 (TLI 2, divergent timeline) -> MUST BE EXCLUDED
	//  - dead-node at 48/00000000 (TLI 1, unhealthy) -> MUST BE EXCLUDED
	now = now.Add(5 * time.Second)
	candidates := []adapters.StandbyCandidate{
		{Member: members[2], TimelineID: 1, ReplayLSN: "47/2BEFF1F0", Healthy: true, InRecovery: true},
		{Member: ha.Member{ID: "rogue-tli", Addr: "10.0.0.99:5432"}, TimelineID: 2, ReplayLSN: "BE/6D000028", Healthy: true, InRecovery: true},
		{Member: ha.Member{ID: "dead-node", Addr: "10.0.0.98:5432"}, TimelineID: 1, ReplayLSN: "48/00000000", Healthy: false, InRecovery: true},
		{Member: members[1], TimelineID: 1, ReplayLSN: "47/801F31F0", Healthy: true, InRecovery: true, Synchronous: true},
	}
	res2, err := coord.PromoteBestStandby(ctx, candidates, 1, healthySync, nil)
	if err != nil {
		t.Fatalf("PromoteBestStandby(process failure): %v", err)
	}
	if res2.Lease.Node != "dgx" || res2.Lease.Epoch != 2 {
		t.Fatalf("expected highest-LSN standby dgx@2, got %s@%d", res2.Lease.Node, res2.Lease.Epoch)
	}
	if got := pg.WritablePrimaries(); len(got) != 1 || got[0] != "dgx" {
		t.Fatalf("expected sole writable primary dgx, got %v", got)
	}

	// Scenario B: Total host loss of dgx (host vanishes from network).
	pg.mu.Lock()
	pg.nodes["dgx"].alive = false
	pg.mu.Unlock()
	rawVoters[1].SetOnline(false) // dgx Quasar voter also lost; evo + van still hold 2/3 CFT quorum!

	vanCandidates := []adapters.StandbyCandidate{
		{Member: members[2], TimelineID: 1, ReplayLSN: "47/801F31F0", Healthy: true, InRecovery: true},
		{Member: members[0], TimelineID: 1, ReplayLSN: "47/70000000", Healthy: true, InRecovery: true},
	}
	// Without verified STONITH fencing, host-loss promotion MUST fail closed!
	now = now.Add(5 * time.Second)
	ov := &adapters.OperatorOverride{
		OperatorID: "quasar-auto-failover",
		Reason:     "dgx-host-loss",
		TicketID:   "INC-HOSTLOSS",
		IssuedAt:   now,
		ExpiresAt:  now.Add(15 * time.Minute),
	}
	if _, err := coord.PromoteBestStandby(ctx, vanCandidates, 1, adapters.ReplicationStatus{SynchronousCommitEnabled: true, SyncStandbysHealthy: 0}, ov); !errors.Is(err, adapters.ErrFenceFailed) {
		t.Fatalf("expected ErrFenceFailed on unreachable primary without STONITH proof, got %v", err)
	}

	// Enable verified STONITH fencing proof -> automatic promotion of highest-LSN standby van succeeds at epoch 3!
	fencer.allowOutOfBand = true
	res3, err := coord.PromoteBestStandby(ctx, vanCandidates, 1, adapters.ReplicationStatus{SynchronousCommitEnabled: true, SyncStandbysHealthy: 0}, ov)
	if err != nil {
		t.Fatalf("PromoteBestStandby(host loss with STONITH): %v", err)
	}
	if res3.Lease.Node != "van" || res3.Lease.Epoch != 3 {
		t.Fatalf("expected van@3 after dgx host loss, got %s@%d", res3.Lease.Node, res3.Lease.Epoch)
	}
	if res3.FencingProof == nil || res3.FencingProof.Method != "stonith_host_power_off" || !res3.FencingProof.Verified {
		t.Fatalf("expected verified STONITH fencing proof, got %+v", res3.FencingProof)
	}
	if got := pg.WritablePrimaries(); len(got) != 1 || got[0] != "van" {
		t.Fatalf("expected sole writable primary van, got %v", got)
	}
	if pg.DualPrimaryEvents() != 0 {
		t.Fatalf("expected 0 dual-primary events, got %d", pg.DualPrimaryEvents())
	}
}

// TestQuasarPGFailover_ConcurrentPromotionRaceZeroSplitBrain races two
// standbys (dgx and van) concurrently calling Promote against the same
// QuorumStore + Quasar Authority under -race, proving at most ONE winner
// commits CAS and ONLY the CAS winner executes PromoteStandby.
func TestQuasarPGFailover_ConcurrentPromotionRaceZeroSplitBrain(t *testing.T) {
	ctx := context.Background()
	members := []ha.Member{
		{ID: "evo", Addr: "10.0.0.57:5432"},
		{ID: "dgx", Addr: "10.0.0.19:5432"},
		{ID: "van", Addr: "10.0.0.235:5432"},
	}
	pg := newSimPGCluster(members)
	qs, err := lease.NewQuorumStore(topology.ProfileCFT3,
		lease.NewMemoryStore("evo"), lease.NewMemoryStore("dgx"), lease.NewMemoryStore("van"))
	if err != nil {
		t.Fatalf("NewQuorumStore: %v", err)
	}
	rawVoters := makeQuasarCFT3Voters(t, []string{"evo", "dgx", "van"})
	auth, err := quasarha.NewAuthority(quasarha.AuthorityConfig{
		Domain:  quasarha.DomainDataSQL,
		Profile: topology.ProfileCFT3,
		Voters:  []quasarha.VoterSigner{rawVoters[0], rawVoters[1], rawVoters[2]},
	})
	if err != nil {
		t.Fatalf("NewAuthority: %v", err)
	}

	now := time.Date(2026, 12, 10, 23, 30, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	fencer := &adapters.PostgresFencer{Connect: pg.Connect, Now: nowFn}
	healthySync := adapters.ReplicationStatus{SynchronousCommitEnabled: true, SyncStandbysHealthy: 1}

	makeCoord := func() *adapters.SQLCoordinator {
		c, err := adapters.NewSQLCoordinator(adapters.SQLCoordinatorConfig{
			ServiceKey: "/hanzo/ha/pg/writer",
			Store:      qs,
			Authority:  auth,
			Fencer:     fencer,
			Promoter:   pg,
			Durability: adapters.DurabilityPolicy{Mode: adapters.FinancialSyncStrict, MinSyncStandbys: 1},
			LeaseTTL:   15 * time.Second,
			Now:        nowFn,
		})
		if err != nil {
			t.Fatalf("NewSQLCoordinator: %v", err)
		}
		return c
	}

	// Bootstrap evo at epoch 1.
	bootCoord := makeCoord()
	if _, err := bootCoord.Promote(ctx, members[0], healthySync, nil); err != nil {
		t.Fatalf("bootstrap evo: %v", err)
	}

	// Race two independent coordinators promoting dgx and van simultaneously!
	dgxCoord := makeCoord()
	vanCoord := makeCoord()

	start := make(chan struct{})
	var wg sync.WaitGroup
	results := make([]adapters.SQLPromotionResult, 2)
	errs := make([]error, 2)

	for i, pair := range []struct {
		coord  *adapters.SQLCoordinator
		member ha.Member
	}{
		{dgxCoord, members[1]},
		{vanCoord, members[2]},
	} {
		wg.Add(1)
		go func(idx int, c *adapters.SQLCoordinator, m ha.Member) {
			defer wg.Done()
			<-start
			results[idx], errs[idx] = c.Promote(ctx, m, healthySync, nil)
		}(i, pair.coord, pair.member)
	}
	close(start)
	wg.Wait()

	winners := 0
	var winnerNode string
	for i := 0; i < 2; i++ {
		if errs[i] == nil {
			winners++
			winnerNode = results[i].Lease.Node
			if results[i].Lease.Epoch != 2 {
				t.Fatalf("winner %d got epoch %d, want 2", i, results[i].Lease.Epoch)
			}
		} else if !errors.Is(errs[i], lease.ErrStaleEpoch) && !errors.Is(errs[i], lease.ErrNotLeaseHolder) {
			t.Fatalf("loser %d expected ErrStaleEpoch or ErrNotLeaseHolder, got %v", i, errs[i])
		}
	}
	if winners != 1 {
		t.Fatalf("expected exactly 1 concurrent failover winner, got %d (errs=%v)", winners, errs)
	}
	if got := pg.WritablePrimaries(); len(got) != 1 || got[0] != winnerNode {
		t.Fatalf("expected sole writable primary %s, got %v", winnerNode, got)
	}
	if pg.DualPrimaryEvents() != 0 {
		t.Fatalf("concurrent race triggered %d dual-primary events!", pg.DualPrimaryEvents())
	}
	// PromoteStandby must have been called exactly twice total: evo@1 and <winner>@2.
	if calls := pg.PromoteCalls(); len(calls) != 2 {
		t.Fatalf("expected exactly 2 PromoteStandby calls (bootstrap + 1 winner), got %v", calls)
	}
}

// TestQuasarPGFailover_ControlledFailbackAfterPartitionHeals proves that after
// failover evo (epoch 1) -> dgx (epoch 2) and partition heal:
//  1. Demoted former primary evo rejoins cleanly as a read-only standby following
//     dgx via RejoinAsStandby (fenced + verified Quasar cert, zero split-brain).
//  2. Rejoining the current primary onto itself is rejected.
//  3. After evo catches up on WAL LSN, controlled planned failback promotes evo
//     at epoch 3 (fencing dgx first) and rejoins dgx as standby following evo.
func TestQuasarPGFailover_ControlledFailbackAfterPartitionHeals(t *testing.T) {
	ctx := context.Background()
	members := []ha.Member{
		{ID: "evo", Addr: "10.0.0.57:5432"},
		{ID: "dgx", Addr: "10.0.0.19:5432"},
		{ID: "van", Addr: "10.0.0.235:5432"},
	}
	pg := newSimPGCluster(members)
	pEvo := lease.NewMemoryStore("evo")
	pDgx := lease.NewMemoryStore("dgx")
	pVan := lease.NewMemoryStore("van")
	qs, err := lease.NewQuorumStore(topology.ProfileCFT3, pEvo, pDgx, pVan)
	if err != nil {
		t.Fatalf("NewQuorumStore: %v", err)
	}
	rawVoters := makeQuasarCFT3Voters(t, []string{"evo", "dgx", "van"})
	auth, err := quasarha.NewAuthority(quasarha.AuthorityConfig{
		Domain:  quasarha.DomainDataSQL,
		Profile: topology.ProfileCFT3,
		Voters:  []quasarha.VoterSigner{rawVoters[0], rawVoters[1], rawVoters[2]},
	})
	if err != nil {
		t.Fatalf("NewAuthority: %v", err)
	}

	now := time.Date(2026, 12, 10, 23, 40, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	fencer := &adapters.PostgresFencer{Connect: pg.Connect, Now: nowFn}
	healthySync := adapters.ReplicationStatus{SynchronousCommitEnabled: true, SyncStandbysHealthy: 1}
	const key = "/hanzo/ha/pg/writer"
	const service = "pg18-cloud"

	coord, err := adapters.NewSQLCoordinator(adapters.SQLCoordinatorConfig{
		ServiceKey: key,
		Store:      qs,
		Authority:  auth,
		Fencer:     fencer,
		Promoter:   pg,
		Durability: adapters.DurabilityPolicy{Mode: adapters.FinancialSyncStrict, MinSyncStandbys: 1},
		LeaseTTL:   15 * time.Second,
		Now:        nowFn,
	})
	if err != nil {
		t.Fatalf("NewSQLCoordinator: %v", err)
	}

	// Epoch 1: evo primary.
	res1, err := coord.Promote(ctx, members[0], healthySync, nil)
	if err != nil || res1.Lease.Epoch != 1 {
		t.Fatalf("epoch 1 bootstrap: res=%+v err=%v", res1, err)
	}
	if err := coord.AdvanceFence(ctx, pg.ExecFor("evo"), service, res1.Lease); err != nil {
		t.Fatalf("AdvanceFence(evo, 1): %v", err)
	}

	// Partition evo peer & voter -> majority promotes dgx at epoch 2.
	pEvo.SetAvailable(false)
	rawVoters[0].SetOnline(false)
	now = now.Add(5 * time.Second)
	res2, err := coord.Promote(ctx, members[1], healthySync, nil)
	if err != nil || res2.Lease.Epoch != 2 || res2.Lease.Node != "dgx" {
		t.Fatalf("epoch 2 failover to dgx: res=%+v err=%v", res2, err)
	}
	if err := coord.AdvanceFence(ctx, pg.ExecFor("dgx"), service, res2.Lease); err != nil {
		t.Fatalf("AdvanceFence(dgx, 2): %v", err)
	}

	// Heal partition: evo rejoins the network!
	pEvo.SetAvailable(true)
	rawVoters[0].SetOnline(true)

	// RejoinAsStandby refuses to demote the current primary (dgx) onto itself.
	if _, err := coord.RejoinAsStandby(ctx, members[1], pg); !errors.Is(err, lease.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig when rejoining current primary onto itself, got %v", err)
	}

	// Controlled standby rejoin of former primary evo -> follows dgx at epoch 2.
	followed, err := coord.RejoinAsStandby(ctx, members[0], pg)
	if err != nil {
		t.Fatalf("RejoinAsStandby(evo): %v", err)
	}
	if followed.Node != "dgx" || followed.Epoch != 2 {
		t.Fatalf("expected evo to follow dgx@2, got %+v", followed)
	}
	pg.mu.Lock()
	evoNode := pg.nodes["evo"]
	if evoNode.writable || !evoNode.inRecovery || !evoNode.standbySignal || !strings.Contains(evoNode.primaryConnInfo, members[1].Addr) {
		pg.mu.Unlock()
		t.Fatalf("evo standby state invalid after rejoin: %+v", evoNode)
	}
	// evo catches up to dgx WAL LSN before planned failback.
	evoNode.replayLSN = "47/90000000"
	pg.nodes["van"].replayLSN = "47/88000000"
	pg.mu.Unlock()

	// Stale epoch-1 lease from evo is still rejected.
	if err := coord.CheckMutation(res1.Lease); !errors.Is(err, ha.ErrStaleRound) {
		t.Fatalf("expected ErrStaleRound for stale evo epoch-1 lease after heal, got %v", err)
	}

	// Controlled planned failback to evo (highest-LSN caught-up standby) at epoch 3.
	now = now.Add(5 * time.Second)
	res3, err := coord.PromoteBestStandby(ctx, []adapters.StandbyCandidate{
		{Member: members[0], TimelineID: 1, ReplayLSN: "47/90000000", Healthy: true, InRecovery: true, Synchronous: true},
		{Member: members[2], TimelineID: 1, ReplayLSN: "47/88000000", Healthy: true, InRecovery: true},
	}, 1, healthySync, nil)
	if err != nil {
		t.Fatalf("controlled failback PromoteBestStandby(evo): %v", err)
	}
	if res3.Lease.Node != "evo" || res3.Lease.Epoch != 3 || res3.PreviousPrimary != "dgx" {
		t.Fatalf("expected controlled failback to evo@3 from dgx, got %+v", res3)
	}
	if res3.FencingProof == nil || !res3.FencingProof.Verified || res3.FencingProof.NodeID != "dgx" {
		t.Fatalf("expected verified fencing proof on outgoing dgx, got %+v", res3.FencingProof)
	}
	if err := coord.AdvanceFence(ctx, pg.ExecFor("evo"), service, res3.Lease); err != nil {
		t.Fatalf("AdvanceFence(evo, 3): %v", err)
	}

	// Rejoin demoted dgx as standby following evo@3.
	if _, err := coord.RejoinAsStandby(ctx, members[1], pg); err != nil {
		t.Fatalf("RejoinAsStandby(dgx): %v", err)
	}
	if err := coord.CheckMutation(res2.Lease); !errors.Is(err, ha.ErrStaleRound) {
		t.Fatalf("expected ErrStaleRound for superseded dgx epoch-2 lease, got %v", err)
	}
	if err := coord.EnforceMutationFence(ctx, pg.ExecFor("evo"), service, res3.Lease); err != nil {
		t.Fatalf("epoch-3 EnforceMutationFence(evo) failed: %v", err)
	}
	if got := pg.WritablePrimaries(); len(got) != 1 || got[0] != "evo" {
		t.Fatalf("expected sole writable primary evo after failback, got %v", got)
	}
	if pg.DualPrimaryEvents() != 0 {
		t.Fatalf("expected 0 dual-primary events across full failback lifecycle, got %d", pg.DualPrimaryEvents())
	}
}

type mockConn struct {
	closed atomic.Bool
}

func (c *mockConn) Close() error {
	c.closed.Store(true)
	return nil
}

// TestQuasarPGFailover_UnifiedCoordinatorWithIngressObserver proves that a
// single unified hanzoai/ha Quasar QuorumStore + Authority coordinates BOTH
// SQLCoordinator (primary promotion/fencing) AND ingress.DynamicProvider (using
// a public-key-only read-only verifier, with zero secondary independent HA
// coordinator), draining stale connections on failover and failing closed on
// quorum loss.
func TestQuasarPGFailover_UnifiedCoordinatorWithIngressObserver(t *testing.T) {
	ctx := context.Background()
	members := []ha.Member{
		{ID: "evo", Addr: "10.0.0.57:5432"},
		{ID: "dgx", Addr: "10.0.0.19:5432"},
		{ID: "van", Addr: "10.0.0.235:5432"},
	}
	pg := newSimPGCluster(members)
	p1 := lease.NewMemoryStore("evo")
	p2 := lease.NewMemoryStore("dgx")
	p3 := lease.NewMemoryStore("van")
	qs, err := lease.NewQuorumStore(topology.ProfileCFT3, p1, p2, p3)
	if err != nil {
		t.Fatalf("NewQuorumStore: %v", err)
	}

	rawVoters := makeQuasarCFT3Voters(t, []string{"evo", "dgx", "van"})
	signers := []quasarha.VoterSigner{rawVoters[0], rawVoters[1], rawVoters[2]}
	signerAuth, err := quasarha.NewAuthority(quasarha.AuthorityConfig{
		Domain:  quasarha.DomainDataSQL,
		Profile: topology.ProfileCFT3,
		Voters:  signers,
	})
	if err != nil {
		t.Fatalf("NewAuthority: %v", err)
	}
	pubVoters := []quasarha.PublicVoter{
		quasarha.PublicVoterFromSigner(rawVoters[0]),
		quasarha.PublicVoterFromSigner(rawVoters[1]),
		quasarha.PublicVoterFromSigner(rawVoters[2]),
	}
	verifyOnlyAuth, err := quasarha.NewVerifier(pubVoters, quasarha.DomainDataSQL)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	now := time.Date(2026, 12, 10, 23, 50, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	const key = "/hanzo/ha/pg/writer"
	healthySync := adapters.ReplicationStatus{SynchronousCommitEnabled: true, SyncStandbysHealthy: 1}

	sqlCoord, err := adapters.NewSQLCoordinator(adapters.SQLCoordinatorConfig{
		ServiceKey: key,
		Store:      qs,
		Authority:  signerAuth,
		Fencer:     &adapters.PostgresFencer{Connect: pg.Connect, Now: nowFn},
		Promoter:   pg,
		Durability: adapters.DurabilityPolicy{Mode: adapters.FinancialSyncStrict, MinSyncStandbys: 1},
		LeaseTTL:   15 * time.Second,
		Now:        nowFn,
	})
	if err != nil {
		t.Fatalf("NewSQLCoordinator: %v", err)
	}

	tracker := ingress.NewEpochConnectionTracker()
	provider := ingress.NewDynamicProvider(tracker, nowFn)
	if err := provider.RegisterPinnedWriter(ingress.PinnedWriterSpec{
		Name:       "pg-primary",
		Protocol:   ingress.ProtocolTCP,
		EntryPoint: ":5432",
		Store:      qs,
		LeaseKey:   key,
		Authority:  verifyOnlyAuth,
	}); err != nil {
		t.Fatalf("RegisterPinnedWriter(pg-primary): %v", err)
	}
	if err := provider.RegisterPinnedWriter(ingress.PinnedWriterSpec{
		Name:       "pg-zap",
		Protocol:   ingress.ProtocolTCP,
		EntryPoint: ":9651",
		Store:      qs,
		LeaseKey:   key,
		TargetPort: 9651,
		Authority:  verifyOnlyAuth,
	}); err != nil {
		t.Fatalf("RegisterPinnedWriter(pg-zap): %v", err)
	}

	// Epoch 1: SQLCoordinator bootstraps evo -> unified ingress routes both PG SQL & ZAP to evo.
	if _, err := sqlCoord.Promote(ctx, members[0], healthySync, nil); err != nil {
		t.Fatalf("Promote(evo, 1): %v", err)
	}
	snap1 := provider.Reconcile(ctx)
	r1 := snap1.Routes["pg-primary"]
	z1 := snap1.Routes["pg-zap"]
	if r1.FencedClosed || r1.WriterEpoch != 1 || len(r1.Backends) != 1 || r1.Backends[0].Address != "10.0.0.57:5432" {
		t.Fatalf("unexpected epoch-1 pg-primary route: %+v", r1)
	}
	if z1.FencedClosed || z1.WriterEpoch != 1 || len(z1.Backends) != 1 || z1.Backends[0].Address != "10.0.0.57:9651" {
		t.Fatalf("unexpected epoch-1 pg-zap route: %+v", z1)
	}

	// Register an active client connection at epoch 1.
	conn1 := &mockConn{}
	if err := tracker.Register("pg-primary", 1, conn1); err != nil {
		t.Fatalf("Register(epoch 1): %v", err)
	}

	// Epoch 2: SQLCoordinator fails over to dgx -> unified ingress atomically switches & drains epoch-1 conn.
	now = now.Add(5 * time.Second)
	if _, err := sqlCoord.Promote(ctx, members[1], healthySync, nil); err != nil {
		t.Fatalf("Promote(dgx, 2): %v", err)
	}
	snap2 := provider.Reconcile(ctx)
	r2 := snap2.Routes["pg-primary"]
	z2 := snap2.Routes["pg-zap"]
	if r2.FencedClosed || r2.WriterEpoch != 2 || len(r2.Backends) != 1 || r2.Backends[0].Address != "10.0.0.19:5432" {
		t.Fatalf("unexpected epoch-2 pg-primary route: %+v", r2)
	}
	if z2.FencedClosed || z2.WriterEpoch != 2 || len(z2.Backends) != 1 || z2.Backends[0].Address != "10.0.0.19:9651" {
		t.Fatalf("unexpected epoch-2 pg-zap route: %+v", z2)
	}
	if !conn1.closed.Load() {
		t.Fatal("expected epoch-1 connection to be closed immediately on failover to epoch 2")
	}

	// Register epoch-2 connection, then lose 2/3 store quorum -> ingress MUST fail closed!
	conn2 := &mockConn{}
	if err := tracker.Register("pg-primary", 2, conn2); err != nil {
		t.Fatalf("Register(epoch 2): %v", err)
	}
	p2.SetAvailable(false)
	p3.SetAvailable(false)
	snap3 := provider.Reconcile(ctx)
	r3 := snap3.Routes["pg-primary"]
	if !r3.FencedClosed || len(r3.Backends) != 0 {
		t.Fatalf("expected pg-primary to fail closed on quorum loss, got %+v", r3)
	}
	if !conn2.closed.Load() {
		t.Fatal("expected epoch-2 connection to be closed on quorum loss")
	}
	if err := tracker.Register("pg-primary", 2, &mockConn{}); !errors.Is(err, ha.ErrStaleRound) {
		t.Fatalf("expected Register while fenced closed to return ErrStaleRound, got %v", err)
	}
}
