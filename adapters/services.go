// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package adapters

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"hanzo.ai/ha"
	"hanzo.ai/ha/lease"
	"hanzo.ai/ha/quasarha"
)

var (
	// ErrDatastoreReplicationLag indicates a Datastore replica is unhealthy or
	// its replication lag exceeds the allowed promotion threshold (fail-closed).
	ErrDatastoreReplicationLag = errors.New("adapters/datastore: replication lag exceeds promotion threshold or replica unhealthy (fail-closed)")
	// ErrDatastoreFenceHookRequired indicates PromoteWriter/VerifyPromotionReady/DemoteWriter
	// was invoked without a configured DatastoreFenceHook (fail-closed).
	ErrDatastoreFenceHookRequired = errors.New("adapters/datastore: fence hook required for replication gate and readonly fencing (fail-closed)")
	// ErrDatastoreFenceFailed indicates Datastore epoch-fence advancement or
	// read-only toggle failed (fail-closed).
	ErrDatastoreFenceFailed = errors.New("adapters/datastore: writer fencing failed (fail-closed)")
)

// ============================================================================
// Hanzo S3 (Object Storage) Coordinator
// ============================================================================

// S3Coordinator coordinates Hanzo S3 master/filer writer leases, metadata
// mutation epoch fencing, fail-closed quorum-loss demotion, and advisory
// erasure-set placement preferences.
type S3Coordinator struct {
	elector *lease.Elector
	auth    *quasarha.Authority
	fence   *ha.EpochFence

	mu       sync.Mutex
	active   bool
	onDemote func()
}

// NewS3Coordinator creates a Hanzo S3 master/filer coordinator.
func NewS3Coordinator(elector *lease.Elector, auth *quasarha.Authority) (*S3Coordinator, error) {
	if elector == nil {
		return nil, fmt.Errorf("%w: s3 coordinator requires elector", lease.ErrInvalidConfig)
	}
	return &S3Coordinator{
		elector: elector,
		auth:    auth,
		fence:   ha.NewEpochFence(),
	}, nil
}

// WithDemoteHook registers an optional callback invoked synchronously whenever
// DemoteOnQuorumLoss revokes local S3 master/filer write authority.
func (s *S3Coordinator) WithDemoteHook(fn func()) *S3Coordinator {
	s.mu.Lock()
	s.onDemote = fn
	s.mu.Unlock()
	return s
}

// AcquireFilerLease acquires the fenced single-writer lease for S3 filer/master
// metadata. On quorum or lease loss, it fails closed via DemoteOnQuorumLoss.
func (s *S3Coordinator) AcquireFilerLease(ctx context.Context) (ha.Lease, error) {
	l, err := s.elector.Acquire(ctx, s.elector.Key())
	if err != nil {
		s.DemoteOnQuorumLoss()
		return ha.Lease{}, err
	}
	if err := s.fence.Admit(l); err != nil {
		s.DemoteOnQuorumLoss()
		return ha.Lease{}, err
	}
	s.mu.Lock()
	s.active = true
	s.mu.Unlock()
	return l, nil
}

// DemoteOnQuorumLoss immediately revokes local S3 write authorization and
// triggers any registered demote hook so a partitioned S3 master fails closed.
// Returns true if write authority transitioned from active to demoted.
func (s *S3Coordinator) DemoteOnQuorumLoss() bool {
	s.mu.Lock()
	wasActive := s.active
	s.active = false
	hook := s.onDemote
	s.mu.Unlock()
	if hook != nil {
		hook()
	}
	return wasActive
}

// IsWriteAuthorized reports whether this S3 node currently holds admitted
// single-writer authority.
func (s *S3Coordinator) IsWriteAuthorized() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active
}

// CurrentEpoch returns the highest monotonically admitted S3 writer epoch, or 0
// if no lease has been admitted yet.
func (s *S3Coordinator) CurrentEpoch() uint64 {
	if l, ok := s.fence.HighWater(s.elector.Key()); ok {
		return uint64(l.Round)
	}
	return 0
}

// VerifyMetadataWrite enforces monotonic epoch fencing (and Quasar cert bound
// to DomainDataS3 when configured) on S3 bucket/object metadata mutations.
func (s *S3Coordinator) VerifyMetadataWrite(wl lease.WriterLease) error {
	if s.auth != nil {
		if s.auth.Domain() != quasarha.DomainDataS3 {
			return fmt.Errorf("%w: non-S3 certificate authority", quasarha.ErrCertInvalid)
		}
		if err := s.auth.VerifyBoundLeaseGrant(wl.QuasarCert, wl.ToHaLease()); err != nil {
			return err
		}
	}
	return s.fence.Admit(wl.ToHaLease())
}

// ErasurePlacement returns deterministic advisory Rendezvous placement ordering
// for a bucket/stripe across S3 nodes (explicitly non-authoritative for locks).
func (s *S3Coordinator) ErasurePlacement(bucket string, nodes []ha.Member, stripeWidth int) (ha.PlacementPreference, bool) {
	return ha.RankPreferences("s3/"+bucket, nodes, stripeWidth)
}

// ============================================================================
// Hanzo Datastore Coordinator
// ============================================================================

// DatastoreReplicationStatus captures live replication lag and health telemetry
// for a Hanzo Datastore replica prior to single-writer promotion.
type DatastoreReplicationStatus struct {
	ReplicaID  string  `json:"replica_id"`
	LagSeconds float64 `json:"lag_seconds"`
	QueueSize  int64   `json:"queue_size"`
	Healthy    bool    `json:"healthy"`
	ReadOnly   bool    `json:"read_only"`
}

// DatastoreFenceHook bridges DatastoreCoordinator onto the underlying Datastore
// engine's monotonic epoch fence, read-only switch, and replication telemetry.
type DatastoreFenceHook interface {
	AdvanceFence(ctx context.Context, service string, epoch uint64, owner string) error
	SetReadOnly(ctx context.Context, readOnly bool) error
	ReplicationStatus(ctx context.Context) (DatastoreReplicationStatus, error)
}

// DatastoreCoordinator coordinates Hanzo Datastore shard leader leases,
// replication-lag gated writer promotion, fail-closed read-only fencing, DDL
// mutation epoch fencing, and advisory shard-replica placement preferences.
type DatastoreCoordinator struct {
	elector *lease.Elector
	auth    *quasarha.Authority
	fence   *ha.EpochFence

	opMu   sync.Mutex
	mu     sync.Mutex
	hook   DatastoreFenceHook
	active bool
}

// NewDatastoreCoordinator constructs a Hanzo Datastore shard/DDL coordinator.
func NewDatastoreCoordinator(elector *lease.Elector, auth *quasarha.Authority) (*DatastoreCoordinator, error) {
	if elector == nil {
		return nil, fmt.Errorf("%w: datastore coordinator requires elector", lease.ErrInvalidConfig)
	}
	return &DatastoreCoordinator{
		elector: elector,
		auth:    auth,
		fence:   ha.NewEpochFence(),
	}, nil
}

// WithFenceHook attaches the DatastoreFenceHook required for replication-lag
// gating, monotonic fence advancement, and fail-closed read-only fencing.
func (d *DatastoreCoordinator) WithFenceHook(hook DatastoreFenceHook) *DatastoreCoordinator {
	d.mu.Lock()
	d.hook = hook
	d.mu.Unlock()
	return d
}

func (d *DatastoreCoordinator) getHook() DatastoreFenceHook {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.hook
}

// CurrentEpoch returns the highest monotonically admitted Datastore writer
// epoch, or 0 if no lease has been admitted yet.
func (d *DatastoreCoordinator) CurrentEpoch() uint64 {
	if l, ok := d.fence.HighWater(d.elector.Key()); ok {
		return uint64(l.Round)
	}
	return 0
}

// IsWriteAuthorized reports whether this Datastore node currently holds
// promoted, fenced write authority.
func (d *DatastoreCoordinator) IsWriteAuthorized() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.active
}

// VerifyPromotionReady enforces the Datastore replication-lag and health gate
// prior to writer promotion. Fails closed if the fence hook is missing, the
// probe fails, the replica is unhealthy, or replication lag exceeds maxLagSeconds.
func (d *DatastoreCoordinator) VerifyPromotionReady(ctx context.Context, maxLagSeconds float64) error {
	hook := d.getHook()
	if hook == nil {
		return ErrDatastoreFenceHookRequired
	}
	if math.IsNaN(maxLagSeconds) || math.IsInf(maxLagSeconds, 0) || maxLagSeconds < 0 {
		return fmt.Errorf("%w: invalid maxLagSeconds %v", lease.ErrInvalidConfig, maxLagSeconds)
	}
	st, err := hook.ReplicationStatus(ctx)
	if err != nil {
		return fmt.Errorf("%w: replication status probe failed: %v", ErrDatastoreReplicationLag, err)
	}
	if !st.Healthy {
		return fmt.Errorf("%w: replica %q is unhealthy", ErrDatastoreReplicationLag, st.ReplicaID)
	}
	if math.IsNaN(st.LagSeconds) || math.IsInf(st.LagSeconds, 0) || st.LagSeconds < 0 {
		return fmt.Errorf("%w: replica %q reported invalid lag %v", ErrDatastoreReplicationLag, st.ReplicaID, st.LagSeconds)
	}
	if st.LagSeconds > maxLagSeconds {
		return fmt.Errorf("%w: replica %q lag %.3fs exceeds max %.3fs (queue=%d)",
			ErrDatastoreReplicationLag, st.ReplicaID, st.LagSeconds, maxLagSeconds, st.QueueSize)
	}
	return nil
}

// PromoteWriter performs replication-gated, Quasar-fenced Datastore writer
// promotion:
//  1. Verifies replication lag <= maxLagSeconds and replica health (fail-closed).
//  2. Acquires the Quasar-certified writer lease via Elector.
//  3. Advances the monotonic epoch fence on the engine and in-memory EpochFence.
//  4. Disables read-only mode (SetReadOnly(false)) ONLY after lease + fence succeed.
//
// On lease/quorum loss or any fencing failure, PromoteWriter fails closed by
// calling DemoteWriter (SetReadOnly(true)).
func (d *DatastoreCoordinator) PromoteWriter(ctx context.Context, maxLagSeconds float64) (ha.Lease, error) {
	d.opMu.Lock()
	defer d.opMu.Unlock()

	if err := d.VerifyPromotionReady(ctx, maxLagSeconds); err != nil {
		return ha.Lease{}, err
	}
	hook := d.getHook()
	if hook == nil {
		return ha.Lease{}, ErrDatastoreFenceHookRequired
	}

	l, err := d.elector.Acquire(ctx, d.elector.Key())
	if err != nil {
		_ = d.demoteLocked(ctx)
		return ha.Lease{}, err
	}
	if err := d.fence.Validate(l); err != nil {
		_ = d.demoteLocked(ctx)
		return ha.Lease{}, err
	}
	if err := hook.AdvanceFence(ctx, d.elector.Key(), uint64(l.Round), l.Owner.ID); err != nil {
		_ = d.demoteLocked(ctx)
		return ha.Lease{}, fmt.Errorf("%w: advance fence epoch %d: %v", ErrDatastoreFenceFailed, l.Round, err)
	}
	if err := d.fence.Admit(l); err != nil {
		_ = d.demoteLocked(ctx)
		return ha.Lease{}, err
	}
	if err := hook.SetReadOnly(ctx, false); err != nil {
		_ = d.demoteLocked(ctx)
		return ha.Lease{}, fmt.Errorf("%w: enable writes: %v", ErrDatastoreFenceFailed, err)
	}
	d.mu.Lock()
	d.active = true
	d.mu.Unlock()
	return l, nil
}

// DemoteWriter enforces fail-closed read-only fencing on this Datastore node.
func (d *DatastoreCoordinator) DemoteWriter(ctx context.Context) error {
	d.opMu.Lock()
	defer d.opMu.Unlock()
	return d.demoteLocked(ctx)
}

func (d *DatastoreCoordinator) demoteLocked(ctx context.Context) error {
	d.mu.Lock()
	d.active = false
	hook := d.hook
	d.mu.Unlock()
	if hook == nil {
		return ErrDatastoreFenceHookRequired
	}
	if err := hook.SetReadOnly(ctx, true); err != nil {
		return fmt.Errorf("%w: set read-only: %v", ErrDatastoreFenceFailed, err)
	}
	return nil
}

// AcquireShardLeader acquires the fenced shard leader lease for DDL/merges.
func (d *DatastoreCoordinator) AcquireShardLeader(ctx context.Context) (ha.Lease, error) {
	l, err := d.elector.Acquire(ctx, d.elector.Key())
	if err != nil {
		if d.getHook() != nil {
			_ = d.DemoteWriter(ctx)
		}
		return ha.Lease{}, err
	}
	if err := d.fence.Admit(l); err != nil {
		if d.getHook() != nil {
			_ = d.DemoteWriter(ctx)
		}
		return ha.Lease{}, err
	}
	return l, nil
}

// FenceDDL validates a DDL/schema mutation against the monotonic epoch fence
// and Quasar PQ certificate (bound to DomainDataDatastore when configured).
func (d *DatastoreCoordinator) FenceDDL(wl lease.WriterLease) error {
	if d.auth != nil {
		if d.auth.Domain() != quasarha.DomainDataDatastore {
			return fmt.Errorf("%w: non-Datastore certificate authority", quasarha.ErrCertInvalid)
		}
		if err := d.auth.VerifyBoundLeaseGrant(wl.QuasarCert, wl.ToHaLease()); err != nil {
			return err
		}
	}
	return d.fence.Admit(wl.ToHaLease())
}

// ShardPlacement returns advisory Rendezvous placement ordering for shardID.
func (d *DatastoreCoordinator) ShardPlacement(shardID string, nodes []ha.Member, replicationFactor int) (ha.PlacementPreference, bool) {
	return ha.RankPreferences("datastore/"+shardID, nodes, replicationFactor)
}

// ============================================================================
// Hanzo Base (Per-Org BaaS / VFS SQLite) Coordinator
// ============================================================================

// BaseCoordinator pairs per-org Rendezvous locality preferences with linearizable
// fenced ha.Leases (Quasar-backed or quorum CAS) so every org has exactly one
// fenced writer even across partitions.
type BaseCoordinator struct {
	membership ha.Membership
	leases     ha.Leases
	fence      *ha.EpochFence
}

// NewBaseCoordinator creates a Hanzo Base per-org writer coordinator.
func NewBaseCoordinator(membership ha.Membership, leases ha.Leases) (*BaseCoordinator, error) {
	if membership == nil || leases == nil {
		return nil, fmt.Errorf("%w: base coordinator requires membership and fenced leases", lease.ErrInvalidConfig)
	}
	return &BaseCoordinator{
		membership: membership,
		leases:     leases,
		fence:      ha.NewEpochFence(),
	}, nil
}

// OrgPlacement returns the advisory preferred writer + failover pre-warm order
// for orgID (non-authoritative; must still call AcquireOrgWriter to mutate).
func (b *BaseCoordinator) OrgPlacement(ctx context.Context, orgID string, limit int) (ha.PlacementPreference, error) {
	members, err := b.membership.Members(ctx)
	if err != nil {
		return ha.PlacementPreference{}, err
	}
	pref, ok := ha.RankPreferences("base/org/"+orgID, members, limit)
	if !ok {
		return ha.PlacementPreference{}, lease.ErrQuorumLost
	}
	return pref, nil
}

// AcquireOrgWriter obtains an authoritative, monotonically fenced ha.Lease for orgID.
func (b *BaseCoordinator) AcquireOrgWriter(ctx context.Context, orgID string) (ha.Lease, error) {
	if _, err := b.membership.Members(ctx); err != nil {
		return ha.Lease{}, err
	}
	l, err := b.leases.Acquire(ctx, "base/org/"+orgID)
	if err != nil {
		return ha.Lease{}, err
	}
	if err := b.fence.Admit(l); err != nil {
		return ha.Lease{}, err
	}
	return l, nil
}

// CheckOrgMutation fences a per-org write against the highest admitted Round.
func (b *BaseCoordinator) CheckOrgMutation(l ha.Lease) error {
	return b.fence.Admit(l)
}

// ============================================================================
// Hanzo Cloud Control-Plane Coordinator
// ============================================================================

// ProvenanceAttestation is an asynchronous audit event emitted after a control-
// plane or failover epoch transition (strictly non-blocking; never sits in the
// synchronous failover path).
type ProvenanceAttestation struct {
	Domain      quasarha.Domain `json:"domain"`
	ServiceKey  string          `json:"service_key"`
	Epoch       uint64          `json:"epoch"`
	OwnerNodeID string          `json:"owner_node_id"`
	CommittedAt time.Time       `json:"committed_at"`
}

// ProvenanceEmitter enqueues asynchronous provenance attestations without blocking.
type ProvenanceEmitter interface {
	Enqueue(att ProvenanceAttestation) bool
}

// CloudCoordinator governs Hanzo Cloud control-plane singletons (billing sweep,
// metering, KMS rotation, ingress VIP/route ownership) via Quasar-fenced leases
// and optional asynchronous provenance emission.
type CloudCoordinator struct {
	mu       sync.RWMutex
	electors map[string]*lease.Elector
	auth     *quasarha.Authority
	emitter  ProvenanceEmitter
	fence    *ha.EpochFence
	now      func() time.Time
}

// NewCloudCoordinator creates a Hanzo Cloud control-plane coordinator.
func NewCloudCoordinator(auth *quasarha.Authority, emitter ProvenanceEmitter, now func() time.Time) *CloudCoordinator {
	if now == nil {
		now = time.Now
	}
	return &CloudCoordinator{
		electors: make(map[string]*lease.Elector),
		auth:     auth,
		emitter:  emitter,
		fence:    ha.NewEpochFence(),
		now:      now,
	}
}

// RegisterSingleton binds a control-plane singleton job name to a fenced Elector.
func (c *CloudCoordinator) RegisterSingleton(jobName string, el *lease.Elector) error {
	if jobName == "" || el == nil {
		return fmt.Errorf("%w: jobName and elector required", lease.ErrInvalidConfig)
	}
	c.mu.Lock()
	c.electors[jobName] = el
	c.mu.Unlock()
	return nil
}

// AcquireSingleton acquires the fenced writer lease for a control-plane singleton
// and emits a non-blocking provenance attestation if an emitter is configured.
func (c *CloudCoordinator) AcquireSingleton(ctx context.Context, jobName string) (ha.Lease, error) {
	c.mu.RLock()
	el, ok := c.electors[jobName]
	c.mu.RUnlock()
	if !ok {
		return ha.Lease{}, fmt.Errorf("%w: singleton %q not registered", lease.ErrInvalidConfig, jobName)
	}
	l, err := el.Acquire(ctx, el.Key())
	if err != nil {
		return ha.Lease{}, err
	}
	if err := c.fence.Admit(l); err != nil {
		return ha.Lease{}, err
	}
	if c.emitter != nil {
		c.emitter.Enqueue(ProvenanceAttestation{
			Domain:      quasarha.DomainCloud,
			ServiceKey:  l.Key,
			Epoch:       uint64(l.Round),
			OwnerNodeID: l.Owner.ID,
			CommittedAt: c.now().UTC(),
		})
	}
	return l, nil
}

// VerifyControlPlaneEpoch enforces monotonic epoch fencing on Cloud mutations.
func (c *CloudCoordinator) VerifyControlPlaneEpoch(wl lease.WriterLease) error {
	if c.auth != nil {
		if err := c.auth.VerifyLeaseCert(wl.QuasarCert); err != nil {
			return err
		}
	}
	return c.fence.Admit(wl.ToHaLease())
}
