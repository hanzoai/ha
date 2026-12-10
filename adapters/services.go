// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package adapters

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/hanzoai/ha"
	"github.com/hanzoai/ha/lease"
	"github.com/hanzoai/ha/quasarha"
)

// ============================================================================
// Hanzo S3 (Object Storage) Coordinator
// ============================================================================

// S3Coordinator coordinates Hanzo S3 master/filer writer leases, metadata
// mutation epoch fencing, and advisory erasure-set placement preferences.
type S3Coordinator struct {
	elector *lease.Elector
	auth    *quasarha.Authority
	fence   *ha.EpochFence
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

// AcquireFilerLease acquires the fenced single-writer lease for S3 filer/master metadata.
func (s *S3Coordinator) AcquireFilerLease(ctx context.Context) (ha.Lease, error) {
	l, err := s.elector.Acquire(ctx, s.elector.Key())
	if err != nil {
		return ha.Lease{}, err
	}
	if err := s.fence.Admit(l); err != nil {
		return ha.Lease{}, err
	}
	return l, nil
}

// VerifyMetadataWrite enforces monotonic epoch fencing (and optional Quasar cert)
// on S3 bucket/object metadata mutations.
func (s *S3Coordinator) VerifyMetadataWrite(wl lease.WriterLease) error {
	if s.auth != nil {
		if err := s.auth.VerifyLeaseCert(wl.QuasarCert); err != nil {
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

// DatastoreCoordinator coordinates Hanzo Datastore shard leader leases, DDL
// mutation epoch fencing, and advisory shard-replica placement preferences.
type DatastoreCoordinator struct {
	elector *lease.Elector
	auth    *quasarha.Authority
	fence   *ha.EpochFence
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

// AcquireShardLeader acquires the fenced shard leader lease for DDL/merges.
func (d *DatastoreCoordinator) AcquireShardLeader(ctx context.Context) (ha.Lease, error) {
	l, err := d.elector.Acquire(ctx, d.elector.Key())
	if err != nil {
		return ha.Lease{}, err
	}
	if err := d.fence.Admit(l); err != nil {
		return ha.Lease{}, err
	}
	return l, nil
}

// FenceDDL validates a DDL/schema mutation against the monotonic epoch fence.
func (d *DatastoreCoordinator) FenceDDL(wl lease.WriterLease) error {
	if d.auth != nil {
		if err := d.auth.VerifyLeaseCert(wl.QuasarCert); err != nil {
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
