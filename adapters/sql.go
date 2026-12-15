// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Package adapters provides Hanzo HA v1 domain integration coordinators for
// SQL (PostgreSQL 18), Hanzo KV (hanzoai/kv), S3, Datastore, Base, Cloud,
// and Blockchain chains (hanzod/luxd/zood), all backed by monotonic epoch
// fencing and native Lux Quasar post-quantum consensus.
package adapters

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"hanzo.ai/ha"
	"hanzo.ai/ha/lease"
	"hanzo.ai/ha/ledger"
	"hanzo.ai/ha/quasarha"
)

const (
	sqlAlterSystemReadOnly = "ALTER SYSTEM SET default_transaction_read_only = on"
	sqlReloadConf          = "SELECT pg_reload_conf()"
	sqlTerminateNonSuper   = `SELECT count(*) FROM (
		SELECT pg_terminate_backend(pid)
		FROM pg_stat_activity
		WHERE pid <> pg_backend_pid()
		  AND datname IS NOT NULL
		  AND backend_type = 'client backend'
		  AND NOT EXISTS (
			  SELECT 1 FROM pg_roles r WHERE r.rolname = pg_stat_activity.usename AND r.rolsuper
		  )
	) terminated`
	sqlShowReadOnly      = "SHOW default_transaction_read_only"
	sqlWriteProbeTempTbl = "CREATE TEMP TABLE _hanzo_fence_probe (id integer)"

	// FenceSchemaDDL creates the monotonic PostgreSQL mutation-boundary fence table.
	FenceSchemaDDL = `CREATE TABLE IF NOT EXISTS hanzo_ha_fence (
	service TEXT PRIMARY KEY,
	epoch BIGINT NOT NULL CHECK (epoch > 0),
	owner TEXT NOT NULL,
	updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
)`

	sqlAdvanceFence = `INSERT INTO hanzo_ha_fence (service, epoch, owner, updated_at)
VALUES ($1, $2, $3, NOW())
ON CONFLICT (service) DO UPDATE
  SET epoch = EXCLUDED.epoch,
      owner = EXCLUDED.owner,
      updated_at = NOW()
WHERE hanzo_ha_fence.epoch < EXCLUDED.epoch
RETURNING epoch, owner`

	sqlAssertFenceEpoch = `SELECT epoch, owner
FROM hanzo_ha_fence
WHERE service = $1
FOR SHARE`

	sqlTerminateStaleWriters = `SELECT count(*) FROM (
	SELECT pg_terminate_backend(pid)
	FROM pg_stat_activity
	WHERE pid <> pg_backend_pid()
	  AND datname IS NOT NULL
	  AND backend_type = 'client backend'
	  AND application_name <> $1
	  AND NOT EXISTS (
		  SELECT 1 FROM pg_roles r WHERE r.rolname = pg_stat_activity.usename AND r.rolsuper
	  )
) terminated`
)

// AdvanceFenceSQL returns the parameterized PostgreSQL statement that
// monotonically advances the fence row for ($1=service, $2=epoch, $3=owner).
// Returns no rows when the database already holds an epoch >= $2.
func AdvanceFenceSQL() string { return sqlAdvanceFence }

// AssertFenceEpochSQL returns the parameterized PostgreSQL statement that
// locks the fence row FOR SHARE inside a mutation transaction and returns
// the authoritative (epoch, owner) for ($1=service).
func AssertFenceEpochSQL() string { return sqlAssertFenceEpoch }

// TerminateStaleWritersSQL returns the parameterized PostgreSQL statement
// that terminates non-superuser client backends whose application_name does
// not match the current fenced writer identifier ($1).
func TerminateStaleWritersSQL() string { return sqlTerminateStaleWriters }

// DurabilityMode governs commit-durability checks during SQL failovers.
type DurabilityMode string

const (
	// FinancialSyncStrict requires synchronous_commit and >= 1 healthy sync
	// standby; fails closed unless an audited, time-bounded OperatorOverride is supplied.
	FinancialSyncStrict DurabilityMode = "financial_sync_strict"
	// StandardAsync permits asynchronous replication for non-financial SQL workloads.
	StandardAsync DurabilityMode = "standard_async"
)

var (
	ErrDurabilityViolation     = errors.New("adapters/sql: strict financial durability violated (fail-closed)")
	ErrInvalidOverride         = errors.New("adapters/sql: invalid operator durability override")
	ErrOverrideExpired         = errors.New("adapters/sql: operator durability override expired")
	ErrFenceFailed             = errors.New("adapters/sql: outgoing primary fencing failed")
	ErrFenceVerificationFailed = errors.New("adapters/sql: fence write-rejection probe failed")
	ErrFenceEpochNotFound      = errors.New("adapters/sql: mutation fence row missing (fail-closed)")
	ErrNoEligibleStandby       = errors.New("adapters/sql: no eligible standby candidate for promotion")
	ErrInvalidLSN              = errors.New("adapters/sql: invalid PostgreSQL WAL LSN")
)

// ReplicationStatus captures PostgreSQL synchronous standby readiness.
type ReplicationStatus struct {
	SynchronousCommitEnabled bool
	SyncStandbysHealthy      int
	SynchronousStandbyNames  []string
}

// OperatorOverride is an explicit, audited, time-bounded waiver for emergencies.
type OperatorOverride struct {
	OperatorID string    `json:"operator_id"`
	Reason     string    `json:"reason"`
	TicketID   string    `json:"ticket_id,omitempty"`
	IssuedAt   time.Time `json:"issued_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// OverrideAuditEvent records any emergency bypass of FinancialSyncStrict.
type OverrideAuditEvent struct {
	ServiceID       string           `json:"service_id"`
	CandidateNodeID string           `json:"candidate_node_id"`
	TargetEpoch     uint64           `json:"target_epoch"`
	EvaluatedAt     time.Time        `json:"evaluated_at"`
	Override        OperatorOverride `json:"override"`
}

// DurabilityDecision records the evaluated PostgreSQL durability posture.
type DurabilityDecision struct {
	Mode                      DurabilityMode    `json:"mode"`
	DegradedByOverride        bool              `json:"degraded_by_override"`
	PostgresSynchronousCommit string            `json:"postgres_synchronous_commit"`
	Override                  *OperatorOverride `json:"override,omitempty"`
}

// DurabilityPolicy enforces fail-closed financial durability checks.
type DurabilityPolicy struct {
	Mode            DurabilityMode
	MinSyncStandbys int
	MaxOverrideTTL  time.Duration
	AuditSink       func(OverrideAuditEvent)
}

// Evaluate checks whether SQL promotion is permitted under the policy.
func (p DurabilityPolicy) Evaluate(
	serviceID, candidateNodeID string,
	targetEpoch uint64,
	status ReplicationStatus,
	override *OperatorOverride,
	now time.Time,
) (DurabilityDecision, error) {
	mode := p.Mode
	if mode == "" {
		mode = FinancialSyncStrict
	}
	if mode == StandardAsync {
		return DurabilityDecision{
			Mode:                      StandardAsync,
			PostgresSynchronousCommit: "local",
		}, nil
	}
	if mode != FinancialSyncStrict {
		return DurabilityDecision{}, fmt.Errorf("%w: unsupported mode %q", ErrDurabilityViolation, mode)
	}
	minSync := p.MinSyncStandbys
	if minSync <= 0 {
		minSync = 1
	}
	if status.SynchronousCommitEnabled && status.SyncStandbysHealthy >= minSync {
		return DurabilityDecision{
			Mode:                      FinancialSyncStrict,
			PostgresSynchronousCommit: "on",
		}, nil
	}
	if override == nil {
		return DurabilityDecision{}, fmt.Errorf(
			"%w: sync_commit=%t healthy_sync_standbys=%d required=%d",
			ErrDurabilityViolation, status.SynchronousCommitEnabled, status.SyncStandbysHealthy, minSync,
		)
	}
	maxTTL := p.MaxOverrideTTL
	if maxTTL <= 0 {
		maxTTL = 4 * time.Hour
	}
	if strings.TrimSpace(override.OperatorID) == "" || strings.TrimSpace(override.Reason) == "" || override.ExpiresAt.IsZero() {
		return DurabilityDecision{}, fmt.Errorf("%w: operator_id, reason, and expires_at are required", ErrInvalidOverride)
	}
	if !override.ExpiresAt.After(now) {
		return DurabilityDecision{}, fmt.Errorf("%w: expired at %s", ErrOverrideExpired, override.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if override.ExpiresAt.Sub(now) > maxTTL {
		return DurabilityDecision{}, fmt.Errorf("%w: TTL %s exceeds max %s", ErrInvalidOverride, override.ExpiresAt.Sub(now), maxTTL)
	}
	cp := *override
	if p.AuditSink != nil {
		p.AuditSink(OverrideAuditEvent{
			ServiceID:       serviceID,
			CandidateNodeID: candidateNodeID,
			TargetEpoch:     targetEpoch,
			EvaluatedAt:     now.UTC(),
			Override:        cp,
		})
	}
	return DurabilityDecision{
		Mode:                      FinancialSyncStrict,
		DegradedByOverride:        true,
		PostgresSynchronousCommit: "local",
		Override:                  &cp,
	}, nil
}

// FencingProof records verifiable proof that a former SQL primary rejects writes.
type FencingProof struct {
	NodeID             string    `json:"node_id"`
	FencedAt           time.Time `json:"fenced_at"`
	Method             string    `json:"method"`
	TerminatedBackends int       `json:"terminated_backends"`
	WritesRejected     bool      `json:"writes_rejected"`
	ProbeError         string    `json:"probe_error"`
	Verified           bool      `json:"verified"`
	ProofHash          string    `json:"proof_hash"`
}

// ComputeHash derives a deterministic SHA-256 hex digest over the proof fields.
func (p FencingProof) ComputeHash() string {
	payload := fmt.Sprintf("node=%s|ts=%d|method=%s|terminated=%d|writes_rejected=%t|verified=%t|probe=%s",
		p.NodeID, p.FencedAt.UTC().UnixNano(), p.Method, p.TerminatedBackends, p.WritesRejected, p.Verified, p.ProbeError)
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

// SQLFencer isolates an outgoing SQL primary and returns a verified FencingProof.
type SQLFencer interface {
	Fence(ctx context.Context, nodeID string) (FencingProof, error)
}

// SQLMutationFencer enforces monotonic epoch fencing at the PostgreSQL
// transaction boundary and terminates non-fenced writer backends.
type SQLMutationFencer interface {
	AdvanceFence(ctx context.Context, exec SQLExecutor, service string, wl lease.WriterLease) error
	EnforceMutationFence(ctx context.Context, tx SQLExecutor, service string, wl lease.WriterLease) error
	TerminateStaleBackends(ctx context.Context, exec SQLExecutor, fencedAppName string) (int, error)
}

// SQLRow abstracts a single scanned SQL row (satisfied by *sql.Row).
type SQLRow interface {
	Scan(dest ...any) error
}

// SQLExecutor abstracts minimal SQL operations for PostgresFencer.
type SQLExecutor interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) SQLRow
}

// SQLNodeConnector opens admin and fresh write-probe executors for a PG node.
type SQLNodeConnector func(ctx context.Context, nodeID string) (admin SQLExecutor, probe SQLExecutor, cleanup func(), err error)

// PostgresFencer enforces read-only mode, reloads config, terminates non-superuser
// client backends, and proves via CREATE TEMP TABLE that writes fail with 25006.
type PostgresFencer struct {
	Connect SQLNodeConnector
	Now     func() time.Time
}

// Fence executes the full stale-session termination and read-only write-probe proof.
func (f *PostgresFencer) Fence(ctx context.Context, nodeID string) (FencingProof, error) {
	if nodeID == "" || f.Connect == nil {
		return FencingProof{}, fmt.Errorf("%w: nodeID and connector required", ErrFenceFailed)
	}
	adminExec, probeExec, cleanup, err := f.Connect(ctx, nodeID)
	if err != nil {
		return FencingProof{}, fmt.Errorf("%w: connect %s: %v", ErrFenceFailed, nodeID, err)
	}
	if cleanup != nil {
		defer cleanup()
	}
	if probeExec == nil {
		probeExec = adminExec
	}
	if _, err := adminExec.ExecContext(ctx, sqlAlterSystemReadOnly); err != nil {
		return FencingProof{}, fmt.Errorf("%w: ALTER SYSTEM failed on %s: %v", ErrFenceFailed, nodeID, err)
	}
	var reloaded bool
	if err := adminExec.QueryRowContext(ctx, sqlReloadConf).Scan(&reloaded); err != nil || !reloaded {
		return FencingProof{}, fmt.Errorf("%w: pg_reload_conf failed on %s: %v", ErrFenceFailed, nodeID, err)
	}
	var terminated int
	if err := adminExec.QueryRowContext(ctx, sqlTerminateNonSuper).Scan(&terminated); err != nil {
		return FencingProof{}, fmt.Errorf("%w: pg_terminate_backend failed on %s: %v", ErrFenceFailed, nodeID, err)
	}
	var ro string
	if err := probeExec.QueryRowContext(ctx, sqlShowReadOnly).Scan(&ro); err != nil || !strings.EqualFold(strings.TrimSpace(ro), "on") {
		return FencingProof{}, fmt.Errorf("%w: default_transaction_read_only=%q on %s", ErrFenceVerificationFailed, ro, nodeID)
	}
	_, probeErr := probeExec.ExecContext(ctx, sqlWriteProbeTempTbl)
	if probeErr == nil {
		return FencingProof{}, fmt.Errorf("%w: write probe succeeded on %s; primary still writable", ErrFenceVerificationFailed, nodeID)
	}
	msg := strings.ToLower(probeErr.Error())
	if !strings.Contains(msg, "read-only") && !strings.Contains(msg, "read only") && !strings.Contains(msg, "25006") {
		return FencingProof{}, fmt.Errorf("%w: unexpected probe error on %s: %v", ErrFenceVerificationFailed, nodeID, probeErr)
	}
	nowFn := f.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	proof := FencingProof{
		NodeID:             nodeID,
		FencedAt:           nowFn().UTC(),
		Method:             "postgres_readonly_and_terminate",
		TerminatedBackends: terminated,
		WritesRejected:     true,
		ProbeError:         probeErr.Error(),
		Verified:           true,
	}
	proof.ProofHash = proof.ComputeHash()
	return proof, nil
}

// SQLPromoter promotes a PostgreSQL standby once fencing is verified.
type SQLPromoter interface {
	PromoteStandby(ctx context.Context, nodeID string, epoch uint64, decision DurabilityDecision) error
}

// SQLCoordinatorConfig configures SQLCoordinator.
type SQLCoordinatorConfig struct {
	ServiceKey string
	Store      lease.Store
	Authority  *quasarha.Authority
	Ledger     *ledger.Ledger
	Fencer     SQLFencer
	Promoter   SQLPromoter
	Durability DurabilityPolicy
	LeaseTTL   time.Duration
	Now        func() time.Time
}

// SQLPromotionResult records a completed, fenced, Quasar-certified SQL failover.
type SQLPromotionResult struct {
	Lease           lease.WriterLease  `json:"lease"`
	PreviousPrimary string             `json:"previous_primary"`
	FencingProof    *FencingProof      `json:"fencing_proof,omitempty"`
	Durability      DurabilityDecision `json:"durability"`
}

// SQLCoordinator governs PostgreSQL 18 single-writer leases, mutation-boundary
// epoch checks, stale-session fencing, and FinancialSyncStrict failovers.
type SQLCoordinator struct {
	key        string
	store      lease.Store
	authority  *quasarha.Authority
	ledger     *ledger.Ledger
	fencer     SQLFencer
	promoter   SQLPromoter
	durability DurabilityPolicy
	leaseTTL   time.Duration
	now        func() time.Time

	mu    sync.Mutex
	fence *ha.EpochFence
}

// NewSQLCoordinator constructs a validated SQLCoordinator.
func NewSQLCoordinator(cfg SQLCoordinatorConfig) (*SQLCoordinator, error) {
	if cfg.ServiceKey == "" || cfg.Store == nil {
		return nil, fmt.Errorf("%w: sql coordinator requires service key and lease store", lease.ErrInvalidConfig)
	}
	ttl := cfg.LeaseTTL
	if ttl <= 0 {
		ttl = 15 * time.Second
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &SQLCoordinator{
		key:        cfg.ServiceKey,
		store:      cfg.Store,
		authority:  cfg.Authority,
		ledger:     cfg.Ledger,
		fencer:     cfg.Fencer,
		promoter:   cfg.Promoter,
		durability: cfg.Durability,
		leaseTTL:   ttl,
		now:        nowFn,
		fence:      ha.NewEpochFence(),
	}, nil
}

// CheckMutation validates the caller's lease against the current authoritative
// store record, not merely this process's highest previously observed epoch.
// This is an admission check: PostgreSQL still needs a commit-boundary fence
// and isolation of direct connections to prevent writes after admission.
func (c *SQLCoordinator) CheckMutation(wl lease.WriterLease) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return c.CheckMutationContext(ctx, wl)
}

// CheckMutationContext fails closed on missing, expired, mismatched or
// unavailable ownership records, including after a coordinator restart.
func (c *SQLCoordinator) CheckMutationContext(ctx context.Context, wl lease.WriterLease) error {
	if wl.Key != c.key || wl.Node == "" || wl.Epoch == 0 {
		return fmt.Errorf("%w: invalid SQL mutation lease", lease.ErrInvalidConfig)
	}
	rec, err := c.store.Get(ctx, c.key)
	if err != nil {
		return err
	}
	if !rec.Exists || rec.Lease.Key != c.key {
		return fmt.Errorf("%w: no authoritative SQL writer", lease.ErrNotLeaseHolder)
	}
	current := rec.Lease
	if wl.Epoch != current.Epoch {
		return fmt.Errorf("%w: requested SQL epoch %d does not equal current %d", ha.ErrStaleRound, wl.Epoch, current.Epoch)
	}
	if wl.Node != current.Node || wl.Addr != current.Addr {
		return fmt.Errorf("%w: SQL writer identity or address mismatch", lease.ErrNotLeaseHolder)
	}
	now := c.now().UTC()
	if !now.Before(current.ExpiresAt) || !now.Before(wl.ExpiresAt) {
		return fmt.Errorf("%w: SQL writer lease expired", lease.ErrNotLeaseHolder)
	}
	if wl.ExpiresAt.After(current.ExpiresAt) {
		return fmt.Errorf("%w: SQL lease claims unauthorized expiration", lease.ErrNotLeaseHolder)
	}
	if c.authority != nil {
		if c.authority.Domain() != quasarha.DomainDataSQL {
			return fmt.Errorf("%w: non-SQL certificate authority", quasarha.ErrCertInvalid)
		}
		for _, item := range []lease.WriterLease{wl, current} {
			if err := c.authority.VerifyLeaseCert(item.QuasarCert); err != nil {
				return err
			}
			if item.QuasarCert.Lease != item.ToHaLease() {
				return fmt.Errorf("%w: certificate does not bind SQL lease", quasarha.ErrCertInvalid)
			}
			if item.QuasarCert.Cert.QCType != quasarha.QCTypeLeaseGrant {
				return fmt.Errorf("%w: SQL mutation requires a lease grant", quasarha.ErrCertInvalid)
			}
		}
	}
	return c.fence.Admit(current.ToHaLease())
}

// AdvanceFence verifies the caller's lease against the authoritative store and
// atomically advances the monotonic hanzo_ha_fence row in PostgreSQL. It fails
// closed if the store is unavailable, the lease is stale/invalid, or the DB
// already holds an epoch >= wl.Epoch.
func (c *SQLCoordinator) AdvanceFence(ctx context.Context, exec SQLExecutor, service string, wl lease.WriterLease) error {
	if exec == nil || strings.TrimSpace(service) == "" {
		return fmt.Errorf("%w: sql executor and service name required", lease.ErrInvalidConfig)
	}
	if err := c.CheckMutationContext(ctx, wl); err != nil {
		return err
	}
	var dbEpoch uint64
	var dbOwner string
	err := exec.QueryRowContext(ctx, AdvanceFenceSQL(), service, wl.Epoch, wl.Node).Scan(&dbEpoch, &dbOwner)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: database fence epoch already >= %d for %s", ha.ErrStaleRound, wl.Epoch, service)
		}
		return fmt.Errorf("%w: advance fence for %s: %v", ErrFenceFailed, service, err)
	}
	if dbEpoch != wl.Epoch || dbOwner != wl.Node {
		return fmt.Errorf("%w: fence advance mismatch got (%d,%s) want (%d,%s)", ha.ErrStaleRound, dbEpoch, dbOwner, wl.Epoch, wl.Node)
	}
	return nil
}

// EnforceMutationFence verifies the writer lease against the authoritative
// lease store (and Quasar authority if configured) AND locks/verifies the
// monotonic hanzo_ha_fence epoch inside the active SQL transaction tx.
// Fails closed if the store is unavailable, the fence row is missing,
// wl.Epoch < current DB epoch (or != current DB epoch), or owner mismatches.
func (c *SQLCoordinator) EnforceMutationFence(ctx context.Context, tx SQLExecutor, service string, wl lease.WriterLease) error {
	if tx == nil || strings.TrimSpace(service) == "" {
		return fmt.Errorf("%w: sql transaction and service name required", lease.ErrInvalidConfig)
	}
	if err := c.CheckMutationContext(ctx, wl); err != nil {
		return err
	}
	var dbEpoch uint64
	var dbOwner string
	err := tx.QueryRowContext(ctx, AssertFenceEpochSQL(), service).Scan(&dbEpoch, &dbOwner)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: service %s", ErrFenceEpochNotFound, service)
		}
		return fmt.Errorf("%w: assert fence epoch for %s: %v", ErrFenceFailed, service, err)
	}
	if wl.Epoch < dbEpoch || wl.Epoch != dbEpoch {
		return fmt.Errorf("%w: sql transaction epoch %d does not match database fence epoch %d", ha.ErrStaleRound, wl.Epoch, dbEpoch)
	}
	if dbOwner != wl.Node {
		return fmt.Errorf("%w: sql fence owner %q does not match lease node %q", lease.ErrNotLeaseHolder, dbOwner, wl.Node)
	}
	return nil
}

// TerminateStaleBackends executes pg_terminate_backend on non-superuser client
// backends whose application_name does not match fencedAppName.
func (c *SQLCoordinator) TerminateStaleBackends(ctx context.Context, exec SQLExecutor, fencedAppName string) (int, error) {
	if exec == nil || strings.TrimSpace(fencedAppName) == "" {
		return 0, fmt.Errorf("%w: sql executor and fenced application_name required", lease.ErrInvalidConfig)
	}
	var terminated int
	if err := exec.QueryRowContext(ctx, TerminateStaleWritersSQL(), fencedAppName).Scan(&terminated); err != nil {
		return 0, fmt.Errorf("%w: terminate stale writers: %v", ErrFenceFailed, err)
	}
	return terminated, nil
}

// Promote executes a split-brain-safe PostgreSQL failover:
//  1. Reads authoritative quorum lease.
//  2. Enforces DurabilityPolicy (FinancialSyncStrict fail-closed).
//  3. Fences outgoing primary and verifies write rejection BEFORE promotion.
//  4. Certifies incremented WriterEpoch with Quasar PQ consensus (fails closed on minority partition).
//  5. Commits atomic CAS to the quorum lease store (at most one winner per epoch).
//  6. Promotes candidate standby ONLY AFTER quorum certification and CAS commit succeed.
func (c *SQLCoordinator) Promote(
	ctx context.Context,
	candidate ha.Member,
	status ReplicationStatus,
	override *OperatorOverride,
) (SQLPromotionResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if candidate.ID == "" {
		return SQLPromotionResult{}, fmt.Errorf("%w: candidate node ID required", lease.ErrInvalidConfig)
	}
	rec, err := c.store.Get(ctx, c.key)
	if err != nil {
		return SQLPromotionResult{}, err
	}
	prevEpoch := uint64(0)
	prevPrimary := ""
	prevAddr := ""
	if rec.Exists {
		prevEpoch = rec.Lease.Epoch
		prevPrimary = rec.Lease.Node
		prevAddr = rec.Lease.Addr
	}
	nextEpoch := prevEpoch + 1

	now := c.now().UTC()
	dur, err := c.durability.Evaluate(c.key, candidate.ID, nextEpoch, status, override, now)
	if err != nil {
		return SQLPromotionResult{}, err
	}

	var proofPtr *FencingProof
	proofHash := ""
	if prevPrimary != "" && prevPrimary != candidate.ID {
		if c.fencer == nil {
			return SQLPromotionResult{}, fmt.Errorf("%w: fencer required to demote %s", ErrFenceFailed, prevPrimary)
		}
		proof, err := c.fencer.Fence(ctx, prevPrimary)
		if err != nil {
			return SQLPromotionResult{}, err
		}
		if !proof.Verified || !proof.WritesRejected || proof.ProofHash == "" {
			return SQLPromotionResult{}, fmt.Errorf("%w: unverified proof for %s", ErrFenceVerificationFailed, prevPrimary)
		}
		cp := proof
		proofPtr = &cp
		proofHash = proof.ProofHash
	}

	next := lease.WriterLease{
		Key:              c.key,
		Node:             candidate.ID,
		Addr:             candidate.Addr,
		Epoch:            nextEpoch,
		TTLSec:           int(c.leaseTTL.Seconds()),
		UpdatedAt:        now,
		ExpiresAt:        now.Add(c.leaseTTL),
		FencingProofHash: proofHash,
	}
	if c.authority != nil {
		if c.authority.Domain() != quasarha.DomainDataSQL {
			return SQLPromotionResult{}, fmt.Errorf("%w: non-SQL certificate authority", quasarha.ErrCertInvalid)
		}
		cert, err := c.authority.CertifyLease(ctx, next.ToHaLease())
		if err != nil {
			return SQLPromotionResult{}, err
		}
		next.QuasarCert = cert
	}

	var ok bool
	if !rec.Exists {
		ok, _, err = c.store.Create(ctx, c.key, next)
	} else {
		ok, _, err = c.store.CompareAndSwap(ctx, c.key, rec.ModRev, next)
	}
	if err != nil {
		return SQLPromotionResult{}, err
	}
	if !ok {
		return SQLPromotionResult{}, fmt.Errorf("%w: concurrent failover won CAS for %s", lease.ErrStaleEpoch, c.key)
	}
	if err := c.fence.Admit(next.ToHaLease()); err != nil {
		return SQLPromotionResult{}, err
	}

	if c.promoter != nil {
		if err := c.promoter.PromoteStandby(ctx, candidate.ID, nextEpoch, dur); err != nil {
			return SQLPromotionResult{}, err
		}
	}

	if c.ledger != nil {
		if proofPtr != nil {
			if _, err := c.ledger.Append(ctx, ledger.Entry{
				Domain: quasarha.DomainDataSQL,
				Key:    c.key,
				Action: ledger.ActionFence,
				Epoch:  prevEpoch,
				Owner:  prevPrimary,
				Addr:   prevAddr,
				Metadata: map[string]string{
					"method":              proofPtr.Method,
					"fencing_proof_hash":  proofPtr.ProofHash,
					"terminated_backends": strconv.Itoa(proofPtr.TerminatedBackends),
					"target_owner":        candidate.ID,
					"target_epoch":        strconv.FormatUint(nextEpoch, 10),
				},
				Timestamp: proofPtr.FencedAt,
			}, nil); err != nil {
				return SQLPromotionResult{}, fmt.Errorf("adapters/sql: record fence in ledger: %w", err)
			}
		}

		action := ledger.ActionGrant
		if rec.Exists {
			if prevPrimary != candidate.ID {
				action = ledger.ActionFailover
			} else {
				action = ledger.ActionReacquire
			}
		}
		meta := map[string]string{
			"durability_mode":    string(dur.Mode),
			"synchronous_commit": dur.PostgresSynchronousCommit,
		}
		if proofHash != "" {
			meta["fencing_proof_hash"] = proofHash
		}
		if dur.DegradedByOverride && dur.Override != nil {
			meta["degraded_by_override"] = "true"
			meta["override_operator"] = dur.Override.OperatorID
			if dur.Override.TicketID != "" {
				meta["override_ticket"] = dur.Override.TicketID
			}
		}
		if _, err := c.ledger.Append(ctx, ledger.Entry{
			Domain:    quasarha.DomainDataSQL,
			Key:       c.key,
			Action:    action,
			Epoch:     next.Epoch,
			Owner:     next.Node,
			Addr:      next.Addr,
			Metadata:  meta,
			Timestamp: now,
		}, next.QuasarCert); err != nil {
			return SQLPromotionResult{}, fmt.Errorf("adapters/sql: record %s in ledger: %w", action, err)
		}
	}

	return SQLPromotionResult{
		Lease:           next,
		PreviousPrimary: prevPrimary,
		FencingProof:    proofPtr,
		Durability:      dur,
	}, nil
}

// ParsePGWALSN parses a standard PostgreSQL WAL LSN string ("XXXXXXXX/YYYYYYYY")
// into a monotonically comparable uint64 offset.
func ParsePGWALSN(lsn string) (uint64, error) {
	s := strings.TrimSpace(lsn)
	parts := strings.Split(s, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" || len(parts[0]) > 8 || len(parts[1]) > 8 {
		return 0, fmt.Errorf("%w: %q", ErrInvalidLSN, lsn)
	}
	hi, err := strconv.ParseUint(parts[0], 16, 32)
	if err != nil {
		return 0, fmt.Errorf("%w: %q: %v", ErrInvalidLSN, lsn, err)
	}
	lo, err := strconv.ParseUint(parts[1], 16, 32)
	if err != nil {
		return 0, fmt.Errorf("%w: %q: %v", ErrInvalidLSN, lsn, err)
	}
	return (hi << 32) | lo, nil
}

// StandbyCandidate describes a PostgreSQL standby evaluated for automatic promotion.
type StandbyCandidate struct {
	Member      ha.Member `json:"member"`
	TimelineID  uint32    `json:"timeline_id"`
	ReplayLSN   string    `json:"replay_lsn"`
	Healthy     bool      `json:"healthy"`
	Synchronous bool      `json:"synchronous"`
	InRecovery  bool      `json:"in_recovery"`
}

// SelectPromotionCandidate deterministically picks the highest-LSN healthy
// standby in recovery. When expectedTimeline > 0, standbys on divergent
// timelines are excluded (fail-closed). Ties at identical LSN prefer a
// synchronous standby, then lexicographically smallest Member.ID.
func SelectPromotionCandidate(candidates []StandbyCandidate, expectedTimeline uint32) (StandbyCandidate, error) {
	var (
		best    StandbyCandidate
		bestLSN uint64
		found   bool
	)
	for _, cand := range candidates {
		if cand.Member.ID == "" || !cand.Healthy || !cand.InRecovery {
			continue
		}
		if expectedTimeline > 0 && cand.TimelineID != expectedTimeline {
			continue
		}
		lsn, err := ParsePGWALSN(cand.ReplayLSN)
		if err != nil {
			continue
		}
		if !found ||
			lsn > bestLSN ||
			(lsn == bestLSN && cand.Synchronous && !best.Synchronous) ||
			(lsn == bestLSN && cand.Synchronous == best.Synchronous && cand.Member.ID < best.Member.ID) {
			best = cand
			bestLSN = lsn
			found = true
		}
	}
	if !found {
		return StandbyCandidate{}, ErrNoEligibleStandby
	}
	return best, nil
}

// PromoteBestStandby selects the highest-LSN eligible standby on expectedTimeline
// and executes a fenced, Quasar-certified Promote failover to it.
func (c *SQLCoordinator) PromoteBestStandby(
	ctx context.Context,
	candidates []StandbyCandidate,
	expectedTimeline uint32,
	status ReplicationStatus,
	override *OperatorOverride,
) (SQLPromotionResult, error) {
	best, err := SelectPromotionCandidate(candidates, expectedTimeline)
	if err != nil {
		return SQLPromotionResult{}, err
	}
	return c.Promote(ctx, best.Member, status, override)
}

// SQLStandbyRejoiner reconfigures a fenced former primary to follow the
// current authoritative primary as a read-only streaming standby (e.g., via
// pg_rewind + standby.signal + primary_conninfo).
type SQLStandbyRejoiner interface {
	ConfigureStandby(ctx context.Context, nodeID string, primary lease.WriterLease) error
}

// RejoinAsStandby safely reintegrates a demoted or previously partitioned
// former primary as a read-only streaming standby following the current
// Quasar-certified authoritative primary without allowing split-brain writes.
func (c *SQLCoordinator) RejoinAsStandby(
	ctx context.Context,
	formerPrimary ha.Member,
	rejoiner SQLStandbyRejoiner,
) (lease.WriterLease, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if formerPrimary.ID == "" || rejoiner == nil {
		return lease.WriterLease{}, fmt.Errorf("%w: former primary ID and rejoiner required", lease.ErrInvalidConfig)
	}
	rec, err := c.store.Get(ctx, c.key)
	if err != nil {
		return lease.WriterLease{}, err
	}
	if !rec.Exists || rec.Lease.Key != c.key {
		return lease.WriterLease{}, fmt.Errorf("%w: no authoritative SQL primary to follow", lease.ErrNotLeaseHolder)
	}
	current := rec.Lease
	now := c.now().UTC()
	if !now.Before(current.ExpiresAt) {
		return lease.WriterLease{}, fmt.Errorf("%w: authoritative SQL primary lease expired", lease.ErrNotLeaseHolder)
	}
	if c.authority != nil {
		if c.authority.Domain() != quasarha.DomainDataSQL {
			return lease.WriterLease{}, fmt.Errorf("%w: non-SQL certificate authority", quasarha.ErrCertInvalid)
		}
		if err := c.authority.VerifyBoundLeaseGrant(current.QuasarCert, current.ToHaLease()); err != nil {
			return lease.WriterLease{}, err
		}
	}
	if formerPrimary.ID == current.Node {
		return lease.WriterLease{}, fmt.Errorf("%w: %s is already the authoritative primary at epoch %d", lease.ErrInvalidConfig, formerPrimary.ID, current.Epoch)
	}
	var rejoinProofHash string
	if c.fencer != nil {
		proof, err := c.fencer.Fence(ctx, formerPrimary.ID)
		if err != nil {
			return lease.WriterLease{}, err
		}
		if !proof.Verified || !proof.WritesRejected || proof.ProofHash == "" {
			return lease.WriterLease{}, fmt.Errorf("%w: unverified fencing proof before standby rejoin for %s", ErrFenceVerificationFailed, formerPrimary.ID)
		}
		rejoinProofHash = proof.ProofHash
	}
	if err := rejoiner.ConfigureStandby(ctx, formerPrimary.ID, current); err != nil {
		return lease.WriterLease{}, err
	}
	if err := c.fence.Admit(current.ToHaLease()); err != nil {
		return lease.WriterLease{}, err
	}
	if c.ledger != nil {
		meta := map[string]string{
			"rejoined_as":    "standby",
			"active_primary": current.Node,
			"active_addr":    current.Addr,
		}
		if rejoinProofHash != "" {
			meta["fencing_proof_hash"] = rejoinProofHash
		}
		if _, err := c.ledger.Append(ctx, ledger.Entry{
			Domain:    quasarha.DomainDataSQL,
			Key:       c.key,
			Action:    ledger.ActionDemote,
			Epoch:     current.Epoch,
			Owner:     formerPrimary.ID,
			Addr:      formerPrimary.Addr,
			Metadata:  meta,
			Timestamp: now,
		}, nil); err != nil {
			return lease.WriterLease{}, fmt.Errorf("adapters/sql: record standby rejoin in ledger: %w", err)
		}
	}
	return current, nil
}
