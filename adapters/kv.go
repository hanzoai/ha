// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package adapters

import (
	"context"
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

var (
	// ErrKVSentinelQuorumLost indicates Hanzo KV Sentinels could not agree on a
	// live healthy master (fail-closed).
	ErrKVSentinelQuorumLost = errors.New("adapters/kv: Hanzo KV Sentinel quorum not reached (fail-closed)")
	// ErrKVNoHealthyMaster indicates no healthy Hanzo KV master or failover
	// candidate is reachable under native Quasar coordination (fail-closed).
	ErrKVNoHealthyMaster = errors.New("adapters/kv: no healthy Hanzo KV master available (fail-closed)")
	// ErrKVReplicationUnsafe indicates min-replicas-to-write fencing posture is unmet.
	ErrKVReplicationUnsafe = errors.New("adapters/kv: Hanzo KV min-replicas-to-write fencing requirement unmet")
	// ErrLegacyConsensusForbidden is returned fail-closed when StrictQuasar is
	// enabled and any legacy Redis Sentinel configuration or query hook is supplied.
	ErrLegacyConsensusForbidden = errors.New("adapters/kv: legacy Sentinel consensus forbidden in StrictQuasar mode (fail-closed)")
)

// KVSentinelQueryFn queries one Hanzo KV Sentinel for masterName and returns "host:port" or "".
type KVSentinelQueryFn func(sentinelAddr, masterName string) string

// KVPingFn verifies a Hanzo KV instance responds +PONG to RESP PING.
type KVPingFn func(addr string) bool

// KVMasterHandoffHook executes the Hanzo KV master handoff (e.g. SLAVEOF NO ONE
// on candidate and REPLICAOF on former master).
type KVMasterHandoffHook interface {
	DemoteFormerMaster(ctx context.Context, formerAddr, newMasterAddr string) error
	PromoteMaster(ctx context.Context, candidateAddr string, minReplicasToWrite int) error
}

// KVCoordinatorConfig configures Hanzo KV (hanzoai/kv) HA coordination.
//
// Supports two modes:
//   - Native Quasar mode (zero Redis Sentinel required): set NativeQuasar=true
//     and/or leave Sentinels empty while supplying Candidates and RoleCheckFn.
//     Master discovery, election, failover, and epoch fencing run strictly via
//     Quasar consensus (lease.Store + quasarha.Authority + optional ledger.Ledger).
//   - Legacy Sentinel mode: populate Sentinels + QuerySentinel + PingKV.
type KVCoordinatorConfig struct {
	ServiceKey   string
	MasterName   string
	Sentinels    []string
	NativeQuasar bool
	// StrictQuasar forbids any legacy Sentinel configuration (non-empty Sentinels
	// or non-nil QuerySentinel) and fails closed with ErrLegacyConsensusForbidden.
	StrictQuasar       bool
	Candidates         []ha.Member
	RoleCheckFn        func(addr string) (role string, ok bool)
	Store              lease.Store
	Authority          *quasarha.Authority
	Ledger             *ledger.Ledger
	MinReplicasToWrite int
	LeaseTTL           time.Duration
	QuerySentinel      KVSentinelQueryFn
	PingKV             KVPingFn
	HandoffHook        KVMasterHandoffHook
	Now                func() time.Time
}

// KVCoordinator coordinates Hanzo KV (hanzoai/kv) master discovery,
// Quasar-fenced master handoffs, native Sentinel-free failover, immutable
// Quasar ledger recording, and monotonic master-epoch validation.
type KVCoordinator struct {
	key          string
	masterName   string
	sentinels    []string
	nativeQuasar bool
	strictQuasar bool
	candidates   []ha.Member
	roleCheckFn  func(addr string) (role string, ok bool)
	store        lease.Store
	authority    *quasarha.Authority
	ledger       *ledger.Ledger
	minRep       int
	leaseTTL     time.Duration
	queryFn      KVSentinelQueryFn
	pingFn       KVPingFn
	handoff      KVMasterHandoffHook
	now          func() time.Time

	mu    sync.Mutex
	fence *ha.EpochFence
}

// NewKVCoordinator builds a Hanzo KV (hanzoai/kv) coordinator.
func NewKVCoordinator(cfg KVCoordinatorConfig) (*KVCoordinator, error) {
	if cfg.ServiceKey == "" || cfg.Store == nil {
		return nil, fmt.Errorf("%w: kv coordinator requires service key and lease store", lease.ErrInvalidConfig)
	}
	masterName := cfg.MasterName
	if masterName == "" {
		masterName = "hanzo-kv"
	}
	minRep := cfg.MinReplicasToWrite
	if minRep <= 0 {
		minRep = 1
	}
	ttl := cfg.LeaseTTL
	if ttl <= 0 {
		ttl = 15 * time.Second
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	cleanSentinels := make([]string, 0, len(cfg.Sentinels))
	for _, s := range cfg.Sentinels {
		if s = strings.TrimSpace(s); s != "" {
			cleanSentinels = append(cleanSentinels, s)
		}
	}
	if cfg.StrictQuasar {
		if len(cfg.Sentinels) > 0 || len(cleanSentinels) > 0 || cfg.QuerySentinel != nil {
			return nil, fmt.Errorf("%w: sentinels=%d query_sentinel=%t",
				ErrLegacyConsensusForbidden, len(cfg.Sentinels), cfg.QuerySentinel != nil)
		}
		if cfg.Authority != nil && cfg.Authority.Domain() != quasarha.DomainDataKV {
			return nil, fmt.Errorf("%w: non-KV certificate authority domain %q",
				quasarha.ErrCertInvalid, cfg.Authority.Domain())
		}
	}
	cleanCandidates := make([]ha.Member, 0, len(cfg.Candidates))
	for _, m := range cfg.Candidates {
		id := strings.TrimSpace(m.ID)
		addr := strings.TrimSpace(m.Addr)
		if id != "" && addr != "" {
			cleanCandidates = append(cleanCandidates, ha.Member{ID: id, Addr: addr})
		}
	}
	native := cfg.StrictQuasar || cfg.NativeQuasar || len(cleanSentinels) == 0

	return &KVCoordinator{
		key:          cfg.ServiceKey,
		masterName:   masterName,
		sentinels:    cleanSentinels,
		nativeQuasar: native,
		strictQuasar: cfg.StrictQuasar,
		candidates:   cleanCandidates,
		roleCheckFn:  cfg.RoleCheckFn,
		store:        cfg.Store,
		authority:    cfg.Authority,
		ledger:       cfg.Ledger,
		minRep:       minRep,
		leaseTTL:     ttl,
		queryFn:      cfg.QuerySentinel,
		pingFn:       cfg.PingKV,
		handoff:      cfg.HandoffHook,
		now:          nowFn,
		fence:        ha.NewEpochFence(),
	}, nil
}

// IsNativeQuasar reports whether this coordinator operates in Sentinel-free
// native Quasar consensus mode.
func (c *KVCoordinator) IsNativeQuasar() bool {
	return c.nativeQuasar
}

// IsStrictQuasar reports whether legacy Sentinel consensus is strictly forbidden.
func (c *KVCoordinator) IsStrictQuasar() bool {
	return c.strictQuasar
}

// DiscoverSentinelMaster queries all configured Hanzo KV Sentinels concurrently
// and returns the quorum-agreed master address that passes RESP PING -> +PONG.
// Fails closed with ErrKVSentinelQuorumLost if Sentinel majority is not reached,
// or ErrLegacyConsensusForbidden when StrictQuasar is enabled.
func (c *KVCoordinator) DiscoverSentinelMaster() (string, int, error) {
	if c.strictQuasar {
		return "", 0, ErrLegacyConsensusForbidden
	}
	if len(c.sentinels) == 0 || c.queryFn == nil || c.pingFn == nil {
		return "", 0, ErrKVSentinelQuorumLost
	}
	ch := make(chan string, len(c.sentinels))
	for _, s := range c.sentinels {
		addr := s
		go func() { ch <- c.queryFn(addr, c.masterName) }()
	}
	votes := make(map[string]int, len(c.sentinels))
	order := make([]string, 0, len(c.sentinels))
	for range c.sentinels {
		if m := <-ch; m != "" {
			if votes[m] == 0 {
				order = append(order, m)
			}
			votes[m]++
		}
	}
	quorum := len(c.sentinels)/2 + 1
	for _, m := range order {
		if votes[m] >= quorum && c.pingFn(m) {
			return m, votes[m], nil
		}
	}
	return "", 0, fmt.Errorf("%w: no master reached Sentinel quorum %d/%d", ErrKVSentinelQuorumLost, quorum, len(c.sentinels))
}

// DiscoverNativeMaster resolves the active Quasar-certified Hanzo KV master
// without any Redis Sentinel by reading the authoritative quorum lease,
// verifying its ML-DSA-65 Quasar certificate (when configured), and probing
// live KV health + "master" role. Fails closed with ErrKVNoHealthyMaster if no
// healthy authoritative master is active.
func (c *KVCoordinator) DiscoverNativeMaster(ctx context.Context) (ha.Member, lease.WriterLease, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	rec, err := c.store.Get(ctx, c.key)
	if err != nil {
		return ha.Member{}, lease.WriterLease{}, err
	}
	if !rec.Exists || rec.Lease.Key != c.key {
		return ha.Member{}, lease.WriterLease{}, fmt.Errorf("%w: no authoritative KV master lease", ErrKVNoHealthyMaster)
	}
	wl := rec.Lease
	if c.authority != nil {
		if c.authority.Domain() != quasarha.DomainDataKV {
			return ha.Member{}, lease.WriterLease{}, fmt.Errorf("%w: non-KV certificate authority", quasarha.ErrCertInvalid)
		}
		if err := c.authority.VerifyBoundLeaseGrant(wl.QuasarCert, wl.ToHaLease()); err != nil {
			return ha.Member{}, lease.WriterLease{}, err
		}
	}
	now := c.now().UTC()
	if !now.Before(wl.ExpiresAt) {
		return ha.Member{}, lease.WriterLease{}, fmt.Errorf("%w: master %s lease expired", ErrKVNoHealthyMaster, wl.Node)
	}
	if !c.isLiveMaster(wl.Addr) {
		return ha.Member{}, lease.WriterLease{}, fmt.Errorf("%w: leased master %s (%s) failed health/role check", ErrKVNoHealthyMaster, wl.Node, wl.Addr)
	}
	if err := c.fence.Admit(wl.ToHaLease()); err != nil {
		return ha.Member{}, lease.WriterLease{}, err
	}
	return ha.Member{ID: wl.Node, Addr: wl.Addr}, wl, nil
}

// ElectMaster performs Sentinel-free native Quasar master election and failover
// across configured Candidates using RoleCheckFn / PingKV probes, Quasar
// quorum certification, atomic CAS lease commit, and optional immutable ledger
// recording. If the currently leased master is healthy, unexpired, and still
// reporting role "master", ElectMaster preserves it without epoch churn.
func (c *KVCoordinator) ElectMaster(ctx context.Context, connectedReplicas int) (lease.WriterLease, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if len(c.candidates) == 0 {
		return lease.WriterLease{}, fmt.Errorf("%w: native Quasar KV election requires non-empty Candidates", lease.ErrInvalidConfig)
	}

	rec, err := c.store.Get(ctx, c.key)
	if err != nil {
		return lease.WriterLease{}, err
	}

	now := c.now().UTC()
	var deadPrevNode string
	if rec.Exists {
		if c.authority != nil {
			if c.authority.Domain() != quasarha.DomainDataKV {
				return lease.WriterLease{}, fmt.Errorf("%w: non-KV certificate authority", quasarha.ErrCertInvalid)
			}
			if err := c.authority.VerifyBoundLeaseGrant(rec.Lease.QuasarCert, rec.Lease.ToHaLease()); err != nil {
				return lease.WriterLease{}, err
			}
		}
		if now.Before(rec.Lease.ExpiresAt) && c.isLiveMaster(rec.Lease.Addr) {
			if err := c.fence.Admit(rec.Lease.ToHaLease()); err != nil {
				return lease.WriterLease{}, err
			}
			return rec.Lease, nil
		}
		deadPrevNode = rec.Lease.Node
	}

	// Probe all configured KV candidates concurrently.
	type probeRes struct {
		member  ha.Member
		healthy bool
		role    string
	}
	results := make([]probeRes, len(c.candidates))
	var wg sync.WaitGroup
	for i, cand := range c.candidates {
		wg.Add(1)
		go func(idx int, m ha.Member) {
			defer wg.Done()
			if c.pingFn != nil && !c.pingFn(m.Addr) {
				return
			}
			role := ""
			if c.roleCheckFn != nil {
				r, ok := c.roleCheckFn(m.Addr)
				if !ok {
					return
				}
				role = strings.ToLower(strings.TrimSpace(r))
			}
			results[idx] = probeRes{member: m, healthy: true, role: role}
		}(i, cand)
	}
	wg.Wait()

	var (
		healthy        []ha.Member
		healthyMasters []ha.Member
	)
	for _, r := range results {
		if !r.healthy {
			continue
		}
		if deadPrevNode != "" && r.member.ID == deadPrevNode && !c.isLiveMaster(r.member.Addr) {
			continue
		}
		healthy = append(healthy, r.member)
		if r.role == "master" {
			healthyMasters = append(healthyMasters, r.member)
		}
	}
	if len(healthy) == 0 {
		return lease.WriterLease{}, fmt.Errorf("%w: 0/%d KV candidates healthy", ErrKVNoHealthyMaster, len(c.candidates))
	}

	// During initial bootstrap (no existing lease), adopt a healthy node already
	// reporting role "master" if one exists; otherwise select deterministically
	// via advisory Rendezvous preference ordering (authority comes solely from
	// the Quasar-certified CAS lease commit below).
	pool := healthy
	if !rec.Exists && len(healthyMasters) > 0 {
		pool = healthyMasters
	}
	chosen := pool[0]
	if pref, ok := ha.RankPreferences(c.key, pool, 1); ok && len(pref.Ordered) > 0 {
		chosen = pref.Ordered[0]
	}

	return c.handoffLocked(ctx, chosen, connectedReplicas, rec)
}

// HandoffMaster executes a fenced, Quasar-certified Hanzo KV master handoff
// to candidate, enforcing min-replicas-to-write and monotonic epoch advancement.
func (c *KVCoordinator) HandoffMaster(ctx context.Context, candidate ha.Member, connectedReplicas int) (lease.WriterLease, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	rec, err := c.store.Get(ctx, c.key)
	if err != nil {
		return lease.WriterLease{}, err
	}
	return c.handoffLocked(ctx, candidate, connectedReplicas, rec)
}

func (c *KVCoordinator) handoffLocked(
	ctx context.Context,
	candidate ha.Member,
	connectedReplicas int,
	rec lease.Record,
) (lease.WriterLease, error) {
	if candidate.ID == "" || candidate.Addr == "" {
		return lease.WriterLease{}, fmt.Errorf("%w: candidate ID and addr required", lease.ErrInvalidConfig)
	}
	if connectedReplicas < c.minRep {
		return lease.WriterLease{}, fmt.Errorf("%w: connected_replicas=%d < min_replicas_to_write=%d",
			ErrKVReplicationUnsafe, connectedReplicas, c.minRep)
	}
	if c.pingFn != nil && !c.pingFn(candidate.Addr) {
		if c.nativeQuasar {
			return lease.WriterLease{}, fmt.Errorf("%w: candidate %s failed Hanzo KV PING", ErrKVNoHealthyMaster, candidate.Addr)
		}
		return lease.WriterLease{}, fmt.Errorf("%w: candidate %s failed Hanzo KV PING", ErrKVSentinelQuorumLost, candidate.Addr)
	}

	nextEpoch := uint64(1)
	prevNode := ""
	prevAddr := ""
	prevEpoch := uint64(0)
	if rec.Exists {
		prevNode = rec.Lease.Node
		prevAddr = rec.Lease.Addr
		prevEpoch = rec.Lease.Epoch
		nextEpoch = prevEpoch + 1
	}

	if c.handoff != nil && prevAddr != "" && prevAddr != candidate.Addr {
		if err := c.handoff.DemoteFormerMaster(ctx, prevAddr, candidate.Addr); err != nil {
			return lease.WriterLease{}, fmt.Errorf("adapters/kv: demote former master %s: %w", prevAddr, err)
		}
	}

	now := c.now().UTC()
	next := lease.WriterLease{
		Key:       c.key,
		Node:      candidate.ID,
		Addr:      candidate.Addr,
		Epoch:     nextEpoch,
		TTLSec:    int(c.leaseTTL.Seconds()),
		UpdatedAt: now,
		ExpiresAt: now.Add(c.leaseTTL),
	}
	if c.authority != nil {
		if c.authority.Domain() != quasarha.DomainDataKV {
			return lease.WriterLease{}, fmt.Errorf("%w: non-KV certificate authority", quasarha.ErrCertInvalid)
		}
		cert, err := c.authority.CertifyLease(ctx, next.ToHaLease())
		if err != nil {
			return lease.WriterLease{}, err
		}
		next.QuasarCert = cert
	}

	var (
		ok  bool
		err error
	)
	if !rec.Exists {
		ok, _, err = c.store.Create(ctx, c.key, next)
	} else {
		ok, _, err = c.store.CompareAndSwap(ctx, c.key, rec.ModRev, next)
	}
	if err != nil {
		return lease.WriterLease{}, err
	}
	if !ok {
		return lease.WriterLease{}, fmt.Errorf("%w: concurrent Hanzo KV handoff won CAS", lease.ErrStaleEpoch)
	}

	if c.handoff != nil {
		if err := c.handoff.PromoteMaster(ctx, candidate.Addr, c.minRep); err != nil {
			return lease.WriterLease{}, fmt.Errorf("adapters/kv: promote candidate %s: %w", candidate.Addr, err)
		}
	}

	if err := c.fence.Admit(next.ToHaLease()); err != nil {
		return lease.WriterLease{}, err
	}

	if c.ledger != nil {
		mode := "sentinel"
		if c.nativeQuasar {
			mode = "native-quasar"
		}
		if prevNode != "" && prevNode != candidate.ID {
			if _, err := c.ledger.Append(ctx, ledger.Entry{
				Domain: quasarha.DomainDataKV,
				Key:    c.key,
				Action: ledger.ActionDemote,
				Epoch:  prevEpoch,
				Owner:  prevNode,
				Addr:   prevAddr,
				Metadata: map[string]string{
					"mode":         mode,
					"master_name":  c.masterName,
					"replaced_by":  candidate.ID,
					"target_epoch": strconv.FormatUint(nextEpoch, 10),
				},
				Timestamp: now,
			}, nil); err != nil {
				return lease.WriterLease{}, fmt.Errorf("adapters/kv: record demotion in ledger: %w", err)
			}
		}

		action := ledger.ActionGrant
		if rec.Exists {
			if prevNode != candidate.ID {
				action = ledger.ActionFailover
			} else {
				action = ledger.ActionReacquire
			}
		}
		if _, err := c.ledger.Append(ctx, ledger.Entry{
			Domain: quasarha.DomainDataKV,
			Key:    c.key,
			Action: action,
			Epoch:  next.Epoch,
			Owner:  next.Node,
			Addr:   next.Addr,
			Metadata: map[string]string{
				"mode":                  mode,
				"master_name":           c.masterName,
				"connected_replicas":    strconv.Itoa(connectedReplicas),
				"min_replicas_to_write": strconv.Itoa(c.minRep),
			},
			Timestamp: now,
		}, next.QuasarCert); err != nil {
			return lease.WriterLease{}, fmt.Errorf("adapters/kv: record %s in ledger: %w", action, err)
		}
	}

	return next, nil
}

func (c *KVCoordinator) isLiveMaster(addr string) bool {
	if addr == "" {
		return false
	}
	if c.pingFn != nil && !c.pingFn(addr) {
		return false
	}
	if c.roleCheckFn != nil {
		role, ok := c.roleCheckFn(addr)
		if !ok || !strings.EqualFold(strings.TrimSpace(role), "master") {
			return false
		}
	}
	return true
}

// VerifyMasterEpoch validates a Hanzo KV write/mutation against the monotonic
// high-water epoch fence (and Quasar PQ cert if configured).
func (c *KVCoordinator) VerifyMasterEpoch(wl lease.WriterLease) error {
	if c.authority != nil {
		if c.authority.Domain() != quasarha.DomainDataKV {
			return fmt.Errorf("%w: non-KV certificate authority", quasarha.ErrCertInvalid)
		}
		if err := c.authority.VerifyBoundLeaseGrant(wl.QuasarCert, wl.ToHaLease()); err != nil {
			return err
		}
	}
	return c.fence.Admit(wl.ToHaLease())
}
