// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package adapters

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/hanzoai/ha"
	"github.com/hanzoai/ha/lease"
	"github.com/hanzoai/ha/quasarha"
)

var (
	// ErrKVSentinelQuorumLost indicates Hanzo KV Sentinels could not agree on a
	// live healthy master (fail-closed).
	ErrKVSentinelQuorumLost = errors.New("adapters/kv: Hanzo KV Sentinel quorum not reached (fail-closed)")
	// ErrKVReplicationUnsafe indicates min-replicas-to-write fencing posture is unmet.
	ErrKVReplicationUnsafe = errors.New("adapters/kv: Hanzo KV min-replicas-to-write fencing requirement unmet")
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
type KVCoordinatorConfig struct {
	ServiceKey         string
	MasterName         string
	Sentinels          []string
	Store              lease.Store
	Authority          *quasarha.Authority
	MinReplicasToWrite int
	LeaseTTL           time.Duration
	QuerySentinel      KVSentinelQueryFn
	PingKV             KVPingFn
	HandoffHook        KVMasterHandoffHook
	Now                func() time.Time
}

// KVCoordinator coordinates Hanzo KV (hanzoai/kv) Sentinel discovery,
// Quasar-fenced master handoffs, and monotonic master-epoch validation.
type KVCoordinator struct {
	key        string
	masterName string
	sentinels  []string
	store      lease.Store
	authority  *quasarha.Authority
	minRep     int
	leaseTTL   time.Duration
	queryFn    KVSentinelQueryFn
	pingFn     KVPingFn
	handoff    KVMasterHandoffHook
	now        func() time.Time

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
	return &KVCoordinator{
		key:        cfg.ServiceKey,
		masterName: masterName,
		sentinels:  cleanSentinels,
		store:      cfg.Store,
		authority:  cfg.Authority,
		minRep:     minRep,
		leaseTTL:   ttl,
		queryFn:    cfg.QuerySentinel,
		pingFn:     cfg.PingKV,
		handoff:    cfg.HandoffHook,
		now:        nowFn,
		fence:      ha.NewEpochFence(),
	}, nil
}

// DiscoverSentinelMaster queries all configured Hanzo KV Sentinels concurrently
// and returns the quorum-agreed master address that passes RESP PING -> +PONG.
// Fails closed with ErrKVSentinelQuorumLost if Sentinel majority is not reached.
func (c *KVCoordinator) DiscoverSentinelMaster() (string, int, error) {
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

// HandoffMaster executes a fenced, Quasar-certified Hanzo KV master handoff
// to candidate, enforcing min-replicas-to-write and monotonic epoch advancement.
func (c *KVCoordinator) HandoffMaster(ctx context.Context, candidate ha.Member, connectedReplicas int) (lease.WriterLease, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if candidate.ID == "" || candidate.Addr == "" {
		return lease.WriterLease{}, fmt.Errorf("%w: candidate ID and addr required", lease.ErrInvalidConfig)
	}
	if connectedReplicas < c.minRep {
		return lease.WriterLease{}, fmt.Errorf("%w: connected_replicas=%d < min_replicas_to_write=%d",
			ErrKVReplicationUnsafe, connectedReplicas, c.minRep)
	}
	if c.pingFn != nil && !c.pingFn(candidate.Addr) {
		return lease.WriterLease{}, fmt.Errorf("%w: candidate %s failed Hanzo KV PING", ErrKVSentinelQuorumLost, candidate.Addr)
	}

	rec, err := c.store.Get(ctx, c.key)
	if err != nil {
		return lease.WriterLease{}, err
	}
	nextEpoch := uint64(1)
	prevAddr := ""
	if rec.Exists {
		nextEpoch = rec.Lease.Epoch + 1
		prevAddr = rec.Lease.Addr
	}

	if c.handoff != nil {
		if prevAddr != "" && prevAddr != candidate.Addr {
			if err := c.handoff.DemoteFormerMaster(ctx, prevAddr, candidate.Addr); err != nil {
				return lease.WriterLease{}, fmt.Errorf("adapters/kv: demote former master %s: %w", prevAddr, err)
			}
		}
		if err := c.handoff.PromoteMaster(ctx, candidate.Addr, c.minRep); err != nil {
			return lease.WriterLease{}, fmt.Errorf("adapters/kv: promote candidate %s: %w", candidate.Addr, err)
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
		cert, err := c.authority.CertifyLease(ctx, next.ToHaLease())
		if err != nil {
			return lease.WriterLease{}, err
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
		return lease.WriterLease{}, err
	}
	if !ok {
		return lease.WriterLease{}, fmt.Errorf("%w: concurrent Hanzo KV handoff won CAS", lease.ErrStaleEpoch)
	}
	if err := c.fence.Admit(next.ToHaLease()); err != nil {
		return lease.WriterLease{}, err
	}
	return next, nil
}

// VerifyMasterEpoch validates a Hanzo KV write/mutation against the monotonic
// high-water epoch fence (and Quasar PQ cert if configured).
func (c *KVCoordinator) VerifyMasterEpoch(wl lease.WriterLease) error {
	if c.authority != nil {
		if err := c.authority.VerifyLeaseCert(wl.QuasarCert); err != nil {
			return err
		}
	}
	return c.fence.Admit(wl.ToHaLease())
}
