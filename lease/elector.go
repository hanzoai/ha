// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package lease

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/hanzoai/ha"
	"github.com/hanzoai/ha/quasarha"
)

const (
	defaultLeaseTTL       = 15 * time.Second
	defaultRenewInterval  = 4 * time.Second
	defaultTakeoverJitter = 2 * time.Second
)

// ElectorConfig configures a fenced writer-lease Elector.
type ElectorConfig struct {
	Store          Store
	Key            string
	Self           ha.Member
	Peers          []ha.Member
	LeaseTTL       time.Duration
	RenewInterval  time.Duration
	TakeoverJitter time.Duration
	// Authority optionally binds every lease grant/renewal/takeover to a real
	// Lux Quasar ML-DSA-65 WeightedQuorumCert and verifies all read leases.
	Authority *quasarha.Authority
	// ProbeHealth checks whether a candidate member's local service is healthy.
	// If nil, candidates are assumed healthy.
	ProbeHealth func(ctx context.Context, m ha.Member) bool
	Now         func() time.Time
}

// Decision captures the authoritative result of a single Reconcile step.
type Decision struct {
	Lease           WriterLease
	WriteAuthorized bool
	QuorumDegraded  bool
	Source          string // "quorum-bootstrap", "quorum-lease", "quorum-renew", "quorum-takeover", "quorum-lost-fail-closed", "fenced-stale-read", "expired-yield"
}

// Elector maintains a strictly monotonic, fenced single-writer lease backed by
// an atomic CAS Store (QuorumStore or hanzoai/kine) and optional native Quasar
// post-quantum certification.
//
// Design invariants:
//   - Fails CLOSED on quorum/store loss: WriteAuthorized is false and Acquire
//     returns ErrQuorumLost.
//   - Never preempts an active unexpired lease held by another node.
//   - Monotonic fencing epoch strictly increases on every writer handoff and
//     never regresses even under stale reads.
//   - Rendezvous hashing (ha.RankPreferences) is used STRICTLY for advisory
//     bootstrap/takeover preference ordering, never as write authority.
type Elector struct {
	store          Store
	key            string
	self           ha.Member
	peers          []ha.Member
	leaseTTL       time.Duration
	renewInterval  time.Duration
	takeoverJitter time.Duration
	authority      *quasarha.Authority
	probeHealth    func(ctx context.Context, m ha.Member) bool
	now            func() time.Time

	mu            sync.Mutex
	fence         *ha.EpochFence
	lastSeenEpoch uint64
	lastLease     WriterLease
	hasLastLease  bool
}

// NewElector validates cfg and returns an Elector.
func NewElector(cfg ElectorConfig) (*Elector, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("%w: store is required", ErrInvalidConfig)
	}
	if cfg.Key == "" {
		return nil, fmt.Errorf("%w: lease key is required", ErrInvalidConfig)
	}
	if cfg.Self.ID == "" {
		return nil, fmt.Errorf("%w: self member ID is required", ErrInvalidConfig)
	}
	ttl := cfg.LeaseTTL
	if ttl <= 0 {
		ttl = defaultLeaseTTL
	}
	renew := cfg.RenewInterval
	if renew <= 0 {
		renew = defaultRenewInterval
	}
	jitter := cfg.TakeoverJitter
	if jitter < 0 {
		jitter = 0
	}
	probe := cfg.ProbeHealth
	if probe == nil {
		probe = func(context.Context, ha.Member) bool { return true }
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	peers := append([]ha.Member(nil), cfg.Peers...)
	foundSelf := false
	for _, p := range peers {
		if p.ID == cfg.Self.ID {
			foundSelf = true
			break
		}
	}
	if !foundSelf {
		peers = append(peers, cfg.Self)
	}
	return &Elector{
		store:          cfg.Store,
		key:            cfg.Key,
		self:           cfg.Self,
		peers:          peers,
		leaseTTL:       ttl,
		renewInterval:  renew,
		takeoverJitter: jitter,
		authority:      cfg.Authority,
		probeHealth:    probe,
		now:            nowFn,
		fence:          ha.NewEpochFence(),
	}, nil
}

// Key returns the lease key managed by this Elector.
func (e *Elector) Key() string { return e.key }

// Self returns this elector's local member identity.
func (e *Elector) Self() ha.Member { return e.self }

// HighWaterEpoch returns the highest monotonically verified epoch observed.
func (e *Elector) HighWaterEpoch() uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lastSeenEpoch
}

// Reconcile performs one atomic, fail-closed consensus reconciliation step.
func (e *Elector) Reconcile(ctx context.Context) (Decision, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.now().UTC()
	rec, err := e.store.Get(ctx, e.key)
	if err != nil {
		// FAIL CLOSED on store / quorum loss: never grant write authority.
		return Decision{
			WriteAuthorized: false,
			QuorumDegraded:  true,
			Source:          "quorum-lost-fail-closed",
		}, fmt.Errorf("%w: %v", ErrQuorumLost, err)
	}

	if !rec.Exists {
		return e.bootstrapLocked(ctx, now)
	}

	lease := rec.Lease
	if e.authority != nil {
		if err := e.authority.VerifyLeaseCert(lease.QuasarCert); err != nil {
			return Decision{
				WriteAuthorized: false,
				Source:          "fenced-invalid-quasar-cert",
			}, err
		}
	}

	// Reject any stale read whose epoch regressed below our high-water mark.
	if lease.Epoch < e.lastSeenEpoch {
		return Decision{
			Lease:           e.lastLease,
			WriteAuthorized: false,
			Source:          "fenced-stale-read",
		}, fmt.Errorf("%w: observed epoch %d < high_water %d", ErrStaleEpoch, lease.Epoch, e.lastSeenEpoch)
	}

	expired := !now.Before(lease.ExpiresAt)
	if !expired {
		if err := e.rememberLocked(lease); err != nil {
			return Decision{WriteAuthorized: false, Source: "fenced-conflict"}, err
		}
		if lease.Node == e.self.ID {
			healthy := e.probeHealth(ctx, e.self)
			if !healthy {
				// Withhold renewal and revoke local write authorization so failover proceeds cleanly.
				return Decision{
					Lease:           lease,
					WriteAuthorized: false,
					Source:          "self-unhealthy-withholding-renewal",
				}, nil
			}
			if now.Sub(lease.UpdatedAt) >= e.renewInterval || lease.ExpiresAt.Sub(now) <= e.leaseTTL/2 {
				renewed := WriterLease{
					Key:       e.key,
					Node:      e.self.ID,
					Addr:      e.self.Addr,
					Epoch:     lease.Epoch,
					TTLSec:    int(e.leaseTTL.Seconds()),
					UpdatedAt: now,
					ExpiresAt: now.Add(e.leaseTTL),
				}
				if err := e.attachCert(ctx, &renewed); err != nil {
					return Decision{WriteAuthorized: false, QuorumDegraded: true, Source: "quorum-lost-fail-closed"}, err
				}
				ok, latest, casErr := e.store.CompareAndSwap(ctx, e.key, rec.ModRev, renewed)
				if casErr != nil {
					return Decision{WriteAuthorized: false, QuorumDegraded: true, Source: "quorum-lost-fail-closed"}, fmt.Errorf("%w: %v", ErrQuorumLost, casErr)
				}
				if ok {
					_ = e.rememberLocked(renewed)
					return Decision{
						Lease:           renewed,
						WriteAuthorized: true,
						Source:          "quorum-renew",
					}, nil
				}
				if latest.Exists {
					if e.authority != nil {
						if err := e.authority.VerifyLeaseCert(latest.Lease.QuasarCert); err != nil {
							return Decision{WriteAuthorized: false, Source: "fenced-invalid-quasar-cert"}, err
						}
					}
					if err := e.rememberLocked(latest.Lease); err != nil {
						return Decision{WriteAuthorized: false, Source: "fenced-conflict"}, err
					}
					return Decision{
						Lease:           latest.Lease,
						WriteAuthorized: latest.Lease.Node == e.self.ID && now.Before(latest.Lease.ExpiresAt),
						Source:          "quorum-lease",
					}, nil
				}
			}
			return Decision{
				Lease:           lease,
				WriteAuthorized: true,
				Source:          "quorum-lease",
			}, nil
		}
		// Never preempt an active unexpired lease held by another node.
		return Decision{
			Lease:           lease,
			WriteAuthorized: false,
			Source:          "quorum-lease",
		}, nil
	}

	// Expired lease: healthy self attempts atomic CAS takeover with strictly higher epoch.
	if !e.probeHealth(ctx, e.self) {
		_ = e.rememberLocked(lease)
		return Decision{
			Lease:           lease,
			WriteAuthorized: false,
			Source:          "self-unhealthy-cannot-takeover",
		}, nil
	}

	// Advisory Rendezvous placement preference grace yield: prefer higher-ranked
	// healthy candidate briefly to reduce CAS contention. Strictly non-authoritative.
	if lease.Node != e.self.ID && e.takeoverJitter > 0 && now.Sub(lease.ExpiresAt) < e.takeoverJitter {
		if pref, ok := ha.RankPreferences(e.key, e.peers, 0); ok {
			for _, candidate := range pref.Ordered {
				if candidate.ID == e.self.ID {
					break
				}
				if candidate.ID == lease.Node {
					continue
				}
				if e.probeHealth(ctx, candidate) {
					return Decision{
						Lease:           lease,
						WriteAuthorized: false,
						Source:          "expired-yield",
					}, nil
				}
			}
		}
	}

	nextEpoch := lease.Epoch + 1
	if nextEpoch <= e.lastSeenEpoch {
		nextEpoch = e.lastSeenEpoch + 1
	}
	candidate := WriterLease{
		Key:       e.key,
		Node:      e.self.ID,
		Addr:      e.self.Addr,
		Epoch:     nextEpoch,
		TTLSec:    int(e.leaseTTL.Seconds()),
		UpdatedAt: now,
		ExpiresAt: now.Add(e.leaseTTL),
	}
	if err := e.attachCert(ctx, &candidate); err != nil {
		return Decision{WriteAuthorized: false, QuorumDegraded: true, Source: "quorum-lost-fail-closed"}, err
	}

	ok, latest, casErr := e.store.CompareAndSwap(ctx, e.key, rec.ModRev, candidate)
	if casErr != nil {
		return Decision{
			WriteAuthorized: false,
			QuorumDegraded:  true,
			Source:          "quorum-lost-fail-closed",
		}, fmt.Errorf("%w: %v", ErrQuorumLost, casErr)
	}
	if ok {
		_ = e.rememberLocked(candidate)
		return Decision{
			Lease:           candidate,
			WriteAuthorized: true,
			Source:          "quorum-takeover",
		}, nil
	}
	if latest.Exists {
		if e.authority != nil {
			if err := e.authority.VerifyLeaseCert(latest.Lease.QuasarCert); err != nil {
				return Decision{WriteAuthorized: false, Source: "fenced-invalid-quasar-cert"}, err
			}
		}
		if err := e.rememberLocked(latest.Lease); err != nil {
			return Decision{WriteAuthorized: false, Source: "fenced-conflict"}, err
		}
		return Decision{
			Lease:           latest.Lease,
			WriteAuthorized: latest.Lease.Node == e.self.ID && now.Before(latest.Lease.ExpiresAt),
			Source:          "quorum-lease",
		}, nil
	}
	return Decision{WriteAuthorized: false, Source: "quorum-lost-fail-closed"}, ErrQuorumLost
}

func (e *Elector) bootstrapLocked(ctx context.Context, now time.Time) (Decision, error) {
	// Use Rendezvous placement preferences strictly as an advisory bootstrap
	// ordering to pick the initial healthy candidate.
	var initial ha.Member
	if pref, ok := ha.RankPreferences(e.key, e.peers, 0); ok {
		for _, m := range pref.Ordered {
			if e.probeHealth(ctx, m) {
				initial = m
				break
			}
		}
	}
	if initial.ID == "" && e.probeHealth(ctx, e.self) {
		initial = e.self
	}
	if initial.ID == "" {
		return Decision{WriteAuthorized: false, Source: "no-healthy-candidate"}, ErrNotLeaseHolder
	}

	nextEpoch := uint64(1)
	if e.lastSeenEpoch >= nextEpoch {
		nextEpoch = e.lastSeenEpoch + 1
	}
	boot := WriterLease{
		Key:       e.key,
		Node:      initial.ID,
		Addr:      initial.Addr,
		Epoch:     nextEpoch,
		TTLSec:    int(e.leaseTTL.Seconds()),
		UpdatedAt: now,
		ExpiresAt: now.Add(e.leaseTTL),
	}
	if err := e.attachCert(ctx, &boot); err != nil {
		return Decision{WriteAuthorized: false, QuorumDegraded: true, Source: "quorum-lost-fail-closed"}, err
	}

	ok, latest, err := e.store.Create(ctx, e.key, boot)
	if err != nil {
		return Decision{
			WriteAuthorized: false,
			QuorumDegraded:  true,
			Source:          "quorum-lost-fail-closed",
		}, fmt.Errorf("%w: %v", ErrQuorumLost, err)
	}
	if ok {
		_ = e.rememberLocked(boot)
		return Decision{
			Lease:           boot,
			WriteAuthorized: boot.Node == e.self.ID,
			Source:          "quorum-bootstrap",
		}, nil
	}
	if latest.Exists {
		if e.authority != nil {
			if err := e.authority.VerifyLeaseCert(latest.Lease.QuasarCert); err != nil {
				return Decision{WriteAuthorized: false, Source: "fenced-invalid-quasar-cert"}, err
			}
		}
		if err := e.rememberLocked(latest.Lease); err != nil {
			return Decision{WriteAuthorized: false, Source: "fenced-conflict"}, err
		}
		return Decision{
			Lease:           latest.Lease,
			WriteAuthorized: latest.Lease.Node == e.self.ID && now.Before(latest.Lease.ExpiresAt),
			Source:          "quorum-lease",
		}, nil
	}
	return Decision{WriteAuthorized: false, Source: "quorum-lost-fail-closed"}, ErrQuorumLost
}

func (e *Elector) attachCert(ctx context.Context, l *WriterLease) error {
	if e.authority == nil {
		return nil
	}
	cert, err := e.authority.CertifyLease(ctx, l.ToHaLease())
	if err != nil {
		return fmt.Errorf("%w: quasar certification failed: %v", ErrQuorumLost, err)
	}
	l.QuasarCert = cert
	return nil
}

func (e *Elector) rememberLocked(l WriterLease) error {
	if err := e.fence.Admit(l.ToHaLease()); err != nil {
		return fmt.Errorf("%w: %v", ErrStaleEpoch, err)
	}
	if l.Epoch >= e.lastSeenEpoch {
		e.lastSeenEpoch = l.Epoch
		e.lastLease = l
		e.hasLastLease = true
	}
	return nil
}

// Acquire implements ha.Leases. It reconciles this Elector's key and returns a
// valid fenced ha.Lease ONLY when this node is the active, healthy, quorum-backed
// writer for key; otherwise it fails closed with an error.
func (e *Elector) Acquire(ctx context.Context, key string) (ha.Lease, error) {
	if key != "" && key != e.key {
		return ha.Lease{}, fmt.Errorf("%w: elector bound to key %q, requested %q", ErrInvalidConfig, e.key, key)
	}
	dec, err := e.Reconcile(ctx)
	if err != nil {
		return ha.Lease{}, err
	}
	if !dec.WriteAuthorized {
		return ha.Lease{}, fmt.Errorf("%w: active writer for %q is %q at epoch %d (self=%q)",
			ErrNotLeaseHolder, e.key, dec.Lease.Node, dec.Lease.Epoch, e.self.ID)
	}
	return dec.Lease.ToHaLease(), nil
}

var _ ha.Leases = (*Elector)(nil)
