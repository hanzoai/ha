// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package ingress

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"hanzo.ai/ha"
	"hanzo.ai/ha/lease"
	"hanzo.ai/ha/quasarha"
)

// Protocol identifies whether a dynamic route is L4 TCP or L7 HTTP/HTTPS.
type Protocol string

const (
	ProtocolTCP  Protocol = "tcp"
	ProtocolHTTP Protocol = "http"
)

// RouteMode classifies whether a route targets a single quorum-fenced writer
// or a healthy read/stateless backend pool.
type RouteMode string

const (
	// ModePinnedWriter routes exclusively to the active quorum-fenced writer
	// and fails closed (0 backends) on quorum loss or invalid Quasar cert.
	ModePinnedWriter RouteMode = "pinned_writer"
	// ModeHealthyPool routes to all healthy backends (local-first, then
	// Rendezvous preference order) for read replicas, S3, and AI/HTTP gateways.
	ModeHealthyPool RouteMode = "healthy_pool"
)

// Backend is one resolved upstream target emitted into hanzo-ingress.
type Backend struct {
	NodeID  string `json:"node_id"`
	Address string `json:"address"`
	Healthy bool   `json:"healthy"`
	Weight  int    `json:"weight"`
}

// Route is one resolved L4 TCP or L7 HTTP service entry in a RoutingSnapshot.
type Route struct {
	Name         string                     `json:"name"`
	Protocol     Protocol                   `json:"protocol"`
	Mode         RouteMode                  `json:"mode"`
	EntryPoint   string                     `json:"entry_point"`
	LeaseKey     string                     `json:"lease_key,omitempty"`
	WriterEpoch  uint64                     `json:"writer_epoch,omitempty"`
	ExpiresAt    time.Time                  `json:"expires_at,omitempty"`
	Backends     []Backend                  `json:"backends"`
	FencedClosed bool                       `json:"fenced_closed"`
	QuasarCert   *quasarha.LeaseCertificate `json:"quasar_cert,omitempty"`
	Error        string                     `json:"error,omitempty"`
}

// Snapshot is an atomic dynamic routing table delivered to hanzo-ingress.
// Consumers (hanzo-ingress provider adapter) map Snapshot into dynamic.Message
// TCP/HTTP routers and services, replacing hanzo-ha-proxy completely.
type Snapshot struct {
	Revision    uint64           `json:"revision"`
	GeneratedAt time.Time        `json:"generated_at"`
	Routes      map[string]Route `json:"routes"`
}

// PinnedWriterSpec defines a quorum-fenced single-writer route (e.g. PG18 primary
// or Hanzo KV master) consumed by hanzo-ingress.
//
// Prefer the read-only observer configuration (Store + LeaseKey) for ingress
// proxies so ingress never attempts to mutate or claim a database writer lease.
// Elector remains supported for co-located topologies and tests; both paths
// fail closed on store/quorum loss, lease expiration, and invalid Quasar certs.
type PinnedWriterSpec struct {
	Name       string
	Protocol   Protocol
	EntryPoint string
	// Store + LeaseKey configure a read-only lease observer (recommended for
	// ingress proxies). When Store is non-nil, DynamicProvider reads via
	// Store.Get(ctx, LeaseKey) and never mutates the lease store.
	Store    lease.Store
	LeaseKey string
	// Elector optionally supplies an in-process lease.Elector when Store is nil.
	Elector *lease.Elector
	// TargetPort optionally rewrites the resolved writer address port (e.g.
	// routing :9655 PG ZAP to the PG primary host on its ZAP port while sharing
	// the single /hanzo/ha/pg/writer lease). Verified against the lease's
	// original address before rewriting.
	TargetPort int
	// Optional Quasar verifier (verify-only Authority from quasarha.NewVerifier
	// or signing Authority). Enforces VerifyBoundLeaseGrant (exact lease match
	// and QCTypeLeaseGrant).
	Authority *quasarha.Authority
	// Optional probe to verify the active lease holder's socket is accepting traffic.
	Probe   ProbeFunc
	tcpDial func(context.Context, string) error
	tcpRead chan struct{}
}

// PoolSpec defines a healthy-pool route (e.g. PG18 read replicas, Hanzo S3,
// Hanzo Cloud API, or AI gateway pools).
type PoolSpec struct {
	Name        string
	Protocol    Protocol
	EntryPoint  string
	LocalMember *ha.Member
	Members     []ha.Member
	Probe       ProbeFunc
}

// EpochConnectionTracker fences active L4/L7 connections in hanzo-ingress:
// whenever a pinned writer route advances to a higher epoch (or fails closed
// on quorum loss), all connections bound to superseded epochs are closed
// immediately, and new connections are rejected while fenced closed.
type EpochConnectionTracker struct {
	mu          sync.Mutex
	epochs      map[string]uint64 // monotonic high-water epoch per route
	active      map[string]uint64 // currently open epoch (0 when fenced closed)
	fenced      map[string]bool   // explicit fail-closed state per route
	connections map[string]map[io.Closer]uint64
}

// NewEpochConnectionTracker constructs an EpochConnectionTracker.
func NewEpochConnectionTracker() *EpochConnectionTracker {
	return &EpochConnectionTracker{
		epochs:      make(map[string]uint64),
		active:      make(map[string]uint64),
		fenced:      make(map[string]bool),
		connections: make(map[string]map[io.Closer]uint64),
	}
}

// IsFenced reports whether routeName is currently fenced closed (e.g. due to
// quorum loss, expired lease, or invalid Quasar certificate).
func (t *EpochConnectionTracker) IsFenced(routeName string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.fenced[routeName]
}

// Register binds an active connection to routeName at epoch. Returns an error
// (and refuses registration) if routeName is currently fenced closed or if
// epoch is stale relative to the route's latest admitted/active epoch.
func (t *EpochConnectionTracker) Register(routeName string, epoch uint64, conn io.Closer) error {
	if routeName == "" || epoch == 0 || conn == nil {
		return errors.New("ingress: routeName, positive epoch, and conn are required")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.fenced[routeName] {
		return fmt.Errorf("%w: route %q is fenced closed", ha.ErrStaleRound, routeName)
	}
	if cur := t.epochs[routeName]; epoch < cur {
		return fmt.Errorf("%w: route %q connection epoch %d < high-water %d", ha.ErrStaleRound, routeName, epoch, cur)
	}
	if act := t.active[routeName]; act > 0 && epoch != act {
		return fmt.Errorf("%w: route %q connection epoch %d != active %d", ha.ErrStaleRound, routeName, epoch, act)
	}
	if t.connections[routeName] == nil {
		t.connections[routeName] = make(map[io.Closer]uint64)
	}
	t.connections[routeName][conn] = epoch
	return nil
}

// Unregister removes a closed connection from tracking.
func (t *EpochConnectionTracker) Unregister(routeName string, conn io.Closer) {
	t.mu.Lock()
	if m, ok := t.connections[routeName]; ok {
		delete(m, conn)
	}
	t.mu.Unlock()
}

// Fence immediately marks routeName fenced closed and closes ALL tracked
// connections for routeName. New Register calls for routeName are rejected
// until AdvanceEpoch installs a valid positive epoch >= high-water.
func (t *EpochConnectionTracker) Fence(routeName string) int {
	return t.AdvanceEpoch(routeName, 0)
}

// AdvanceEpoch updates the active epoch for routeName and closes every tracked
// connection bound to an older epoch. If newEpoch == 0 (quorum-loss / expiry
// fail-closed), routeName is marked fenced closed (rejecting new Register calls)
// and ALL active connections for routeName are closed immediately. A stale
// positive newEpoch (< high-water) never unfences or lowers the high-water mark.
// Returns count closed.
func (t *EpochConnectionTracker) AdvanceEpoch(routeName string, newEpoch uint64) int {
	var toClose []io.Closer
	t.mu.Lock()
	if newEpoch == 0 {
		t.fenced[routeName] = true
		t.active[routeName] = 0
		if m, ok := t.connections[routeName]; ok {
			for conn := range m {
				toClose = append(toClose, conn)
				delete(m, conn)
			}
		}
	} else if newEpoch >= t.epochs[routeName] {
		t.epochs[routeName] = newEpoch
		t.active[routeName] = newEpoch
		t.fenced[routeName] = false
		if m, ok := t.connections[routeName]; ok {
			for conn, connEpoch := range m {
				if connEpoch < newEpoch {
					toClose = append(toClose, conn)
					delete(m, conn)
				}
			}
		}
	} else {
		// Stale epoch attempt (< high-water): keep high-water and drain any
		// stale sockets, never lowering epoch or clearing fenced state.
		hw := t.epochs[routeName]
		if m, ok := t.connections[routeName]; ok {
			for conn, connEpoch := range m {
				if connEpoch < hw {
					toClose = append(toClose, conn)
					delete(m, conn)
				}
			}
		}
	}
	t.mu.Unlock()

	for _, c := range toClose {
		_ = c.Close()
	}
	return len(toClose)
}

// DynamicProvider reconciles Quasar-fenced writer leases and healthy pools into
// atomic RoutingSnapshots for hanzo-ingress (replacing hanzo-ha-proxy).
type DynamicProvider struct {
	mu        sync.RWMutex
	writers   map[string]PinnedWriterSpec
	pools     map[string]PoolSpec
	lastLease map[string]lease.WriterLease
	tracker   *EpochConnectionTracker
	fences    *ha.EpochFence
	now       func() time.Time
	revision  uint64
}

// NewDynamicProvider creates a DynamicProvider for hanzo-ingress integration.
func NewDynamicProvider(tracker *EpochConnectionTracker, now func() time.Time) *DynamicProvider {
	if tracker == nil {
		tracker = NewEpochConnectionTracker()
	}
	if now == nil {
		now = time.Now
	}
	return &DynamicProvider{
		writers:   make(map[string]PinnedWriterSpec),
		pools:     make(map[string]PoolSpec),
		lastLease: make(map[string]lease.WriterLease),
		tracker:   tracker,
		fences:    ha.NewEpochFence(),
		now:       now,
	}
}

// Tracker returns the provider's active-connection epoch fencer.
func (p *DynamicProvider) Tracker() *EpochConnectionTracker { return p.tracker }

// RegisterPinnedWriter registers a quorum-fenced single-writer route.
func (p *DynamicProvider) RegisterPinnedWriter(spec PinnedWriterSpec) error {
	if strings.TrimSpace(spec.Name) == "" {
		return errors.New("ingress: pinned writer route requires name")
	}
	hasObserver := spec.Store != nil && strings.TrimSpace(spec.LeaseKey) != ""
	if !hasObserver && spec.Elector == nil {
		return errors.New("ingress: pinned writer route requires (store + leaseKey) or elector")
	}
	if spec.Protocol == "" {
		spec.Protocol = ProtocolTCP
	}
	p.mu.Lock()
	p.writers[spec.Name] = spec
	p.mu.Unlock()
	return nil
}

// RegisterPool registers a local-first + Rendezvous-ordered healthy pool route.
func (p *DynamicProvider) RegisterPool(spec PoolSpec) error {
	if strings.TrimSpace(spec.Name) == "" {
		return errors.New("ingress: pool route requires name")
	}
	if spec.Protocol == "" {
		spec.Protocol = ProtocolTCP
	}
	p.mu.Lock()
	p.pools[spec.Name] = spec
	p.mu.Unlock()
	return nil
}

func isUnhealthyElectorSource(src string) bool {
	switch src {
	case "expired-yield",
		"self-unhealthy-cannot-takeover",
		"self-unhealthy-withholding-renewal",
		"quorum-lost-fail-closed",
		"no-healthy-candidate":
		return true
	default:
		return strings.HasPrefix(src, "fenced-")
	}
}

func rewriteTargetPort(addr string, port int) (string, error) {
	if port <= 0 {
		return addr, nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("invalid writer address %q for port override %d: %w", addr, port, err)
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

// probePools probes every member of every pool at once and reports, per pool,
// the addresses that answered.
func probePools(pools []PoolSpec) []map[string]bool {
	alive := make([]map[string]bool, len(pools))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i, pl := range pools {
		alive[i] = make(map[string]bool)
		addrs := make(map[string]struct{})
		if pl.LocalMember != nil {
			addrs[pl.LocalMember.Addr] = struct{}{}
		}
		for _, m := range pl.Members {
			addrs[m.Addr] = struct{}{}
		}
		delete(addrs, "")
		for addr := range addrs {
			wg.Go(func() {
				if pl.Probe != nil && !pl.Probe(addr) {
					return
				}
				mu.Lock()
				alive[i][addr] = true
				mu.Unlock()
			})
		}
	}
	wg.Wait()
	return alive
}

// Reconcile resolves every registered writer and pool route once, updates the
// EpochConnectionTracker (draining stale-epoch sockets on failover or quorum
// loss), and returns an atomic Snapshot.
func (p *DynamicProvider) Reconcile(ctx context.Context) Snapshot {
	p.mu.RLock()
	writers := make([]PinnedWriterSpec, 0, len(p.writers))
	for _, w := range p.writers {
		writers = append(writers, w)
	}
	pools := make([]PoolSpec, 0, len(p.pools))
	for _, pl := range p.pools {
		pools = append(pools, pl)
	}
	p.mu.RUnlock()

	now := p.now().UTC()
	routes := make(map[string]Route, len(writers)+len(pools))
	// Writers are resolved and backends probed at once: a dead backend costs its
	// own timeout and never delays a lease another route waits for.
	var pass sync.WaitGroup
	var routesMu sync.Mutex
	setRoute := func(r Route) {
		routesMu.Lock()
		routes[r.Name] = r
		routesMu.Unlock()
	}
	type cachedLeaseRead struct {
		store lease.Store
		key   string
		rec   lease.Record
		err   error
	}
	var readMu sync.Mutex
	var readCache []cachedLeaseRead
	getLease := func(store lease.Store, key string) (lease.Record, error) {
		readMu.Lock()
		defer readMu.Unlock()
		for _, c := range readCache {
			if c.store == store && c.key == key {
				return c.rec, c.err
			}
		}
		rec, err := store.Get(ctx, key)
		readCache = append(readCache, cachedLeaseRead{store: store, key: key, rec: rec, err: err})
		return rec, err
	}

	for _, w := range writers {
		pass.Go(func() {
			leaseKey := strings.TrimSpace(w.LeaseKey)
			if leaseKey == "" && w.Elector != nil {
				leaseKey = w.Elector.Key()
			}
			r := Route{
				Name:       w.Name,
				Protocol:   w.Protocol,
				Mode:       ModePinnedWriter,
				EntryPoint: w.EntryPoint,
				LeaseKey:   leaseKey,
			}
			failClosed := func(msg string) {
				p.mu.Lock()
				delete(p.lastLease, w.Name)
				p.mu.Unlock()
				r.FencedClosed = true
				r.Error = msg
				p.tracker.Fence(w.Name)
				setRoute(r)
			}

			var wl lease.WriterLease
			var observed lease.Record
			if w.Store != nil {
				// Read-only observer path: NEVER mutates or claims a writer lease.
				rec, err := getLease(w.Store, leaseKey)
				if err != nil {
					// On a transient lease-store RPC timeout, preserve the last
					// Quasar-verified writer lease ONLY while it remains strictly
					// unexpired (now < ExpiresAt) and the writer probe still passes.
					// At ExpiresAt, or on probe/cert/epoch failure, we fail closed
					// and drain immediately below.
					p.mu.RLock()
					prev, hasPrev := p.lastLease[w.Name]
					p.mu.RUnlock()
					if hasPrev && now.Before(prev.ExpiresAt) && !errors.Is(err, lease.ErrQuorumLost) {
						wl = prev
						r.Error = fmt.Sprintf("lease store transient read error (holding unexpired lease until %s): %v", prev.ExpiresAt.UTC().Format(time.RFC3339), err)
					} else {
						failClosed(fmt.Sprintf("lease store read failed: %v", err))
						return
					}
				} else {
					if !rec.Exists {
						failClosed("no active writer lease")
						return
					}
					observed = rec
					wl = rec.Lease
					if wl.Key == "" {
						wl.Key = leaseKey
					}
				}
			} else {
				dec, err := w.Elector.Reconcile(ctx)
				if err != nil {
					failClosed(err.Error())
					return
				}
				if isUnhealthyElectorSource(dec.Source) {
					failClosed(fmt.Sprintf("writer lease not active (source=%s)", dec.Source))
					return
				}
				wl = dec.Lease
			}

			if wl.Key != leaseKey {
				failClosed(fmt.Sprintf("lease key mismatch got %q want %q", wl.Key, leaseKey))
				return
			}
			if wl.Epoch == 0 || wl.Node == "" || wl.Addr == "" {
				failClosed("incomplete writer lease (missing epoch, node, or addr)")
				return
			}
			// FAIL CLOSED on expired or un-bounded lease.
			if !now.Before(wl.ExpiresAt) {
				failClosed(fmt.Sprintf("writer lease expired at %s", wl.ExpiresAt.UTC().Format(time.RFC3339)))
				return
			}
			if w.Authority != nil {
				if certErr := w.Authority.VerifyBoundLeaseGrant(wl.QuasarCert, wl.ToHaLease()); certErr != nil {
					failClosed(certErr.Error())
					return
				}
			}
			if fenceErr := p.fences.Admit(wl.ToHaLease()); fenceErr != nil {
				failClosed(fenceErr.Error())
				return
			}

			targetAddr, portErr := rewriteTargetPort(wl.Addr, w.TargetPort)
			if portErr != nil {
				failClosed(portErr.Error())
				return
			}

			healthy := true
			if w.tcpDial != nil {
				healthy = p.probeWriterTCP(ctx, w, targetAddr, wl, observed)
			} else if w.Probe != nil {
				healthy = w.Probe(targetAddr)
			}
			r.WriterEpoch = wl.Epoch
			r.ExpiresAt = wl.ExpiresAt.UTC()
			r.QuasarCert = wl.QuasarCert
			if healthy {
				p.mu.Lock()
				p.lastLease[w.Name] = wl
				p.mu.Unlock()
				// Advance epoch fence on connection tracker (closes stale epoch sockets).
				p.tracker.AdvanceEpoch(w.Name, wl.Epoch)
				r.Backends = []Backend{{
					NodeID:  wl.Node,
					Address: targetAddr,
					Healthy: true,
					Weight:  1,
				}}
			} else {
				failClosed("active lease holder failed live probe")
				return
			}
			setRoute(r)
		})
	}
	alive := probePools(pools)
	pass.Wait()

	for i, pl := range pools {
		r := Route{
			Name:       pl.Name,
			Protocol:   pl.Protocol,
			Mode:       ModeHealthyPool,
			EntryPoint: pl.EntryPoint,
		}
		seen := make(map[string]struct{})
		// Local-first affinity for read replicas / low-latency local services.
		if pl.LocalMember != nil && pl.LocalMember.Addr != "" && alive[i][pl.LocalMember.Addr] {
			r.Backends = append(r.Backends, Backend{
				NodeID:  pl.LocalMember.ID,
				Address: pl.LocalMember.Addr,
				Healthy: true,
				Weight:  10,
			})
			seen[pl.LocalMember.Addr] = struct{}{}
		}
		// Deterministic Rendezvous preference order for remaining healthy peers.
		if pref, ok := ha.RankPreferences(pl.Name, pl.Members, 0); ok {
			for _, m := range pref.Ordered {
				if m.Addr == "" {
					continue
				}
				if _, dup := seen[m.Addr]; dup {
					continue
				}
				if alive[i][m.Addr] {
					r.Backends = append(r.Backends, Backend{
						NodeID:  m.ID,
						Address: m.Addr,
						Healthy: true,
						Weight:  1,
					})
					seen[m.Addr] = struct{}{}
				}
			}
		}
		routes[pl.Name] = r
	}

	p.mu.Lock()
	p.revision++
	rev := p.revision
	p.mu.Unlock()

	return Snapshot{
		Revision:    rev,
		GeneratedAt: p.now().UTC(),
		Routes:      routes,
	}
}

// Watch runs a reconciliation loop at interval and emits atomic Snapshots on
// the returned channel until ctx is cancelled. Designed to plug straight into
// hanzo-ingress's provider.Provider.Provide(configurationChan, pool).
func (p *DynamicProvider) Watch(ctx context.Context, interval time.Duration) <-chan Snapshot {
	if interval <= 0 {
		interval = 2 * time.Second
	}
	ch := make(chan Snapshot, 4)
	go func() {
		defer close(ch)
		emit := func() {
			snap := p.Reconcile(ctx)
			select {
			case ch <- snap:
			case <-ctx.Done():
			}
		}
		emit()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				emit()
			}
		}
	}()
	return ch
}
