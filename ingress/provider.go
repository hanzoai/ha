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
	"strings"
	"sync"
	"time"

	"github.com/hanzoai/ha"
	"github.com/hanzoai/ha/lease"
	"github.com/hanzoai/ha/quasarha"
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
	Name            string                     `json:"name"`
	Protocol        Protocol                   `json:"protocol"`
	Mode            RouteMode                  `json:"mode"`
	EntryPoint      string                     `json:"entry_point"`
	LeaseKey        string                     `json:"lease_key,omitempty"`
	WriterEpoch     uint64                     `json:"writer_epoch,omitempty"`
	Backends        []Backend                  `json:"backends"`
	FencedClosed    bool                       `json:"fenced_closed"`
	QuasarCert      *quasarha.LeaseCertificate `json:"quasar_cert,omitempty"`
	Error           string                     `json:"error,omitempty"`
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
type PinnedWriterSpec struct {
	Name       string
	Protocol   Protocol
	EntryPoint string
	Elector    *lease.Elector
	// Optional extra Quasar verifier (in addition to Elector's Authority).
	Authority *quasarha.Authority
	// Optional probe to verify the active lease holder's socket is accepting traffic.
	Probe ProbeFunc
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
// on quorum loss), all connections bound to superseded epochs are closed immediately.
type EpochConnectionTracker struct {
	mu          sync.Mutex
	epochs      map[string]uint64
	connections map[string]map[io.Closer]uint64
}

// NewEpochConnectionTracker constructs an EpochConnectionTracker.
func NewEpochConnectionTracker() *EpochConnectionTracker {
	return &EpochConnectionTracker{
		epochs:      make(map[string]uint64),
		connections: make(map[string]map[io.Closer]uint64),
	}
}

// Register binds an active connection to routeName at epoch. Returns an error
// (and refuses registration) if epoch is stale relative to the route's latest
// admitted epoch.
func (t *EpochConnectionTracker) Register(routeName string, epoch uint64, conn io.Closer) error {
	if routeName == "" || epoch == 0 || conn == nil {
		return errors.New("ingress: routeName, positive epoch, and conn are required")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if cur := t.epochs[routeName]; epoch < cur {
		return fmt.Errorf("%w: route %q connection epoch %d < active %d", ha.ErrStaleRound, routeName, epoch, cur)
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

// AdvanceEpoch updates the active epoch for routeName and closes every tracked
// connection bound to an older epoch. If newEpoch == 0 (quorum-loss fail-closed),
// ALL active connections for routeName are closed immediately. Returns count closed.
func (t *EpochConnectionTracker) AdvanceEpoch(routeName string, newEpoch uint64) int {
	var toClose []io.Closer
	t.mu.Lock()
	if newEpoch > t.epochs[routeName] {
		t.epochs[routeName] = newEpoch
	}
	if m, ok := t.connections[routeName]; ok {
		for conn, connEpoch := range m {
			if newEpoch == 0 || connEpoch < t.epochs[routeName] {
				toClose = append(toClose, conn)
				delete(m, conn)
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
	mu       sync.RWMutex
	writers  map[string]PinnedWriterSpec
	pools    map[string]PoolSpec
	tracker  *EpochConnectionTracker
	fences   *ha.EpochFence
	now      func() time.Time
	revision uint64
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
		writers: make(map[string]PinnedWriterSpec),
		pools:   make(map[string]PoolSpec),
		tracker: tracker,
		fences:  ha.NewEpochFence(),
		now:     now,
	}
}

// Tracker returns the provider's active-connection epoch fencer.
func (p *DynamicProvider) Tracker() *EpochConnectionTracker { return p.tracker }

// RegisterPinnedWriter registers a quorum-fenced single-writer route.
func (p *DynamicProvider) RegisterPinnedWriter(spec PinnedWriterSpec) error {
	if strings.TrimSpace(spec.Name) == "" || spec.Elector == nil {
		return errors.New("ingress: pinned writer route requires name and elector")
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

	routes := make(map[string]Route, len(writers)+len(pools))

	for _, w := range writers {
		r := Route{
			Name:       w.Name,
			Protocol:   w.Protocol,
			Mode:       ModePinnedWriter,
			EntryPoint: w.EntryPoint,
			LeaseKey:   w.Elector.Key(),
		}
		dec, err := w.Elector.Reconcile(ctx)
		if err != nil {
			// FAIL CLOSED: emit zero writer backends and drain all connections!
			r.FencedClosed = true
			r.Error = err.Error()
			p.tracker.AdvanceEpoch(w.Name, 0)
			routes[w.Name] = r
			continue
		}
		if w.Authority != nil {
			if certErr := w.Authority.VerifyLeaseCert(dec.Lease.QuasarCert); certErr != nil {
				r.FencedClosed = true
				r.Error = certErr.Error()
				p.tracker.AdvanceEpoch(w.Name, 0)
				routes[w.Name] = r
				continue
			}
		}
		if fenceErr := p.fences.Admit(dec.Lease.ToHaLease()); fenceErr != nil {
			r.FencedClosed = true
			r.Error = fenceErr.Error()
			p.tracker.AdvanceEpoch(w.Name, 0)
			routes[w.Name] = r
			continue
		}
		// Advance epoch fence on connection tracker (closes stale epoch sockets).
		p.tracker.AdvanceEpoch(w.Name, dec.Lease.Epoch)

		healthy := true
		if w.Probe != nil && dec.Lease.Addr != "" {
			healthy = w.Probe(dec.Lease.Addr)
		}
		r.WriterEpoch = dec.Lease.Epoch
		r.QuasarCert = dec.Lease.QuasarCert
		if healthy && dec.Lease.Addr != "" {
			r.Backends = []Backend{{
				NodeID:  dec.Lease.Node,
				Address: dec.Lease.Addr,
				Healthy: true,
				Weight:  1,
			}}
		} else {
			r.FencedClosed = true
			r.Error = "active lease holder failed live probe"
		}
		routes[w.Name] = r
	}

	for _, pl := range pools {
		r := Route{
			Name:       pl.Name,
			Protocol:   pl.Protocol,
			Mode:       ModeHealthyPool,
			EntryPoint: pl.EntryPoint,
		}
		probe := pl.Probe
		if probe == nil {
			probe = func(string) bool { return true }
		}
		seen := make(map[string]struct{})
		// Local-first affinity for read replicas / low-latency local services.
		if pl.LocalMember != nil && pl.LocalMember.Addr != "" && probe(pl.LocalMember.Addr) {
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
				if probe(m.Addr) {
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
