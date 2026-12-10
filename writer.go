// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package ha

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultLeaseTTL is the default writer lease duration.
	DefaultLeaseTTL = 15 * time.Second
	// DefaultRenewInterval is the default bounded lease renewal cadence.
	DefaultRenewInterval = 4 * time.Second
	// DefaultTakeoverJitter yields briefly to higher-priority peers on expiry.
	DefaultTakeoverJitter = 2 * time.Second
)

// ErrFenced is returned by WriterElector.Acquire when no valid, unexpired,
// monotonically fenced writer lease can be established (strict fail-closed).
var ErrFenced = errors.New("ha: writer fenced")

// WriterLease is persisted at a consensus key (e.g. /hanzo/ha/pg/writer,
// /hanzo/ha/kv/master, /hanzo/ha/s3/writer, /hanzo/ha/datastore/writer) in the
// shared hanzod Quasar+ZAP cluster.
type WriterLease struct {
	Node      string    `json:"node"`
	IP        string    `json:"ip"`
	Port      string    `json:"port,omitempty"`
	Epoch     Round     `json:"epoch"`
	TTLSec    int       `json:"ttl_seconds,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// LeaseRecord pairs a WriterLease with its linearizable ModRevision for atomic CAS.
type LeaseRecord struct {
	Lease  WriterLease
	ModRev int64
	Exists bool
}

// LeaseStore is the linearizable CAS storage seam (implemented by ha/kine
// against hanzod Quasar+ZAP, or an in-memory store for fault-injection tests).
type LeaseStore interface {
	Get(ctx context.Context, key string) (LeaseRecord, error)
	Create(ctx context.Context, key string, lease WriterLease) (bool, LeaseRecord, error)
	CompareAndSwap(ctx context.Context, key string, expectedModRev int64, next WriterLease) (bool, LeaseRecord, error)
}

// WatchEvent notifies the shared Coordinator that a consensus key under a
// watched prefix changed (or that the watch stream encountered an error).
type WatchEvent struct {
	Key     string
	Record  LeaseRecord
	Deleted bool
	Err     error
}

// LeaseWatcher is an optional extension of LeaseStore that streams real-time
// prefix watch events from consensus so one Coordinator replaces N polling loops.
type LeaseWatcher interface {
	WatchPrefix(ctx context.Context, prefix string) (<-chan WatchEvent, error)
}

// NodePeer maps a cluster node name (evo, dgx, van) to its LAN IP and optional
// per-node default port (e.g., van=10.0.0.235:5433 for PostgreSQL).
type NodePeer struct {
	Name string
	IP   string
	Port string
}

// Addr returns host:port using fallbackPort when the peer omits a custom port.
func (p NodePeer) Addr(fallbackPort string) string {
	port := p.Port
	if port == "" {
		port = fallbackPort
	}
	return net.JoinHostPort(p.IP, port)
}

// ParsePeers parses a comma-separated peer specification such as:
//
//	evo=10.0.0.57,dgx=10.0.0.19,van=10.0.0.235:5433
func ParsePeers(spec string) []NodePeer {
	var peers []NodePeer
	for _, raw := range strings.Split(spec, ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		name, hostSpec, ok := strings.Cut(raw, "=")
		if !ok {
			name, hostSpec = raw, raw
		}
		name = strings.TrimSpace(name)
		hostSpec = strings.TrimSpace(hostSpec)
		ip := hostSpec
		port := ""
		if h, p, err := net.SplitHostPort(hostSpec); err == nil && h != "" && p != "" {
			ip = h
			port = p
		}
		peers = append(peers, NodePeer{
			Name: name,
			IP:   ip,
			Port: port,
		})
	}
	return peers
}

// ElectorConfig configures a strict fail-closed WriterElector.
type ElectorConfig struct {
	Store           LeaseStore
	Key             string
	SelfNode        string
	SelfIP          string
	SelfPort        string
	DefaultPort     string
	SecondaryPort   string
	UsePeerPorts    bool // honor NodePeer.Port overrides (e.g., van:5433 for PG)
	PreferredNode   string
	WriterCandidate bool
	Peers           []NodePeer
	LeaseTTL        time.Duration
	RenewInterval   time.Duration
	TakeoverJitter  time.Duration
	// WritableProbe verifies the local storage engine is both reachable AND
	// eligible to accept writes (not in recovery, not read-only, not a stale
	// replica) before acquiring or renewing a writer lease.
	WritableProbe func(addr string) bool
	// PeerProbe checks whether a higher-priority peer is reachable during yield.
	// Defaults to WritableProbe when nil.
	PeerProbe func(addr string) bool
	Now       func() time.Time
	OnEvent   func(level, msg string)
}

// ElectorDecision is the authoritative routing & fencing outcome of one
// reconciliation step. Whenever Fenced is true, TargetAddr and SecondaryAddr
// are empty and all callers MUST fail closed (refuse new writes and terminate
// active connections).
type ElectorDecision struct {
	Key           string
	Node          string
	IP            string
	Port          string
	Epoch         Round
	Source        string
	ExpiresAt     time.Time
	Fenced        bool
	QuorumLost    bool
	TargetAddr    string
	SecondaryAddr string
}

// WriterElector is the single canonical fail-closed writer election and
// monotonic fencing state machine shared across Hanzo infrastructure.
// It implements Leases and NEVER fails open on quorum loss, lease expiry,
// stale epoch regression, or unhealthy/read-only local storage.
type WriterElector struct {
	store           LeaseStore
	key             string
	selfNode        string
	selfIP          string
	selfPort        string
	defaultPort     string
	secondaryPort   string
	usePeerPorts    bool
	preferredNode   string
	writerCandidate bool
	peers           []NodePeer
	leaseTTL        time.Duration
	renewInterval   time.Duration
	takeoverJitter  time.Duration
	writableProbe   func(addr string) bool
	peerProbe       func(addr string) bool
	now             func() time.Time
	onEvent         func(level, msg string)

	mu            sync.Mutex
	lastSeenEpoch Round
}

// NewWriterElector creates a strict fail-closed WriterElector.
func NewWriterElector(cfg ElectorConfig) *WriterElector {
	ttl := cfg.LeaseTTL
	if ttl <= 0 {
		ttl = DefaultLeaseTTL
	}
	renew := cfg.RenewInterval
	if renew <= 0 {
		renew = DefaultRenewInterval
	}
	jitter := cfg.TakeoverJitter
	if jitter < 0 {
		jitter = 0
	}
	selfPort := cfg.SelfPort
	if selfPort == "" {
		selfPort = cfg.DefaultPort
	}
	peerProbe := cfg.PeerProbe
	if peerProbe == nil {
		peerProbe = cfg.WritableProbe
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &WriterElector{
		store:           cfg.Store,
		key:             cfg.Key,
		selfNode:        cfg.SelfNode,
		selfIP:          cfg.SelfIP,
		selfPort:        selfPort,
		defaultPort:     cfg.DefaultPort,
		secondaryPort:   cfg.SecondaryPort,
		usePeerPorts:    cfg.UsePeerPorts,
		preferredNode:   cfg.PreferredNode,
		writerCandidate: cfg.WriterCandidate,
		peers:           append([]NodePeer(nil), cfg.Peers...),
		leaseTTL:        ttl,
		renewInterval:   renew,
		takeoverJitter:  jitter,
		writableProbe:   cfg.WritableProbe,
		peerProbe:       peerProbe,
		now:             nowFn,
		onEvent:         cfg.OnEvent,
	}
}

// Key returns the consensus lease key managed by this elector.
func (e *WriterElector) Key() string { return e.key }

// Acquire implements ha.Leases. It succeeds iff this node holds an active,
// unexpired, monotonically fenced lease for key.
func (e *WriterElector) Acquire(ctx context.Context, key string) (Lease, error) {
	if key != "" && e.key != "" && key != e.key {
		return Lease{}, fmt.Errorf("%w: key mismatch %q != %q", ErrFenced, key, e.key)
	}
	dec := e.Reconcile(ctx)
	if dec.Fenced {
		return Lease{}, fmt.Errorf("%w: %s", ErrFenced, dec.Source)
	}
	if dec.Node != e.selfNode {
		return Lease{}, fmt.Errorf("%w: held by %s at epoch %d", ErrFenced, dec.Node, dec.Epoch)
	}
	return Lease{
		Key:   e.key,
		Owner: Member{ID: dec.Node, Addr: dec.TargetAddr},
		Round: dec.Epoch,
	}, nil
}

func (e *WriterElector) emit(level, format string, args ...any) {
	if e.onEvent != nil {
		e.onEvent(level, fmt.Sprintf(format, args...))
	}
}

func (e *WriterElector) peerPort(p NodePeer) string {
	if e.usePeerPorts && p.Port != "" {
		return p.Port
	}
	return e.defaultPort
}

func (e *WriterElector) resolvePort(node, explicit string) string {
	if explicit != "" {
		return explicit
	}
	if e.usePeerPorts {
		for _, p := range e.peers {
			if p.Name == node && p.Port != "" {
				return p.Port
			}
		}
	}
	return e.defaultPort
}

func (e *WriterElector) peerIndex(name string) int {
	for i, p := range e.peers {
		if p.Name == name {
			return i
		}
	}
	return len(e.peers)
}

func (e *WriterElector) selfWritable() bool {
	if e.selfIP == "" || e.selfPort == "" {
		return false
	}
	if e.writableProbe == nil {
		return true
	}
	return e.writableProbe(net.JoinHostPort(e.selfIP, e.selfPort))
}

func (e *WriterElector) isPeerReachable(p NodePeer) bool {
	if p.IP == "" {
		return false
	}
	port := e.peerPort(p)
	if port == "" {
		return false
	}
	if e.peerProbe == nil {
		return true
	}
	return e.peerProbe(net.JoinHostPort(p.IP, port))
}

func (e *WriterElector) fenced(source string, quorumLost bool) ElectorDecision {
	return ElectorDecision{
		Key:        e.key,
		Epoch:      e.lastSeenEpoch,
		Source:     source,
		Fenced:     true,
		QuorumLost: quorumLost,
	}
}

func (e *WriterElector) admit(l WriterLease, source string) ElectorDecision {
	if l.Epoch > e.lastSeenEpoch {
		e.lastSeenEpoch = l.Epoch
	}
	port := e.resolvePort(l.Node, l.Port)
	target := ""
	if l.IP != "" && port != "" {
		target = net.JoinHostPort(l.IP, port)
	}
	secondary := ""
	if l.IP != "" && e.secondaryPort != "" {
		secondary = net.JoinHostPort(l.IP, e.secondaryPort)
	}
	return ElectorDecision{
		Key:           e.key,
		Node:          l.Node,
		IP:            l.IP,
		Port:          port,
		Epoch:         l.Epoch,
		Source:        source,
		ExpiresAt:     l.ExpiresAt,
		Fenced:        false,
		TargetAddr:    target,
		SecondaryAddr: secondary,
	}
}

// Reconcile performs one deterministic fail-closed consensus step.
func (e *WriterElector) Reconcile(ctx context.Context) ElectorDecision {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.store == nil || e.key == "" {
		return e.fenced("fenced-no-store", true)
	}

	now := e.now().UTC()
	rec, err := e.store.Get(ctx, e.key)
	if err != nil {
		e.emit("warn", "key=%s quorum unreachable; failing CLOSED: %v", e.key, err)
		return e.fenced("fenced-quorum-unavailable", true)
	}
	return e.reconcileRecordLocked(ctx, now, rec)
}

// ReconcileFromWatch evaluates a WatchEvent directly without an extra Get RPC
// unless a CAS renewal/takeover is needed.
func (e *WriterElector) ReconcileFromWatch(ctx context.Context, ev WatchEvent) ElectorDecision {
	e.mu.Lock()
	defer e.mu.Unlock()

	if ev.Err != nil || e.store == nil {
		e.emit("warn", "key=%s consensus watch disrupted; failing CLOSED: %v", e.key, ev.Err)
		return e.fenced("fenced-quorum-unavailable", true)
	}
	now := e.now().UTC()
	if ev.Deleted {
		return e.reconcileRecordLocked(ctx, now, LeaseRecord{Exists: false})
	}
	return e.reconcileRecordLocked(ctx, now, ev.Record)
}

func (e *WriterElector) reconcileRecordLocked(ctx context.Context, now time.Time, rec LeaseRecord) ElectorDecision {
	if !rec.Exists {
		return e.bootstrapLocked(ctx, now)
	}

	lease := rec.Lease
	if lease.Epoch == 0 || lease.IP == "" || lease.Node == "" {
		return e.fenced("fenced-invalid-lease", false)
	}

	// Monotonic fencing epoch guard: reject any regressing epoch.
	if lease.Epoch < e.lastSeenEpoch {
		e.emit("warn", "key=%s rejecting stale epoch=%d < lastSeen=%d holder=%s; failing CLOSED",
			e.key, lease.Epoch, e.lastSeenEpoch, lease.Node)
		return e.fenced("fenced-stale-epoch", false)
	}

	expired := !now.Before(lease.ExpiresAt)

	// Case 1: Active unexpired lease.
	if !expired {
		if lease.Epoch > e.lastSeenEpoch {
			e.lastSeenEpoch = lease.Epoch
		}
		if e.writerCandidate && lease.Node == e.selfNode && e.selfNode != "" {
			if !e.selfWritable() {
				e.emit("warn", "key=%s local writer %s failed writable/storage guard; withholding renewal and fencing self",
					e.key, e.selfNode)
				return e.fenced("fenced-local-unwritable", false)
			}
			if now.Sub(lease.UpdatedAt) >= e.renewInterval || lease.ExpiresAt.Sub(now) <= e.leaseTTL/2 {
				renewed := WriterLease{
					Node:      e.selfNode,
					IP:        e.selfIP,
					Port:      e.selfPort,
					Epoch:     lease.Epoch,
					TTLSec:    int(e.leaseTTL.Seconds()),
					UpdatedAt: now,
					ExpiresAt: now.Add(e.leaseTTL),
				}
				ok, latest, casErr := e.store.CompareAndSwap(ctx, e.key, rec.ModRev, renewed)
				if casErr != nil {
					e.emit("warn", "key=%s lease renew failed; failing CLOSED: %v", e.key, casErr)
					return e.fenced("fenced-renew-error", true)
				}
				if ok {
					return e.admit(renewed, "kine-lease")
				}
				if latest.Exists && latest.Lease.Epoch >= e.lastSeenEpoch && now.Before(latest.Lease.ExpiresAt) {
					return e.admit(latest.Lease, "kine-lease")
				}
				return e.fenced("fenced-renew-lost", false)
			}
		}
		return e.admit(lease, "kine-lease")
	}

	// Case 2: Lease expired — fail closed unless this node is a writable
	// candidate that wins an atomic monotonic-epoch CAS takeover.
	if !e.writerCandidate || !e.selfWritable() || e.selfNode == "" || e.selfIP == "" {
		return e.fenced("fenced-lease-expired", false)
	}

	if lease.Node != e.selfNode && e.takeoverJitter > 0 && now.Sub(lease.ExpiresAt) < e.takeoverJitter {
		myIdx := e.peerIndex(e.selfNode)
		for i, p := range e.peers {
			if i >= myIdx {
				break
			}
			if p.Name == lease.Node {
				continue
			}
			if e.isPeerReachable(p) {
				return e.fenced("fenced-expired-yield", false)
			}
		}
	}

	nextEpoch := lease.Epoch + 1
	if nextEpoch <= e.lastSeenEpoch {
		nextEpoch = e.lastSeenEpoch + 1
	}
	candidate := WriterLease{
		Node:      e.selfNode,
		IP:        e.selfIP,
		Port:      e.selfPort,
		Epoch:     nextEpoch,
		TTLSec:    int(e.leaseTTL.Seconds()),
		UpdatedAt: now,
		ExpiresAt: now.Add(e.leaseTTL),
	}
	ok, latest, casErr := e.store.CompareAndSwap(ctx, e.key, rec.ModRev, candidate)
	if casErr != nil {
		e.emit("warn", "key=%s CAS takeover failed; failing CLOSED: %v", e.key, casErr)
		return e.fenced("fenced-takeover-error", true)
	}
	if ok {
		e.emit("info", "key=%s acquired writer lease via CAS: %s epoch=%d -> %s epoch=%d",
			e.key, lease.Node, lease.Epoch, candidate.Node, candidate.Epoch)
		return e.admit(candidate, "kine-takeover")
	}
	if latest.Exists && latest.Lease.Epoch >= e.lastSeenEpoch && now.Before(latest.Lease.ExpiresAt) {
		return e.admit(latest.Lease, "kine-lease")
	}
	return e.fenced("fenced-takeover-lost", false)
}

func (e *WriterElector) bootstrapLocked(ctx context.Context, now time.Time) ElectorDecision {
	if !e.writerCandidate || !e.selfWritable() || e.selfNode == "" || e.selfIP == "" {
		return e.fenced("fenced-no-lease", false)
	}
	if e.preferredNode != "" && e.preferredNode != e.selfNode {
		for _, p := range e.peers {
			if p.Name == e.preferredNode && e.isPeerReachable(p) {
				return e.fenced("fenced-awaiting-preferred", false)
			}
		}
	}
	nextEpoch := e.lastSeenEpoch + 1
	if nextEpoch == 0 {
		nextEpoch = 1
	}
	initial := WriterLease{
		Node:      e.selfNode,
		IP:        e.selfIP,
		Port:      e.selfPort,
		Epoch:     nextEpoch,
		TTLSec:    int(e.leaseTTL.Seconds()),
		UpdatedAt: now,
		ExpiresAt: now.Add(e.leaseTTL),
	}
	ok, latest, err := e.store.Create(ctx, e.key, initial)
	if err != nil {
		e.emit("warn", "key=%s bootstrap CAS failed; failing CLOSED: %v", e.key, err)
		return e.fenced("fenced-bootstrap-error", true)
	}
	if ok {
		e.emit("info", "key=%s bootstrapped writer lease: node=%s epoch=%d", e.key, initial.Node, initial.Epoch)
		return e.admit(initial, "kine-bootstrap")
	}
	if latest.Exists && latest.Lease.Epoch >= e.lastSeenEpoch && now.Before(latest.Lease.ExpiresAt) {
		return e.admit(latest.Lease, "kine-lease")
	}
	return e.fenced("fenced-bootstrap-lost", false)
}
