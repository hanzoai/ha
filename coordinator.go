// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package ha

import (
	"context"
	"sync"
	"time"
)

// ServiceBinding pairs one WriterElector with the callback that applies its
// ElectorDecision (for example updating FencedForwarder targets).
type ServiceBinding struct {
	Elector *WriterElector
	OnApply func(ElectorDecision)
}

// Coordinator runs ONE shared consensus prefix watch stream plus ONE bounded
// lease-renewal ticker for all registered HA services (PG18, KV, S3, Datastore),
// eliminating redundant per-service polling loops and idle CPU churn.
type Coordinator struct {
	prefix        string
	watcher       LeaseWatcher
	renewInterval time.Duration
	onEvent       func(level, msg string)

	mu       sync.RWMutex
	bindings map[string]ServiceBinding
	order    []string
}

// CoordinatorConfig configures a shared Coordinator.
type CoordinatorConfig struct {
	Prefix        string
	Store         LeaseStore
	RenewInterval time.Duration
	OnEvent       func(level, msg string)
}

// NewCoordinator builds a shared Coordinator. If cfg.Store implements
// LeaseWatcher, the Coordinator opens a single streaming prefix watch on
// cfg.Prefix and wakes immediately on any consensus mutation.
func NewCoordinator(cfg CoordinatorConfig) *Coordinator {
	prefix := cfg.Prefix
	if prefix == "" {
		prefix = "/hanzo/ha/"
	}
	interval := cfg.RenewInterval
	if interval <= 0 {
		interval = DefaultRenewInterval
	}
	w, _ := cfg.Store.(LeaseWatcher)
	return &Coordinator{
		prefix:        prefix,
		watcher:       w,
		renewInterval: interval,
		onEvent:       cfg.OnEvent,
		bindings:      make(map[string]ServiceBinding),
	}
}

// Register adds a service elector to the shared watch and renewal loop.
func (c *Coordinator) Register(b ServiceBinding) {
	if b.Elector == nil || b.Elector.Key() == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	key := b.Elector.Key()
	if _, exists := c.bindings[key]; !exists {
		c.order = append(c.order, key)
	}
	c.bindings[key] = b
}

// Run executes the initial reconciliation pass, opens the single shared prefix
// watch (when supported), and drives bounded lease renewals until ctx cancels.
func (c *Coordinator) Run(ctx context.Context) {
	c.reconcileAll(ctx)

	var watchCh <-chan WatchEvent
	var watchCancel context.CancelFunc
	startWatch := func() {
		if c.watcher == nil {
			return
		}
		if watchCancel != nil {
			watchCancel()
		}
		wctx, cancel := context.WithCancel(ctx)
		ch, err := c.watcher.WatchPrefix(wctx, c.prefix)
		if err != nil {
			cancel()
			watchCh = nil
			watchCancel = nil
			if c.onEvent != nil {
				c.onEvent("warn", "consensus prefix watch unavailable; relying on bounded renewal loop: "+err.Error())
			}
			return
		}
		watchCancel = cancel
		watchCh = ch
	}
	startWatch()
	defer func() {
		if watchCancel != nil {
			watchCancel()
		}
	}()

	ticker := time.NewTicker(c.renewInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-watchCh:
			if !ok {
				// Watch stream closed: immediately fail-closed all bindings until
				// reconciliation or re-established watch confirms quorum.
				c.fenceAllOnWatchLoss(ctx)
				watchCh = nil
				continue
			}
			if ev.Err != nil {
				c.fenceAllOnWatchLoss(ctx)
				watchCh = nil
				continue
			}
			c.applyWatchEvent(ctx, ev)
		case <-ticker.C:
			c.reconcileAll(ctx)
			if c.watcher != nil && watchCh == nil {
				startWatch()
			}
		}
	}
}

func (c *Coordinator) snapshotBindings() []ServiceBinding {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]ServiceBinding, 0, len(c.order))
	for _, k := range c.order {
		out = append(out, c.bindings[k])
	}
	return out
}

func (c *Coordinator) reconcileAll(ctx context.Context) {
	for _, b := range c.snapshotBindings() {
		dec := b.Elector.Reconcile(ctx)
		if b.OnApply != nil {
			b.OnApply(dec)
		}
	}
}

func (c *Coordinator) applyWatchEvent(ctx context.Context, ev WatchEvent) {
	c.mu.RLock()
	b, ok := c.bindings[ev.Key]
	c.mu.RUnlock()
	if !ok {
		return
	}
	dec := b.Elector.ReconcileFromWatch(ctx, ev)
	if b.OnApply != nil {
		b.OnApply(dec)
	}
}

func (c *Coordinator) fenceAllOnWatchLoss(ctx context.Context) {
	// Re-verify directly via Reconcile (which fails closed if quorum is lost,
	// or admits if only the watch stream recycled while quorum remains healthy).
	c.reconcileAll(ctx)
}
