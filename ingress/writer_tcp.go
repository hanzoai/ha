// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package ingress

import (
	"context"
	"errors"
	"net"
	"reflect"
	"syscall"

	"hanzo.ai/ha/lease"
)

// UseWriterTCPProbe selects a socket check with one bounded retry. It is
// explicitly enabled by listeners configured for TCP health checks only.
func (w *PinnedWriterSpec) UseWriterTCPProbe() {
	w.Probe = nil
	w.tcpRead = make(chan struct{}, 1)
	w.tcpDial = func(ctx context.Context, addr string) error {
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		if err == nil {
			_ = c.Close()
		}
		return err
	}
}

// Both attempts and fresh reads share the original probe deadline. An
// unresponsive writer can consume the full budget on the initial attempt.
// Never retry on a cached lease, quorum loss, elector or changed record.
func (p *DynamicProvider) probeWriterTCP(parent context.Context, w PinnedWriterSpec, target string, wl lease.WriterLease, observed lease.Record) bool {
	remaining := wl.ExpiresAt.Sub(p.now())
	if remaining <= 0 {
		return false
	}
	ctx, cancel := context.WithTimeout(parent, min(remaining, defaultTCPProbeTimeout))
	defer cancel()
	valid := func() bool {
		current, ok := p.fences.HighWater(wl.Key)
		return ok && current == wl.ToHaLease() && ctx.Err() == nil && p.now().Before(wl.ExpiresAt)
	}
	if !valid() {
		return false
	}
	err := w.tcpDial(ctx, target)
	if err == nil {
		return valid()
	}
	if !observed.Exists || w.Store == nil || !valid() {
		return false
	}
	if !errors.Is(err, syscall.ECONNRESET) && !errors.Is(err, syscall.ECONNREFUSED) && !errors.Is(err, syscall.ETIMEDOUT) {
		return false
	}
	// Bypass the per-pass cache. The originally verified certificate, revision,
	// writer and expiry must all remain identical on either side of the retry.
	unchanged := func() bool {
		if !valid() {
			return false
		}
		return w.sameLease(ctx, wl.Key, observed) && valid()
	}
	return unchanged() && w.tcpDial(ctx, target) == nil && unchanged()
}

// A store can wait for a shared transport mutex before it sees the deadline.
// Bound the caller's wait and allow at most one outstanding retry read per
// listener, even if a store doesn't return on cancellation.
func (w PinnedWriterSpec) sameLease(ctx context.Context, key string, observed lease.Record) bool {
	select {
	case w.tcpRead <- struct{}{}:
	default:
		return false
	}
	done := make(chan bool, 1)
	go func() {
		rec, err := w.Store.Get(ctx, key)
		ok := err == nil && reflect.DeepEqual(rec, observed)
		<-w.tcpRead
		done <- ok
	}()
	select {
	case <-ctx.Done():
		return false
	case ok := <-done:
		return ok && ctx.Err() == nil
	}
}
