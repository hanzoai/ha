// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package ha

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// FencedForwarder is the canonical fail-closed L4 TCP proxy with monotonic
// Round fencing. Whenever the target clears ("", fenced), the epoch advances,
// or a stale epoch is rejected, all active client and backend TCP connections
// are immediately closed so deposed writers cannot receive further mutations
// over pre-existing pooled connections.
type FencedForwarder struct {
	name        string
	listen      string
	dialTimeout time.Duration
	onEvent     func(level, msg string)

	mu     sync.Mutex
	target string
	epoch  Round
	conns  map[net.Conn]struct{}
}

// NewFencedForwarder constructs a FencedForwarder. An empty initial target
// boots in the fail-closed (fenced) state.
func NewFencedForwarder(name, listen, initial string, initialEpoch Round, onEvent func(level, msg string)) *FencedForwarder {
	return &FencedForwarder{
		name:        name,
		listen:      listen,
		target:      initial,
		epoch:       initialEpoch,
		conns:       make(map[net.Conn]struct{}),
		dialTimeout: 2 * time.Second,
		onEvent:     onEvent,
	}
}

// ListenAddr returns the configured listen address.
func (f *FencedForwarder) ListenAddr() string { return f.listen }

// State returns the currently active backend target and fencing epoch.
func (f *FencedForwarder) State() (string, Round) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.target, f.epoch
}

// ActiveConns returns the number of currently tracked half-connections.
func (f *FencedForwarder) ActiveConns() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.conns)
}

func (f *FencedForwarder) emit(level, format string, args ...any) {
	if f.onEvent != nil {
		f.onEvent(level, fmt.Sprintf(format, args...))
	}
}

// SetTarget updates the forwarded target and monotonic fencing epoch.
// Setting target == "" or attempting an epoch regression forces fail-closed
// and immediately closes every active TCP connection.
func (f *FencedForwarder) SetTarget(target string, epoch Round) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if target == "" {
		if f.target != "" || len(f.conns) > 0 {
			f.emit("warn", "[%s] fencing active; clearing target=%q epoch=%d closedConns=%d",
				f.name, f.target, f.epoch, len(f.conns))
		}
		f.target = ""
		f.closeAllLocked()
		return
	}

	if epoch > 0 && epoch < f.epoch {
		f.emit("warn", "[%s] stale epoch=%d < active=%d rejected; fencing proxy",
			f.name, epoch, f.epoch)
		f.target = ""
		f.closeAllLocked()
		return
	}

	if target == f.target && (epoch == 0 || epoch == f.epoch) {
		return
	}

	prevTarget := f.target
	prevEpoch := f.epoch
	f.target = target
	if epoch > f.epoch {
		f.epoch = epoch
	}
	f.emit("info", "[%s] target/epoch updated: %q(e=%d) -> %q(e=%d) terminatedConns=%d",
		f.name, prevTarget, prevEpoch, target, f.epoch, len(f.conns))
	f.closeAllLocked()
}

func (f *FencedForwarder) closeAllLocked() {
	for c := range f.conns {
		_ = c.Close()
		delete(f.conns, c)
	}
}

// Serve binds f.listen and accepts TCP connections until ctx is canceled.
func (f *FencedForwarder) Serve(ctx context.Context) error {
	ln, err := net.Listen("tcp", f.listen)
	if err != nil {
		return fmt.Errorf("%s listen %s: %w", f.name, f.listen, err)
	}
	return f.ServeListener(ctx, ln)
}

// ServeWithRetry retries binding f.listen without aborting sibling listeners.
func (f *FencedForwarder) ServeWithRetry(ctx context.Context, retryInterval time.Duration) {
	for {
		ln, err := net.Listen("tcp", f.listen)
		if err == nil {
			_ = f.ServeListener(ctx, ln)
			return
		}
		f.emit("warn", "[%s] listen %s failed (%v); retrying in %s", f.name, f.listen, err, retryInterval)
		select {
		case <-ctx.Done():
			return
		case <-time.After(retryInterval):
		}
	}
}

// ServeListener serves on an already-bound listener until ctx is canceled.
func (f *FencedForwarder) ServeListener(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
		f.mu.Lock()
		f.closeAllLocked()
		f.mu.Unlock()
	}()
	target, epoch := f.State()
	f.emit("info", "[%s] listening on %s initialTarget=%q epoch=%d", f.name, ln.Addr().String(), target, epoch)
	for {
		c, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
				continue
			}
		}
		go f.handle(c)
	}
}

func (f *FencedForwarder) handle(client net.Conn) {
	f.mu.Lock()
	target := f.target
	epochAtDial := f.epoch
	f.mu.Unlock()

	if target == "" {
		_ = client.Close()
		return
	}

	backend, err := net.DialTimeout("tcp", target, f.dialTimeout)
	if err != nil {
		_ = client.Close()
		return
	}

	// Re-verify target & epoch under lock so a concurrent fence/switch during
	// dial cannot leak an untracked stale connection.
	f.mu.Lock()
	if f.target != target || f.epoch != epochAtDial {
		f.mu.Unlock()
		_ = client.Close()
		_ = backend.Close()
		return
	}
	f.conns[client] = struct{}{}
	f.conns[backend] = struct{}{}
	f.mu.Unlock()

	defer func() {
		f.mu.Lock()
		delete(f.conns, client)
		delete(f.conns, backend)
		f.mu.Unlock()
		_ = client.Close()
		_ = backend.Close()
	}()

	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(backend, client); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, backend); done <- struct{}{} }()
	<-done
}
