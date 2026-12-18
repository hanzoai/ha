// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasarkeeper

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	walFileName  = "quasarkeeper.wal"
	snapFileName = "quasarkeeper.snap"
	walMagic     = uint32(0x514B574C) // "QKWL"
)

// walStore persists Quasar-finalized entries in a CRC32-framed append-only log
// with periodic group-commit fsync (10ms) and atomic gzipped snapshot compaction.
type walStore struct {
	mu      sync.Mutex
	dir     string
	file    *os.File
	entries uint64
	dirty   bool
	stopCh  chan struct{}
	doneCh  chan struct{}
}

func openWAL(dir string) (*walStore, error) {
	if dir == "" {
		return nil, nil
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("quasarkeeper: mkdir data dir %q: %w", dir, err)
	}
	f, err := os.OpenFile(filepath.Join(dir, walFileName), os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o640)
	if err != nil {
		return nil, fmt.Errorf("quasarkeeper: open wal: %w", err)
	}
	w := &walStore{
		dir:    dir,
		file:   f,
		stopCh: make(chan struct{}),
		doneCh: make(chan struct{}),
	}
	go w.syncLoop()
	return w, nil
}

func (w *walStore) syncLoop() {
	defer close(w.doneCh)
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-w.stopCh:
			return
		case <-ticker.C:
			w.mu.Lock()
			if w.file != nil && w.dirty {
				_ = w.file.Sync()
				w.dirty = false
			}
			w.mu.Unlock()
		}
	}
}

func (w *walStore) close() error {
	if w == nil {
		return nil
	}
	select {
	case <-w.stopCh:
	default:
		close(w.stopCh)
	}
	<-w.doneCh

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	if w.dirty {
		_ = w.file.Sync()
		w.dirty = false
	}
	err := w.file.Close()
	w.file = nil
	return err
}

func (w *walStore) append(entry CommittedEntry) error {
	if w == nil {
		return nil
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("quasarkeeper: marshal wal entry: %w", err)
	}
	var hdr [12]byte
	binary.BigEndian.PutUint32(hdr[0:4], walMagic)
	binary.BigEndian.PutUint32(hdr[4:8], uint32(len(raw)))
	binary.BigEndian.PutUint32(hdr[8:12], crc32.ChecksumIEEE(raw))

	buf := make([]byte, 12+len(raw))
	copy(buf[0:12], hdr[:])
	copy(buf[12:], raw)

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return errors.New("quasarkeeper: wal closed")
	}
	if _, err := w.file.Write(buf); err != nil {
		return err
	}
	w.dirty = true
	w.entries++
	return nil
}

func (w *walStore) saveSnapshot(snap TreeSnapshot) error {
	if w == nil {
		return nil
	}
	raw, err := MarshalSnapshotJSON(snap)
	if err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	tmpPath := filepath.Join(w.dir, snapFileName+".tmp")
	finalPath := filepath.Join(w.dir, snapFileName)
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return err
	}
	gw, err := gzip.NewWriterLevel(f, gzip.BestSpeed)
	if err != nil {
		_ = f.Close()
		return err
	}
	if _, err := gw.Write(raw); err != nil {
		_ = gw.Close()
		_ = f.Close()
		return err
	}
	if err := gw.Close(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		return err
	}

	// Truncate WAL now that snapshot durably supersedes prior entries.
	if w.file != nil {
		_ = w.file.Close()
	}
	nf, err := os.OpenFile(filepath.Join(w.dir, walFileName), os.O_CREATE|os.O_RDWR|os.O_TRUNC|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	w.file = nf
	w.entries = 0
	return nil
}

func (w *walStore) load() (*TreeSnapshot, []CommittedEntry, error) {
	if w == nil {
		return nil, nil, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	var snap *TreeSnapshot
	snapPath := filepath.Join(w.dir, snapFileName)
	if raw, err := os.ReadFile(snapPath); err == nil && len(raw) > 0 {
		decoded := raw
		if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
			gr, gerr := gzip.NewReader(bytes.NewReader(raw))
			if gerr != nil {
				return nil, nil, fmt.Errorf("quasarkeeper: gunzip snapshot %q: %w", snapPath, gerr)
			}
			decoded, gerr = io.ReadAll(gr)
			_ = gr.Close()
			if gerr != nil {
				return nil, nil, fmt.Errorf("quasarkeeper: read gunzipped snapshot %q: %w", snapPath, gerr)
			}
		}
		s, uerr := UnmarshalSnapshotJSON(decoded)
		if uerr != nil {
			return nil, nil, fmt.Errorf("quasarkeeper: corrupt snapshot %q: %w", snapPath, uerr)
		}
		snap = &s
	} else if err != nil && !os.IsNotExist(err) {
		return nil, nil, err
	}

	walPath := filepath.Join(w.dir, walFileName)
	rf, err := os.Open(walPath)
	if err != nil {
		if os.IsNotExist(err) {
			return snap, nil, nil
		}
		return nil, nil, err
	}
	defer rf.Close()

	br := bufio.NewReader(rf)
	var entries []CommittedEntry
	var hdr [12]byte
	for {
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break // Clean EOF or torn tail record after crash.
			}
			return nil, nil, err
		}
		magic := binary.BigEndian.Uint32(hdr[0:4])
		length := binary.BigEndian.Uint32(hdr[4:8])
		wantCRC := binary.BigEndian.Uint32(hdr[8:12])
		if magic != walMagic || length > uint32(MaxFrameSize) {
			break // Ignore corrupt tail after power loss.
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(br, payload); err != nil {
			break
		}
		if crc32.ChecksumIEEE(payload) != wantCRC {
			break
		}
		var entry CommittedEntry
		if err := json.Unmarshal(payload, &entry); err != nil {
			return nil, nil, fmt.Errorf("quasarkeeper: decode wal entry: %w", err)
		}
		entries = append(entries, entry)
	}
	w.entries = uint64(len(entries))
	return snap, entries, nil
}
