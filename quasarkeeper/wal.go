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
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	walFileName   = "quasarkeeper.wal"
	walSegPrefix  = "quasarkeeper.wal."
	snapFileName  = "quasarkeeper.snap"
	walMagic      = uint32(0x514B574C) // "QKWL"
)

// walStore persists Quasar-finalized entries in CRC32-framed segmented WAL files
// with periodic group-commit fsync (10ms) and lossless snapshot compaction.
// Active WAL segments are NEVER truncated in place: compaction rotates to a new
// segment atomically with snapshot capture and deletes only sealed segments
// strictly covered by the durably renamed snapshot.
type walStore struct {
	mu      sync.Mutex
	snapMu  sync.Mutex // serializes snapshot writes/renames without blocking WAL appends
	dir     string
	file    *os.File
	segSeq  uint64
	entries uint64
	dirty   bool
	stopCh  chan struct{}
	doneCh  chan struct{}
}

func walSegmentPath(dir string, seq uint64) string {
	return filepath.Join(dir, fmt.Sprintf("%s%016d", walSegPrefix, seq))
}

func openWAL(dir string) (*walStore, error) {
	if dir == "" {
		return nil, nil
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("quasarkeeper: mkdir data dir %q: %w", dir, err)
	}
	w := &walStore{
		dir:    dir,
		stopCh: make(chan struct{}),
		doneCh: make(chan struct{}),
	}
	// Determine next segment sequence without opening/truncating existing segments;
	// load() will replay any existing files and open the active segment.
	segs := w.listSegmentsLocked()
	nextSeq := uint64(1)
	if len(segs) > 0 {
		nextSeq = segs[len(segs)-1].seq + 1
	}
	f, err := os.OpenFile(walSegmentPath(dir, nextSeq), os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o640)
	if err != nil {
		return nil, fmt.Errorf("quasarkeeper: open wal segment: %w", err)
	}
	w.file = f
	w.segSeq = nextSeq
	go w.syncLoop()
	return w, nil
}

type walSegInfo struct {
	path   string
	seq    uint64
	legacy bool
}

func (w *walStore) listSegmentsLocked() []walSegInfo {
	entries, err := os.ReadDir(w.dir)
	if err != nil {
		return nil
	}
	var out []walSegInfo
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		name := de.Name()
		if name == walFileName {
			out = append(out, walSegInfo{path: filepath.Join(w.dir, name), seq: 0, legacy: true})
			continue
		}
		if strings.HasPrefix(name, walSegPrefix) {
			suffix := strings.TrimPrefix(name, walSegPrefix)
			seq, perr := strconv.ParseUint(suffix, 10, 64)
			if perr == nil && seq > 0 {
				out = append(out, walSegInfo{path: filepath.Join(w.dir, name), seq: seq})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].legacy != out[j].legacy {
			return out[i].legacy // replay legacy single WAL first
		}
		return out[i].seq < out[j].seq
	})
	return out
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

// rotate seals the current WAL segment and opens the next segment so subsequent
// commits are appended to a fresh file while a snapshot covering up through the
// sealed segment is encoded and persisted asynchronously.
func (w *walStore) rotate() (uint64, error) {
	if w == nil {
		return 0, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.rotateLocked()
}

func (w *walStore) rotateLocked() (uint64, error) {
	if w.file == nil {
		return 0, errors.New("quasarkeeper: wal closed")
	}
	if w.dirty {
		_ = w.file.Sync()
		w.dirty = false
	}
	sealedSeq := w.segSeq
	nextSeq := sealedSeq + 1
	nf, err := os.OpenFile(walSegmentPath(w.dir, nextSeq), os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o640)
	if err != nil {
		return 0, fmt.Errorf("quasarkeeper: rotate wal segment %d: %w", nextSeq, err)
	}
	_ = w.file.Close()
	w.file = nf
	w.segSeq = nextSeq
	w.entries = 0
	return sealedSeq, nil
}

// saveSnapshot persists snap atomically (gzipped temp file + fsync + rename)
// and deletes ONLY sealed WAL segments <= sealedSeq. If sealedSeq == 0, it
// rotates the active segment atomically first so post-snapshot writes are never lost.
func (w *walStore) saveSnapshot(snap TreeSnapshot, sealedSeq uint64) error {
	if w == nil {
		return nil
	}
	if sealedSeq == 0 {
		var err error
		sealedSeq, err = w.rotate()
		if err != nil {
			return err
		}
	}

	raw, err := MarshalSnapshotJSON(snap)
	if err != nil {
		return err
	}

	w.snapMu.Lock()
	defer w.snapMu.Unlock()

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
	if df, derr := os.Open(w.dir); derr == nil {
		_ = df.Sync()
		_ = df.Close()
	}

	// Remove ONLY old segments strictly <= sealedSeq; active segment (> sealedSeq)
	// stays completely untouched so concurrent appends are NEVER lost.
	w.mu.Lock()
	segs := w.listSegmentsLocked()
	activeSeq := w.segSeq
	w.mu.Unlock()
	for _, seg := range segs {
		if seg.legacy || (seg.seq <= sealedSeq && seg.seq < activeSeq) {
			_ = os.Remove(seg.path)
		}
	}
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

	segs := w.listSegmentsLocked()
	var entries []CommittedEntry
	for _, seg := range segs {
		segEntries, rerr := readWALFile(seg.path)
		if rerr != nil {
			return nil, nil, rerr
		}
		entries = append(entries, segEntries...)
	}
	w.entries = uint64(len(entries))
	return snap, entries, nil
}

func readWALFile(path string) ([]CommittedEntry, error) {
	rf, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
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
			return nil, err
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
			return nil, fmt.Errorf("quasarkeeper: decode wal entry %q: %w", path, err)
		}
		entries = append(entries, entry)
	}
	return entries, nil
}
