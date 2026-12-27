// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasar

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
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
	walSegPrefix   = "quasar.wal."
	snapFileName   = "quasar.snap"
	walMagic       = uint32(0x5153574C) // "QSWL"
	maxWALFrameLen = 64 * 1024 * 1024
)

// walStore persists Quasar-finalized entries in CRC32-framed binary segmented
// WAL files with pooled write buffers, periodic group-commit fsync, and
// lossless snapshot compaction via atomic segment rotation.
//
// Active WAL segments are NEVER truncated in place: compaction rotates to a
// fresh segment atomically under applyMu and deletes only sealed segments
// strictly covered by the durably renamed snapshot.
type walStore struct {
	mu           sync.Mutex
	syncMu       sync.Mutex // serializes f.Sync() and file rotation without blocking append()
	snapMu       sync.Mutex
	dir          string
	file         *os.File
	segSeq       uint64
	segMaxHeight map[uint64]uint64
	entries      uint64
	dirty        bool
	syncInterval time.Duration
	stopCh       chan struct{}
	doneCh       chan struct{}
}

func walSegmentPath(dir string, seq uint64) string {
	return filepath.Join(dir, fmt.Sprintf("%s%016d", walSegPrefix, seq))
}

func openWAL(dir string, syncInterval time.Duration) (*walStore, error) {
	if dir == "" {
		return nil, nil
	}
	if syncInterval <= 0 {
		syncInterval = 10 * time.Millisecond
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("quasar: mkdir data dir %q: %w", dir, err)
	}
	w := &walStore{
		dir:          dir,
		segMaxHeight: make(map[uint64]uint64),
		syncInterval: syncInterval,
		stopCh:       make(chan struct{}),
		doneCh:       make(chan struct{}),
	}
	segs := w.listSegmentsLocked()
	nextSeq := uint64(1)
	if len(segs) > 0 {
		nextSeq = segs[len(segs)-1].seq + 1
	}
	f, err := os.OpenFile(walSegmentPath(dir, nextSeq), os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o640)
	if err != nil {
		return nil, fmt.Errorf("quasar: open wal segment: %w", err)
	}
	w.file = f
	w.segSeq = nextSeq
	go w.syncLoop()
	return w, nil
}

type walSegInfo struct {
	path string
	seq  uint64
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
		if strings.HasPrefix(name, walSegPrefix) {
			suffix := strings.TrimPrefix(name, walSegPrefix)
			seq, perr := strconv.ParseUint(suffix, 10, 64)
			if perr == nil && seq > 0 {
				out = append(out, walSegInfo{path: filepath.Join(w.dir, name), seq: seq})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].seq < out[j].seq })
	return out
}

func (w *walStore) syncLoop() {
	defer close(w.doneCh)
	ticker := time.NewTicker(w.syncInterval)
	defer ticker.Stop()
	for {
		select {
		case <-w.stopCh:
			return
		case <-ticker.C:
			w.syncMu.Lock()
			w.mu.Lock()
			f := w.file
			dirty := w.dirty
			w.dirty = false
			w.mu.Unlock()
			if f != nil && dirty {
				_ = f.Sync()
			}
			w.syncMu.Unlock()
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

func (w *walStore) append(entry *CommittedEntry) error {
	if w == nil {
		return nil
	}
	bp := getFrameBuf(4096)
	defer putFrameBuf(bp)

	buf := *bp
	// Reserve 12-byte header: [magic:4][len:4][crc32:4]
	buf = append(buf, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	buf = appendCommittedEntry(buf, entry)
	payload := buf[12:]
	binary.BigEndian.PutUint32(buf[0:4], walMagic)
	binary.BigEndian.PutUint32(buf[4:8], uint32(len(payload)))
	binary.BigEndian.PutUint32(buf[8:12], crc32.ChecksumIEEE(payload))
	*bp = buf

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return errors.New("quasar: wal closed")
	}
	if _, err := w.file.Write(buf); err != nil {
		return err
	}
	if entry.Height > w.segMaxHeight[w.segSeq] {
		w.segMaxHeight[w.segSeq] = entry.Height
	}
	w.dirty = true
	w.entries++
	return nil
}

// rotate seals the active WAL segment and opens a fresh segment so concurrent
// post-snapshot commits are never truncated or lost.
func (w *walStore) rotate() (uint64, error) {
	if w == nil {
		return 0, nil
	}
	w.syncMu.Lock()
	defer w.syncMu.Unlock()
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return 0, errors.New("quasar: wal closed")
	}
	if w.dirty {
		_ = w.file.Sync()
		w.dirty = false
	}
	sealedSeq := w.segSeq
	nextSeq := sealedSeq + 1
	nf, err := os.OpenFile(walSegmentPath(w.dir, nextSeq), os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o640)
	if err != nil {
		return 0, fmt.Errorf("quasar: rotate wal segment %d: %w", nextSeq, err)
	}
	_ = w.file.Close()
	w.file = nf
	w.segSeq = nextSeq
	w.entries = 0
	return sealedSeq, nil
}

// saveSnapshot persists snap atomically (gzipped temp file + fsync + rename)
// and deletes ONLY sealed WAL segments strictly <= sealedSeq < activeSeq.
func (w *walStore) saveSnapshot(snap SnapshotMeta, sealedSeq uint64) error {
	return w.saveSnapshotWithBarrier(snap, sealedSeq, false, 0)
}

// saveSnapshotWithBarrier persists snap atomically and deletes sealed WAL
// segments strictly <= sealedSeq < activeSeq, enforcing an optional hard anchor
// compaction barrier: when hasBarrier is true, snap.LastHeight MUST NOT exceed
// maxCompactHeight and NO WAL segment containing an entry with Height >
// maxCompactHeight is ever deleted.
func (w *walStore) saveSnapshotWithBarrier(snap SnapshotMeta, sealedSeq uint64, hasBarrier bool, maxCompactHeight uint64) error {
	if w == nil {
		return nil
	}
	if hasBarrier && snap.LastHeight > maxCompactHeight {
		return fmt.Errorf("%w: snapshot_height=%d acked_anchor_height=%d", ErrAnchorCompactionBarrier, snap.LastHeight, maxCompactHeight)
	}
	if sealedSeq == 0 {
		var err error
		sealedSeq, err = w.rotate()
		if err != nil {
			return err
		}
	}

	raw := encodeSnapshotMeta(&snap)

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

	w.mu.Lock()
	segs := w.listSegmentsLocked()
	activeSeq := w.segSeq
	segHeights := make(map[uint64]uint64, len(w.segMaxHeight))
	for k, v := range w.segMaxHeight {
		segHeights[k] = v
	}
	w.mu.Unlock()
	for _, seg := range segs {
		if seg.seq <= sealedSeq && seg.seq < activeSeq {
			if hasBarrier {
				segMaxH, known := segHeights[seg.seq]
				if !known {
					scanned, serr := walSegmentMaxHeight(seg.path)
					if serr != nil {
						continue // Fail-closed: retain unreadable segment under active barrier.
					}
					segMaxH = scanned
				}
				if segMaxH > maxCompactHeight {
					continue // Barrier: never delete segment containing unacknowledged anchors.
				}
			}
			if os.Remove(seg.path) == nil {
				w.mu.Lock()
				delete(w.segMaxHeight, seg.seq)
				w.mu.Unlock()
			}
		}
	}
	return nil
}

func walSegmentMaxHeight(path string) (uint64, error) {
	entries, err := readWALFile(path)
	if err != nil {
		return 0, err
	}
	var maxH uint64
	for _, ent := range entries {
		if ent.Height > maxH {
			maxH = ent.Height
		}
	}
	return maxH, nil
}

func (w *walStore) load() (*SnapshotMeta, []CommittedEntry, error) {
	if w == nil {
		return nil, nil, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	var snap *SnapshotMeta
	snapPath := filepath.Join(w.dir, snapFileName)
	if raw, err := os.ReadFile(snapPath); err == nil && len(raw) > 0 {
		decoded := raw
		if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
			gr, gerr := gzip.NewReader(bytes.NewReader(raw))
			if gerr != nil {
				return nil, nil, fmt.Errorf("quasar: gunzip snapshot %q: %w", snapPath, gerr)
			}
			decoded, gerr = io.ReadAll(gr)
			_ = gr.Close()
			if gerr != nil {
				return nil, nil, fmt.Errorf("quasar: read gunzipped snapshot %q: %w", snapPath, gerr)
			}
		}
		s, uerr := decodeSnapshotMeta(decoded)
		if uerr != nil {
			return nil, nil, fmt.Errorf("quasar: corrupt snapshot %q: %w", snapPath, uerr)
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
		var maxH uint64
		for _, ent := range segEntries {
			if ent.Height > maxH {
				maxH = ent.Height
			}
		}
		w.segMaxHeight[seg.seq] = maxH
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

	br := bufio.NewReaderSize(rf, 64*1024)
	var entries []CommittedEntry
	var hdr [12]byte
	for {
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break
			}
			return nil, err
		}
		magic := binary.BigEndian.Uint32(hdr[0:4])
		length := binary.BigEndian.Uint32(hdr[4:8])
		wantCRC := binary.BigEndian.Uint32(hdr[8:12])
		if magic != walMagic || length > maxWALFrameLen {
			break // Ignore corrupt tail after power loss.
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(br, payload); err != nil {
			break
		}
		if crc32.ChecksumIEEE(payload) != wantCRC {
			break
		}
		r := binReader{b: payload}
		entry, err := readCommittedEntry(&r)
		if err != nil {
			return nil, fmt.Errorf("quasar: decode wal entry %q: %w", path, err)
		}
		entries = append(entries, entry)
	}
	return entries, nil
}
