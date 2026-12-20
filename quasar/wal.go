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
	"sync/atomic"
	"time"
)

const (
	walSegPrefix   = "quasar.wal."
	snapFileName   = "quasar.snap"
	stateFileName  = "quasar.state"
	walMagic       = uint32(0x5153574C) // "QSWL"
	stateMagic     = uint32(0x51535354) // "QSST"
	maxWALFrameLen = 64 * 1024 * 1024

	// recEntry is a committed entry carrying its quorum certificate.
	recEntry byte = 1
	// recProposal is an accepted proposal not yet known to be committed. A node
	// writes and syncs one before it signs the proposal.
	recProposal byte = 2
)

// errStaleSnapshot is returned by saveSnapshot when a newer snapshot already
// covers the one offered; the offered snapshot is dropped.
var errStaleSnapshot = errors.New("quasar: snapshot is older than the one on disk")

// walRecord is one replayed WAL frame.
type walRecord struct {
	proposal bool
	entry    CommittedEntry
}

// walTicket binds a snapshot to the moment its WAL segment was sealed. seq is
// the newest segment the snapshot covers; gen is the snapshot generation at
// that moment. A zero ticket asks saveSnapshot to seal the segment itself.
type walTicket struct {
	seq     uint64
	gen     uint64
	replace bool
}

// walStore persists Quasar-finalized entries and accepted proposals in
// CRC32-framed binary segmented WAL files with a group-commit fsync loop, an
// on-demand fsync for the records a node must hold durably before it answers,
// and lossless snapshot compaction via atomic segment rotation.
//
// Active WAL segments are NEVER truncated in place: compaction rotates to a
// fresh segment atomically under applyMu and deletes only sealed segments
// strictly covered by the durably renamed snapshot. A write or sync failure is
// sticky: every later append fails, because a partial frame followed by more
// frames would hide the later records from replay.
type walStore struct {
	mu           sync.Mutex
	syncMu       sync.Mutex // serializes f.Sync() and file rotation without blocking append()
	snapMu       sync.Mutex
	dir          string
	file         *os.File
	segSeq       uint64
	entries      uint64
	dirty        bool
	failed       error
	syncInterval time.Duration
	stopCh       chan struct{}
	doneCh       chan struct{}

	gen        atomic.Uint64 // snapshot generation, bumped by every replacing install
	snapHeight uint64        // height of the snapshot on disk, guarded by snapMu
	syncs      atomic.Uint64 // completed fsyncs, for observation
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
	syncDir(dir)
	w.file = f
	w.segSeq = nextSeq
	go w.syncLoop()
	return w, nil
}

func syncDir(dir string) {
	if df, err := os.Open(dir); err == nil {
		_ = df.Sync()
		_ = df.Close()
	}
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
			_ = w.sync()
		}
	}
}

// sync makes every record appended before the call durable. Concurrent callers
// coalesce: a caller that finds nothing dirty waits out the fsync in flight
// (it holds syncMu), which began after the caller's own write.
func (w *walStore) sync() error {
	w.syncMu.Lock()
	defer w.syncMu.Unlock()
	w.mu.Lock()
	f, dirty, failed := w.file, w.dirty, w.failed
	w.dirty = false
	w.mu.Unlock()
	if failed != nil {
		return failed
	}
	if f == nil || !dirty {
		return nil
	}
	if err := f.Sync(); err != nil {
		w.fail(fmt.Errorf("quasar: wal sync: %w", err))
		return err
	}
	w.syncs.Add(1)
	return nil
}

func (w *walStore) fail(err error) {
	w.mu.Lock()
	if w.failed == nil {
		w.failed = err
	}
	w.mu.Unlock()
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

// append writes a committed entry. It is durable after the next group-commit
// fsync; a node never answers a peer on the strength of it.
func (w *walStore) append(entry *CommittedEntry) error {
	return w.write(recEntry, entry)
}

// appendProposal writes an accepted proposal and returns once it is on stable
// storage. A node signs a proposal only after this returns.
func (w *walStore) appendProposal(entry *CommittedEntry) error {
	if w == nil {
		return nil
	}
	if err := w.write(recProposal, entry); err != nil {
		return err
	}
	return w.sync()
}

func (w *walStore) write(kind byte, entry *CommittedEntry) error {
	if w == nil {
		return nil
	}
	bp := getFrameBuf(4096)
	defer putFrameBuf(bp)

	buf := *bp
	// Reserve 12-byte header: [magic:4][len:4][crc32:4], then [kind:1][entry].
	buf = append(buf, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, kind)
	buf = appendCommittedEntry(buf, entry)
	payload := buf[12:]
	binary.BigEndian.PutUint32(buf[0:4], walMagic)
	binary.BigEndian.PutUint32(buf[4:8], uint32(len(payload)))
	binary.BigEndian.PutUint32(buf[8:12], crc32.ChecksumIEEE(payload))
	*bp = buf

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.failed != nil {
		return w.failed
	}
	if w.file == nil {
		return errors.New("quasar: wal closed")
	}
	if _, err := w.file.Write(buf); err != nil {
		w.failed = fmt.Errorf("quasar: wal write: %w", err)
		return w.failed
	}
	w.dirty = true
	w.entries++
	return nil
}

// rotate seals the active WAL segment and opens a fresh segment so concurrent
// post-snapshot commits are never truncated or lost. The caller holds applyMu.
// replace marks the snapshot about to be saved as a replacement of the state
// machine, which retires every older snapshot still being written.
func (w *walStore) rotate(replace bool) (walTicket, error) {
	if w == nil {
		return walTicket{}, nil
	}
	w.syncMu.Lock()
	defer w.syncMu.Unlock()
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.failed != nil {
		return walTicket{}, w.failed
	}
	if w.file == nil {
		return walTicket{}, errors.New("quasar: wal closed")
	}
	if w.dirty {
		if err := w.file.Sync(); err != nil {
			w.failed = fmt.Errorf("quasar: wal sync: %w", err)
			return walTicket{}, w.failed
		}
		w.dirty = false
	}
	sealedSeq := w.segSeq
	nextSeq := sealedSeq + 1
	nf, err := os.OpenFile(walSegmentPath(w.dir, nextSeq), os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o640)
	if err != nil {
		return walTicket{}, fmt.Errorf("quasar: rotate wal segment %d: %w", nextSeq, err)
	}
	syncDir(w.dir)
	_ = w.file.Close()
	w.file = nf
	w.segSeq = nextSeq
	w.entries = 0
	gen := w.gen.Load()
	if replace {
		gen = w.gen.Add(1)
	}
	return walTicket{seq: sealedSeq, gen: gen, replace: replace}, nil
}

// saveSnapshot persists snap atomically (gzipped temp file + fsync + rename)
// and deletes ONLY sealed WAL segments <= t.seq < active. A snapshot sealed
// before a replacing install, or older than the snapshot on disk, is dropped
// with errStaleSnapshot so a slow encoder can never roll the disk back. carry,
// when set, returns the accepted proposal, which is re-recorded in the live
// segment first so removing the covered segments cannot drop it.
func (w *walStore) saveSnapshot(snap SnapshotMeta, t walTicket, carry func() *CommittedEntry) error {
	if w == nil {
		return nil
	}
	if t.seq == 0 {
		var err error
		if t, err = w.rotate(false); err != nil {
			return err
		}
	}

	w.snapMu.Lock()
	defer w.snapMu.Unlock()
	if t.gen != w.gen.Load() {
		return errStaleSnapshot
	}
	if !t.replace && snap.LastHeight < w.snapHeight {
		return errStaleSnapshot
	}
	if err := writeSnapshotFile(w.dir, snap); err != nil {
		return err
	}
	w.snapHeight = snap.LastHeight

	if carry != nil {
		if p := carry(); p != nil {
			if err := w.appendProposal(p); err != nil {
				return err
			}
		}
	}

	w.mu.Lock()
	segs := w.listSegmentsLocked()
	activeSeq := w.segSeq
	w.mu.Unlock()
	for _, seg := range segs {
		if seg.seq <= t.seq && seg.seq < activeSeq {
			_ = os.Remove(seg.path)
		}
	}
	return nil
}

// writeSnapshotFile stores snap in dir/quasar.snap: a gzipped temp file synced
// and renamed into place, then the directory synced.
func writeSnapshotFile(dir string, snap SnapshotMeta) error {
	raw := encodeSnapshotMeta(&snap)
	tmpPath := filepath.Join(dir, snapFileName+".tmp")
	finalPath := filepath.Join(dir, snapFileName)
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
	syncDir(dir)
	return nil
}

// WriteSnapshotFile durably stores snap as the snapshot of the data directory
// dir. The legacy upgrade uses it to seed a directory before the engine opens it.
func WriteSnapshotFile(dir string, snap SnapshotMeta) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	return writeSnapshotFile(dir, snap)
}

// ReadSnapshotFile reads the snapshot of the data directory dir; it returns nil
// when there is none.
func ReadSnapshotFile(dir string) (*SnapshotMeta, error) {
	snapPath := filepath.Join(dir, snapFileName)
	raw, err := os.ReadFile(snapPath)
	if os.IsNotExist(err) || (err == nil && len(raw) == 0) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	decoded := raw
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		gr, gerr := gzip.NewReader(bytes.NewReader(raw))
		if gerr != nil {
			return nil, fmt.Errorf("quasar: gunzip snapshot %q: %w", snapPath, gerr)
		}
		decoded, gerr = io.ReadAll(gr)
		_ = gr.Close()
		if gerr != nil {
			return nil, fmt.Errorf("quasar: read gunzipped snapshot %q: %w", snapPath, gerr)
		}
	}
	s, uerr := decodeSnapshotMeta(decoded)
	if uerr != nil {
		return nil, fmt.Errorf("quasar: corrupt snapshot %q: %w", snapPath, uerr)
	}
	return &s, nil
}

func (w *walStore) load() (*SnapshotMeta, []walRecord, error) {
	if w == nil {
		return nil, nil, nil
	}
	snap, err := ReadSnapshotFile(w.dir)
	if err != nil {
		return nil, nil, err
	}
	w.snapMu.Lock()
	if snap != nil {
		w.snapHeight = snap.LastHeight
	}
	w.snapMu.Unlock()

	w.mu.Lock()
	defer w.mu.Unlock()
	var records []walRecord
	for _, seg := range w.listSegmentsLocked() {
		segRecords, rerr := readWALFile(seg.path)
		if rerr != nil {
			return nil, nil, rerr
		}
		records = append(records, segRecords...)
	}
	w.entries = uint64(len(records))
	return snap, records, nil
}

func readWALFile(path string) ([]walRecord, error) {
	rf, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer rf.Close()

	br := bufio.NewReaderSize(rf, 64*1024)
	var records []walRecord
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
		if magic != walMagic || length == 0 || length > maxWALFrameLen {
			break // Ignore corrupt tail after power loss.
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(br, payload); err != nil {
			break
		}
		if crc32.ChecksumIEEE(payload) != wantCRC {
			break
		}
		if payload[0] != recEntry && payload[0] != recProposal {
			return nil, fmt.Errorf("quasar: wal %q has record kind %d", path, payload[0])
		}
		r := binReader{b: payload[1:]}
		entry, err := readCommittedEntry(&r)
		if err != nil {
			return nil, fmt.Errorf("quasar: decode wal entry %q: %w", path, err)
		}
		records = append(records, walRecord{proposal: payload[0] == recProposal, entry: entry})
	}
	return records, nil
}

// hardState is what a node promises across restarts: the highest epoch it has
// joined and whom it voted for in that epoch.
type hardState struct {
	epoch    uint64
	votedFor string
}

// loadHardState reads dir/quasar.state; a missing file is the zero state.
func loadHardState(dir string) (hardState, error) {
	raw, err := os.ReadFile(filepath.Join(dir, stateFileName))
	if os.IsNotExist(err) {
		return hardState{}, nil
	}
	if err != nil {
		return hardState{}, err
	}
	if len(raw) < 8 || binary.BigEndian.Uint32(raw[0:4]) != stateMagic {
		return hardState{}, fmt.Errorf("quasar: corrupt %s", stateFileName)
	}
	body, sum := raw[4:len(raw)-4], binary.BigEndian.Uint32(raw[len(raw)-4:])
	if crc32.ChecksumIEEE(body) != sum {
		return hardState{}, fmt.Errorf("quasar: corrupt %s: checksum", stateFileName)
	}
	r := binReader{b: body}
	var hs hardState
	if hs.epoch, err = r.u64(); err != nil {
		return hardState{}, err
	}
	if hs.votedFor, err = r.str(); err != nil {
		return hardState{}, err
	}
	return hs, nil
}

// saveHardState durably replaces dir/quasar.state. It returns only after the
// file and its directory entry are on stable storage.
func saveHardState(dir string, hs hardState) error {
	body := binary.BigEndian.AppendUint64(nil, hs.epoch)
	body = appendString(body, hs.votedFor)
	raw := binary.BigEndian.AppendUint32(nil, stateMagic)
	raw = append(raw, body...)
	raw = binary.BigEndian.AppendUint32(raw, crc32.ChecksumIEEE(body))

	tmp := filepath.Join(dir, stateFileName+".tmp")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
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
	if err := os.Rename(tmp, filepath.Join(dir, stateFileName)); err != nil {
		return err
	}
	syncDir(dir)
	return nil
}
