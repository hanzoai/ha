// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package keeper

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
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"hanzo.ai/ha/quasar"
)

// The previous release (v1.2.4) kept its state in quasarkeeper.snap (gzipped
// JSON tree) and quasarkeeper.wal[.<seq>] (JSON entries in QKWL frames). The
// engine reads quasar.snap and quasar.wal.<seq>. upgradeLegacy converts a data
// directory once, at open, before the engine sees it.
const (
	legacySnapName = "quasarkeeper.snap"
	legacyWALName  = "quasarkeeper.wal"
	legacyWALMagic = uint32(0x514B574C) // "QKWL"
	legacyDirName  = "legacy"
)

// legacyEntry is the part of a v1.2.4 WAL entry replay needs.
type legacyEntry struct {
	Height      uint64   `json:"height"`
	Zxid        int64    `json:"zxid"`
	Epoch       uint64   `json:"epoch"`
	TimestampMs int64    `json:"timestamp_ms"`
	Mutation    Mutation `json:"mutation"`
	Cert        struct {
		ValueHash [32]byte `json:"value_hash"`
	} `json:"cert"`
	StateHash [32]byte `json:"state_hash,omitempty"`
}

// Upgrade converts the v1.2.4 data directory dir to the current format, as the
// server does when it opens one, and returns the height and state hash of the
// snapshot the directory then holds. It is for a copy of a live directory, to
// see what the conversion yields before any member stops.
func Upgrade(dir string, logger *slog.Logger) (height uint64, stateHash [32]byte, err error) {
	if err := upgradeLegacy(dir, logger); err != nil {
		return 0, stateHash, err
	}
	snap, err := quasar.ReadSnapshotFile(dir)
	if err != nil {
		return 0, stateHash, err
	}
	if snap == nil {
		return 0, stateHash, fmt.Errorf("keeper: %s holds no legacy data to upgrade and no upgraded snapshot", dir)
	}
	return snap.LastHeight, snap.StateHash, nil
}

// upgradeLegacy converts a v1.2.4 data directory to the current format in
// place and is a no-op when none is present. It replays the old files exactly
// as v1.2.4 did, checks the result against the state hash the old log recorded,
// writes the new snapshot, reads it back and compares, and only then moves the
// old files into legacy/. The old files are never deleted, and any failure
// leaves them where they were, so the upgrade is safe to retry and the node
// refuses to start rather than begin from an empty tree.
//
// A crash after the snapshot moved to legacy/ and before every log did leaves
// the verified new snapshot in place, the old snapshot in legacy/ and the
// remaining logs here. The retry replays the old files from both places, checks
// that the new snapshot on disk is exactly their state, and finishes the moves.
func upgradeLegacy(dir string, logger *slog.Logger) error {
	legacyDir := filepath.Join(dir, legacyDirName)
	snapPath, walPaths, err := legacyFiles(dir)
	if err != nil {
		return err
	}
	if snapPath == "" && len(walPaths) == 0 {
		return nil
	}
	if logger == nil {
		logger = slog.Default()
	}
	replay := walPaths
	resumed := false
	if snapPath == "" {
		moved, _, err := legacyFiles(legacyDir)
		if err != nil {
			return err
		}
		if moved != "" {
			resumed = true
			if snapPath, replay, err = legacyFiles(dir, legacyDir); err != nil {
				return err
			}
		}
	}

	// A previous attempt that died before the snapshot moved left new-format
	// files next to the old ones; the old ones are the truth, so start the new
	// ones afresh.
	if !resumed {
		des, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, de := range des {
			n := de.Name()
			if !de.IsDir() && (strings.HasPrefix(n, "quasar.snap") || strings.HasPrefix(n, "quasar.state") || strings.HasPrefix(n, "quasar.wal.")) {
				if err := os.Remove(filepath.Join(dir, n)); err != nil {
					return err
				}
			}
		}
	}

	tree := NewTree()
	var height uint64
	var lastHash [32]byte
	var lastEpoch uint64
	if snapPath != "" {
		snap, err := readLegacySnapshot(snapPath)
		if err != nil {
			return err
		}
		tree.ImportSnapshot(snap)
		height, lastHash = snap.LastHeight, snap.LastHash
	}
	var lastStateHash [32]byte
	for _, p := range replay {
		ents, err := readLegacyWAL(p)
		if err != nil {
			return err
		}
		for _, ent := range ents {
			if ent.Height < height {
				continue
			}
			if ent.Height == height {
				// The entry the snapshot ends at: its epoch is the log's epoch and
				// its recorded hash is the snapshot's.
				lastEpoch, lastStateHash = ent.Epoch, ent.StateHash
				continue
			}
			if ent.Height != height+1 {
				return fmt.Errorf("keeper: legacy wal %s jumps from height %d to %d", p, height, ent.Height)
			}
			tree.Apply(ent.Zxid, ent.TimestampMs, ent.Mutation)
			height, lastHash, lastEpoch, lastStateHash = ent.Height, ent.Cert.ValueHash, ent.Epoch, ent.StateHash
		}
	}
	want := tree.StateHash()
	if lastStateHash != ([32]byte{}) && lastStateHash != want {
		return fmt.Errorf("keeper: legacy state at height %d does not match the hash its log recorded", height)
	}

	snap, sh := tree.captureSnapshot()
	snap.sortDeterministic()
	data, err := MarshalSnapshotJSON(snap)
	if err != nil {
		return err
	}
	meta := quasar.SnapshotMeta{LastHeight: height, LastEpoch: lastEpoch, LastHash: lastHash, StateHash: sh, Data: data}
	if !resumed {
		if err := quasar.WriteSnapshotFile(dir, meta); err != nil {
			return err
		}
	}
	back, err := quasar.ReadSnapshotFile(dir)
	if err != nil {
		return err
	}
	if back == nil {
		return errors.New("keeper: the upgraded snapshot is missing; the old files are intact")
	}
	check := NewTree()
	restored, err := UnmarshalSnapshotJSON(back.Data)
	if err != nil {
		return err
	}
	check.ImportSnapshot(restored)
	if back.LastHeight != height || back.LastHash != lastHash || check.StateHash() != want {
		return errors.New("keeper: upgraded snapshot does not read back as the legacy state")
	}

	if err := os.MkdirAll(legacyDir, 0o750); err != nil {
		return err
	}
	// The snapshot moves first and is on disk before any log moves: a crash
	// between the moves leaves a log with no snapshot under it, which the next
	// attempt refuses, instead of a snapshot with no log tail, which it would
	// convert to an older state. The order holds across a crash only if the
	// snapshot's move reaches the disk first, so it is synced, not left to the
	// file system's journal.
	moveLegacy := func(p string) error {
		return os.Rename(p, filepath.Join(legacyDir, filepath.Base(p)))
	}
	if snapPath != "" && !resumed {
		if err := moveLegacy(snapPath); err != nil {
			return err
		}
		if err := syncDirs(legacyDir, dir); err != nil {
			return err
		}
	}
	for _, p := range walPaths {
		if err := moveLegacy(p); err != nil {
			return err
		}
	}
	if err := syncDirs(legacyDir, dir); err != nil {
		return err
	}
	logger.Info("keeper upgraded legacy data directory", "dir", dir, "height", height, "znodes", len(snap.Nodes), "resumed", resumed)
	return nil
}

// syncDirs makes the entries of each directory durable, in order.
func syncDirs(dirs ...string) error {
	for _, d := range dirs {
		f, err := os.Open(d)
		if err != nil {
			return err
		}
		err = f.Sync()
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return fmt.Errorf("keeper: sync %s: %w", d, err)
		}
	}
	return nil
}

// legacyFiles lists the v1.2.4 snapshot and WAL files of dirs, WAL in replay order.
func legacyFiles(dirs ...string) (snap string, wals []string, err error) {
	type seg struct {
		seq  uint64
		path string
	}
	var segs []seg
	for _, dir := range dirs {
		des, err := os.ReadDir(dir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return "", nil, err
		}
		for _, de := range des {
			if de.IsDir() {
				continue
			}
			n := de.Name()
			switch {
			case n == legacySnapName:
				snap = filepath.Join(dir, n)
			case n == legacyWALName:
				segs = append(segs, seg{0, filepath.Join(dir, n)})
			case strings.HasPrefix(n, legacyWALName+"."):
				if seq, perr := strconv.ParseUint(strings.TrimPrefix(n, legacyWALName+"."), 10, 64); perr == nil && seq > 0 {
					segs = append(segs, seg{seq, filepath.Join(dir, n)})
				}
			}
		}
	}
	sort.Slice(segs, func(i, j int) bool { return segs[i].seq < segs[j].seq })
	for _, s := range segs {
		wals = append(wals, s.path)
	}
	return snap, wals, nil
}

func readLegacySnapshot(path string) (TreeSnapshot, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return TreeSnapshot{}, err
	}
	if len(raw) == 0 {
		return TreeSnapshot{}, nil
	}
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return TreeSnapshot{}, fmt.Errorf("keeper: gunzip legacy snapshot: %w", err)
		}
		raw, err = io.ReadAll(gr)
		_ = gr.Close()
		if err != nil {
			return TreeSnapshot{}, fmt.Errorf("keeper: read legacy snapshot: %w", err)
		}
	}
	snap, err := UnmarshalSnapshotJSON(raw)
	if err != nil {
		return TreeSnapshot{}, fmt.Errorf("keeper: corrupt legacy snapshot: %w", err)
	}
	return snap, nil
}

// readLegacyWAL reads QKWL frames until the first torn or corrupt one, which is
// the unsynced tail of a crash, exactly as v1.2.4 did.
func readLegacyWAL(path string) ([]legacyEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	br := bufio.NewReader(f)
	var out []legacyEntry
	var hdr [12]byte
	for {
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return out, nil
		}
		length := binary.BigEndian.Uint32(hdr[4:8])
		if binary.BigEndian.Uint32(hdr[0:4]) != legacyWALMagic || length > uint32(MaxFrameSize) {
			return out, nil
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(br, payload); err != nil || crc32.ChecksumIEEE(payload) != binary.BigEndian.Uint32(hdr[8:12]) {
			return out, nil
		}
		var ent legacyEntry
		if err := json.Unmarshal(payload, &ent); err != nil {
			return nil, fmt.Errorf("keeper: decode legacy wal %s: %w", path, err)
		}
		out = append(out, ent)
	}
}
