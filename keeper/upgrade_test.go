// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package keeper

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"hanzo.ai/ha/quasar"
)

// testdata/v1.2.4 holds the data directories of a three-member cluster written
// by the v1.2.4 engine (64a3869): snapshot compaction every 7 commits, three
// restarts, and member 2 stopped four commits before the others, so the members
// sit at different heights. manifest.json lists every znode the cluster
// acknowledged and each member's final height and state hash.
const fixtureDir = "testdata/v1.2.4"

type fixtureManifest struct {
	Leader  string `json:"leader"`
	Members []struct {
		ID     string `json:"id"`
		Height uint64 `json:"height"`
		Hash   string `json:"state_hash"`
	} `json:"members"`
	Acked []struct {
		Path string `json:"path"`
		Data string `json:"data"`
	} `json:"acked"`
}

func loadManifest(t *testing.T) fixtureManifest {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(fixtureDir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m fixtureManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func copyDir(t *testing.T, from, to string) {
	t.Helper()
	des, err := os.ReadDir(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(to, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, de := range des {
		if de.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(from, de.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(to, de.Name()), b, 0o640); err != nil {
			t.Fatal(err)
		}
	}
}

// rollRig runs the three fixture members with the current code.
type rollRig struct {
	t    *testing.T
	ids  []string
	pki  *PurePQClusterPKI
	keys []*ValidatorKeyPair
	vals []ValidatorIdentity
	dirs []string
	eng  []*Engine
	m    fixtureManifest

	mu      sync.Mutex
	seen    map[string]uint64
	started bool
}

func newRollRig(t *testing.T) *rollRig {
	t.Helper()
	r := &rollRig{t: t, ids: []string{"qk-0", "qk-1", "qk-2"}, m: loadManifest(t), seen: map[string]uint64{}}
	pki, err := GeneratePurePQClusterPKI(r.ids, "")
	if err != nil {
		t.Fatal(err)
	}
	r.pki = pki
	for i, id := range r.ids {
		kp, err := GenerateValidatorKeyPair(id, reserveLoopbackPort(t))
		if err != nil {
			t.Fatal(err)
		}
		r.keys = append(r.keys, kp)
		r.vals = append(r.vals, kp.Identity())
		dir := t.TempDir()
		copyDir(t, filepath.Join(fixtureDir, fmt.Sprintf("member-%d", i)), dir)
		r.dirs = append(r.dirs, dir)
	}
	r.eng = make([]*Engine, 3)
	t.Cleanup(func() {
		for i := range r.eng {
			r.stop(i)
		}
	})
	return r
}

func (r *rollRig) open(i int) (*Engine, error) {
	tlsCfg, err := r.pki.NodeTLSConfig(r.ids[i])
	if err != nil {
		r.t.Fatal(err)
	}
	return NewEngine(EngineConfig{
		NodeID: r.ids[i], ZAPAddr: r.keys[i].ZAPAddr, Keys: r.keys[i], Validators: r.vals,
		TLSConfig: tlsCfg, PurePQ: true, DataDir: r.dirs[i],
		HeartbeatInterval: 80 * time.Millisecond, ElectionTimeout: 500 * time.Millisecond,
		SnapshotInterval: 7, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
}

func (r *rollRig) start(i int) *Engine {
	r.t.Helper()
	e, err := r.open(i)
	if err != nil {
		r.t.Fatalf("open %s: %v", r.ids[i], err)
	}
	if err := e.Start(); err != nil {
		r.t.Fatal(err)
	}
	r.eng[i] = e
	r.observe(i)
	return e
}

func (r *rollRig) stop(i int) {
	if r.eng[i] != nil {
		r.observe(i)
		r.eng[i].Stop()
		r.eng[i] = nil
	}
}

// observe records a member's height and fails if it ever went backwards.
func (r *rollRig) observe(i int) {
	if r.eng[i] == nil {
		return
	}
	h := r.eng[i].Status().Height
	r.mu.Lock()
	defer r.mu.Unlock()
	if prev := r.seen[r.ids[i]]; h < prev {
		r.t.Errorf("%s height went backwards: %d -> %d", r.ids[i], prev, h)
	}
	if h > r.seen[r.ids[i]] {
		r.seen[r.ids[i]] = h
	}
}

func (r *rollRig) waitLeader(d time.Duration) *Engine {
	r.t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		for i, e := range r.eng {
			if e == nil {
				continue
			}
			r.observe(i)
			if st := e.Status(); st.IsLeader && st.Ready {
				return e
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	r.t.Fatal("no ready leader")
	return nil
}

func (r *rollRig) waitConverged(d time.Duration) {
	r.t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		var hs []uint64
		var hashes []string
		for i, e := range r.eng {
			if e == nil {
				continue
			}
			r.observe(i)
			st := e.Status()
			hs = append(hs, st.Height)
			hashes = append(hashes, st.StateHash)
		}
		same := len(hs) > 0
		for j := range hs {
			if hs[j] != hs[0] || hashes[j] != hashes[0] {
				same = false
			}
		}
		if same {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	r.t.Fatalf("members did not converge")
}

func (r *rollRig) put(path, data string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	nodes := []ZNode{{Path: path, Data: []byte(data), Stat: Stat{DataLength: int32(len(data))}}}
	mut := Mutation{Kind: MutImportBatch, ImportBatch: &ImportBatch{Nodes: nodes}}
	for ctx.Err() == nil {
		for _, e := range r.eng {
			if e == nil {
				continue
			}
			if _, err := e.Submit(ctx, mut); err == nil {
				return nil
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	return ctx.Err()
}

func znodeData(e *Engine) map[string]string {
	out := map[string]string{}
	for _, n := range e.Tree().ExportSnapshot(0).Nodes {
		out[n.Path] = string(n.Data)
	}
	return out
}

func (r *rollRig) assertAcked(e *Engine, label string) {
	r.t.Helper()
	got := znodeData(e)
	for _, a := range r.m.Acked {
		if got[a.Path] != a.Data {
			r.t.Errorf("%s: acknowledged znode %s = %q, want %q", label, a.Path, got[a.Path], a.Data)
		}
	}
}

// The v1.2.4 files convert in place to exactly the state the old engines held:
// same height, same state hash, nothing deleted.
func TestUpgradeV124ReproducesOldState(t *testing.T) {
	m := loadManifest(t)
	for i, want := range m.Members {
		dir := t.TempDir()
		copyDir(t, filepath.Join(fixtureDir, fmt.Sprintf("member-%d", i)), dir)
		before, _ := filepath.Glob(filepath.Join(dir, "quasarkeeper.*"))
		if err := upgradeLegacy(dir, slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
			t.Fatalf("%s: %v", want.ID, err)
		}
		snap, err := quasar.ReadSnapshotFile(dir)
		if err != nil {
			t.Fatal(err)
		}
		if snap.LastHeight != want.Height {
			t.Errorf("%s: upgraded height %d, old engine held %d", want.ID, snap.LastHeight, want.Height)
		}
		if got := hex.EncodeToString(snap.StateHash[:]); got != want.Hash {
			t.Errorf("%s: upgraded state hash %s, old engine held %s", want.ID, got, want.Hash)
		}
		for _, p := range before {
			if _, err := os.Stat(filepath.Join(dir, legacyDirName, filepath.Base(p))); err != nil {
				t.Errorf("%s: old file %s not kept: %v", want.ID, filepath.Base(p), err)
			}
		}
		// Idempotent: nothing left to convert.
		if err := upgradeLegacy(dir, nil); err != nil {
			t.Fatalf("second run: %v", err)
		}
	}
}

// Upgrade, the dry run on a copy, reports the height and state hash each old
// member held, so they can be compared with what the live member says before it
// stops.
func TestUpgradeReportsWhatTheOldEngineHeld(t *testing.T) {
	m := loadManifest(t)
	for i, want := range m.Members {
		dir := t.TempDir()
		copyDir(t, filepath.Join(fixtureDir, fmt.Sprintf("member-%d", i)), dir)
		height, sh, err := Upgrade(dir, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatalf("%s: %v", want.ID, err)
		}
		if height != want.Height || hex.EncodeToString(sh[:]) != want.Hash {
			t.Errorf("%s: Upgrade reports height %d hash %x, the old engine held %d %s", want.ID, height, sh, want.Height, want.Hash)
		}
	}
	if _, _, err := Upgrade(t.TempDir(), nil); err == nil {
		t.Error("Upgrade of a directory with no data reported success")
	}
}

// An upgrade that cannot prove the old state leaves the old files in place and
// the node refuses to start; it never starts empty.
func TestUpgradeFailureKeepsOldFilesAndRefusesToStart(t *testing.T) {
	cases := map[string]func(t *testing.T, dir string){
		"missing middle segment": func(t *testing.T, dir string) {
			segs, _ := filepath.Glob(filepath.Join(dir, "quasarkeeper.wal.*"))
			if len(segs) < 2 {
				t.Skip("fixture member has one segment")
			}
			if err := os.Remove(segs[0]); err != nil {
				t.Fatal(err)
			}
		},
		"snapshot disagrees with the log": func(t *testing.T, dir string) {
			p := filepath.Join(dir, "quasarkeeper.snap")
			raw, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			gr, err := gzip.NewReader(bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			plain, _ := io.ReadAll(gr)
			tampered := bytes.Replace(plain, []byte("a-0-0"), []byte("x-0-0"), 1)
			if bytes.Equal(tampered, plain) {
				tampered = bytes.Replace(plain, []byte("YS0wLTA="), []byte("eC0wLTA="), 1) // base64 of a-0-0 / x-0-0
			}
			if bytes.Equal(tampered, plain) {
				t.Skip("fixture snapshot does not carry the tamper target")
			}
			var buf bytes.Buffer
			gw := gzip.NewWriter(&buf)
			_, _ = gw.Write(tampered)
			_ = gw.Close()
			if err := os.WriteFile(p, buf.Bytes(), 0o640); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, damage := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			copyDir(t, filepath.Join(fixtureDir, "member-1"), dir)
			damage(t, dir)
			before := listDir(t, dir)
			if err := upgradeLegacy(dir, slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
				t.Fatal("upgrade succeeded over damaged legacy files")
			}
			if after := listDir(t, dir); strings.Join(after, ",") != strings.Join(before, ",") {
				t.Fatalf("failed upgrade changed the directory:\n before %v\n after  %v", before, after)
			}
			tlsPKI, _ := GeneratePurePQClusterPKI([]string{"qk-0"}, "")
			tlsCfg, _ := tlsPKI.NodeTLSConfig("qk-0")
			kp, _ := GenerateValidatorKeyPair("qk-0", reserveLoopbackPort(t))
			if _, err := NewEngine(EngineConfig{NodeID: "qk-0", ZAPAddr: kp.ZAPAddr, Keys: kp, Validators: []ValidatorIdentity{kp.Identity()}, TLSConfig: tlsCfg, PurePQ: true, DataDir: dir}); err == nil {
				t.Fatal("engine opened a data directory it could not upgrade")
			}
		})
	}
}

func listDir(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(dir, p)
			out = append(out, rel)
		}
		return nil
	})
	return out
}

// The old files move into legacy/ snapshot first. A move that stops half way
// leaves either everything where it was, or the snapshot in legacy/ with the
// logs still beside the verified new snapshot. The retry converts the full state
// either way; it never converts a snapshot with its log tail already gone, which
// would be an older state.
func TestUpgradeInterruptedMoveNeverConvertsToOlderState(t *testing.T) {
	want := loadManifest(t).Members[0]
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	block := func(t *testing.T, dir, name string) string {
		t.Helper()
		p := filepath.Join(dir, legacyDirName, name)
		if err := os.MkdirAll(filepath.Join(p, "occupied"), 0o750); err != nil {
			t.Fatal(err)
		}
		return p
	}
	t.Run("snapshot move refused", func(t *testing.T) {
		dir := t.TempDir()
		copyDir(t, filepath.Join(fixtureDir, "member-0"), dir)
		blocker := block(t, dir, legacySnapName)
		if err := upgradeLegacy(dir, quiet); err == nil {
			t.Fatal("upgrade succeeded though the snapshot could not be moved")
		}
		if err := os.RemoveAll(blocker); err != nil {
			t.Fatal(err)
		}
		if err := upgradeLegacy(dir, quiet); err != nil {
			t.Fatal(err)
		}
		snap, err := quasar.ReadSnapshotFile(dir)
		if err != nil {
			t.Fatal(err)
		}
		if snap.LastHeight != want.Height {
			t.Fatalf("retry converted height %d, the old engine held %d", snap.LastHeight, want.Height)
		}
	})
	t.Run("log move refused", func(t *testing.T) {
		dir := t.TempDir()
		copyDir(t, filepath.Join(fixtureDir, "member-0"), dir)
		segs, _ := filepath.Glob(filepath.Join(dir, legacyWALName+".*"))
		if len(segs) == 0 {
			t.Fatal("fixture member has no log")
		}
		blocker := block(t, dir, filepath.Base(segs[0]))
		if err := upgradeLegacy(dir, quiet); err == nil {
			t.Fatal("upgrade succeeded though the log could not be moved")
		}
		if err := os.RemoveAll(blocker); err != nil {
			t.Fatal(err)
		}
		if err := upgradeLegacy(dir, quiet); err != nil {
			t.Fatalf("retry after the snapshot moved: %v", err)
		}
		snap, err := quasar.ReadSnapshotFile(dir)
		if err != nil {
			t.Fatal(err)
		}
		if snap.LastHeight != want.Height || hex.EncodeToString(snap.StateHash[:]) != want.Hash {
			t.Fatalf("retry holds height %d hash %x, the old engine held %d %s", snap.LastHeight, snap.StateHash, want.Height, want.Hash)
		}
		if left, _ := filepath.Glob(filepath.Join(dir, legacyWALName+"*")); len(left) != 0 {
			t.Fatalf("logs left beside the new snapshot: %v", left)
		}
	})
}

// moveLogsBack puts the logs of a finished upgrade next to the new snapshot
// again, the way a crash after the snapshot moved and before the logs did leaves
// them. keep is how many of the first logs stay in legacy/.
func moveLogsBack(t *testing.T, dir string, keep int) {
	t.Helper()
	wals, _ := filepath.Glob(filepath.Join(dir, legacyDirName, legacyWALName+".*"))
	if len(wals) <= keep {
		t.Fatalf("fixture has %d logs, cannot leave %d in legacy/", len(wals), keep)
	}
	for _, p := range wals[keep:] {
		if err := os.Rename(p, filepath.Join(dir, filepath.Base(p))); err != nil {
			t.Fatal(err)
		}
	}
}

// A crash after the legacy snapshot moved and before the logs did leaves the
// verified new snapshot in place. The retry checks it against the old files and
// finishes the moves; it neither deletes the snapshot nor refuses to start.
func TestUpgradeResumesAfterSnapshotMove(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, keep := range []int{0, 1} {
		member := 1
		want := loadManifest(t).Members[member]
		dir := t.TempDir()
		copyDir(t, filepath.Join(fixtureDir, fmt.Sprintf("member-%d", member)), dir)
		if err := upgradeLegacy(dir, quiet); err != nil {
			t.Fatal(err)
		}
		moveLogsBack(t, dir, keep)
		if err := upgradeLegacy(dir, quiet); err != nil {
			t.Fatalf("retry with %d logs already moved: %v", keep, err)
		}
		snap, err := quasar.ReadSnapshotFile(dir)
		if err != nil {
			t.Fatalf("retry with %d logs already moved lost the new snapshot: %v", keep, err)
		}
		if snap.LastHeight != want.Height || hex.EncodeToString(snap.StateHash[:]) != want.Hash {
			t.Fatalf("retry with %d logs already moved holds height %d hash %x, the old engine held %d %s", keep, snap.LastHeight, snap.StateHash, want.Height, want.Hash)
		}
		if left, _ := filepath.Glob(filepath.Join(dir, legacyWALName+"*")); len(left) != 0 {
			t.Fatalf("logs left beside the new snapshot: %v", left)
		}
		if err := upgradeLegacy(dir, quiet); err != nil {
			t.Fatalf("run after the resume: %v", err)
		}
	}
}

// The retry finishes the moves only when the new snapshot is exactly the state
// the old files hold. A missing or different one stops it with every old file in
// place.
func TestUpgradeResumeRefusesASnapshotThatIsNotTheOldState(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	for name, spoil := range map[string]func(t *testing.T, dir string){
		"missing": func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, "quasar.snap")); err != nil {
				t.Fatal(err)
			}
		},
		"older state": func(t *testing.T, dir string) {
			snap, err := quasar.ReadSnapshotFile(dir)
			if err != nil {
				t.Fatal(err)
			}
			snap.LastHeight--
			if err := quasar.WriteSnapshotFile(dir, *snap); err != nil {
				t.Fatal(err)
			}
		},
	} {
		dir := t.TempDir()
		copyDir(t, filepath.Join(fixtureDir, "member-1"), dir)
		if err := upgradeLegacy(dir, quiet); err != nil {
			t.Fatal(err)
		}
		moveLogsBack(t, dir, 0)
		spoil(t, dir)
		if err := upgradeLegacy(dir, quiet); err == nil {
			t.Fatalf("%s: the retry finished against a snapshot that is not the old state", name)
		}
		if _, err := os.Stat(filepath.Join(dir, legacyDirName, legacySnapName)); err != nil {
			t.Fatalf("%s: the old snapshot left legacy/: %v", name, err)
		}
		if logs, _ := filepath.Glob(filepath.Join(dir, legacyWALName+".*")); len(logs) == 0 {
			t.Fatalf("%s: the retry moved logs it could not vouch for", name)
		}
	}
}

func legacyFrame(t *testing.T, ent legacyEntry) []byte {
	t.Helper()
	payload, err := json.Marshal(ent)
	if err != nil {
		t.Fatal(err)
	}
	var hdr [12]byte
	binary.BigEndian.PutUint32(hdr[0:4], legacyWALMagic)
	binary.BigEndian.PutUint32(hdr[4:8], uint32(len(payload)))
	binary.BigEndian.PutUint32(hdr[8:12], crc32.ChecksumIEEE(payload))
	return append(hdr[:], payload...)
}

// A log that still holds the entry the snapshot ends at vouches for the
// snapshot: the converted state must match the hash that entry recorded, and the
// entry's epoch is the converted log's epoch.
func TestUpgradeChecksSnapshotAgainstItsLastEntry(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	snapOnly := func(t *testing.T) string {
		dir := t.TempDir()
		copyDir(t, filepath.Join(fixtureDir, "member-1"), dir)
		segs, _ := filepath.Glob(filepath.Join(dir, legacyWALName+".*"))
		for _, s := range segs {
			if err := os.Remove(s); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	ref := snapOnly(t)
	if err := upgradeLegacy(ref, quiet); err != nil {
		t.Fatal(err)
	}
	base, err := quasar.ReadSnapshotFile(ref)
	if err != nil {
		t.Fatal(err)
	}

	withEntry := func(t *testing.T, hash [32]byte) string {
		dir := snapOnly(t)
		frame := legacyFrame(t, legacyEntry{Height: base.LastHeight, Epoch: 9, StateHash: hash})
		if err := os.WriteFile(filepath.Join(dir, legacyWALName+".0000000000000099"), frame, 0o640); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	dir := withEntry(t, base.StateHash)
	if err := upgradeLegacy(dir, quiet); err != nil {
		t.Fatal(err)
	}
	got, err := quasar.ReadSnapshotFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got.LastEpoch != 9 {
		t.Fatalf("converted epoch %d, the log's last entry says 9", got.LastEpoch)
	}
	bad := base.StateHash
	bad[0] ^= 1
	if err := upgradeLegacy(withEntry(t, bad), quiet); err == nil {
		t.Fatal("snapshot accepted against a last entry that recorded another state")
	}
}

// Roll from v1.2.4: stop all three, start the new binary one member at a time.
// The most behind member starts first and must neither lead nor acknowledge
// anything alone; the quorum that forms leads only from the highest accepted
// height, so every write the old cluster acknowledged survives and no height
// ever decreases.
func TestRollFromV124(t *testing.T) {
	r := newRollRig(t)
	maxH := uint64(0)
	for _, mm := range r.m.Members {
		maxH = max(maxH, mm.Height)
	}

	// 1. Most behind member (qk-2) alone.
	e2 := r.start(2)
	time.Sleep(2 * time.Second)
	st := e2.Status()
	if st.IsLeader || st.Ready || st.Empty {
		t.Fatalf("lone upgraded member: leader=%v ready=%v empty=%v", st.IsLeader, st.Ready, st.Empty)
	}
	if st.Height != r.m.Members[2].Height {
		t.Fatalf("lone member height %d, want %d", st.Height, r.m.Members[2].Height)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	if _, err := e2.Submit(ctx, Mutation{Kind: MutImportBatch, ImportBatch: &ImportBatch{Nodes: []ZNode{{Path: "/fx/alone", Data: []byte("x")}}}}); err == nil {
		t.Fatal("a lone member acknowledged a write")
	}
	cancel()
	if got := e2.Status().Height; got != r.m.Members[2].Height {
		t.Fatalf("lone member moved to height %d", got)
	}

	// 2. Second member (qk-1, ahead): the pair leads from the highest accepted height.
	r.start(1)
	lead := r.waitLeader(20 * time.Second)
	// Either member may lead, but only with every acknowledged write: the
	// behind member can win only after it has taken them from the ahead one.
	if got := lead.Status().Height; got < maxH {
		t.Fatalf("%s leads at height %d; the old cluster acknowledged up to %d", lead.Status().NodeID, got, maxH)
	}
	r.assertAcked(lead, "after quorum")
	r.waitConverged(20 * time.Second)
	r.assertAcked(e2, "behind member after catch-up")

	// 3. Third member joins; commit, then roll one member at a time, leader last.
	r.start(0)
	r.waitConverged(20 * time.Second)
	if err := r.put("/fx/after-join", "1"); err != nil {
		t.Fatal(err)
	}
	r.waitConverged(20 * time.Second)
	for round, order := range [][]int{{2, 0, 1}, {1, 2, 0}} {
		for _, i := range order {
			r.stop(i)
			if err := r.put(fmt.Sprintf("/fx/roll-%d-%d", round, i), "w"); err != nil {
				t.Fatalf("write with %s down: %v", r.ids[i], err)
			}
			r.start(i)
			r.waitConverged(30 * time.Second)
		}
	}
	for i, e := range r.eng {
		r.assertAcked(e, r.ids[i])
		got := znodeData(e)
		for _, p := range []string{"/fx/after-join", "/fx/roll-0-2", "/fx/roll-1-0"} {
			if got[p] == "" {
				t.Errorf("%s lost %s", r.ids[i], p)
			}
		}
	}
}

// A directory at the size the production keeper reached converts, opens and
// restores. Run it without -race: go test -run xxx -bench UpgradeAtProductionScale -benchtime 1x
func BenchmarkUpgradeAtProductionScale(b *testing.B) {
	b.StopTimer()
	const znodes = 300_000
	nodes := make([]ZNode, 0, znodes)
	for i := 0; i < znodes; i++ {
		d := fmt.Sprintf("replica-%06d-%s", i, strings.Repeat("x", 80))
		nodes = append(nodes, ZNode{
			Path: fmt.Sprintf("/datastore/tables/t%03d/log/entry-%06d", i%200, i),
			Data: []byte(d),
			Stat: Stat{Czxid: int64(i + 1), Mzxid: int64(i + 1), DataLength: int32(len(d))},
		})
	}
	src := NewTree()
	src.ImportSnapshot(TreeSnapshot{Zxid: znodes, LastHeight: 1000, LastHash: [32]byte{7}, Nodes: nodes})
	snap, sh := src.captureSnapshot()
	snap.LastHeight, snap.LastHash = 1000, [32]byte{7}
	raw, err := MarshalSnapshotJSON(snap)
	if err != nil {
		b.Fatal(err)
	}
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	_, _ = gw.Write(raw)
	_ = gw.Close()
	dir := b.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "quasarkeeper.snap"), buf.Bytes(), 0o640); err != nil {
		b.Fatal(err)
	}
	b.Logf("legacy snapshot: %d znodes, %.1f MB gzipped", znodes, float64(buf.Len())/1e6)

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	b.StartTimer()
	t0 := time.Now()
	if err := upgradeLegacy(dir, log); err != nil {
		b.Fatal(err)
	}
	b.StopTimer()
	b.ReportMetric(time.Since(t0).Seconds(), "upgrade-s")
	back, err := quasar.ReadSnapshotFile(dir)
	if err != nil {
		b.Fatal(err)
	}
	if back.LastHeight != 1000 || back.StateHash != sh {
		b.Fatalf("upgraded height %d, state hash match %v", back.LastHeight, back.StateHash == sh)
	}

	kp, err := GenerateValidatorKeyPair("solo", "")
	if err != nil {
		b.Fatal(err)
	}
	t0 = time.Now()
	e, err := NewEngine(EngineConfig{NodeID: "solo", Keys: kp, Validators: []ValidatorIdentity{kp.Identity()}, DataDir: dir, Logger: log})
	if err != nil {
		b.Fatal(err)
	}
	defer e.Stop()
	b.ReportMetric(time.Since(t0).Seconds(), "open-s")
	if st := e.Status(); st.Height != 1000 {
		b.Fatalf("height %d", st.Height)
	}
	if n, _, _ := e.Tree().Stats(); n < znodes {
		b.Fatalf("znodes %d", n)
	}
}
