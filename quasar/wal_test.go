package quasar

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A data dir written by a release before 1.3 must be refused, and refusing must
// leave it exactly as it was: no new segment beside the old ones.
func TestOpenWALRefusesEarlierFormat(t *testing.T) {
	for _, name := range []string{"quasarkeeper.wal", "quasarkeeper.wal.0000000000000001", "quasarkeeper.snap", "quasarkeeper.snap.tmp"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, name), []byte("earlier"), 0o640); err != nil {
				t.Fatal(err)
			}
			w, err := openWAL(dir, time.Millisecond)
			if err == nil {
				w.close()
				t.Fatal("opened a data dir that holds an earlier format")
			}
			if !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), "migrate") {
				t.Fatalf("error does not name the file and the way out: %v", err)
			}
			entries, _ := os.ReadDir(dir)
			if len(entries) != 1 || entries[0].Name() != name {
				t.Fatalf("refusal changed the data dir: %v", entries)
			}
		})
	}
}

// Files that are not a write-ahead log of any release do not stop a start.
func TestOpenWALIgnoresUnrelatedFiles(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"node.key", "quasarkeeper.json", "notes.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	// Where a converter keeps the files it has replaced.
	if err := os.MkdirAll(filepath.Join(dir, "legacy"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "legacy", "quasarkeeper.wal"), []byte("x"), 0o640); err != nil {
		t.Fatal(err)
	}
	w, err := openWAL(dir, time.Millisecond)
	if err != nil {
		t.Fatalf("fresh data dir refused: %v", err)
	}
	w.close()
	if _, err := os.Stat(walSegmentPath(dir, 1)); err != nil {
		t.Fatalf("no first segment after open: %v", err)
	}
}
