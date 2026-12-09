package engagementstate

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestReadSnapshotDoesNotTakeTheLock pins docs/reports-and-viewer.md §5.3: a
// reader is not blocked by a running session's write lock.
func TestReadSnapshotDoesNotTakeTheLock(t *testing.T) {
	root := t.TempDir()
	writer, err := Open("/work/acme", "acme-q4", WithRoot(root))
	if err != nil {
		t.Fatalf("Open() = %v", err)
	}
	mustUpdate(t, writer, Op{
		Op: OpUpsertEntity, Kind: KindHost,
		Addresses: []string{"10.0.0.33"}, Hostname: "web02",
	})

	snap, path, err := ReadSnapshot("/work/acme", "acme-q4", WithRoot(root))
	if err != nil {
		t.Fatalf("ReadSnapshot() = %v", err)
	}
	if path != writer.Path() {
		t.Errorf("path = %q, want %q", path, writer.Path())
	}
	if snap.Revision != writer.Snapshot().Revision {
		t.Errorf("revision = %d, want the committed %d", snap.Revision, writer.Snapshot().Revision)
	}
	if len(snap.Entities) != 1 {
		t.Fatalf("entities = %d, want 1", len(snap.Entities))
	}
}

// TestReadSnapshotNeedsAStore pins §5.3's refusal: a reader that must not
// invent an empty engagement gets ErrNoStore, with the path named.
func TestReadSnapshotNeedsAStore(t *testing.T) {
	root := t.TempDir()
	_, path, err := ReadSnapshot("/work/acme", "never-seen", WithRoot(root))
	if !errors.Is(err, ErrNoStore) {
		t.Fatalf("ReadSnapshot() = %v, want ErrNoStore", err)
	}
	if path == "" {
		t.Fatal("path is empty; a refusal must name what it looked for")
	}
	if _, statErr := os.Stat(filepath.Dir(path)); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("ReadSnapshot created %s", filepath.Dir(path))
	}
}
