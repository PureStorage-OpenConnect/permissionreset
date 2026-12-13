package evidence

import (
	"errors"
	"path/filepath"
	"sync"
	"testing"
)

// TestDirSyncedAfterShardCreate pins where the directory fsyncs land: once
// after each shard creation (the first and each rotation) and before the
// acknowledgment that follows it — the barrier's return and, at close, the
// manifest. Without it the shard's bytes can survive a power loss while its
// name does not, and a checkpoint on separate storage keeps the completions
// that barrier acknowledged.
func TestDirSyncedAfterShardCreate(t *testing.T) {
	var mu sync.Mutex
	var events []string
	note := func(e string) {
		mu.Lock()
		events = append(events, e)
		mu.Unlock()
	}
	want := func(t *testing.T, n int) {
		t.Helper()
		mu.Lock()
		got := len(events)
		mu.Unlock()
		if got != n {
			t.Fatalf("events so far = %d (%v), want %d", got, events, n)
		}
	}

	prev := dirSyncFn
	dirSyncFn = func(dir string) error {
		note("dirsync")
		return prev(dir)
	}
	defer func() { dirSyncFn = prev }()

	box := &fileBox{}
	s, err := Open(Options{
		Dir: filepath.Join(t.TempDir(), "evidence"),
		// With 6-byte records, the ten written below cross this once: one
		// rotation, so a second create and a second dir sync, no more.
		ShardBytes: 40,
		Create: func(string) (File, error) {
			note("create")
			return box.newFile(), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// No create before the first record, no dir sync before a create.
	want(t, 0)

	s.Write("OK: one")
	if err := s.Sync(); err != nil {
		t.Fatal(err)
	}
	// The barrier acknowledged the records, so the create it followed must
	// already be covered: create first, then dirsync, both before the ack.
	want(t, 2)
	mu.Lock()
	got := append([]string(nil), events...)
	mu.Unlock()
	if got[0] != "create" || got[1] != "dirsync" {
		t.Fatalf("events after first Sync = %v, want [create dirsync]", got)
	}

	// A second barrier with no new shard syncs the directory again: nothing
	// is dirty.
	if err := s.Sync(); err != nil {
		t.Fatal(err)
	}
	want(t, 2)

	for range 10 {
		s.Write("OK: x")
	}
	if _, err := s.Close(true); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Rotation created shard 2 (create 2), and Close's shard sync made its
	// name durable (dirsync 2) before writing the manifest.
	want(t, 4)
	mu.Lock()
	got = append([]string(nil), events...)
	mu.Unlock()
	if got[2] != "create" || got[3] != "dirsync" {
		t.Fatalf("events after rotation and Close = %v, want ...create dirsync", got)
	}
}

// TestDirSyncFailureFailsSink: a directory fsync that fails is a durability
// failure like a shard fsync that fails: the sink refuses records and Close
// reports it, rather than acknowledging records whose shard name is not kept.
func TestDirSyncFailureFailsSink(t *testing.T) {
	prev := dirSyncFn
	dirSyncFn = func(string) error { return errors.New("dir fsync failed") }
	defer func() { dirSyncFn = prev }()

	box := &fileBox{}
	s, err := Open(Options{
		Dir:        filepath.Join(t.TempDir(), "evidence"),
		ShardBytes: -1,
		Create:     func(string) (File, error) { return box.newFile(), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Write("OK: a")
	if err := s.Sync(); err == nil {
		t.Fatal("Sync returned nil although the directory fsync failed")
	}
	if !s.Failed() {
		t.Fatal("the sink must fail when the directory fsync fails")
	}
	if _, err := s.Close(false); err == nil {
		t.Fatal("Close must report the directory fsync failure")
	}
}
