package checkpoint

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// flakyFile wraps the real checkpoint file so a test can fail its Write or
// Sync on demand — the same reason run.go has close-seam vars: no portable
// way to make a real fsync fail.
type flakyFile struct {
	f     *os.File
	mu    sync.Mutex
	wErr  error
	sErr  error
	syncs int
}

func (f *flakyFile) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.wErr != nil {
		return 0, f.wErr
	}
	return f.f.Write(p)
}

func (f *flakyFile) Sync() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sErr != nil {
		return f.sErr
	}
	f.syncs++
	return f.f.Sync()
}

func (f *flakyFile) Close() error { return f.f.Close() }

func (f *flakyFile) failWrites(err error) {
	f.mu.Lock()
	f.wErr = err
	f.mu.Unlock()
}

func (f *flakyFile) failSyncs(err error) {
	f.mu.Lock()
	f.sErr = err
	f.mu.Unlock()
}

func (f *flakyFile) syncCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.syncs
}

// openFlakyCheckpoint routes Open(create) through a flakyFile for this test
// and returns the checkpoint and its file.
func openFlakyCheckpoint(t *testing.T, path string, h [32]byte) (*Checkpoint, *flakyFile) {
	t.Helper()
	prev := createFile
	var created *flakyFile
	createFile = func(path string) (checkpointFile, error) {
		raw, err := os.Create(path)
		if err != nil {
			return nil, err
		}
		created = &flakyFile{f: raw}
		return created, nil
	}
	t.Cleanup(func() { createFile = prev })
	c, err := Open(path, h, false)
	if err != nil {
		t.Fatal(err)
	}
	return c, created
}

// TestFlushIOErrorSurvivesToClose: a failed fsync loses the snapshot it was
// persisting, and the timer discards its own ticks' errors — so without a
// latch, a run whose later ticks find nothing pending would Close cleanly and
// the lost completions would go unreported.
func TestFlushIOErrorSurvivesToClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ckpt.bin")
	h := specHash(t)
	c, f := openFlakyCheckpoint(t, path, h)

	complete(c, "/data/a")
	f.failSyncs(errors.New("fsync failed"))
	if err := c.Flush(); err == nil {
		t.Fatal("Flush must report the fsync failure")
	}
	// Nothing completed since; the early-return path must not hide the latch.
	if err := c.Flush(); err == nil {
		t.Fatal("a later Flush must keep reporting the latched failure")
	}
	if err := c.Close(); err == nil {
		t.Fatal("Close must report the latched flush failure, not success")
	}
	// (The failed fsync may have left the record in the file for a reader
	// on this machine — what it did NOT do is make it durable. That is why
	// the latch must reach Close: run.go refuses the checkpoint on the error.)
}

// TestFlushWriteErrorSurvivesToClose: same for the write itself (a full disk
// under the buffered writer).
func TestFlushWriteErrorSurvivesToClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ckpt.bin")
	h := specHash(t)
	c, f := openFlakyCheckpoint(t, path, h)

	complete(c, "/data/b")
	f.failWrites(errors.New("write failed"))
	if err := c.Flush(); err == nil {
		t.Fatal("Flush must report the write failure")
	}
	if err := c.Close(); err == nil {
		t.Fatal("Close must report the latched write failure")
	}
}

// TestHeaderOnlyCheckpointSyncedOnClose: a checkpoint created and closed
// without a single completion must still have its header fsynced once —
// otherwise a resumed run could read header bytes the power loss took back.
func TestHeaderOnlyCheckpointSyncedOnClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ckpt.bin")
	h := specHash(t)
	c, f := openFlakyCheckpoint(t, path, h)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if n := f.syncCount(); n != 1 {
		t.Fatalf("Close fsynced a header-only checkpoint %d times, want exactly 1", n)
	}
}

// TestIdleFlushesDoNotSync: once a flush has synced everything, ticks with
// nothing pending must not touch the file — the benchmark's short-interval
// case stays cheap, and a latched-clean checkpoint only syncs when it has to.
func TestIdleFlushesDoNotSync(t *testing.T) {
	restore := SetFlushInterval(2 * time.Millisecond)
	defer restore()

	path := filepath.Join(t.TempDir(), "ckpt.bin")
	h := specHash(t)
	c, f := openFlakyCheckpoint(t, path, h)
	complete(c, "/data/c")
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	after := f.syncCount()             // 1 for Open's header + this flush's sync, whatever it is
	time.Sleep(150 * time.Millisecond) // many idle ticks
	if got := f.syncCount(); got != after {
		t.Fatalf("idle ticks fsynced %d more time(s); nothing was dirty", got-after)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
}
