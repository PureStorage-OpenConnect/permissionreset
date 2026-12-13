package checkpoint

import (
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// resumeCompleted reopens the checkpoint file and reports the directories it
// records complete: exactly what a --resume run would skip.
func resumeCompleted(t *testing.T, path string, h [32]byte, dirs []string) map[string]bool {
	t.Helper()
	c2, err := Open(path, h, true)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	got := make(map[string]bool, len(dirs))
	for _, d := range dirs {
		got[d] = c2.DirCompleted(d)
	}
	return got
}

func complete(c *Checkpoint, dir string) {
	c.RegisterDir(dir, 0)
	c.DirApplyDone(dir)
}

// TestFlushBarrierBeforePersisting pins the ordering: at the moment the
// barrier runs, none of this flush's completion records may be visible in
// the checkpoint file yet; after Flush returns, all of them are.
func TestFlushBarrierBeforePersisting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ckpt.bin")
	h := specHash(t)
	c, err := Open(path, h, false)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var durableAtBarrier int // records the resumed file saw when the barrier ran
	firstBarrier := true
	c.SetBarrier(func() error {
		// The barrier runs outside c.mu; a resume-opened read of the file
		// here must not yet see this flush's entries. Only the first call
		// matters: Close's final flush barriers too, with the snapshot
		// already on disk.
		c2, err := Open(path, h, true)
		if err != nil {
			return err
		}
		n := c2.CompletedCount()
		c2.Close()
		mu.Lock()
		if firstBarrier {
			durableAtBarrier = n
			firstBarrier = false
		}
		mu.Unlock()
		return nil
	})

	const n = 50
	dirs := make([]string, n)
	for i := range dirs {
		dirs[i] = filepath.Join("/data", string(rune('a'+i%26))+string(rune('0'+i/26)))
		complete(c, dirs[i])
	}
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if durableAtBarrier != 0 {
		t.Errorf("checkpoint file already held %d records when the barrier ran; the barrier must come first", durableAtBarrier)
	}
	for _, done := range resumeCompleted(t, path, h, dirs) {
		if !done {
			t.Fatal("Flush did not persist the snapshot after a passing barrier")
		}
	}
}

// TestFlushBarrierErrorPersistsNothing: if the evidence is not known durable,
// the flush writes nothing, returns the error, and keeps the completions for
// a later flush that barriers again.
func TestFlushBarrierErrorPersistsNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ckpt.bin")
	h := specHash(t)
	c, err := Open(path, h, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	barrierErr := errors.New("evidence fsync failed")
	var mu sync.Mutex
	fail := true
	c.SetBarrier(func() error {
		mu.Lock()
		defer mu.Unlock()
		if fail {
			return barrierErr
		}
		return nil
	})

	complete(c, "/data/a")
	if err := c.Flush(); !errors.Is(err, barrierErr) {
		t.Fatalf("Flush error = %v, want the barrier error", err)
	}
	if resumeCompleted(t, path, h, []string{"/data/a"})["/data/a"] {
		t.Fatal("checkpoint recorded a directory complete although its evidence barrier failed")
	}

	mu.Lock()
	fail = false
	mu.Unlock()
	if err := c.Flush(); err != nil {
		t.Fatalf("second Flush: %v", err)
	}
	if !resumeCompleted(t, path, h, []string{"/data/a"})["/data/a"] {
		t.Fatal("the failed flush dropped the completion instead of leaving it pending")
	}
}

// TestFlushSnapshotExcludesSlowBarrier: a directory completed while the
// barrier is in flight must NOT be persisted by that flush — the barrier
// already ran and cannot have covered this directory's evidence. Also proves
// Flush does not hold c.mu across the barrier: the completion below would
// otherwise deadlock.
func TestFlushSnapshotExcludesSlowBarrier(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ckpt.bin")
	h := specHash(t)
	c, err := Open(path, h, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	enter := make(chan struct{})
	release := make(chan struct{})
	var once, releaseOnce sync.Once
	releaseFn := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseFn() // no failure path may leave Close blocked in the barrier
	c.SetBarrier(func() error {
		once.Do(func() { close(enter) })
		<-release
		return nil
	})

	complete(c, "/data/early")
	done := make(chan error, 1)
	go func() { done <- c.Flush() }()

	<-enter // the flush is inside the barrier
	// If Flush held c.mu across the barrier, these would block forever.
	// Both directories finish registering, so neither stays pending; the
	// banked one is "/data", their shared parent, notified by both.
	complete(c, "/data/late")
	if reg, banked := c.PendingDirs(); reg != 0 || banked != 1 {
		t.Fatalf("accounting while the barrier is held: registered=%d banked=%d, want 0 1", reg, banked)
	}
	releaseFn()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	got := resumeCompleted(t, path, h, []string{"/data/early", "/data/late"})
	if !got["/data/early"] {
		t.Error("/data/early was in the snapshot and must be persisted")
	}
	if got["/data/late"] {
		t.Error("/data/late completed during the barrier and must wait for the next flush")
	}
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	if !resumeCompleted(t, path, h, []string{"/data/late"})["/data/late"] {
		t.Error("the next flush must persist /data/late")
	}
}

// TestConcurrentFlushWaitsForFirstBarrier: Flush means "everything completed
// before this call is durable now." A second Flush that runs while the first
// is still inside its barrier must not answer that about the barrier the
// first one has not finished: it waits, so when it returns the earlier
// completions are on disk. Serialization is by a dedicated mutex, not c.mu,
// so completions keep arriving while a barrier is in flight.
func TestConcurrentFlushWaitsForFirstBarrier(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ckpt.bin")
	h := specHash(t)
	c, err := Open(path, h, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	enter := make(chan struct{})
	release := make(chan struct{})
	var once, releaseOnce sync.Once
	releaseFn := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseFn() // no failure path may leave Close blocked in the barrier
	c.SetBarrier(func() error {
		once.Do(func() { close(enter) })
		<-release
		return nil
	})

	complete(c, "/data/early")
	doneA := make(chan error, 1)
	go func() { doneA <- c.Flush() }()
	<-enter // the first flush is inside the barrier

	doneB := make(chan error, 1)
	go func() { doneB <- c.Flush() }()
	select {
	case err := <-doneB:
		releaseFn()
		<-doneA
		t.Fatalf("second Flush returned %v while the first was still inside its barrier", err)
	case <-time.After(150 * time.Millisecond):
	}

	releaseFn()
	if err := <-doneA; err != nil {
		t.Fatal(err)
	}
	if err := <-doneB; err != nil {
		t.Fatal(err)
	}
	if !resumeCompleted(t, path, h, []string{"/data/early"})["/data/early"] {
		t.Fatal("both Flushes returned, yet the first flush's completion is not on disk")
	}
}

// TestFlushWithoutBarrierUnchanged: no barrier set, the plain path still
// persists completions at Flush and fsyncs, as it always has.
func TestFlushWithoutBarrierUnchanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ckpt.bin")
	h := specHash(t)
	c, err := Open(path, h, false)
	if err != nil {
		t.Fatal(err)
	}
	complete(c, "/data/a")
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if !resumeCompleted(t, path, h, []string{"/data/a"})["/data/a"] {
		t.Fatal("completions lost without a barrier")
	}
}

// TestSetFlushInterval drives the background flusher at a short interval:
// completions become resume-visible without any explicit Flush, and restore
// puts the production interval back.
func TestSetFlushInterval(t *testing.T) {
	restore := SetFlushInterval(5 * time.Millisecond)
	defer restore()

	path := filepath.Join(t.TempDir(), "ckpt.bin")
	h := specHash(t)
	c, err := Open(path, h, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	complete(c, "/data/timer")
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if resumeCompleted(t, path, h, []string{"/data/timer"})["/data/timer"] {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the interval flusher never persisted the completion")
}
