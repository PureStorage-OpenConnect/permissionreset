//go:build unix || windows

package partition

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// lockDir takes the legacy lock before the new one so a refusal on it leaves
// nothing behind. When the two names are hard links to one inode, that order
// turns the sequence against this process itself: the legacy flock succeeds,
// and the new lock's flock on the same inode hits EWOULDBLOCK against our own
// first lock -- a run locked out by its own state directory. The fix is to
// notice the shared inode (os.SameFile) and let one flock through the new name
// cover both.

func TestLockDirSkipsLegacyLockWhenSameInode(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, legacyLockName)
	newLock := filepath.Join(dir, lockName)
	f, err := os.OpenFile(legacy, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := os.Link(legacy, newLock); err != nil {
		t.Skipf("hard links unavailable on this filesystem: %v", err)
	}
	if fi1, e1 := os.Stat(legacy); e1 != nil {
		t.Fatal(e1)
	} else if fi2, e2 := os.Stat(newLock); e2 != nil {
		t.Fatal(e2)
	} else if !os.SameFile(fi1, fi2) {
		t.Skip("os.Link produced distinct files; the filesystem does not share inodes")
	}

	// The bug this pins: before the SameFile skip, lockDir held the legacy
	// name and then refused itself on the new one.
	release, err := lockDir(dir)
	if err != nil {
		t.Fatalf("lockDir with legacy and new lock hard-linked: %v", err)
	}

	// Skipping the legacy join must not weaken the lock: a second run on the
	// same state directory still lands on the shared inode and is refused with
	// the same contention sentinel.
	_, err = lockDir(dir)
	if err == nil {
		release()
		t.Fatal("second lockDir on the shared-inode lock = nil error, want the contention refusal")
	}
	if !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Errorf("contention err = %v, want it to wrap syscall.EWOULDBLOCK", err)
	}

	// And the held lock releases cleanly: the next attempt succeeds.
	release()
	release2, err := lockDir(dir)
	if err != nil {
		t.Fatalf("lockDir after release: %v", err)
	}
	release2()
}

// TestLockDirStillJoinsSeparateLegacyFile guards the other side of the skip:
// a legacy file that is NOT the new lock's inode is still try-locked, so an
// old binary holding it is still refused (the refusal itself is pinned by
// TestLockDirRefusedByHeldLegacyLock; here the new lock's mere existence must
// not hide a separate legacy file).
func TestLockDirStillJoinsSeparateLegacyFile(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, legacyLockName)
	old, err := os.OpenFile(legacy, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	if err := flockExclusive(old); err != nil {
		t.Fatalf("taking the legacy lock: %v", err)
	}
	// The new lock exists as its own file (a previous current-binary run
	// created it), so the SameFile check must not excuse this run from
	// joining -- and holding -- the legacy lock.
	newLockFile, err := os.OpenFile(filepath.Join(dir, lockName), os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer newLockFile.Close()
	if fi1, e1 := os.Stat(legacy); e1 != nil {
		t.Fatal(e1)
	} else if fi2, e2 := os.Stat(filepath.Join(dir, lockName)); e2 != nil {
		t.Fatal(e2)
	} else if os.SameFile(fi1, fi2) {
		t.Fatal("test setup: separate files report SameFile")
	}

	if _, err := lockDir(dir); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Errorf("lockDir against a held separate legacy lock = %v, want the EWOULDBLOCK refusal", err)
	}
}
