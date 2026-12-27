//go:build unix || windows

package partition

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// lockDir decides between "one inode behind both names, lock once" and "two
// files, lock both" by comparing the OPEN handles it is about to lock (each
// handle's Stat() through os.SameFile), never two stats. These tests pin the
// decision at the level that matters: which INODE ends up flocked when the
// filesystem underneath the names changes mid-call, and that two separate
// files both end up held.

// TestLockDirSeparateLegacyFilesLockBothInodes: the legacy file and the new
// lock are separate inodes, so the run must hold BOTH. If either join were
// skipped, the corresponding other-release binary could start beside this
// run. Probing each inode with a fresh handle and a non-blocking flock is how
// a test reads "held" without a second process.
func TestLockDirSeparateLegacyFilesLockBothInodes(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, legacyLockName)
	old, err := os.OpenFile(legacy, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()

	release, err := lockDir(dir)
	if err != nil {
		t.Fatalf("lockDir with a separate legacy file present: %v", err)
	}
	defer release()

	for _, path := range []string{legacy, filepath.Join(dir, lockName)} {
		probe, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			t.Fatalf("probing %s: %v", path, err)
		}
		err = flockExclusive(probe)
		probe.Close()
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			t.Errorf("flock on %s while lockDir held it = %v, want EWOULDBLOCK: that inode is not locked", path, err)
		}
	}

	// Releasing must free both inodes, not just the new one.
	release()
	probe, err := os.OpenFile(legacy, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	if err := flockExclusive(probe); err != nil {
		t.Errorf("flock on the legacy file after release() = %v, want the lock to be gone", err)
	}
}

// TestLockDirHardLinkRaceStillSerializes: with both names on one inode (no
// replacement, the plain hard-link shape), two lockDir calls in this process
// still contend exactly once -- the same-inode join must not weaken the lock
// into nothing.
func TestLockDirHardLinkRaceStillSerializes(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, legacyLockName)
	lb, err := os.OpenFile(legacy, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	lb.Close()
	if err := os.Link(legacy, filepath.Join(dir, lockName)); err != nil {
		t.Skipf("hard links unavailable on this filesystem: %v", err)
	}

	release, err := lockDir(dir)
	if err != nil {
		t.Fatalf("first lockDir: %v", err)
	}
	if _, err := lockDir(dir); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Errorf("second lockDir on the shared inode = %v, want the EWOULDBLOCK refusal", err)
	}
	release()
	release2, err := lockDir(dir)
	if err != nil {
		t.Fatalf("lockDir after release: %v", err)
	}
	release2()
}
