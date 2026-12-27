//go:build unix || windows

package partition

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Releases before the dot-prefixed names locked state_dir/lock, so a
// pre-rename binary and this one would otherwise each see only their own lock
// file and run against one state_dir at once. lockDir closes that window one
// way: when a regular file named lock already exists, it try-locks that too.
// These tests hold the legacy lock the same way a pre-rename process would
// (flockExclusive, which is the primitive both platforms route through) and
// pin the refusal; the shape of the legacy entry (regular file vs partition
// directory) and the never-create rule are pinned beside it.

func TestLockDirRefusedByHeldLegacyLock(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, legacyLockName)
	f, err := os.OpenFile(legacy, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := flockExclusive(f); err != nil {
		t.Fatalf("taking the legacy lock: %v", err)
	}

	_, err = lockDir(dir)
	if err == nil {
		t.Fatal("lockDir against a held legacy lock = nil error, want the refusal")
	}
	// The contention sentinel must survive, exactly as for the new lock: a
	// caller that branches on EWOULDBLOCK cannot tell the two refusals apart.
	if !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Errorf("legacy contention err = %v (%T), want it to wrap syscall.EWOULDBLOCK", err, err)
	}
	if !strings.Contains(err.Error(), legacy) {
		t.Errorf("legacy contention err = %q, want it to name %s", err, legacy)
	}

	// The refused attempt holds nothing: once the legacy lock is free, the
	// same lockDir succeeds.
	flockRelease(f)
	release, err := lockDir(dir)
	if err != nil {
		t.Fatalf("lockDir after releasing the legacy lock: %v", err)
	}
	release()
}

// TestLockDirNeverCreatesLegacyLock: a partition named "lock" owns that name
// as a directory now, and a current run must never turn the legacy name into
// a file. A state_dir with no legacy file gets only the dot-prefixed one.
func TestLockDirNeverCreatesLegacyLock(t *testing.T) {
	dir := t.TempDir()
	release, err := lockDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer release()

	if _, err := os.Stat(filepath.Join(dir, legacyLockName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lockDir created %q: stat err = %v, want it absent", legacyLockName, err)
	}
}

// TestLockDirIgnoresDirectoryNamedLock: state_dir/lock as a directory is the
// partition named lock, not a lock at all. It neither takes part in the legacy
// check nor blocks the run.
func TestLockDirIgnoresDirectoryNamedLock(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, legacyLockName), 0o755); err != nil {
		t.Fatal(err)
	}
	release, err := lockDir(dir)
	if err != nil {
		t.Fatalf("lockDir with a partition directory named %q present: %v", legacyLockName, err)
	}
	release()

	if fi, err := os.Stat(filepath.Join(dir, legacyLockName)); err != nil || !fi.IsDir() {
		t.Errorf("%q after the run: stat = %v, want it to remain the directory it was", legacyLockName, err)
	}
}
