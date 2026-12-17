//go:build windows

package partition

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// TestLockDirContentionWindows pins the Windows lock seam: two lockDir attempts
// on one state directory are refused with the same contention error the Unix
// Flock path produces, so two drivers on one state directory read as "another
// partitioned run holds it" and never as a platform failure.
func TestLockDirContentionWindows(t *testing.T) {
	dir := t.TempDir()
	release, err := lockDir(dir)
	if err != nil {
		t.Fatalf("first lockDir: %v", err)
	}
	t.Cleanup(release)

	_, err = lockDir(dir)
	if err == nil {
		t.Fatal("second lockDir on a held state directory: want contention refusal")
	}
	if !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Errorf("contention err = %v, want it to wrap syscall.EWOULDBLOCK", err)
	}
	if !strings.Contains(err.Error(), "another partitioned run holds") {
		t.Errorf("contention err = %v, want the shared two-drivers message", err)
	}
}

// TestLockDirReleaseWindows pins that a released lock can be taken again.
func TestLockDirReleaseWindows(t *testing.T) {
	dir := t.TempDir()
	release, err := lockDir(dir)
	if err != nil {
		t.Fatalf("first lockDir: %v", err)
	}
	release()

	release2, err := lockDir(dir)
	if err != nil {
		t.Fatalf("lockDir after release: %v", err)
	}
	defer release2()

	if _, err := os.Stat(filepath.Join(dir, lockName)); err != nil {
		t.Errorf("lock file %s: %v", lockName, err)
	}
}
