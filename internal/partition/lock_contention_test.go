//go:build unix || windows

package partition

import (
	"errors"
	"strings"
	"syscall"
	"testing"
)

// TestLockDirContentionWrapsCause pins that the operator-facing "another
// partitioned run holds" refusal keeps the contention error underneath it.
// A caller that branches on the contention -- errors.Is(err,
// syscall.EWOULDBLOCK), which is what lock_windows_test.go checks from the
// Windows side and what a retry driver would check from anywhere -- must
// still see the cause through lockDir's message. Real contention is the
// test: flock (and LockFileEx) lock per open file description, so a second
// lockDir on the same state directory in this same process gets the same
// EWOULDBLOCK a second driver would, no seam surgery needed.
func TestLockDirContentionWrapsCause(t *testing.T) {
	dir := t.TempDir()
	release, err := lockDir(dir)
	if err != nil {
		t.Fatalf("first lockDir: %v", err)
	}
	t.Cleanup(release)

	_, err = lockDir(dir)
	if err == nil {
		t.Fatal("second lockDir on a held state directory = nil error, want the contention refusal")
	}
	if !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Errorf("contention err = %v (%T), want it to wrap syscall.EWOULDBLOCK so errors.Is finds it", err, err)
	}
	if !strings.Contains(err.Error(), "another partitioned run holds") {
		t.Errorf("contention err = %q, want the shared two-drivers message", err)
	}
}
