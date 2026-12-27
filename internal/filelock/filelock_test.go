package filelock

import (
	"errors"
	"path/filepath"
	"testing"
)

// TestTryLockSecondHolderRefused: a second TryLock on the same path is refused
// with ErrLocked while the first holder keeps it, and succeeds once the first
// releases. flock and LockFileEx are both per-open-file-description, so two
// handles in one process contend exactly as two processes would -- this is the
// "second holder" the GUI apply lock relies on, exercised against the real
// syscall.
func TestTryLockSecondHolderRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".permissionreset-apply.lock")

	first, err := TryLock(path)
	if err != nil {
		t.Fatalf("first TryLock: %v", err)
	}

	second, err := TryLock(path)
	if err == nil {
		first.Close()
		second.Close()
		t.Fatal("second TryLock succeeded while the first holder still held the lock")
	}
	if !errors.Is(err, ErrLocked) {
		t.Fatalf("second TryLock error = %v, want it to match ErrLocked", err)
	}
	if second != nil {
		second.Close()
		t.Fatal("a refused TryLock returned a Lock that must be closed")
	}

	if err := first.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}

	third, err := TryLock(path)
	if err != nil {
		t.Fatalf("TryLock after the holder released: %v", err)
	}
	if err := third.Close(); err != nil {
		t.Fatalf("third Close: %v", err)
	}
}

// TestCloseIsIdempotentAndNilSafe: a Lock the caller closes twice, and the nil
// Lock, must not panic or error -- the apply's release path runs exactly once
// but a defensive double-close must be harmless.
func TestCloseIsIdempotentAndNilSafe(t *testing.T) {
	var nilLock *Lock
	if err := nilLock.Close(); err != nil {
		t.Fatalf("nil Lock.Close: %v", err)
	}
	path := filepath.Join(t.TempDir(), "apply.lock")
	l, err := TryLock(path)
	if err != nil {
		t.Fatalf("TryLock: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	// The lock is free again after Close, so a fresh holder takes it.
	l2, err := TryLock(path)
	if err != nil {
		t.Fatalf("TryLock after idempotent Close: %v", err)
	}
	if err := l2.Close(); err != nil {
		t.Fatalf("l2 Close: %v", err)
	}
}
