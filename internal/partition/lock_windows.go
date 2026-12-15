//go:build windows

package partition

import (
	"errors"
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

// PlatformSupported reports whether partitioned runs work on this platform.
// Windows does: the state directory is locked with LockFileEx, so two
// partitioned runs on one state directory are refused exactly as on Unix.
// There is no native Windows run or qualification yet.
func PlatformSupported() error { return nil }

// LockFileEx flags. Defined here rather than taken from the windows package
// so the lock semantics are readable at the call that depends on them.
const (
	lockfileFailImmediately = 0x00000001
	lockfileExclusiveLock   = 0x00000002
)

// lockAll is the whole file at LockFileEx's granularity: offset 0 and the
// maximum length, which locks every byte that exists and every byte that will.
var lockAll = struct{ low, high uint32 }{0xFFFFFFFF, 0xFFFFFFFF}

// flockExclusive takes an exclusive, non-blocking lock on f. lockDir's refusal
// on contention (state.go: two drivers on one state directory) is keyed on
// syscall.EWOULDBLOCK, which this returns wrapped: LockFileEx reports a held
// lock as ERROR_LOCK_VIOLATION, so that error is translated to the same
// contention error the Unix Flock call produces.
func flockExclusive(f *os.File) error {
	// A zero Overlapped is offset 0; the length is the whole file.
	ovl := &windows.Overlapped{}
	err := windows.LockFileEx(windows.Handle(f.Fd()),
		lockfileFailImmediately|lockfileExclusiveLock, 0, lockAll.low, lockAll.high, ovl)
	if err == nil {
		return nil
	}
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) || errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		return fmt.Errorf("lock is held by another process: %w", syscall.EWOULDBLOCK)
	}
	return err
}

// flockRelease drops the lock flockExclusive took.
func flockRelease(f *os.File) {
	ovl := &windows.Overlapped{}
	// Best effort, like the Unix LOCK_UN: a process holding the only handle
	// releases its locks at exit regardless.
	_ = windows.UnlockFileEx(windows.Handle(f.Fd()), 0, lockAll.low, lockAll.high, ovl)
}
