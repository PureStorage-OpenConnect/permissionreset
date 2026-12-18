//go:build windows

package filelock

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// LockFileEx flags, spelled out here so the lock's semantics are readable at
// the call that depends on them.
const (
	lockfileFailImmediately = 0x00000001
	lockfileExclusiveLock   = 0x00000002
)

// lockAll is the whole file at LockFileEx's granularity: offset 0 for the
// maximum length, which locks every byte that exists and every byte that will.
var lockAll = struct{ low, high uint32 }{0xFFFFFFFF, 0xFFFFFFFF}

// lockFile takes an exclusive, immediate (non-blocking) LockFileEx on f. A held
// lock reports ERROR_LOCK_VIOLATION or ERROR_SHARING_VIOLATION, translated into
// an ErrLocked-wrapped error so callers key on the sentinel, not the errno.
func lockFile(f *os.File) error {
	ovl := &windows.Overlapped{}
	err := windows.LockFileEx(windows.Handle(f.Fd()),
		lockfileFailImmediately|lockfileExclusiveLock, 0, lockAll.low, lockAll.high, ovl)
	if err == nil {
		return nil
	}
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) || errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		return fmt.Errorf("%w (LockFileEx %s)", ErrLocked, f.Name())
	}
	return err
}

// unlockFile drops the lock lockFile took, best effort: closing the only handle
// releases its locks at exit regardless.
func unlockFile(f *os.File) {
	ovl := &windows.Overlapped{}
	_ = windows.UnlockFileEx(windows.Handle(f.Fd()), 0, lockAll.low, lockAll.high, ovl)
}
