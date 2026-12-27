//go:build unix

package partition

import (
	"os"
	"syscall"
)

// PlatformSupported reports whether partitioned runs work on this platform.
// Unix is where they do; Windows locks the state directory with LockFileEx
// (lock_windows.go), and any other platform refuses the driver before any
// state is created (lock_unsupported.go).
func PlatformSupported() error { return nil }

// flockExclusive takes an exclusive, non-blocking advisory lock on f.
// lockDir's refusal on contention (identity.go: two drivers on one state
// directory) is keyed on syscall.EWOULDBLOCK, which this returns wrapped.
func flockExclusive(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}

// flockRelease drops the lock flockExclusive took.
func flockRelease(f *os.File) {
	syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}
