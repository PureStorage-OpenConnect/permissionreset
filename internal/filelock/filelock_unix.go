//go:build unix

package filelock

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// lockFile takes an exclusive, non-blocking flock on f. A held lock surfaces as
// EWOULDBLOCK, which is translated into an ErrLocked-wrapped error so callers
// key on the sentinel, not the errno.
func lockFile(f *os.File) error {
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return fmt.Errorf("%w (flock %s)", ErrLocked, f.Name())
		}
		return err
	}
	return nil
}

// unlockFile drops the lock lockFile took, best effort: the handle's close at
// Close (or process exit) releases the lock regardless.
func unlockFile(f *os.File) {
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}
