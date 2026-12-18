//go:build !unix && !windows

package filelock

import (
	"errors"
	"os"
)

// lockFile reports that cross-process locking is unavailable here. The error is
// deliberately NOT ErrLocked, so a stray apply reads as "this platform cannot
// lock", not as "another apply holds it" against a lock that was never taken.
func lockFile(f *os.File) error {
	return errors.New("filelock: cross-process apply locking is not available on this platform")
}

// unlockFile matches lockFile: nothing was ever locked, so nothing to release.
func unlockFile(f *os.File) {}
