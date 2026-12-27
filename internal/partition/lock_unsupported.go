//go:build !unix && !windows

package partition

import (
	"errors"
	"os"
)

// PlatformSupported reports whether partitioned runs work on this platform.
// Only Unix and Windows have a partition state lock; the driver refuses before
// any state is created.
func PlatformSupported() error {
	return errors.New("partition state locking is not available on this platform; partitioned runs are not supported here")
}

// flockExclusive and flockRelease exist so the package compiles: callers
// cannot reach them, because PlatformSupported refuses the driver first. The
// error is deliberately NOT the EWOULDBLOCK contention error, so a call that
// slips past would read as a lock failure, not as "another partitioned run
// holds it" against an empty state directory.
func flockExclusive(f *os.File) error {
	return errors.New("partition state locking is not available on this platform")
}

// flockRelease matches flockExclusive: nothing to release.
func flockRelease(f *os.File) {}
