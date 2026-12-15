//go:build !unix

package partition

import (
	"errors"
	"os"
)

// PlatformSupported reports whether partitioned runs work on this platform.
// Partitioned runs are refused up front on !unix: the driver's state directory,
// the lock below, and the local walkers the jobs run all need a Unix client,
// and a Windows state path would get host path semantics the manifest's slash
// roots do not share. Execute calls this before it creates any state.
func PlatformSupported() error {
	return errors.New("partitioned runs are not supported on this platform yet; they need a Unix client")
}

// flockExclusive is the !unix twin of the Flock call in lock_unix.go. Nothing
// here takes a lock that does not exist: !unix callers never reach it, because
// PlatformSupported refuses the driver first. The error is deliberately NOT
// the EWOULDBLOCK contention error, so a call that slips past would read as a
// lock failure, not as "another partitioned run holds it" against an empty
// state directory.
func flockExclusive(f *os.File) error {
	return errors.New("partition state locking is not available on this platform")
}

// flockRelease matches flockExclusive: nothing to release.
func flockRelease(f *os.File) {}
