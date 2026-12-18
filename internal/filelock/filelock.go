// Package filelock provides a non-blocking, cross-process advisory lock on a
// file. The GUI uses it to serialize applies: two overlapping build-spec
// processes on one machine must not both write ACLs to the same tree, and an
// in-process operation slot cannot see the other process. A local file lock is
// the narrow tool for that -- it excludes other permissionreset processes on the
// same host, nothing more (it cannot exclude another client on the array, which
// the confirm screen discloses separately).
//
// The lock is advisory and non-blocking: TryLock either takes it or returns an
// error that errors.Is matches ErrLocked, never waiting. The lock rides the
// open file description (flock on Unix, LockFileEx on Windows), so it is
// released automatically when the process dies -- a crashed apply does not leave
// the tree permanently locked. Closing the returned Lock releases it early.
//
// Platform support mirrors internal/partition's state lock (flock / LockFileEx /
// refuse-elsewhere); the primitives are kept here rather than reused because
// partition's are unexported and carry partition-specific semantics.
package filelock

import (
	"errors"
	"os"
)

// ErrLocked reports that another process already holds the lock. TryLock wraps
// it on contention, so callers branch with errors.Is(err, ErrLocked) rather than
// matching text.
var ErrLocked = errors.New("another permissionreset apply is running on this machine")

// Lock is an open file held under an exclusive advisory lock. Obtain one from
// TryLock; the zero value holds nothing and Close on it is a no-op.
type Lock struct {
	f *os.File
}

// TryLock opens path (creating it if absent, mode 0600) and takes an exclusive,
// non-blocking lock. On contention it returns an error wrapping ErrLocked and
// leaves no file handle behind. The parent directory must already exist: this
// is a lock, not a directory creator, and silently MkdirAll here would hide a
// misconfigured state path from the caller that owns it. A caller that must
// open the file under stricter rules than this (no symlink following,
// create-exclusive, verify-the-handle) opens it itself and uses TryLockFile.
func TryLock(path string) (*Lock, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	l, err := TryLockFile(f)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return l, nil
}

// TryLockFile takes an exclusive, non-blocking lock on an ALREADY OPEN file,
// riding the same open file description the lock would ride if TryLock had
// opened it. It is the handle-scoped half of TryLock, for callers that own the
// open (O_NOFOLLOW, create-exclusive, regular-file verification on the
// handle) and must lock exactly what they verified -- not a path re-opened
// afterwards, which could name a different file by then. On contention it
// returns an error wrapping ErrLocked; f is NOT closed here either way, the
// caller owns it.
func TryLockFile(f *os.File) (*Lock, error) {
	if err := lockFile(f); err != nil {
		return nil, err
	}
	return &Lock{f: f}, nil
}

// Close releases the lock (if held) and closes the file. It is safe on a nil
// *Lock or an already-closed one.
func (l *Lock) Close() error {
	if l == nil || l.f == nil {
		return nil
	}
	f := l.f
	l.f = nil
	unlockFile(f)
	return f.Close()
}
