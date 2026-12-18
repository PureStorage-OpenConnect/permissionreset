//go:build unix

package main

// Unix-shaped refusals of the machine-wide apply lock (review item 5/6): the
// path must never be opened THROUGH a symlink and a non-regular file must not
// be locked, a permission refusal fails the apply closed with the plain
// sentence, and none of it may touch what a planted path points at.

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestApplyLockRefusesSymlinkAndLeavesTargetUntouched(t *testing.T) {
	mach := t.TempDir()
	outside := t.TempDir()
	target := filepath.Join(outside, "victim")
	if err := os.WriteFile(target, []byte("do not touch"), 0o640); err != nil {
		t.Fatal(err)
	}
	link := lockPathIn(mach)
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create a symlink in this environment: %v", err)
	}
	useMachineLockDir(t, mach)

	_, err := acquireApplyLock()
	if err == nil {
		t.Fatal("acquire through a symlinked lock path = nil, want the fail-closed refusal")
	}
	if !strings.Contains(err.Error(), errLockUnverifiedPrefix) {
		t.Errorf("refusal = %q, want it to start with %q", err, errLockUnverifiedPrefix)
	}
	// The symlink is never followed: its target keeps its mode (an O_CREAT
	// open that followed the link could have chmod'd straight through it).
	info, statErr := os.Lstat(target)
	if statErr != nil {
		t.Fatal(statErr)
	}
	if info.Mode().Perm() != 0o640 {
		t.Errorf("symlink target mode = %o, want the untouched 0640", info.Mode().Perm())
	}
	if li, lerr := os.Lstat(link); lerr != nil || li.Mode()&os.ModeSymlink == 0 {
		t.Error("the refusal replaced or followed the planted symlink")
	}
}

func TestApplyLockRefusesNonRegularFile(t *testing.T) {
	mach := t.TempDir()
	path := lockPathIn(mach)
	if err := syscall.Mkfifo(path, 0o666); err != nil {
		t.Skipf("cannot create a FIFO in this environment: %v", err)
	}
	useMachineLockDir(t, mach)

	// A FIFO opens for read-write only by waiting for a writer -- the
	// O_NONBLOCK open and the Stat-on-the-handle check exist so this path is
	// REFUSED, promptly and as a regular-file complaint, instead of parking
	// the apply.
	release, err := acquireApplyLock()
	if err == nil {
		_ = release()
		t.Fatal("acquire on a FIFO lock path = nil, want the fail-closed refusal")
	}
	if !strings.Contains(err.Error(), errLockUnverifiedPrefix) {
		t.Errorf("refusal = %q, want it to start with %q", err, errLockUnverifiedPrefix)
	}
}

func TestApplyLockRefusesPermissionDeniedPlainly(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores file permissions; the refusal cannot be reproduced")
	}
	mach := t.TempDir()
	path := lockPathIn(mach)
	// Owned by us but read-only for everyone: the create-exclusive open sees
	// ErrExist, and the follow-up O_RDWR open is refused on permission --
	// exactly the case that must NOT become a fallback.
	if err := os.WriteFile(path, []byte("locked"), 0o444); err != nil {
		t.Fatal(err)
	}
	useMachineLockDir(t, mach)

	_, err := acquireApplyLock()
	if err == nil {
		t.Fatal("acquire on a permission-refused lock path = nil, want the fail-closed refusal")
	}
	if !strings.Contains(err.Error(), errLockUnverifiedPrefix) {
		t.Errorf("refusal = %q, want the plain fail-closed sentence %q at its front", err, errLockUnverifiedPrefix)
	}
	if !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("refusal = %q, want the plain permission reason carried through", err)
	}
}
