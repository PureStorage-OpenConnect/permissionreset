package main

// Machine-wide apply lock tests (gui review items 5/6). The rules pinned
// here: the lock lives ONLY in the machine directory (no per-user fallback --
// an unverifiable machine-wide lock FAILS CLOSED with the plain sentence);
// a file this process creates is mode 0666 so every user can contend on it;
// a PRE-EXISTING file keeps its mode exactly (no re-chmod); a second holder
// on the same path answers errApplyLockBusy, releases, and can be re-taken.
// The platform-specific refusals (no-follow open of a symlink, a FIFO, a
// permission-refused open) are in apply_lock_unix_test.go.

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// useMachineLockDir points the machine-lock directory seam at dir for the
// duration of the test.
func useMachineLockDir(t *testing.T, dir string) {
	t.Helper()
	orig := applyMachineLockDir
	applyMachineLockDir = func() (string, error) { return dir, nil }
	t.Cleanup(func() { applyMachineLockDir = orig })
}

func lockPathIn(dir string) string { return filepath.Join(dir, applyLockFile) }

// TestApplyLockCreatedSharedAndReleasable: a freshly created lock file lands
// under the machine directory with mode 0666 (every GUI user must be able to
// open and contend on it, and the creation mode alone is umask-filtered), and
// the per-user state directory is never touched.
func TestApplyLockCreatedSharedAndReleasable(t *testing.T) {
	mach := t.TempDir()
	user := t.TempDir()
	useMachineLockDir(t, filepath.Join(mach, "pr"))

	release, err := acquireApplyLock()
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	info, statErr := os.Stat(lockPathIn(filepath.Join(mach, "pr")))
	if statErr != nil {
		t.Fatalf("the lock file is not under the machine directory: %v", statErr)
	}
	if info.Mode().Perm() != 0o666 {
		t.Errorf("lock file mode = %o, want 0666 so every user on the machine contends on it", info.Mode().Perm())
	}
	if err := release(); err != nil {
		t.Errorf("release: %v", err)
	}
	if _, err := os.Stat(filepath.Join(user, applyLockFile)); err == nil {
		t.Error("the machine-wide lock must never create a per-user lock file")
	}
}

// TestApplyLockSecondHolderRefused: contention is machine-wide on one file --
// a second holder is refused with errApplyLockBusy (not a fallback, not a
// silent wait), and after the first releases the path is takeable again.
func TestApplyLockSecondHolderRefused(t *testing.T) {
	mach := t.TempDir()
	useMachineLockDir(t, mach)

	release, err := acquireApplyLock()
	if err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	if _, err := acquireApplyLock(); !errors.Is(err, errApplyLockBusy) {
		t.Errorf("second acquire = %v, want errApplyLockBusy", err)
	}
	if err := release(); err != nil {
		t.Errorf("release: %v", err)
	}
	rel3, err := acquireApplyLock()
	if err != nil {
		t.Fatalf("re-acquire after release: %v", err)
	}
	_ = rel3()
}

// TestApplyLockKeepsExistingFileMode: an existing lock file opens O_RDWR
// WITHOUT O_CREAT and without any chmod -- this process has no right to
// re-mode a file another user (or an earlier, harder-masked run) left behind.
// The pre-revert code chmod'd every open to 0666; that is what this pins
// against.
func TestApplyLockKeepsExistingFileMode(t *testing.T) {
	mach := t.TempDir()
	path := lockPathIn(mach)
	if err := os.WriteFile(path, []byte("old"), 0o640); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	beforeMode := before.Mode().Perm()

	useMachineLockDir(t, mach)
	release, err := acquireApplyLock()
	if err != nil {
		t.Fatalf("acquire over an existing file: %v", err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if after.Mode().Perm() != beforeMode {
		t.Errorf("existing lock file mode changed %o -> %o; an existing file must be opened without touching its mode", beforeMode, after.Mode().Perm())
	}
	_ = release()
}

// TestApplyLockFailsClosedWhenMachineDirRefused: a machine directory that
// cannot be answered is a REFUSAL with the plain fail-closed sentence -- the
// apply never falls back to a per-user path, and none is created.
func TestApplyLockFailsClosedWhenMachineDirRefused(t *testing.T) {
	// The per-user state dir stands in for "somewhere a fallback COULD have
	// been written": defaultAcquireApplyLock no longer takes a user directory
	// at all, so this asserts the old fallback path stayed dead -- including
	// the StartApply wiring that used to pass scanStateDir() to the seam.
	user := t.TempDir()
	origDir := applyMachineLockDir
	origState := scanStateDir
	applyMachineLockDir = func() (string, error) { return "", errors.New("the ProgramData environment variable is not set") }
	scanStateDir = func() string { return user }
	t.Cleanup(func() { applyMachineLockDir = origDir; scanStateDir = origState })

	_, err := acquireApplyLock()
	if err == nil {
		t.Fatal("acquire with a refused machine directory = nil, want the fail-closed refusal")
	}
	if !strings.Contains(err.Error(), errLockUnverifiedPrefix) {
		t.Errorf("refusal = %q, want it to start with %q", err, errLockUnverifiedPrefix)
	}
	if !strings.Contains(err.Error(), "ProgramData") {
		t.Errorf("refusal = %q, want the underlying reason carried through", err)
	}
	if _, statErr := os.Stat(filepath.Join(user, applyLockFile)); statErr == nil {
		t.Error("the refusal created a per-user fallback lock -- there is no fallback any more")
	}
}
