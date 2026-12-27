//go:build unix

package partition

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Unix-only because Windows refuses to rename away or replace the open swap
// file used by this fixture. The other lock-handle cases remain cross-platform.
// TestLockDirReplacedLegacyInodeIsStillJoined is the race the handle
// comparison closes. The two names start as hard links to one inode; the
// legacy NAME is then replaced -- between lockDir's stat of the name and the
// open that follows it -- by a different inode that an older-release run
// holds flocked. A stat-based same-inode check answers "same inode, skip the
// legacy join" from facts that describe the inode the open will NOT reach,
// and the held replacement is silently joined by nobody: two runs, one state
// dir. Comparing the handles makes the skip decision about the inode the open
// actually landed on -- which here is the held replacement, so the attempt is
// refused.
func TestLockDirReplacedLegacyInodeIsStillJoined(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, legacyLockName)
	newLock := filepath.Join(dir, lockName)
	swap := filepath.Join(dir, "swap-inode")

	// The "older release" holds its own inode, parked out of the way under
	// swap's name; the replacement lands on the legacy path mid-call.
	sb, err := os.OpenFile(swap, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer sb.Close()
	if err := flockExclusive(sb); err != nil {
		t.Fatalf("taking the older release's lock: %v", err)
	}

	lb, err := os.OpenFile(legacy, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	lb.Close()
	if err := os.Link(legacy, newLock); err != nil {
		t.Skipf("hard links unavailable on this filesystem: %v", err)
	}

	// Fire the replacement after the first stat of the legacy name returns:
	// exactly the point where a stat-derived answer stops describing the file
	// the open reaches.
	prev := statPath
	swapped := false
	statPath = func(p string) (os.FileInfo, error) {
		fi, statErr := prev(p)
		if !swapped && p == legacy && statErr == nil {
			swapped = true
			if err := os.Rename(legacy, filepath.Join(dir, "old-legacy")); err != nil {
				t.Errorf("replacement rename: %v", err)
			}
			if err := os.Rename(swap, legacy); err != nil {
				t.Errorf("replacement rename: %v", err)
			}
		}
		return fi, statErr
	}
	t.Cleanup(func() { statPath = prev })

	_, err = lockDir(dir)
	if err == nil {
		t.Fatal("lockDir succeeded while an older release holds the inode the legacy name now carries: the stat-based skip joined nobody")
	}
	if !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Errorf("replaced-inode refusal = %v, want it to wrap syscall.EWOULDBLOCK", err)
	}
	if !strings.Contains(err.Error(), legacy) {
		t.Errorf("replaced-inode refusal = %q, want it to name %s", err, legacy)
	}
}
