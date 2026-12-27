//go:build windows

package evidence

import "testing"

// On Windows the directory flush must open the directory with write access
// and flush it, instead of failing as os.Open-then-Sync does there.
func TestSyncDirWindowsDirectory(t *testing.T) {
	if err := dirSyncFn(t.TempDir()); err != nil {
		t.Fatalf("dirSyncFn(temp dir) = %v, want nil", err)
	}
}
