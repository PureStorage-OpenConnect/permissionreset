package evidence

import "testing"

// syncDir must flush a real directory without error, on every platform the
// repair engine builds for (the Windows build runs
// TestSyncDirWindowsDirectory; these two run on Unix).
func TestSyncDirFlushesRealDirectory(t *testing.T) {
	if err := dirSyncFn(t.TempDir()); err != nil {
		t.Fatalf("dirSyncFn(temp dir) = %v, want nil", err)
	}
}

func TestSyncDirMissingDirectoryErrors(t *testing.T) {
	if err := dirSyncFn(t.TempDir() + "/missing"); err == nil {
		t.Fatal("dirSyncFn(missing dir) = nil, want error")
	}
}
