package checkpoint

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// legacyFixture writes a checkpoint file whose header carries the
// pre-binding-v2 hash, the byte stream the tool produced before
// --one-filesystem joined the binding, plus one completion record for dirPath.
func legacyFixture(t *testing.T, dirPath string) (path string, legacyHash, newHash [32]byte) {
	t.Helper()
	dir := t.TempDir()
	specPath := filepath.Join(dir, "spec.yaml")
	if err := os.WriteFile(specPath, []byte("protocol: posix\n"), 0644); err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(dir, "ckpt")
	legacyHash, err := LegacyRunHash(specPath, "/tgt", "posix", "v1", nil)
	if err != nil {
		t.Fatal(err)
	}
	newHash, err = RunHash(specPath, "/tgt", "posix", "v1", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Open(path, legacyHash, false)
	if err != nil {
		t.Fatalf("write legacy checkpoint: %v", err)
	}
	c.markComplete(dirPath)
	if err := c.Close(); err != nil {
		t.Fatalf("close legacy checkpoint: %v", err)
	}
	return path, legacyHash, newHash
}

func TestResumeLegacyCheckpointRefusedWithOneFilesystem(t *testing.T) {
	path, legacyHash, newHash := legacyFixture(t, "/tgt/a")
	_, err := OpenResume(path, newHash, legacyHash, false, true)
	if !errors.Is(err, ErrLegacyOneFilesystem) {
		t.Fatalf("resume of legacy checkpoint with --one-filesystem: err = %v, want ErrLegacyOneFilesystem", err)
	}
	if !strings.Contains(err.Error(), "cannot be resumed with --one-filesystem") {
		t.Errorf("error %q does not mention --one-filesystem", err)
	}
}

func TestResumeLegacyCheckpointAcceptedWithoutOneFilesystem(t *testing.T) {
	path, legacyHash, newHash := legacyFixture(t, "/tgt/a")
	c, err := OpenResume(path, newHash, legacyHash, true, true)
	if err != nil {
		t.Fatalf("resume of legacy checkpoint without --one-filesystem: %v", err)
	}
	defer c.Close()
	if got := c.DirCompleted("/tgt/a"); !got {
		t.Error("completion recorded under the legacy header was not restored")
	}
	if c.CompletedCount() != 1 {
		t.Errorf("CompletedCount = %d, want 1", c.CompletedCount())
	}
}

func TestLegacyRunHashMatchesTheOldByteStream(t *testing.T) {
	// The pre-binding-v2 byte stream: spec bytes, \x00, target, \x00,
	// protocol, \x00, toolVersion, then \x00+pattern per exclude. No prefix,
	// no one-filesystem field.
	dir := t.TempDir()
	specPath := filepath.Join(dir, "spec.yaml")
	if err := os.WriteFile(specPath, []byte("S"), 0644); err != nil {
		t.Fatal(err)
	}
	legacy, err := LegacyRunHash(specPath, "/tgt", "posix", "v1", []string{"*.tmp"})
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256([]byte("S\x00/tgt\x00posix\x00v1\x00*.tmp"))
	if legacy != want {
		t.Errorf("LegacyRunHash = %x, want %x", legacy, want)
	}
}
