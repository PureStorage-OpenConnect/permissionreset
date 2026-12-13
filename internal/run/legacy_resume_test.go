package run

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/checkpoint"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/spec"
)

// writeLegacyCheckpoint writes a checkpoint file whose header carries the
// pre-binding-v2 hash for exactly the binding this test's run would compute
// (spec path, root, protocol, tool version, effective excludes), plus the
// completed directories named in done. A completed directory is recorded
// through the exported completion API, so the file is byte-identical to one
// the tool wrote before --one-filesystem joined the binding.
func writeLegacyCheckpoint(t *testing.T, specPath, root string, s *spec.Spec, excludes, done []string) string {
	t.Helper()
	// The run hashes handoff.binding(effectiveExcludes, anchored=false,
	// excludeRoot=root); with no handoff and no anchoring that is exactly
	// effectiveExcludes, and with no spec excludes that is MergeExcludes of
	// the flag list alone.
	binding := spec.MergeExcludes(nil, excludes)
	legacyHash, err := checkpoint.LegacyRunHash(specPath, root, s.Protocol, "", binding)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ckpt")
	c, err := checkpoint.Open(path, legacyHash, false)
	if err != nil {
		t.Fatalf("write legacy checkpoint: %v", err)
	}
	for _, d := range done {
		c.RegisterDir(d, 0)
		c.DirApplyDone(d)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("close legacy checkpoint: %v", err)
	}
	return path
}

// TestResumeLegacyCheckpointRefusedWithOneFilesystem: a checkpoint written
// before --one-filesystem was part of the binding cannot say which value the
// run used, so resuming it with the flag set is refused.
func TestResumeLegacyCheckpointRefusedWithOneFilesystem(t *testing.T) {
	root := handoffTree(t)
	specPath, s := writeSpec(t, posixSpec)
	ckpt := writeLegacyCheckpoint(t, specPath, root, s, nil, nil)
	cfg := Config{
		Root: root, SpecPath: specPath, Spec: s, Transport: "kernel", Workers: 2, BatchSize: 1,
		Apply: true, Quiet: true, CheckpointPath: ckpt, Resume: true, OneFilesystem: true,
	}
	var out, errOut strings.Builder
	cfg.ErrOut = &errOut
	if _, err := Run(context.Background(), cfg, &out); err == nil || !strings.Contains(errOut.String(), "before --one-filesystem was part of the run binding") {
		t.Fatalf("resume of legacy checkpoint with --one-filesystem: err=%v stderr=%q, want a refusal naming the flag", err, errOut.String())
	}
}

// TestResumeLegacyCheckpointAcceptedWithoutOneFilesystem: without the flag the
// legacy checkpoint means what it always did, so it opens and the completed
// directories it recorded are skipped rather than re-fixed.
func TestResumeLegacyCheckpointAcceptedWithoutOneFilesystem(t *testing.T) {
	root := handoffTree(t)
	specPath, s := writeSpec(t, posixSpec)
	// handoffTree writes a/x.txt 0600; the spec wants 0644. If the resumed run
	// honors the legacy checkpoint's record that a/ is complete, x.txt is
	// never revisited and keeps its 0600 mode.
	ckpt := writeLegacyCheckpoint(t, specPath, root, s, nil, []string{filepath.Join(root, "a")})
	cfg := Config{
		Root: root, SpecPath: specPath, Spec: s, Transport: "kernel", Workers: 2, BatchSize: 1,
		Apply: true, Quiet: true, CheckpointPath: ckpt, Resume: true,
	}
	var out, errOut strings.Builder
	cfg.ErrOut = &errOut
	if _, err := Run(context.Background(), cfg, &out); err != nil {
		t.Fatalf("resume of legacy checkpoint without --one-filesystem: %v\n%s", err, errOut.String())
	}
	if got := modeOf(t, filepath.Join(root, "a/x.txt")); got != 0o600 {
		t.Errorf("a/x.txt mode = %o, want 0600: the legacy checkpoint's completed directory was not skipped", got)
	}
}

// TestResumeLegacyCheckpointBindsExcludes: the legacy hash covers the
// effective exclude list too, so a legacy checkpoint only resumes when the
// excludes match exactly.
func TestResumeLegacyCheckpointBindsExcludes(t *testing.T) {
	root := handoffTree(t)
	specPath, s := writeSpec(t, posixSpec)

	t.Run("same excludes accepted", func(t *testing.T) {
		ckpt := writeLegacyCheckpoint(t, specPath, root, s, []string{"*.tmp"}, []string{filepath.Join(root, "a")})
		var out, errOut strings.Builder
		cfg := Config{
			Root: root, SpecPath: specPath, Spec: s, Transport: "kernel", Workers: 2, BatchSize: 1,
			Apply: true, Quiet: true, CheckpointPath: ckpt, Resume: true,
			Exclude: []string{"*.tmp"}, ErrOut: &errOut,
		}
		if _, err := Run(context.Background(), cfg, &out); err != nil {
			t.Fatalf("resume with matching excludes: %v\n%s", err, errOut.String())
		}
		if got := modeOf(t, filepath.Join(root, "a/x.txt")); got != 0o600 {
			t.Errorf("a/x.txt mode = %o, want 0600: the legacy checkpoint's completed directory was not skipped", got)
		}
	})

	t.Run("different excludes refused", func(t *testing.T) {
		ckpt := writeLegacyCheckpoint(t, specPath, root, s, []string{"*.tmp"}, []string{filepath.Join(root, "a")})
		var out, errOut strings.Builder
		cfg := Config{
			Root: root, SpecPath: specPath, Spec: s, Transport: "kernel", Workers: 2, BatchSize: 1,
			Apply: true, Quiet: true, CheckpointPath: ckpt, Resume: true,
			Exclude: []string{"*.log"}, ErrOut: &errOut,
		}
		if _, err := Run(context.Background(), cfg, &out); err == nil || !strings.Contains(errOut.String(), "run binding changed") {
			t.Fatalf("resume with changed excludes: err=%v stderr=%q, want a binding refusal", err, errOut.String())
		}
	})
}
