package run

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/spec"
)

// The GUI's apply step runs the engine with Compare on (design
// docs/design-gui-linear-flow.md section 7), and its summary screen reuses the
// CLI's wording. Both halves of that contract pin here: a Compare apply over an
// already-correct tree reports everything Skipped and nothing Applied, and the
// no-compare honesty note rides only on a real apply that runs without
// --compare, where every object a rule covers is rewritten whatever it holds.
//
// The tree is a tmpdir and the spec is a posix one, same as norule_test.go:
// tmpdir filesystems carry no NFSv4 ACL xattr, so the nfsv4 compare path is
// covered at the apply level instead, with a fake transport
// (internal/apply's TestApplyKeepDACLCompareSkipsSecondRun and the
// ACLEqualIdent compare tests).

// correctTree builds root with two files already at 0644 and a spec that
// constrains only files, so every covered object already matches (the root
// directory is a no-rule object, counted apart from Skipped).
func correctTree(t *testing.T) (string, string, *spec.Spec) {
	t.Helper()
	root := t.TempDir()
	for _, name := range []string{"a", "b"} {
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	specPath, loadedSpec := writeSpec(t, `
protocol: posix
default: {}
rules:
  - match:
      type: file
    mode: "0644"
`)
	return root, specPath, loadedSpec
}

func TestCompareApplyOverCorrectTreeCountsSkippedNotApplied(t *testing.T) {
	root, specPath, loadedSpec := correctTree(t)

	var out strings.Builder
	res, err := Run(context.Background(), Config{
		Root:      root,
		SpecPath:  specPath,
		Spec:      loadedSpec,
		Transport: "kernel",
		Workers:   1,
		BatchSize: 1,
		Apply:     true,
		Compare:   true,
		Quiet:     true,
	}, &out)
	if err != nil {
		t.Fatalf("Run: %v (out=%s)", err, out.String())
	}
	if res.Stats.Applied != 0 {
		t.Errorf("Applied = %d, want 0 (every object already matched)", res.Stats.Applied)
	}
	if res.Stats.Skipped != 2 {
		t.Errorf("Skipped = %d, want 2 (the two already-correct files)", res.Stats.Skipped)
	}
	if res.Stats.NoRule != 1 {
		t.Errorf("NoRule = %d, want 1 (the root directory, default {})", res.Stats.NoRule)
	}
	sum := out.String()
	if !strings.Contains(sum, "  Applied:    0\n") {
		t.Errorf("summary missing the pinned Applied line:\n%s", sum)
	}
	if !strings.Contains(sum, "  Skipped:    2 (already correct)") {
		t.Errorf("summary missing the already-correct line:\n%s", sum)
	}
	if strings.Contains(sum, "no --compare") {
		t.Errorf("summary carries the no-compare note on a --compare run:\n%s", sum)
	}
}

func TestNoCompareNoteRidesOnlyOnRealApplyWithoutCompare(t *testing.T) {
	const note = "  (no --compare: every object is rewritten, including ones already correct)"

	noteFor := func(t *testing.T, apply, compare, dryRun bool) string {
		t.Helper()
		root, specPath, loadedSpec := correctTree(t)
		var out strings.Builder
		_, err := Run(context.Background(), Config{
			Root:      root,
			SpecPath:  specPath,
			Spec:      loadedSpec,
			Transport: "kernel",
			Workers:   1,
			BatchSize: 1,
			Apply:     apply,
			Compare:   compare,
			DryRun:    dryRun,
			Quiet:     true,
		}, &out)
		if err != nil {
			t.Fatalf("Run(apply=%v compare=%v dry=%v): %v", apply, compare, dryRun, err)
		}
		return out.String()
	}

	// Real apply, no compare: the note prints, directly under the pinned
	// Applied line.
	sum := noteFor(t, true, false, false)
	if !strings.Contains(sum, note+"\n") {
		t.Errorf("real apply without --compare missing the note:\n%s", sum)
	}
	if i, j := strings.Index(sum, "  Applied:    "), strings.Index(sum, note); i < 0 || j < 0 || j != i+len("  Applied:    0\n") {
		t.Errorf("note must sit directly under the Applied line:\n%s", sum)
	}

	// Real apply with compare: nothing added (the test above pins the
	// counts; this pins the line).
	if sum := noteFor(t, true, true, false); strings.Contains(sum, note) {
		t.Errorf("--compare apply must not print the note:\n%s", sum)
	}

	// Dry run (Compare off): no write happens, so the note would overstate.
	if sum := noteFor(t, false, false, true); strings.Contains(sum, note) {
		t.Errorf("dry run must not print the note:\n%s", sum)
	}
}
