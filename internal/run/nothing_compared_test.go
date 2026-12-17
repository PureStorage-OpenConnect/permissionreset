package run

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// nothingComparedPosixSpec: the default {} says nothing about any object, and
// the one rule's pattern can never match this tree, so every enumerated
// object lands on the constraint-free default and no comparison happens.
const nothingComparedPosixSpec = "protocol: posix\ndefault: {}\nrules:\n" +
	"  - match:\n      type: file\n      pattern: \"nomatch-zqx*\"\n    mode: \"0600\"\n"

// TestValidateNothingComparedOnNoConstraintTree: a clean --validate that
// compared nothing -- every object unconstrained -- returns no error (it is
// not a failure) but sets the field the command maps to exit code 4, and
// still prints the warning line. The field and the warning must agree:
// automation reading 4 and an operator reading the terminal have to be
// looking at one verdict.
func TestValidateNothingComparedOnNoConstraintTree(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	specPath, loadedSpec := writeSpec(t, nothingComparedPosixSpec)

	var out strings.Builder
	res, err := Run(context.Background(), Config{
		Root: root, SpecPath: specPath, Spec: loadedSpec,
		Transport: "kernel", Workers: 1, BatchSize: 1,
		Validate: true, Quiet: true,
	}, &out)
	if err != nil {
		t.Fatalf("a zero-comparison validate is not a failure: %v (out=%s)", err, out.String())
	}
	if !res.NothingCompared {
		t.Errorf("NothingCompared = false, want true (Match=%d Mismatch=%d NoConstraint=%d)",
			res.MatchCount, res.MismatchCount, res.NoConstraintCount)
	}
	if res.MatchCount != 0 || res.MismatchCount != 0 {
		t.Errorf("Match/Mismatch = %d/%d, want 0/0", res.MatchCount, res.MismatchCount)
	}
	if !strings.Contains(out.String(), "WARNING:    no objects were compared") {
		t.Errorf("summary missing the no-comparisons warning:\n%s", out.String())
	}
}

// TestValidateNothingComparedOnEmptyTree: the empty-tree case the warning
// stays silent about -- with nothing enumerated there is no rule to blame --
// still compared nothing, so the field must still be true; the command's
// exit 4 is what tells a script the tree was never checked.
func TestValidateNothingComparedOnEmptyTree(t *testing.T) {
	specPath, loadedSpec := writeSpec(t, nothingComparedPosixSpec)

	var out strings.Builder
	res, err := Run(context.Background(), Config{
		Root: t.TempDir(), SpecPath: specPath, Spec: loadedSpec,
		Transport: "kernel", Workers: 1, BatchSize: 1,
		Validate: true, Quiet: true,
	}, &out)
	if err != nil {
		t.Fatalf("Run: %v (out=%s)", err, out.String())
	}
	if !res.NothingCompared {
		t.Errorf("NothingCompared = false on an empty tree, want true (Match=%d Mismatch=%d Enumerated=%d)",
			res.MatchCount, res.MismatchCount, res.Stats.Enumerated)
	}
}

// TestValidateComparesKeepsNothingComparedFalse: the clean run that did
// compare objects must not read as zero-comparison. One file matches its
// rule (MatchCount 1); the root directory lands on the constraint-free
// default, which is what keeps a partly constrained spec honest.
func TestValidateComparesKeepsNothingComparedFalse(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	specPath, loadedSpec := writeSpec(t, "protocol: posix\ndefault: {}\nrules:\n"+
		"  - match:\n      type: file\n    mode: \"0644\"\n")

	var out strings.Builder
	res, err := Run(context.Background(), Config{
		Root: root, SpecPath: specPath, Spec: loadedSpec,
		Transport: "kernel", Workers: 1, BatchSize: 1,
		Validate: true, Quiet: true,
	}, &out)
	if err != nil {
		t.Fatalf("Run: %v (out=%s)", err, out.String())
	}
	if res.NothingCompared {
		t.Errorf("NothingCompared = true although MatchCount = %d", res.MatchCount)
	}
}

// TestValidateMismatchKeepsNothingComparedFalse: a mismatched validate
// returns its error and must not also carry the zero-comparison flag -- the
// run did compare, and found problems. exitCodeForResult would let the
// error's exit 1 through anyway, but the field must not lie on its own.
func TestValidateMismatchKeepsNothingComparedFalse(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	specPath, loadedSpec := writeSpec(t, "protocol: posix\ndefault: {}\nrules:\n"+
		"  - match:\n      type: file\n    mode: \"0644\"\n")

	var out strings.Builder
	res, err := Run(context.Background(), Config{
		Root: root, SpecPath: specPath, Spec: loadedSpec,
		Transport: "kernel", Workers: 1, BatchSize: 1,
		Validate: true, Quiet: true,
	}, &out)
	if err == nil {
		t.Fatalf("want an error on a mismatched validate (out=%s)", out.String())
	}
	if res.NothingCompared {
		t.Error("a run that compared and mismatched must not claim NothingCompared")
	}
}

// TestDryRunNeverSetsNothingCompared: the field is a validate verdict. A dry
// run over the same zero-comparison tree that a --validate would exit 4 on
// keeps it false -- dry run and apply keep their existing exit codes.
func TestDryRunNeverSetsNothingCompared(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	specPath, loadedSpec := writeSpec(t, nothingComparedPosixSpec)

	var out strings.Builder
	res, err := Run(context.Background(), Config{
		Root: root, SpecPath: specPath, Spec: loadedSpec,
		Transport: "kernel", Workers: 1, BatchSize: 1,
		DryRun: true, Quiet: true,
	}, &out)
	if err != nil {
		t.Fatalf("Run: %v (out=%s)", err, out.String())
	}
	if res.NothingCompared {
		t.Error("NothingCompared must stay false on a dry run")
	}
}
