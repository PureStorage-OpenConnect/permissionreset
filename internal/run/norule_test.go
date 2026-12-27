package run

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestDryRunSummaryCountsNoRuleApart: a dry run over a tree with one file a
// rule covers (and already matches) and one object -- the root directory --
// no rule says anything about must print Skipped 1 and No rule 1 apart. The
// no-rule object was never compared, so folding it into "already correct", as
// earlier releases did, overstated what the run checked. --validate already
// separates its "No constraint" objects the same way.
func TestDryRunSummaryCountsNoRuleApart(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	specPath, loadedSpec := writeSpec(t, `
protocol: posix
default: {}
rules:
  - match:
      type: file
    mode: "0644"
`)

	var out strings.Builder
	res, err := Run(context.Background(), Config{
		Root:      root,
		SpecPath:  specPath,
		Spec:      loadedSpec,
		Transport: "kernel",
		Workers:   1,
		BatchSize: 1,
		DryRun:    true,
		Quiet:     true,
	}, &out)
	if err != nil {
		t.Fatalf("Run: %v (out=%s)", err, out.String())
	}
	if res.Stats.Skipped != 1 || res.Stats.NoRule != 1 {
		t.Errorf("Stats: Skipped=%d NoRule=%d, want 1 and 1 (enumerated %d)",
			res.Stats.Skipped, res.Stats.NoRule, res.Stats.Enumerated)
	}
	if res.Stats.Applied != 0 || res.Stats.Errors != 0 {
		t.Errorf("Stats: Applied=%d Errors=%d, want 0 and 0", res.Stats.Applied, res.Stats.Errors)
	}
	sum := out.String()
	if !strings.Contains(sum, "  Skipped:    1 (already correct)") {
		t.Errorf("summary missing the already-correct line:\n%s", sum)
	}
	if !strings.Contains(sum, "  No rule:    1 (no rule covered these)") {
		t.Errorf("summary missing the no-rule line:\n%s", sum)
	}
}

// TestDryRunSummaryOmitsNoRuleWhenZero: a spec that covers everything prints
// no "No rule" line at all -- the line appears only when something landed on
// a constraint-free default, exactly as --validate's "No constraint" line.
func TestDryRunSummaryOmitsNoRuleWhenZero(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	specPath, loadedSpec := writeSpec(t, posixSpec)

	var out strings.Builder
	res, err := Run(context.Background(), Config{
		Root:      root,
		SpecPath:  specPath,
		Spec:      loadedSpec,
		Transport: "kernel",
		Workers:   1,
		BatchSize: 1,
		DryRun:    true,
		Quiet:     true,
	}, &out)
	if err != nil {
		t.Fatalf("Run: %v (out=%s)", err, out.String())
	}
	if res.Stats.NoRule != 0 {
		t.Errorf("Stats.NoRule = %d, want 0 under a spec that covers everything", res.Stats.NoRule)
	}
	if strings.Contains(out.String(), "No rule") {
		t.Errorf("summary prints a no-rule line for a run with none:\n%s", out.String())
	}
}
