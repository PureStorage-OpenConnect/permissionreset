package scan

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// A scan whose spec never compared anything must not read as green: the
// verdict is the new nothing-compared value, the reason rides in
// Warnings (and through JSON into the persisted report), and the
// NoConstraint count says how many objects arrived at that verdict.

// nothingComparedSpec: the default {} says nothing about anything, and the
// one rule can never match this tree.
const nothingComparedSpec = "protocol: posix\ndefault: {}\nrules:\n" +
	"  - match:\n      type: file\n      pattern: \"nomatch-zqx*\"\n    mode: \"0600\"\n"

func TestScanNothingCompared(t *testing.T) {
	rep, err := Scan(context.Background(), Request{
		Root: "/root", SpecYAML: []byte(nothingComparedSpec),
		Transport: buildTree(treeOpts{dirs: 2, files: 3}),
		Workers:   2,
	}, nil, fixedClock(t))
	if err != nil {
		t.Fatalf("a zero-comparison scan is not a failure: %v", err)
	}
	if rep.Verdict != VerdictNothingCompared {
		t.Errorf("verdict = %q, want %q", rep.Verdict, VerdictNothingCompared)
	}
	if rep.Counts.Matched != 0 || rep.Counts.Mismatched != 0 {
		t.Errorf("Matched/Mismatched = %d/%d, want 0/0", rep.Counts.Matched, rep.Counts.Mismatched)
	}
	if rep.Counts.Enumerated == 0 {
		t.Error("the tree was walked (Enumerated should count it) even though nothing compared")
	}
	if rep.Counts.NoConstraint != rep.Counts.Enumerated {
		t.Errorf("NoConstraint = %d, want Enumerated = %d", rep.Counts.NoConstraint, rep.Counts.Enumerated)
	}
	if !rep.Complete {
		t.Errorf("Complete = false on a full walk that just had nothing to check: %v", rep.Incomplete)
	}
	if len(rep.Warnings) == 0 || !strings.Contains(rep.Warnings[0], "No objects were compared") {
		t.Errorf("warnings = %v, want the no-comparisons warning first", rep.Warnings)
	}
	// The warning names the command line's exit code for this outcome (the
	// CLI's --validate exits 4, not 0), so the GUI report and a driver agree.
	if len(rep.Warnings) == 0 || !strings.Contains(rep.Warnings[0], "exit 4") {
		t.Errorf("warnings = %v, want the warning to name the command line's exit 4", rep.Warnings)
	}
	// The report is the GUI's durable record: the warning must survive the
	// JSON the Save/Load round trip uses.
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"nothing-compared", "No objects were compared", `"noConstraint"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("report JSON missing %q: %s", want, b)
		}
	}
}

func TestScanNothingComparedPersistsInSavedReport(t *testing.T) {
	dir := t.TempDir()
	rep, err := Scan(context.Background(), Request{
		Root: "/root", SpecYAML: []byte(nothingComparedSpec),
		Transport: buildTree(treeOpts{dirs: 1, files: 2}),
		Workers:   2,
	}, nil, fixedClock(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := Save(dir, rep); err != nil {
		t.Fatal(err)
	}
	got, ok, err := Load(dir)
	if err != nil || !ok {
		t.Fatalf("Load: %v %v", got, err)
	}
	if got.Verdict != rep.Verdict || len(got.Warnings) != len(rep.Warnings) ||
		len(got.Warnings) > 0 && got.Warnings[0] != rep.Warnings[0] {
		t.Errorf("saved report lost verdict/warnings: %+v vs %+v", got, rep)
	}
	if got.Counts.NoConstraint != rep.Counts.NoConstraint {
		t.Errorf("saved NoConstraint = %d, want %d", got.Counts.NoConstraint, rep.Counts.NoConstraint)
	}
}

// TestScanPartialNoConstraintKeepsVerdict: only some objects had no
// constraint (files fall to the {} default; the directory rule compares and
// passes). The verdict stays all match -- real comparisons happened -- and the
// softer NoConstraint count is all that changes.
func TestScanPartialNoConstraintKeepsVerdict(t *testing.T) {
	const specText = "protocol: posix\ndefault: {}\nrules:\n" +
		"  - match:\n      type: directory\n    mode: \"0755\"\n"
	rep, err := Scan(context.Background(), Request{
		Root: "/root", SpecYAML: []byte(specText),
		Transport: buildTree(treeOpts{dirs: 2, files: 3}),
		Workers:   2,
	}, nil, fixedClock(t))
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	// root + 2 dirs compared clean; 6 files unconstrained.
	if rep.Counts.Matched != 3 {
		t.Errorf("Matched = %d, want 3 (root and the two directories)", rep.Counts.Matched)
	}
	if rep.Counts.NoConstraint != 6 {
		t.Errorf("NoConstraint = %d, want 6 (the files)", rep.Counts.NoConstraint)
	}
	if rep.Verdict != VerdictAllMatch {
		t.Errorf("verdict = %q, want %q (some comparisons happened)", rep.Verdict, VerdictAllMatch)
	}
	if len(rep.Warnings) != 0 {
		t.Errorf("warnings = %v, want none when comparisons happened", rep.Warnings)
	}
}

// TestScanAllConstrainedHasNoConstraint is the unchanged-baseline guard: a
// fully constrained clean tree is all match with zero NoConstraint.
func TestScanAllConstrainedHasNoConstraint(t *testing.T) {
	rep, err := Scan(context.Background(), Request{
		Root: "/root", Spec: mustSpec(t),
		Transport: buildTree(treeOpts{dirs: 2, files: 3}),
		Workers:   2,
	}, nil, fixedClock(t))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != VerdictAllMatch || rep.Counts.NoConstraint != 0 || rep.Counts.Matched != 9 {
		t.Errorf("clean constrained tree: verdict=%q noConstraint=%d matched=%d", rep.Verdict, rep.Counts.NoConstraint, rep.Counts.Matched)
	}
	if len(rep.Warnings) != 0 {
		t.Errorf("warnings = %v, want none", rep.Warnings)
	}
}
