package repair

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// shrinkRenameRetry points the replace retry at test speed for one test.
func shrinkRenameRetry(t *testing.T) {
	t.Helper()
	orA, orB := renameAttempts, renameBackoff
	renameAttempts, renameBackoff = 4, time.Millisecond
	t.Cleanup(func() { renameAttempts, renameBackoff = orA, orB })
}

// TestSaveReportRetriesTransientReplaceFailure (review item 16): on Windows a
// concurrent reader can block the atomic replace for a moment. A rename that
// fails twice and would succeed on the third must land, with the report
// readable -- a transient share violation may not throw away the apply record.
func TestSaveReportRetriesTransientReplaceFailure(t *testing.T) {
	dir := t.TempDir()
	shrinkRenameRetry(t)
	real := renameFile
	var tries int
	renameFile = func(oldPath, newPath string) error {
		tries++
		if tries <= 2 {
			return errors.New("access is denied (simulated concurrent reader)")
		}
		return real(oldPath, newPath)
	}
	t.Cleanup(func() { renameFile = real })

	if err := SaveReport(dir, Report{Mode: ModeApply, Verdict: VerdictApplied, Counts: Counts{Written: 3}}); err != nil {
		t.Fatalf("SaveReport across transient replace failures: %v", err)
	}
	if tries != 3 {
		t.Errorf("rename attempts = %d, want 3 (two refused, the third landed)", tries)
	}
	got, ok, err := LoadReport(dir)
	if err != nil || !ok || got.Counts.Written != 3 {
		t.Fatalf("reloaded report = (%+v, ok=%v, err=%v)", got, ok, err)
	}
}

// TestSaveReportReplaceFailureKeepsNewReport (review item 16): when the retry
// still cannot replace the target, the NEW report is kept beside it as
// last-apply.json.new (the write this report describes happened; losing its
// record is worse) and the error says where it is and why.
func TestSaveReportReplaceFailureKeepsNewReport(t *testing.T) {
	dir := t.TempDir()
	shrinkRenameRetry(t)
	real := renameFile
	refusals := 0
	renameFile = func(oldPath, newPath string) error {
		if strings.HasSuffix(newPath, ".new") {
			return real(oldPath, newPath) // parking the report aside always works
		}
		refusals++
		return errors.New("the process cannot access the file because it is being used by another process")
	}
	t.Cleanup(func() { renameFile = real })

	err := SaveReport(dir, Report{Mode: ModeApply, Verdict: VerdictApplied, Root: "/data/team"})
	if err == nil {
		t.Fatal("SaveReport with a permanently refused replace = nil error")
	}
	if refusals != renameAttempts {
		t.Errorf("replace attempts = %d, want renameAttempts (%d)", refusals, renameAttempts)
	}
	if !strings.Contains(err.Error(), lastApplyFile) || !strings.Contains(err.Error(), ".new") {
		t.Errorf("error = %v, want it to name last-apply.json and the .new fallback", err)
	}
	kept := filepath.Join(dir, lastApplyFile+".new")
	got, err := os.ReadFile(kept)
	if err != nil {
		t.Fatalf("the new report was not kept at %s: %v", kept, err)
	}
	if !strings.Contains(string(got), "/data/team") {
		t.Errorf("kept file is not the new report: %s", got)
	}
	if _, err := os.Stat(filepath.Join(dir, lastApplyFile)); !os.IsNotExist(err) {
		t.Errorf("a refused replace must leave the old target untouched/absent, stat = %v", err)
	}
	// No temp litter beside the kept report.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("temp file %s survived the failed replace", e.Name())
		}
	}
}
