package partition

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// TestPartitionsNamedLikeToolFilesRunAndResume: partitions named "lock",
// "state.json" and "report.json" -- every name an earlier release refused for
// colliding with the run's own state files -- run a full apply cycle, resume
// after a failure, and leave the lock file working: the tool files carry a
// leading dot, so a partition's directory beside them cannot be them.
func TestPartitionsNamedLikeToolFilesRunAndResume(t *testing.T) {
	p, err := Load(writeManifest(t, "/data",
		"  - {name: lock, path: a}\n  - {name: state.json, path: b}\n  - {name: report.json, path: c}\n"))
	if err != nil {
		t.Fatal(err)
	}

	f := &fakeRunner{fail: map[string]bool{"state.json": true}}
	if _, err := Execute(context.Background(), p, Options{Mode: ModeApply, ToolVersion: "v1"}, f.run); !errors.Is(err, ErrIncomplete) {
		t.Fatalf("first run err = %v, want ErrIncomplete", err)
	}
	if want := []string{"residual", "lock", "state.json", "report.json"}; !reflect.DeepEqual(f.ran, want) {
		t.Errorf("first run ran %v, want %v", f.ran, want)
	}

	// Without --resume the recorded run is refused, naming the new state file.
	_, err = Execute(context.Background(), p, Options{Mode: ModeApply, ToolVersion: "v1"}, (&fakeRunner{}).run)
	if err == nil || !strings.Contains(err.Error(), "--resume") {
		t.Errorf("rerun without --resume: err = %v", err)
	}
	if !strings.Contains(err.Error(), StateName) {
		t.Errorf("rerun refusal does not name %s: %v", StateName, err)
	}

	// The lock still excludes a second concurrent run while the partition
	// directories named lock and state.json exist beside the lock file.
	release, err := lockDir(p.StateDir)
	if err != nil {
		t.Fatalf("lockDir: %v", err)
	}
	if _, err := Execute(context.Background(), p, Options{Mode: ModeApply, Resume: true, ToolVersion: "v1"}, (&fakeRunner{}).run); err == nil || !strings.Contains(err.Error(), "another partitioned run") {
		t.Errorf("second driver against a held lock: err = %v, want the contention refusal", err)
	}
	release()

	f2 := &fakeRunner{}
	rep, err := Execute(context.Background(), p, Options{Mode: ModeApply, Resume: true, ToolVersion: "v1"}, f2.run)
	if err != nil {
		t.Fatalf("resume: %v (%v)", err, rep.Reasons)
	}
	if want := []string{"state.json"}; !reflect.DeepEqual(f2.ran, want) {
		t.Errorf("resume ran %v, want only %v", f2.ran, want)
	}
	if !rep.Complete {
		t.Errorf("report after resume = %+v", rep)
	}

	// Every participant landed where it should: the partitions own
	// directories, the tool files kept their own dotted names.
	for _, d := range []string{"lock", "state.json", "report.json"} {
		if fi, err := os.Stat(filepath.Join(p.StateDir, d)); err != nil || !fi.IsDir() {
			t.Errorf("partition directory state_dir/%s: stat = %v", d, err)
		}
	}
	for _, file := range []string{StateName, lockName} {
		if fi, err := os.Stat(filepath.Join(p.StateDir, file)); err != nil || !fi.Mode().IsRegular() {
			t.Errorf("tool file state_dir/%s: stat = %v", file, err)
		}
	}
	// (state_dir/state.json here is the partition's own directory, created by
	// design; "a current run never writes the legacy FILE" is pinned in
	// TestDirectoryNamedStateJSONIsNotState.)
}

// TestLegacyStateFileResumes: a state_dir written by a release that named the
// state file "state.json" still resumes. The legacy file is only read -- the
// save that follows writes the new name, and the legacy file stays.
func TestLegacyStateFileResumes(t *testing.T) {
	p := loadTree(t)
	if err := os.MkdirAll(p.StateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	st := newState(p, ModeApply, false, "v1", nil)
	st.Partitions[0].Status = StatusComplete
	st.Partitions[0].Attempts = []Attempt{{N: 1, HandedOff: []string{"/data/a", "/data/b", "/data/c"}}}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(p.StateDir, legacyStateName)
	if err := os.WriteFile(legacy, append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}

	// Without --resume the legacy state is refused just like the new name,
	// and the refusal names the file that actually holds the record.
	_, err = Execute(context.Background(), p, Options{Mode: ModeApply, ToolVersion: "v1"}, (&fakeRunner{}).run)
	if err == nil || !strings.Contains(err.Error(), "already records a partitioned run") {
		t.Fatalf("rerun over a legacy state without --resume: err = %v", err)
	}
	if !strings.Contains(err.Error(), legacy) {
		t.Errorf("the refusal does not name the legacy file it read: %v", err)
	}

	// --resume reads it: the completed residual is skipped, the rest runs.
	f := &fakeRunner{}
	rep, err := Execute(context.Background(), p, Options{Mode: ModeApply, Resume: true, ToolVersion: "v1"}, f.run)
	if err != nil {
		t.Fatalf("resume over legacy state: %v (%v)", err, rep.Reasons)
	}
	if want := []string{"a", "b", "c"}; !reflect.DeepEqual(f.ran, want) {
		t.Errorf("resume ran %v, want %v", f.ran, want)
	}

	// The save moved the record to the new name; the legacy file was left
	// alone.
	if fi, err := os.Stat(filepath.Join(p.StateDir, StateName)); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("state file %s after resume: %v", StateName, err)
	}
	if fi, err := os.Stat(legacy); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("legacy %s was touched: %v", legacyStateName, err)
	}
}

// TestLegacyStateFromAnotherToolVersionIsRefused pins what the legacy
// state.json fallback does NOT do: it cannot resume a run across a release.
// The read finds the legacy file, the tool-version check refuses it, and the
// message must say plainly that the run restarts under a new state_dir --
// the operator who upgraded mid-run is exactly the reader this message is
// written for.
func TestLegacyStateFromAnotherToolVersionIsRefused(t *testing.T) {
	p := loadTree(t)
	if err := os.MkdirAll(p.StateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	st := newState(p, ModeApply, false, "v0-older", nil)
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(p.StateDir, legacyStateName)
	if err := os.WriteFile(legacy, append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}

	f := &fakeRunner{}
	_, err = Execute(context.Background(), p, Options{Mode: ModeApply, Resume: true, ToolVersion: "v1"}, f.run)
	if err == nil {
		t.Fatal("--resume over a legacy state from another tool version = nil, want the version refusal")
	}
	if len(f.ran) != 0 {
		t.Errorf("the refused resume ran %v, want no partition started", f.ran)
	}
	for _, want := range []string{"v0-older", "cannot be resumed across a release", "start the run again", legacyStateName} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal = %q, want it to contain %q", err, want)
		}
	}
}

// TestLoadStateStatFailureIsNotAbsence: the legacy lookup must read a stat
// failure that is not absence as the failure it is. Treating every Stat error
// as "no legacy file" would let a run start fresh over a state directory it
// cannot actually see into, which is how two drivers end up on one state.
// The stat seam stands in for the EACCES a test user could not reliably be
// refused on its own filesystem.
func TestLoadStateStatFailureIsNotAbsence(t *testing.T) {
	dir := t.TempDir()
	prev := statPath
	statPath = func(string) (os.FileInfo, error) { return nil, os.ErrPermission }
	t.Cleanup(func() { statPath = prev })

	if _, _, err := loadState(dir); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("loadState with a failing legacy stat = %v, want it returned, not read as absence", err)
	}
}

// TestDirectoryNamedStateJSONIsNotState: "state.json" is an ordinary
// partition name now, and a partition owns state_dir/state.json as a
// DIRECTORY. That directory is not state: --resume reports nothing to
// resume rather than trying to parse it, and a fresh run is not refused
// by it.
func TestDirectoryNamedStateJSONIsNotState(t *testing.T) {
	p, err := Load(writeManifest(t, "/data", "  - {name: state.json, path: b}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(p.StateDir, legacyStateName), 0o755); err != nil {
		t.Fatal(err)
	}

	if _, err := Execute(context.Background(), p, Options{Mode: ModeApply, ToolVersion: "v1", Resume: true}, (&fakeRunner{}).run); err == nil || !strings.Contains(err.Error(), "nothing to resume") {
		t.Errorf("--resume over a partition directory named state.json: err = %v, want the nothing-to-resume refusal", err)
	}

	if _, err := Execute(context.Background(), p, Options{Mode: ModeApply, ToolVersion: "v1"}, (&fakeRunner{}).run); err != nil {
		t.Errorf("fresh run over a partition directory named state.json: %v", err)
	}
	// The completed run's record is the new-name file. A current run never
	// writes the legacy name.
	if fi, err := os.Stat(filepath.Join(p.StateDir, StateName)); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("state file %s after a fresh run: %v", StateName, err)
	}
	if fi, err := os.Stat(filepath.Join(p.StateDir, legacyStateName)); err != nil || !fi.IsDir() {
		t.Errorf("a current run replaced the partition directory with a legacy state file: %v", err)
	}
}
