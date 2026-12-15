package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/partition"
	runpkg "github.com/PureStorage-OpenConnect/permissionreset/internal/run"
)

const partitionSpec = "protocol: posix\ndefault:\n  mode: \"0755\"\nrules:\n" +
	"  - match:\n      type: directory\n    mode: \"0755\"\n" +
	"  - match:\n      type: file\n    mode: \"0644\"\n"

// partitionFixture builds root/{top.txt, proj/{a/f, b/f, c.txt}} with every
// mode wrong, and a manifest partitioning proj/a and proj/b.
func partitionFixture(t *testing.T) (root, manifest string) {
	t.Helper()
	root = t.TempDir()
	for _, d := range []string{"proj/a", "proj/b"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"top.txt", "proj/a/f", "proj/b/f", "proj/c.txt"} {
		if err := os.WriteFile(filepath.Join(root, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "spec.yaml"), []byte(partitionSpec), 0o644); err != nil {
		t.Fatal(err)
	}
	manifest = filepath.Join(dir, "m.yaml")
	body := "version: 1\nroot: " + root + "\nspec: spec.yaml\nstate_dir: state\npartitions:\n" +
		"  - {name: a, path: proj/a}\n  - {name: b, path: proj/b}\n"
	if err := os.WriteFile(manifest, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return root, manifest
}

func perm(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func TestPartitionedApplyFailsOnePartitionThenResumesIt(t *testing.T) {
	requireKernelTransport(t)
	root, manifest := partitionFixture(t)
	failB := filepath.Join(root, "proj/b")
	var roots []string
	failing := true
	old := runCommand
	t.Cleanup(func() { runCommand = old })
	runCommand = func(ctx context.Context, cfg runpkg.Config, out io.Writer) (runpkg.Result, error) {
		roots = append(roots, cfg.Root)
		if cfg.ExcludeRoot != root {
			t.Errorf("partition %s: ExcludeRoot = %q, want the manifest root", cfg.Root, cfg.ExcludeRoot)
		}
		if failing && cfg.Root == failB {
			return runpkg.Result{}, errors.New("simulated partition failure")
		}
		return old(ctx, cfg, out)
	}

	var out, errOut strings.Builder
	args := []string{"--partitions", manifest, "--apply", "--workers=2", "--quiet"}
	if code := runWithFlagSet(args, &out, &errOut); code != 1 {
		t.Fatalf("first run exit = %d, want 1\nstdout:\n%s\nstderr:\n%s", code, out.String(), errOut.String())
	}
	if want := []string{root, filepath.Join(root, "proj/a"), failB}; !reflect.DeepEqual(roots, want) {
		t.Errorf("ran %v, want %v", roots, want)
	}
	for p, want := range map[string]os.FileMode{
		".": 0o755, "top.txt": 0o644, "proj": 0o755, "proj/c.txt": 0o644, // residual
		"proj/a": 0o755, "proj/a/f": 0o644, // partition a, root included
		"proj/b": 0o700, "proj/b/f": 0o600, // failed partition: untouched
	} {
		if got := perm(t, filepath.Join(root, p)); got != want {
			t.Errorf("%s mode = %o, want %o", p, got, want)
		}
	}

	roots, failing = nil, false
	out.Reset()
	errOut.Reset()
	if code := runWithFlagSet(append(args, "--resume"), &out, &errOut); code != 0 {
		t.Fatalf("resume exit = %d\nstdout:\n%s\nstderr:\n%s", code, out.String(), errOut.String())
	}
	if want := []string{failB}; !reflect.DeepEqual(roots, want) {
		t.Errorf("resume ran %v, want only %v", roots, want)
	}
	if got := perm(t, filepath.Join(root, "proj/b/f")); got != 0o644 {
		t.Errorf("proj/b/f after resume = %o", got)
	}

	data, err := os.ReadFile(filepath.Join(filepath.Dir(manifest), "state", ReportName))
	if err != nil {
		t.Fatal(err)
	}
	var rep partition.Report
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatal(err)
	}
	if !rep.Complete || !rep.EvidenceComplete || len(rep.Unreached) != 0 {
		t.Errorf("report: complete=%t evidence=%t unreached=%v reasons=%v", rep.Complete, rep.EvidenceComplete, rep.Unreached, rep.Reasons)
	}
	// residual: root, top.txt, proj, proj/c.txt; a: proj/a, f; b: proj/b, f.
	// The root starts 0755 (TempDir), so it is skipped rather than applied.
	if rep.Totals.Enumerated != 8 || rep.Totals.Applied+rep.Totals.Skipped != 8 || rep.Totals.Failed != 0 {
		t.Errorf("totals = %+v, want 8 enumerated, all applied or skipped", rep.Totals)
	}
	res := rep.Partitions[0]
	if want := []string{filepath.Join(root, "proj/a"), failB}; !reflect.DeepEqual(res.Attempts[0].HandedOff, want) {
		t.Errorf("residual handed off %v, want %v", res.Attempts[0].HandedOff, want)
	}
	for _, ps := range rep.Partitions {
		for _, a := range ps.Attempts {
			if a.EvidenceStatus == "complete" {
				if _, err := os.Stat(filepath.Join(a.EvidenceDir, "manifest.json")); err != nil {
					t.Errorf("%s attempt %d: %v", ps.Name, a.N, err)
				}
			}
		}
	}
}

func TestPartitionsRefusesConflictingFlags(t *testing.T) {
	_, manifest := partitionFixture(t)
	for _, extra := range [][]string{
		{"--spec", "x.yaml"}, {"--exclude", "*.tmp"}, {"--checkpoint", "c"}, {"--evidence-dir", "e"}, {"--log", "l"}, {"/some/target"},
	} {
		var out, errOut strings.Builder
		args := append([]string{"--partitions", manifest}, extra...)
		if code := runWithFlagSet(args, &out, &errOut); code != 1 {
			t.Errorf("%v: exit %d, want 1 (stderr %q)", extra, code, errOut.String())
		}
	}
	var out, errOut strings.Builder
	if code := runWithFlagSet([]string{"--partition", "a", "/t"}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "requires --partitions") {
		t.Errorf("--partition alone: exit %d stderr %q", code, errOut.String())
	}
}

func TestPartitionedDryRunChangesNothing(t *testing.T) {
	requireKernelTransport(t)
	root, manifest := partitionFixture(t)
	var out, errOut strings.Builder
	if code := runWithFlagSet([]string{"--partitions", manifest, "--workers=2", "--quiet"}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out.String(), errOut.String())
	}
	if got := perm(t, filepath.Join(root, "proj/a/f")); got != 0o600 {
		t.Errorf("dry run changed proj/a/f to %o", got)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(manifest), "state")); !errors.Is(err, os.ErrNotExist) {
		t.Error("dry run created the state directory")
	}
}

// nfsv4PartitionFixture builds root/{top.txt, proj/{a/f, b/f, c.txt}} and a
// manifest partitioning proj/a and proj/b, over an nfsv4 spec. The root is
// canonicalized before it is named in the manifest: the driver insists each
// partition root resolve to itself, so a TMPDIR reached through a symlink
// would be refused before any partition ran. evidence: false because the
// runCommand stand-in never closes a sink: an attempt with an evidence
// directory would record incomplete evidence and fail.
func nfsv4PartitionFixture(t *testing.T) (root, manifest string) {
	t.Helper()
	raw := t.TempDir()
	var err error
	if root, err = filepath.EvalSymlinks(raw); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"proj/a", "proj/b"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"top.txt", "proj/a/f", "proj/b/f", "proj/c.txt"} {
		if err := os.WriteFile(filepath.Join(root, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	nfsv4 := "protocol: nfsv4\ndefault:\n  acl:\n    - \"A::OWNER@:rwaDxtTnNcCy\"\n"
	if err := os.WriteFile(filepath.Join(dir, "spec.yaml"), []byte(nfsv4), 0o644); err != nil {
		t.Fatal(err)
	}
	manifest = filepath.Join(dir, "m.yaml")
	body := "version: 1\nroot: " + root + "\nspec: spec.yaml\nstate_dir: state\nevidence: false\npartitions:\n" +
		"  - {name: a, path: proj/a}\n  - {name: b, path: proj/b}\n"
	if err := os.WriteFile(manifest, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return root, manifest
}

// TestPartitionedApplySharesOneInheritanceNotedFlag: --partitions --apply hands
// every partition ONE shared run.Config.InheritanceNoted pointer, which is what
// makes the apply NOTE print once per invocation instead of once per partition.
// The stand-in records each partition's pointer; a per-partition new flag would
// show as distinct pointers here. That the shared pointer then yields exactly one
// NOTE is a run.Run behavior, pinned by internal/run's
// TestInheritanceNotedFlagPrintsOnceAcrossRuns against a real run.
func TestPartitionedApplySharesOneInheritanceNotedFlag(t *testing.T) {
	requireKernelTransport(t)
	_, manifest := nfsv4PartitionFixture(t)

	old := runCommand
	t.Cleanup(func() { runCommand = old })
	var noted []*atomic.Bool
	var out, errOut strings.Builder
	runCommand = func(ctx context.Context, cfg runpkg.Config, o io.Writer) (runpkg.Result, error) {
		noted = append(noted, cfg.InheritanceNoted)
		return runpkg.Result{HandedOff: cfg.Handoff}, nil
	}
	if code := runWithFlagSet([]string{"--partitions", manifest, "--apply", "--workers=2", "--quiet"}, &out, &errOut); code != 0 {
		t.Fatalf("exit = %d, want 0\nstdout:\n%s\nstderr:\n%s", code, out.String(), errOut.String())
	}
	if len(noted) < 2 {
		t.Fatalf("ran %d partitions, want at least 2", len(noted))
	}
	for i, f := range noted {
		if f == nil {
			t.Fatalf("partition config %d: InheritanceNoted = nil, want the shared flag", i)
		}
		if f != noted[0] {
			t.Errorf("partition config %d: InheritanceNoted is a different pointer than partition 0's: the NOTE would print once per flag", i)
		}
	}
}

// TestPartitionedApplyNoInheritanceNoteFlag: --partitions --apply with
// --no-inheritance-note must map the CLI flag into every partition's run.Config.
// Real CLI flag parsing runs (runWithFlagSet through buildConfig); the stand-in
// only reports the bit each partition received. A mapping wired only to the
// single-TARGET path would leave the partition configs false. That a config
// carrying the bit makes a real run.Run stay silent is pinned by internal/run's
// TestNoInheritanceNoteFlagStopsTheNote.
func TestPartitionedApplyNoInheritanceNoteFlag(t *testing.T) {
	requireKernelTransport(t)
	_, manifest := nfsv4PartitionFixture(t)

	old := runCommand
	t.Cleanup(func() { runCommand = old })
	var carried []bool
	var out, errOut strings.Builder
	runCommand = func(ctx context.Context, cfg runpkg.Config, o io.Writer) (runpkg.Result, error) {
		carried = append(carried, cfg.NoInheritanceNote)
		return runpkg.Result{HandedOff: cfg.Handoff}, nil
	}
	if code := runWithFlagSet([]string{"--partitions", manifest, "--apply", "--no-inheritance-note", "--workers=2", "--quiet"}, &out, &errOut); code != 0 {
		t.Fatalf("exit = %d, want 0\nstdout:\n%s\nstderr:\n%s", code, out.String(), errOut.String())
	}
	if len(carried) < 2 {
		t.Fatalf("ran %d partitions, want at least 2", len(carried))
	}
	for i, c := range carried {
		if !c {
			t.Errorf("partition config %d: NoInheritanceNote = false, want true: the flag must reach every partition", i)
		}
	}
}

// TestPartitionedResumeCompleteStartsNoPartitionRuns: a --resume run whose
// partitions are all already complete starts zero partition runs, so it reaches
// no write and can print no apply NOTE. Counting runner invocations is the
// decisive fact: a NOTE printed from the manifest header rather than the first
// writing run would survive even with zero runs, and would claim a write this
// invocation never made.
func TestPartitionedResumeCompleteStartsNoPartitionRuns(t *testing.T) {
	requireKernelTransport(t)
	_, manifest := nfsv4PartitionFixture(t)

	old := runCommand
	t.Cleanup(func() { runCommand = old })
	var out, errOut strings.Builder
	runs := 0
	runCommand = func(ctx context.Context, cfg runpkg.Config, o io.Writer) (runpkg.Result, error) {
		runs++
		return runpkg.Result{HandedOff: cfg.Handoff}, nil
	}
	if code := runWithFlagSet([]string{"--partitions", manifest, "--apply", "--workers=2", "--quiet"}, &out, &errOut); code != 0 {
		t.Fatalf("first run exit = %d, want 0\nstdout:\n%s\nstderr:\n%s", code, out.String(), errOut.String())
	}
	if runs == 0 {
		t.Fatal("first run started no partition run: the stand-in never fired, so the resume count below proves nothing")
	}
	runs = 0
	out.Reset()
	errOut.Reset()
	if code := runWithFlagSet([]string{"--partitions", manifest, "--apply", "--resume", "--workers=2", "--quiet"}, &out, &errOut); code != 0 {
		t.Fatalf("resume exit = %d, want 0\nstdout:\n%s\nstderr:\n%s", code, out.String(), errOut.String())
	}
	if runs != 0 {
		t.Errorf("all-complete resume started %d partition runs, want 0: any run would reach a write and print the NOTE", runs)
	}
}

// oversizedPartitionSpec is an nfsv4 spec whose rule[0] (match type: file)
// carries 129 ALLOW ACEs: over FlashArray's default 128-ACE limit, so a dry
// run warns once per rule.
var oversizedPartitionSpec = "protocol: nfsv4\ndefault:\n  acl:\n    - \"A::OWNER@:rwaDxtTcCoy\"\nrules:\n  - match:\n      type: file\n    acl:\n" +
	strings.Repeat("      - \"A::OWNER@:rwaDxtTcCoy\"\n", 129)

// TestACLWarningPartitionsOncePerInvocation pins the dedupe: every partition
// job runs the same spec, and the oversized-ACL warning must print once per
// rule for the whole invocation -- not once per job. The partitions command
// builds one shared map and hands it to every job's config; each job must
// carry it.
func TestACLWarningPartitionsOncePerInvocation(t *testing.T) {
	requireKernelTransport(t)
	_, manifest := partitionFixture(t)
	// Swap the fixture's posix spec for the oversized nfsv4 one; the manifest
	// already points at it by name.
	specPath := filepath.Join(filepath.Dir(manifest), "spec.yaml")
	if err := os.WriteFile(specPath, []byte(oversizedPartitionSpec), 0o644); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var cfgs []runpkg.Config
	var jobOut strings.Builder
	old := runCommand
	t.Cleanup(func() { runCommand = old })
	runCommand = func(ctx context.Context, cfg runpkg.Config, out io.Writer) (runpkg.Result, error) {
		mu.Lock()
		cfgs = append(cfgs, cfg)
		mu.Unlock()
		// The warning goes to the job's error log; collect them all in one
		// place so the count is per invocation, not per job.
		cfg.ErrOut = &jobOut
		return old(ctx, cfg, out)
	}

	var out, errOut strings.Builder
	// No --apply: dry-run mode, so nothing is written and the warning path is
	// exactly the one an operator reviews.
	if code := runWithFlagSet([]string{"--partitions", manifest, "--workers=2", "--quiet"}, &out, &errOut); code != 0 {
		t.Fatalf("exit = %d, want 0\nstdout:\n%s\nstderr:\n%s", code, out.String(), errOut.String())
	}
	if len(cfgs) < 2 {
		t.Fatalf("ran %d partition jobs, want at least 2", len(cfgs))
	}
	for i, cfg := range cfgs {
		if cfg.OversizeWarned == nil {
			t.Errorf("job %d: OversizeWarned = nil, want the invocation-wide map", i)
		}
	}
	if n := strings.Count(jobOut.String(), "WARNING: rule[0]"); n != 1 {
		t.Errorf("warning printed %d times across %d jobs, want exactly once per invocation\n%s", n, len(cfgs), jobOut.String())
	}
}

// TestPartitionedDACLGuardRefusesBeforeStateCreated: the dacl-mode guards run
// before Execute creates anything -- no state directory, no attempt files, no
// checkpoints. (This refusal is the kernel-transport case; the rest of the
// guard set is shared with Run and pinned there.)
func TestPartitionedDACLGuardRefusesBeforeStateCreated(t *testing.T) {
	requireKernelTransport(t)
	_, manifest := partitionFixture(t)
	dir := filepath.Dir(manifest)
	specPath := filepath.Join(dir, "dacl.yaml")
	daclSpec := "protocol: nfsv4\ndefault:\n  acl:\n    - \"A::OWNER@:rwaDxtTnNcCy\"\n"
	if err := os.WriteFile(specPath, []byte(daclSpec), 0o644); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	daclManifest := filepath.Join(dir, "dacl-m.yaml")
	if err := os.WriteFile(daclManifest, []byte(strings.Replace(string(body), "spec: spec.yaml", "spec: dacl.yaml", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errOut strings.Builder
	if code := runWithFlagSet([]string{"--partitions", daclManifest, "--apply", "--workers=2", "--quiet",
		"--nfs4-acl-attribute=dacl"}, &out, &errOut); code != 1 {
		t.Fatalf("exit = %d, want 1\nstdout:\n%s\nstderr:\n%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(errOut.String(), "the kernel NFS client cannot write the NFSv4.1 dacl attribute") {
		t.Errorf("unexpected refusal:\n%s", errOut.String())
	}
	// The state directory -- and everything else Execute would have created --
	// must not exist.
	if _, err := os.Stat(filepath.Join(dir, "state")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("state directory exists after the refusal: %v", err)
	}
}
