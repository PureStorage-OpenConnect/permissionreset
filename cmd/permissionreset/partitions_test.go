package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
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

// TestPartitionedApplyPrintsTheInheritanceNoteOnce: --partitions --apply with
// an nfsv4 spec prints the inheritance NOTE once for the invocation, not once
// per partition. runCommand is replaced with a stand-in that mirrors the
// print run.Run does at the first run of the shared InheritanceNoted flag and
// hands off so the report completes. The stderr count proves the command
// shared one flag across every partition; the recorded flags prove every
// partition got it -- a per-partition new flag would print per partition.
func TestPartitionedApplyPrintsTheInheritanceNoteOnce(t *testing.T) {
	requireKernelTransport(t)
	_, manifest := nfsv4PartitionFixture(t)

	old := runCommand
	t.Cleanup(func() { runCommand = old })
	var noted []*atomic.Bool
	var out, errOut strings.Builder
	runCommand = func(ctx context.Context, cfg runpkg.Config, o io.Writer) (runpkg.Result, error) {
		noted = append(noted, cfg.InheritanceNoted)
		if cfg.Apply && !cfg.DryRun && !cfg.Validate && !cfg.NoInheritanceNote && cfg.Spec.Protocol == "nfsv4" &&
			(cfg.InheritanceNoted == nil || cfg.InheritanceNoted.CompareAndSwap(false, true)) {
			fmt.Fprintln(&errOut, runpkg.ApplyInheritanceNote)
		}
		return runpkg.Result{HandedOff: cfg.Handoff}, nil
	}
	if code := runWithFlagSet([]string{"--partitions", manifest, "--apply", "--workers=2", "--quiet"}, &out, &errOut); code != 0 {
		t.Fatalf("exit = %d, want 0\nstdout:\n%s\nstderr:\n%s", code, out.String(), errOut.String())
	}
	if got := strings.Count(errOut.String(), runpkg.ApplyInheritanceNote); got != 1 {
		t.Errorf("stderr carries the inheritance NOTE %d times, want 1\n%s", got, errOut.String())
	}
	if len(noted) < 2 {
		t.Fatalf("ran %d partitions, want at least 2", len(noted))
	}
	for i, f := range noted {
		if f == nil {
			t.Fatalf("partition config %d: InheritanceNoted = nil, want the shared flag: that run.Run would print its own NOTE", i)
		}
		if f != noted[0] {
			t.Errorf("partition config %d: InheritanceNoted is a different flag than partition 0's: the NOTE would print once per flag", i)
		}
	}
}

// TestPartitionedApplyNoInheritanceNoteFlag: --partitions --apply with
// --no-inheritance-note reaches the first partition's writes but prints no NOTE.
// buildConfig must map the CLI flag into every partition's run.Config, so the
// stand-in (which mirrors run.Run's NOTE decision from the config, NoInheritanceNote
// term included) stays silent on every partition. A mapping wired only to the
// single-TARGET path would leave the partition configs false, and the stand-in
// would print once for the first writing partition -- caught here.
func TestPartitionedApplyNoInheritanceNoteFlag(t *testing.T) {
	requireKernelTransport(t)
	_, manifest := nfsv4PartitionFixture(t)

	old := runCommand
	t.Cleanup(func() { runCommand = old })
	var carried []bool
	var out, errOut strings.Builder
	runCommand = func(ctx context.Context, cfg runpkg.Config, o io.Writer) (runpkg.Result, error) {
		carried = append(carried, cfg.NoInheritanceNote)
		if cfg.Apply && !cfg.DryRun && !cfg.Validate && !cfg.NoInheritanceNote && cfg.Spec.Protocol == "nfsv4" &&
			(cfg.InheritanceNoted == nil || cfg.InheritanceNoted.CompareAndSwap(false, true)) {
			fmt.Fprintln(&errOut, runpkg.ApplyInheritanceNote)
		}
		return runpkg.Result{HandedOff: cfg.Handoff}, nil
	}
	if code := runWithFlagSet([]string{"--partitions", manifest, "--apply", "--no-inheritance-note", "--workers=2", "--quiet"}, &out, &errOut); code != 0 {
		t.Fatalf("exit = %d, want 0\nstdout:\n%s\nstderr:\n%s", code, out.String(), errOut.String())
	}
	if got := strings.Count(errOut.String(), runpkg.ApplyInheritanceNote); got != 0 {
		t.Errorf("stderr carries the inheritance NOTE %d times, want 0\n%s", got, errOut.String())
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

// TestPartitionedResumeCompletePrintsNoInheritanceNote: a --resume run whose
// partitions are all already complete starts no partition, so it reaches no
// write, so it says nothing about inheritance. A NOTE printed by the manifest
// header instead of the first writing run would claim a write this invocation
// never made.
func TestPartitionedResumeCompletePrintsNoInheritanceNote(t *testing.T) {
	requireKernelTransport(t)
	_, manifest := nfsv4PartitionFixture(t)

	old := runCommand
	t.Cleanup(func() { runCommand = old })
	var out, errOut strings.Builder
	// The stand-in prints like run.Run at the flag's first winner, so an
	// absence here means the resume invoked no partition run at all -- not a
	// silent stand-in.
	runCommand = func(ctx context.Context, cfg runpkg.Config, o io.Writer) (runpkg.Result, error) {
		if cfg.Apply && !cfg.DryRun && !cfg.Validate && !cfg.NoInheritanceNote && cfg.Spec.Protocol == "nfsv4" &&
			(cfg.InheritanceNoted == nil || cfg.InheritanceNoted.CompareAndSwap(false, true)) {
			fmt.Fprintln(&errOut, runpkg.ApplyInheritanceNote)
		}
		return runpkg.Result{HandedOff: cfg.Handoff}, nil
	}
	if code := runWithFlagSet([]string{"--partitions", manifest, "--apply", "--workers=2", "--quiet"}, &out, &errOut); code != 0 {
		t.Fatalf("first run exit = %d, want 0\nstdout:\n%s\nstderr:\n%s", code, out.String(), errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := runWithFlagSet([]string{"--partitions", manifest, "--apply", "--resume", "--workers=2", "--quiet"}, &out, &errOut); code != 0 {
		t.Fatalf("resume exit = %d, want 0\nstdout:\n%s\nstderr:\n%s", code, out.String(), errOut.String())
	}
	if got := strings.Count(errOut.String(), runpkg.ApplyInheritanceNote); got != 0 {
		t.Errorf("all-complete resume carries the inheritance NOTE %d times, want 0\n%s", got, errOut.String())
	}
}
