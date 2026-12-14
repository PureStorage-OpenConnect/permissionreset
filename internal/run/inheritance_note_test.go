package run

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// nfsv4ApplySpec is a default-only acl: spec. Owners keep traverse (x/t) so
// CheckTraversePreserved passes, and no rule names sacl:, so it runs without
// --sacl.
const nfsv4ApplySpec = "protocol: nfsv4\ndefault:\n  acl:\n    - \"A::OWNER@:rwaDxtTnNcCy\"\n"

// applyNoteFirstSentence is the exact opening sentence of the apply NOTE, typed
// here rather than reused from applyInheritanceNote. Counting this pins the
// words an operator reads; counting the production constant would move with any
// silent reword and prove nothing about what the run actually said.
const applyNoteFirstSentence = "NOTE: this tool writes the NFSv4 acl attribute, which does not keep the Windows inheritance link."

// passPreflight replaces runPreflight with a stub that passes, for a test
// that must reach the code past a passing preflight -- the walk, and the
// apply NOTE just before it. A real preflight cannot pass offline: the
// audit-bypass proof and probe write system.nfs4_acl, which a filesystem that
// is not an NFSv4 mount refuses (EOPNOTSUPP).
func passPreflight(t *testing.T) {
	t.Helper()
	prev := runPreflight
	runPreflight = func(transport.Transport, Config, io.Writer) error { return nil }
	t.Cleanup(func() { runPreflight = prev })

}

// runForNote runs Run over a multi-directory tree with the given config and
// spec body, returning what went to stderr and the run error. The tree is the
// one handoff_test.go drives. The kernel transport's GetACL/SetACL fail on a
// local filesystem with no system.nfs4_acl, so these tests read stderr, not
// the run outcome: the NOTE's position relative to the guards is what is
// pinned here, not the repair.
func runForNote(t *testing.T, cfg Config, specBody string) (string, error) {
	t.Helper()
	root := handoffTree(t)
	specPath, s := writeSpec(t, specBody)
	var out, errOut strings.Builder
	cfg.Root, cfg.SpecPath, cfg.Spec = root, specPath, s
	cfg.Transport, cfg.Workers, cfg.BatchSize, cfg.Quiet, cfg.ErrOut = "kernel", 2, 1, true, &errOut
	_, err := Run(context.Background(), cfg, &out)
	return errOut.String(), err
}

// TestApplyPrintsTheInheritanceNoteOnce: an nfsv4 --apply that gets past
// every guard over a tree of several directories and files warns exactly
// once, on the same limit --restore-from --apply already states (issue #137).
func TestApplyPrintsTheInheritanceNoteOnce(t *testing.T) {
	passPreflight(t)
	stderr, _ := runForNote(t, Config{Apply: true}, nfsv4ApplySpec)
	if got := strings.Count(stderr, applyNoteFirstSentence); got != 1 {
		t.Errorf("stderr carries the inheritance NOTE %d times, want 1\n%s", got, stderr)
	}
}

// TestInheritanceNoteNotPrintedForDryRunValidateOrPosix: the NOTE is about
// what a write does to the inheritance link, so a dry run, --validate, and a
// posix-protocol apply -- none of which write nfsv4 ACLs -- print none. The
// dry-run cases pass --apply too: without !DryRun the condition would fire,
// and the command's mode default (Apply and DryRun together is a dry run's
// explicit spelling) is what a real invocation looks like.
func TestInheritanceNoteNotPrintedForDryRunValidateOrPosix(t *testing.T) {
	for name, tc := range map[string]struct {
		cfg  Config
		spec string
	}{
		"dry run":        {Config{Apply: true, DryRun: true}, nfsv4ApplySpec},
		"validate":       {Config{Apply: true, Validate: true}, nfsv4ApplySpec},
		"posix apply":    {Config{Apply: true}, posixSpec},
		"posix dry run":  {Config{Apply: true, DryRun: true}, posixSpec},
		"posix validate": {Config{Apply: true, Validate: true}, posixSpec},
	} {
		passPreflight(t)
		stderr, err := runForNote(t, tc.cfg, tc.spec)
		if got := strings.Count(stderr, applyNoteFirstSentence); got != 0 {
			t.Errorf("%s: stderr carries the inheritance NOTE %d times, want 0\n%s", name, got, stderr)
		}
		if name == "posix apply" && err != nil {
			t.Errorf("%s: Run: %v\n%s", name, err, stderr)
		}
	}
}

// TestInheritanceNoteNotPrintedWhenRunRefusesBeforeWriting: the NOTE belongs
// to writes, so a run refused by any guard before its first live write prints
// none -- not the high-id refusal, not the traverse-lockout refusal, and not
// the preflight, whose proof and probe a non-NFSv4 filesystem refuses (the
// NOTE moved behind it precisely so a refused run makes no write promise).
func TestInheritanceNoteNotPrintedWhenRunRefusesBeforeWriting(t *testing.T) {
	highIDSpec := "protocol: nfsv4\ndefault:\n  acl:\n    - \"A::1402:rwaDxtTnNcCoy\"\n    - \"A::2000000003:rxtncy\"\n"
	// OWNER@ without execute/traverse on the default: the walk would be locked
	// out of every directory it fixes, so CheckTraversePreserved refuses.
	noTraverseSpec := "protocol: nfsv4\ndefault:\n  acl:\n    - \"A::OWNER@:r\"\n"
	for name, tc := range map[string]struct {
		spec string
		want error
	}{
		"high-id refusal":   {highIDSpec, ErrHighIDPrincipal},
		"traverse refusal":  {noTraverseSpec, ErrTraverseNotPreserved},
		"preflight refusal": {nfsv4ApplySpec, nil}, // the real preflight, failing offline
	} {
		stderr, err := runForNote(t, Config{Apply: true}, tc.spec)
		if tc.want != nil && !errors.Is(err, tc.want) {
			t.Fatalf("%s: Run error = %v, want %v\n%s", name, err, tc.want, stderr)
		}
		if err == nil {
			t.Errorf("%s: Run succeeded, want a refusal before any write\n%s", name, stderr)
		}
		if got := strings.Count(stderr, applyNoteFirstSentence); got != 0 {
			t.Errorf("%s: refused run carries the inheritance NOTE %d times, want 0\n%s", name, got, stderr)
		}
	}
}

// TestInheritanceNotedFlagPrintsOnceAcrossRuns: the flag --partitions shares
// across the Runs of one invocation. First Run wins the CAS and prints; the
// second finds it set and stays quiet. A nil flag (the single Run of an
// ordinary invocation) prints every time, which
// TestApplyPrintsTheInheritanceNoteOnce already shows. (Sweep does not use
// this flag: it suppresses the NOTE outright via NoInheritanceNote.)
func TestInheritanceNotedFlagPrintsOnceAcrossRuns(t *testing.T) {
	passPreflight(t)
	noted := new(atomic.Bool)
	first, _ := runForNote(t, Config{Apply: true, InheritanceNoted: noted}, nfsv4ApplySpec)
	if got := strings.Count(first, applyNoteFirstSentence); got != 1 {
		t.Fatalf("first run carries the NOTE %d times, want 1\n%s", got, first)
	}
	second, _ := runForNote(t, Config{Apply: true, InheritanceNoted: noted}, nfsv4ApplySpec)
	if got := strings.Count(second, applyNoteFirstSentence); got != 0 {
		t.Errorf("second run of the same invocation carries the NOTE %d times, want 0\n%s", got, second)
	}
}

// TestNoInheritanceNoteFlagStopsTheNote: --no-inheritance-note (Config.NoInheritanceNote)
// is the operator saying the target is not shared over SMB, so an nfsv4 apply
// reaches its writes and stays silent. The control -- the same apply without
// the flag -- prints the NOTE once, so the silence is the flag, not a guard
// that refused the run first.
func TestNoInheritanceNoteFlagStopsTheNote(t *testing.T) {
	passPreflight(t)
	stderr, _ := runForNote(t, Config{Apply: true, NoInheritanceNote: true}, nfsv4ApplySpec)
	if got := strings.Count(stderr, applyNoteFirstSentence); got != 0 {
		t.Errorf("NoInheritanceNote apply carries the NOTE %d times, want 0\n%s", got, stderr)
	}
	control, _ := runForNote(t, Config{Apply: true}, nfsv4ApplySpec)
	if got := strings.Count(control, applyNoteFirstSentence); got != 1 {
		t.Errorf("control apply (no flag) carries the NOTE %d times, want 1\n%s", got, control)
	}
}
