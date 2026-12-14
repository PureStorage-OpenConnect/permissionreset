package run

import (
	"context"
	"strings"
	"testing"
)

// nfsv4ApplySpec is a default-only acl: spec. Owners keep traverse (x/t) so
// CheckTraversePreserved passes, and no rule names sacl:, so it runs without
// --sacl.
const nfsv4ApplySpec = "protocol: nfsv4\ndefault:\n  acl:\n    - \"A::OWNER@:rwaDxtTnNcCy\"\n"

// runForNote runs Run over a multi-directory tree with the given config and
// spec body, returning what went to stderr and the run error. The tree and
// spec are the same shape handoff_test.go drives; the kernel transport's
// GetACL/SetACL fail on a local filesystem with no system.nfs4_acl, so these
// tests read stderr, not the error: the NOTE is printed before the transport
// is even constructed.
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

// TestApplyPrintsTheInheritanceNoteOnce: an nfsv4 --apply over a tree of
// several directories and files warns exactly once, on the same limit
// --restore-from --apply already states (issue #137).
func TestApplyPrintsTheInheritanceNoteOnce(t *testing.T) {
	stderr, _ := runForNote(t, Config{Apply: true}, nfsv4ApplySpec)
	if got := strings.Count(stderr, applyInheritanceNote); got != 1 {
		t.Errorf("stderr carries the inheritance NOTE %d times, want 1\n%s", got, stderr)
	}
}

// TestInheritanceNoteNotPrintedForDryRunValidateOrPosix: the NOTE is about
// what a write does to the inheritance link, so a dry run, --validate, and a
// posix-protocol apply -- none of which write nfsv4 ACLs -- print none.
func TestInheritanceNoteNotPrintedForDryRunValidateOrPosix(t *testing.T) {
	for name, tc := range map[string]struct {
		cfg  Config
		spec string
	}{
		"dry run":        {Config{DryRun: true}, nfsv4ApplySpec},
		"validate":       {Config{Apply: true, Validate: true}, nfsv4ApplySpec},
		"posix apply":    {Config{Apply: true}, posixSpec},
		"posix dry run":  {Config{DryRun: true}, posixSpec},
		"posix validate": {Config{Apply: true, Validate: true}, posixSpec},
	} {
		stderr, err := runForNote(t, tc.cfg, tc.spec)
		if got := strings.Count(stderr, applyInheritanceNote); got != 0 {
			t.Errorf("%s: stderr carries the inheritance NOTE %d times, want 0\n%s", name, got, stderr)
		}
		if name == "posix apply" && err != nil {
			t.Errorf("%s: Run: %v\n%s", name, err, stderr)
		}
	}
}

// TestSkipInheritanceNoteSuppressesIt: the knob the partitioned command sets,
// because it prints the NOTE once for the whole invocation itself.
func TestSkipInheritanceNoteSuppressesIt(t *testing.T) {
	stderr, _ := runForNote(t, Config{Apply: true, SkipInheritanceNote: true}, nfsv4ApplySpec)
	if got := strings.Count(stderr, applyInheritanceNote); got != 0 {
		t.Errorf("with SkipInheritanceNote: stderr carries the NOTE %d times, want 0\n%s", got, stderr)
	}
}
