package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRefusedRunCreatesNoLocalEvidence: a command line the transport gate (or
// the restricted-platform pre-check) turns away must leave nothing behind.
// evidence.Open creates its directory and setupLogging's os.Create truncates,
// so every one of these refusals has to land BEFORE the sinks are opened; a
// created ev/ directory or run.log after any of these is the bug.

func TestRefusedRunCreatesNoLocalEvidence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		args   []string
		target string // appended as TARGET; empty means the case brings its own
		want   string
	}{
		{
			name:   "kernel with userspace-only flags",
			args:   []string{"--transport=kernel", "--server", "array.example.com", "--export", "/data"},
			target: "TMP",
			want:   "--server and --export require --transport=userspace",
		},
		{
			name:   "userspace with pfind",
			args:   []string{"--transport=userspace", "--server", "array.example.com", "--export", "/data", "--pfind"},
			target: "TMP",
			want:   "--pfind is not supported with --transport=userspace",
		},
		{
			name:   "userspace with a relative target",
			args:   []string{"--transport=userspace", "--server", "array.example.com", "--export", "/data"},
			target: "relative-target",
			want:   "must be an absolute server-side path",
		},
		{
			name:   "userspace with a backslashed target",
			args:   []string{"--transport=userspace", "--server", "array.example.com", "--export", "/data"},
			target: `\\server\share\data`,
			want:   "absolute server-side path",
		},
		{
			name:   "unknown transport",
			args:   []string{"--transport=nfs", "--server", "s", "--export", "/e"},
			target: "TMP",
			want:   "unknown --transport",
		},
		{
			name:   "workers below one",
			args:   []string{"--workers", "0"},
			target: "TMP",
			want:   "--workers must be >= 1",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			ev := filepath.Join(tmp, "ev")
			log := filepath.Join(tmp, "run.log")
			target := tc.target
			if target == "TMP" {
				target = tmp // an existing local directory: never the refused thing
			}
			var out, errOut strings.Builder
			args := append([]string{"--spec", specFixture(t), "--skip-identity-check",
				"--evidence-dir", ev, "--log", log}, tc.args...)
			args = append(args, target)
			code := runWithFlagSet(args, &out, &errOut)
			if code != 1 {
				t.Fatalf("exit %d, want 1\nstdout=%s\nstderr=%s", code, out.String(), errOut.String())
			}
			if !strings.Contains(errOut.String(), tc.want) {
				t.Errorf("stderr = %q, want it to mention %q", errOut.String(), tc.want)
			}
			if _, err := os.Stat(ev); !os.IsNotExist(err) {
				t.Errorf("refused run created the evidence directory %s (err=%v)", ev, err)
			}
			if _, err := os.Stat(log); !os.IsNotExist(err) {
				t.Errorf("refused run created or truncated the --log file %s (err=%v)", log, err)
			}
		})
	}
}

// TestEvidenceStillOpensForRealRun guards the other side of the reorder: the
// sink must still exist before the transport is built (the client gate logs
// the observed server value before its opaque refusal), so a run that gets
// PAST validateTransport still creates the evidence directory.
func TestEvidenceStillOpensForRealRun(t *testing.T) {
	requireKernelTransport(t)
	tmp := t.TempDir()
	tree := filepath.Join(tmp, "tree")
	if err := os.MkdirAll(tree, 0o755); err != nil {
		t.Fatal(err)
	}
	ev := filepath.Join(tmp, "ev")
	var out, errOut strings.Builder
	args := []string{"--spec", specFixture(t), "--skip-identity-check", "--quiet", "--evidence-dir", ev, tree}
	if code := runWithFlagSet(args, &out, &errOut); code != 0 {
		t.Fatalf("exit %d\nstdout=%s\nstderr=%s", code, out.String(), errOut.String())
	}
	if fi, err := os.Stat(ev); err != nil || !fi.IsDir() {
		t.Fatalf("a run past the gate must still write its evidence dir %s (err=%v)", ev, err)
	}
}
