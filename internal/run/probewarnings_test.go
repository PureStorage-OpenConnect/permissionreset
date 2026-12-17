//go:build unix

package run

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// The userspace transport's probe policy warns about a probe whose CREATE
// outcome was ambiguous instead of removing it, and the warning must reach
// two consumers: the operator's stderr (like every transport message, #47)
// and an embedding caller that cannot watch stderr -- internal/scan copies
// Result.ProbeWarnings into the GUI report for every verdict, cancelled and
// incomplete included. These tests stand in for nfs41.New with the same
// construction seam the transport-log routing test uses: the double
// (c.Log + c.ProbeWarnings) mimics how the client dispatches a leftover
// warning, and the kernel transport the seam hands back keeps the run itself
// offline.

func leftoverWarning(path string) string {
	return "WARNING: probe directory " + path + " may have been left behind by an interrupted probe; it was not removed because it could not be proven to be ours; delete it by hand if it is an empty directory with a probe name"
}

func installProbeWarningTransport(t *testing.T, root string, msgs []string, cancelAfterWarn func()) {
	t.Helper()
	prev := newUserspaceTransport
	newUserspaceTransport = func(_ context.Context, c nfs41.Config) (transport.Transport, error) {
		if c.ProbeWarnings == nil {
			t.Fatal("Run handed the userspace transport no ProbeWarnings sink")
		}
		if c.Log == nil {
			t.Fatal("Run handed the userspace transport no Log sink")
		}
		for _, m := range msgs {
			c.Log(m)
			c.ProbeWarnings(m)
		}
		if cancelAfterWarn != nil {
			cancelAfterWarn()
		}
		return transport.NewKernel(root)
	}
	t.Cleanup(func() { newUserspaceTransport = prev })
}

// TestProbeWarningsReachResultAndStderr pins both channels on a run that
// completes: Result.ProbeWarnings carries the lines in order (typed, for
// the GUI), and stderr carries the same lines (for the command line).
func TestProbeWarningsReachResultAndStderr(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "file.txt"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	msgs := []string{
		leftoverWarning(root + "/.permissionreset-probe-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
		leftoverWarning(root + "/.permissionreset-probe-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
	}
	installProbeWarningTransport(t, root, msgs, nil)

	specPath, loadedSpec := writeSpec(t, posixSpec)
	var out, errOut, logOut bytes.Buffer
	res, err := Run(context.Background(), Config{
		Root: root, SpecPath: specPath, Spec: loadedSpec, Transport: "userspace",
		Workers: 1, BatchSize: 1, Apply: true, Quiet: true,
		Log: &logOut, ErrOut: &errOut,
	}, &out)
	if err != nil {
		t.Fatalf("Run: %v; stderr=%s", err, errOut.String())
	}
	if len(res.ProbeWarnings) != len(msgs) {
		t.Fatalf("Result.ProbeWarnings = %v, want the %d leftover lines", res.ProbeWarnings, len(msgs))
	}
	for i, m := range msgs {
		if res.ProbeWarnings[i] != m {
			t.Errorf("ProbeWarnings[%d] = %q, want %q", i, res.ProbeWarnings[i], m)
		}
		if !strings.Contains(errOut.String(), m) {
			t.Errorf("stderr is missing the leftover warning %q; stderr=%s", m, errOut.String())
		}
	}
	// #47 still holds: transport messages stay out of --log.
	if logOut.Len() != 0 {
		t.Errorf("--log of a clean run is not empty: %q", logOut.String())
	}
}

// TestProbeWarningsSurviveCancelledRun pins the deferred copy: the cancel
// lands between construction and the walk, so Run returns through one of
// its early error paths -- the collected warnings still ride in the Result.
// A cancelled scan is exactly the run whose probe reply is likely to have
// been lost, so losing the warning on this return would defeat the channel.
func TestProbeWarningsSurviveCancelledRun(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "file.txt"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	msg := leftoverWarning(root + "/.permissionreset-probe-cccccccccccccccccccccccccccccccc")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	installProbeWarningTransport(t, root, []string{msg}, cancel)

	specPath, loadedSpec := writeSpec(t, posixSpec)
	var out, errOut bytes.Buffer
	res, err := Run(ctx, Config{
		Root: root, SpecPath: specPath, Spec: loadedSpec, Transport: "userspace",
		Workers: 1, BatchSize: 1, Apply: true, Quiet: true,
		ErrOut: &errOut,
	}, &out)
	if err == nil {
		t.Fatal("Run = nil error, want the cancelled run's failure")
	}
	if len(res.ProbeWarnings) != 1 || res.ProbeWarnings[0] != msg {
		t.Errorf("Result.ProbeWarnings = %v, want [%q]: an early error return must not drop the leftover warning", res.ProbeWarnings, msg)
	}
}
