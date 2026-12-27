package main

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/run"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/scan"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/session"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/speccapture"
)

type statDirCancelStartResult struct {
	result ScanStartResult
	err    error
}

func startStatDirCancelScan(t *testing.T, name string, statDirErr error) (*App, *fakeSess, *fakeRuntime, *atomic.Int32, chan struct{}, chan statDirCancelStartResult) {
	t.Helper()
	withScanStateDir(t)
	var engineCalls atomic.Int32
	orig := scanFn
	scanFn = func(ctx context.Context, req scan.Request, progress func(run.Progress), now func() time.Time) (scan.Report, error) {
		engineCalls.Add(1)
		return scan.Report{Root: req.Root, Verdict: scan.VerdictAllMatch, Complete: true}, nil
	}
	t.Cleanup(func() { scanFn = orig })

	rt := &fakeRuntime{}
	a := connectedScanApp(rt)
	a.connGen.Store(7)
	fake := a.sess.(*fakeSess)
	fake.statDirStarted = make(chan struct{})
	fake.statDirGate = make(chan struct{})
	if statDirErr != nil {
		fake.statDirErrs = map[string]error{"/root/existing": statDirErr}
	}
	started := make(chan statDirCancelStartResult, 1)
	go func() {
		result, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root/existing"})
		started <- statDirCancelStartResult{result: result, err: err}
	}()
	<-fake.statDirStarted
	switch name {
	case "legacy":
		if err := a.CancelScan(); err != nil {
			t.Fatalf("CancelScan: %v", err)
		}
	case "generation":
		if err := a.CancelScanForGeneration(7); err != nil {
			t.Fatalf("CancelScanForGeneration: %v", err)
		}
	default:
		t.Fatalf("unknown cancel path %q", name)
	}
	close(fake.statDirGate)
	return a, fake, rt, &engineCalls, nil, started
}

func assertNoScanStarted(t *testing.T, a *App, rt *fakeRuntime, engineCalls *atomic.Int32) {
	t.Helper()
	if got := engineCalls.Load(); got != 0 {
		t.Fatalf("scan engine calls = %d, want 0", got)
	}
	a.scanMu.Lock()
	preflight, phase, seq := a.scanPreflight, a.scanPhase, a.scanSeq
	a.scanMu.Unlock()
	if phase != scanIdle || seq != 0 || preflight != nil || a.scanActive() {
		t.Fatalf("scan launch left state: phase=%v seq=%d preflight=%p active=%v", phase, seq, preflight, a.scanActive())
	}
	if got := rt.countEvents("scan:done"); got != 0 {
		t.Fatalf("scan:done events = %d, want 0", got)
	}
}

func TestStatDirErrorBeatsPreflightCancellation(t *testing.T) {
	permission := errors.New("permission denied while checking the folder")
	cases := []struct {
		name       string
		err        error
		want       string
		detach     bool
		exactError bool
	}{
		{name: "missing", err: speccapture.ErrDirMissing, want: "The folder /root/existing does not exist on the server."},
		{name: "not-directory", err: speccapture.ErrNotDir, want: "/root/existing is not a folder."},
		{name: "session-lost", err: session.ErrSessionLost, want: session.ErrSessionLost.Error(), detach: true, exactError: true},
		{name: "permission", err: permission, want: permission.Error(), exactError: true},
	}
	for _, cancelPath := range []string{"legacy", "generation"} {
		for _, tc := range cases {
			t.Run(cancelPath+"/"+tc.name, func(t *testing.T) {
				a, fake, rt, engineCalls, _, started := startStatDirCancelScan(t, cancelPath, tc.err)
				got := <-started
				assertNoScanStarted(t, a, rt, engineCalls)
				if got.err == nil || got.result.ID != 0 {
					t.Fatalf("StartScan = (%+v, %v), want real StatDir error", got.result, got.err)
				}
				if errors.Is(got.err, errScanStartCancelled) {
					t.Fatalf("real StatDir error hidden by cancellation: %v", got.err)
				}
				if tc.exactError {
					if !errors.Is(got.err, tc.err) {
						t.Fatalf("StartScan error = %v, want original %v", got.err, tc.err)
					}
				} else if got.err.Error() != tc.want {
					t.Fatalf("StartScan error = %q, want %q", got.err, tc.want)
				}
				if tc.detach {
					if gotSession := a.session(); gotSession != nil {
						t.Fatal("session-lost StatDir error did not detach session")
					}
					if got := fake.closeCalls.Load(); got != 1 {
						t.Fatalf("session close calls = %d, want 1", got)
					}
					if got := rt.countEvents("session:lost"); got != 1 {
						t.Fatalf("session:lost events = %d, want 1", got)
					}
				} else if fake.closeCalls.Load() != 0 {
					t.Fatalf("non-session error closed session %d times", fake.closeCalls.Load())
				}
			})
		}
	}
}

func TestCancelAfterSuccessfulStatDirStillStopsStart(t *testing.T) {
	for _, cancelPath := range []string{"legacy", "generation"} {
		t.Run(cancelPath, func(t *testing.T) {
			a, _, rt, engineCalls, _, started := startStatDirCancelScan(t, cancelPath, nil)
			got := <-started
			assertNoScanStarted(t, a, rt, engineCalls)
			if !errors.Is(got.err, errScanStartCancelled) {
				t.Fatalf("StartScan error = %v, want errScanStartCancelled", got.err)
			}
			if got.result.ID != 0 || !strings.Contains(got.err.Error(), "before the scan started") {
				t.Fatalf("unexpected result after successful StatDir and Cancel: %+v, %v", got.result, got.err)
			}
		})
	}
}
