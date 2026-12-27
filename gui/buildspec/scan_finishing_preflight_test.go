package main

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/run"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/scan"
)

type finishingPreflightFixture struct {
	app         *App
	runtime     *fakeRuntime
	statDirGate chan struct{}
	started     chan statDirCancelStartResult
	cancelErr   error
	engineCalls *atomic.Int32
}

func newFinishingPreflightFixture(t *testing.T) *finishingPreflightFixture {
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
	a.scanPhase = scanFinishing
	a.scanOp = opScan
	a.scanSeq = 1 // the previous run owns id 1 while its report finishes
	a.scanDone = make(chan struct{})
	fake := a.sess.(*fakeSess)
	fake.statDirStarted = make(chan struct{})
	fake.statDirGate = make(chan struct{})
	started := make(chan statDirCancelStartResult, 1)
	go func() {
		result, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root/existing"})
		started <- statDirCancelStartResult{result: result, err: err}
	}()
	<-fake.statDirStarted
	f := &finishingPreflightFixture{app: a, runtime: rt, statDirGate: fake.statDirGate, started: started, engineCalls: &engineCalls}
	t.Cleanup(func() {
		a.scanMu.Lock()
		if a.scanDone != nil {
			close(a.scanDone)
			a.scanDone = nil
		}
		a.scanPhase = scanIdle
		a.scanOp = opNone
		a.scanMu.Unlock()
	})
	return f
}

func (f *finishingPreflightFixture) finishPreviousThenStatDir(t *testing.T) statDirCancelStartResult {
	t.Helper()
	f.app.scanMu.Lock()
	oldDone := f.app.scanDone
	f.app.scanDone = nil
	f.app.scanCancel = nil
	f.app.scanPhase = scanIdle
	f.app.scanOp = opNone
	f.app.scanMu.Unlock()
	if oldDone != nil {
		close(oldDone)
	}
	close(f.statDirGate)
	got := <-f.started
	// If the launching bug slipped past Cancel, join its engine before checking
	// counters and restoring the package-global scanFn seam.
	f.app.scanMu.Lock()
	newDone := f.app.scanDone
	f.app.scanMu.Unlock()
	if newDone != nil {
		select {
		case <-newDone:
		case <-time.After(15 * time.Second):
			t.Fatal("unexpected scan did not release the slot")
		}
	}
	return got
}

func TestNoIDCancelDuringPreflightWhilePreviousRunFinishes(t *testing.T) {
	for _, path := range []string{"legacy", "generation"} {
		t.Run(path, func(t *testing.T) {
			f := newFinishingPreflightFixture(t)
			switch path {
			case "legacy":
				f.cancelErr = f.app.CancelScan()
			case "generation":
				f.cancelErr = f.app.CancelScanForGeneration(7)
			}
			got := f.finishPreviousThenStatDir(t)
			if f.cancelErr != nil {
				t.Fatalf("%s cancel = %v, want preflight cancellation success", path, f.cancelErr)
			}
			if !errors.Is(got.err, errScanStartCancelled) {
				t.Fatalf("StartScan error = %v, want errScanStartCancelled", got.err)
			}
			if got.result.ID != 0 {
				t.Fatalf("cancelled launch consumed id %d", got.result.ID)
			}
			if calls := f.engineCalls.Load(); calls != 0 {
				t.Fatalf("scan engine started %d times after preflight was stopped", calls)
			}
			f.app.scanMu.Lock()
			preflight := f.app.scanPreflight
			f.app.scanMu.Unlock()
			if preflight != nil {
				t.Fatal("pre-flight registration was not cleared")
			}
			if got := f.runtime.countEvents("scan:done"); got != 0 {
				t.Fatalf("new scan emitted %d done events", got)
			}
		})
	}
}

func TestFinishingWithoutPreflightStillRefusesNoIDCancel(t *testing.T) {
	for _, path := range []string{"legacy", "generation"} {
		t.Run(path, func(t *testing.T) {
			a := newTestApp(&fakeRuntime{})
			a.connGen.Store(7)
			a.scanPhase = scanFinishing
			a.scanOp = opScan
			a.scanDone = make(chan struct{})
			var err error
			switch path {
			case "legacy":
				err = a.CancelScan()
			case "generation":
				err = a.CancelScanForGeneration(7)
			}
			if !errors.Is(err, errScanFinishing) {
				t.Fatalf("cancel = %v, want errScanFinishing without preflight", err)
			}
			close(a.scanDone)
			a.scanDone = nil
		})
	}
}

func TestByIDCancelDoesNotRetargetPreflight(t *testing.T) {
	f := newFinishingPreflightFixture(t)
	if err := f.app.CancelScanByID(1); !errors.Is(err, errScanFinishing) {
		t.Fatalf("CancelScanByID(1) = %v, want errScanFinishing", err)
	}
	got := f.finishPreviousThenStatDir(t)

	if got.err != nil || got.result.ID == 0 {
		t.Fatalf("by-ID refusal incorrectly stopped new launch: result=%+v err=%v", got.result, got.err)
	}
	if calls := f.engineCalls.Load(); calls != 1 {
		t.Fatalf("engine calls after by-ID refusal = %d, want 1", calls)
	}
}
