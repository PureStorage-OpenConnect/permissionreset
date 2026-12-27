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

type slotWaitStartResult struct {
	result ScanStartResult
	err    error
}

type slotWaitFixture struct {
	app         *App
	runtime     *fakeRuntime
	started     chan slotWaitStartResult
	done        chan struct{}
	engineCalls *atomic.Int32
}

func newSlotWaitFixture(t *testing.T) *slotWaitFixture {
	t.Helper()
	withScanStateDir(t)
	oldGrace := slotFinishGrace
	slotFinishGrace = 50 * time.Millisecond
	t.Cleanup(func() { slotFinishGrace = oldGrace })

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
	a.scanSeq = 41
	done := make(chan struct{})
	a.scanDone = done
	fake := a.sess.(*fakeSess)
	fake.statDirStarted = make(chan struct{})
	started := make(chan slotWaitStartResult, 1)
	go func() {
		result, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root/existing"})
		started <- slotWaitStartResult{result: result, err: err}
	}()
	<-fake.statDirStarted
	t.Cleanup(func() {
		a.scanMu.Lock()
		done := a.scanDone
		a.scanDone = nil
		a.scanMu.Unlock()
		if done != nil {
			close(done)
		}
	})
	return &slotWaitFixture{app: a, runtime: rt, started: started, done: done, engineCalls: &engineCalls}
}

func (f *slotWaitFixture) assertPreviousSlotUntouched(t *testing.T, got slotWaitStartResult) {
	t.Helper()
	if got.result.ID != 0 {
		t.Fatalf("launch consumed id %d while previous slot remained finishing", got.result.ID)
	}
	f.app.scanMu.Lock()
	phase, op, seq, done, preflight, cancelRequested := f.app.scanPhase, f.app.scanOp, f.app.scanSeq, f.app.scanDone, f.app.scanPreflight, f.app.scanCancelRequested
	f.app.scanMu.Unlock()
	if phase != scanFinishing || op != opScan || seq != 41 || done != f.done || cancelRequested {
		t.Fatalf("previous slot changed: phase=%v op=%v seq=%d done=%p cancelRequested=%v", phase, op, seq, done, cancelRequested)
	}
	if preflight != nil {
		t.Fatal("preflight registration was not cleared")
	}
	if calls := f.engineCalls.Load(); calls != 0 {
		t.Fatalf("engine started %d times during slot wait", calls)
	}
}

func TestNoIDCancelWhileWaitingForFinishingSlot(t *testing.T) {
	for _, path := range []string{"legacy", "generation"} {
		t.Run(path, func(t *testing.T) {
			f := newSlotWaitFixture(t)
			var err error
			switch path {
			case "legacy":
				err = f.app.CancelScan()
			case "generation":
				err = f.app.CancelScanForGeneration(7)
			}
			if err != nil {
				t.Fatalf("%s cancel = %v, want acknowledged preflight cancel", path, err)
			}
			got := <-f.started
			if !errors.Is(got.err, errScanStartCancelled) {
				t.Fatalf("StartScan error = %v, want errScanStartCancelled (not busy refusal)", got.err)
			}
			f.assertPreviousSlotUntouched(t, got)
		})
	}
}

func TestNoCancelWhileWaitingForFinishingSlotStillBusy(t *testing.T) {
	f := newSlotWaitFixture(t)
	got := <-f.started
	if !errors.Is(got.err, errScanRunning) {
		t.Fatalf("StartScan error = %v, want busy refusal without Cancel", got.err)
	}
	f.assertPreviousSlotUntouched(t, got)
}
