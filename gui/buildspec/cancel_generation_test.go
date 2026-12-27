package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/repair"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/scan"
)

func TestCancelScanForGenerationRejectsStaleOperations(t *testing.T) {
	t.Run("scan", func(t *testing.T) {
		withScanStateDir(t)
		rt := &fakeRuntime{}
		a := connectedScanApp(rt)
		a.connGen.Store(1)
		parked := &parkedScanEngine{entered: make(chan struct{}), release: make(chan struct{})}
		parked.install(t)
		if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"}); err != nil {
			t.Fatalf("StartScan: %v", err)
		}
		<-parked.entered
		if err := a.CancelScanForGeneration(0); !errors.Is(err, errOperationFinished) {
			t.Fatalf("stale CancelScanForGeneration = %v, want errOperationFinished", err)
		}
		if parked.wasCancelled() {
			t.Fatal("stale generation cancelled the current scan")
		}
		close(parked.release)
		scanDonePayload(t, rt)
		waitRound5SlotIdle(t, a)
	})

	t.Run("preview", func(t *testing.T) {
		rt := &fakeRuntime{}
		a := gateApp(t, rt)
		a.scanMu.Lock()
		a.connGen.Store(1)
		a.applyGate.connGen = 1
		a.scanMu.Unlock()
		entered := make(chan struct{})
		release := make(chan struct{})
		fake := &repairFake{entered: entered, block: func(req repair.Request) <-chan struct{} {
			if req.Mode == repair.ModePreview {
				return release
			}
			return nil
		}}
		fake.install(t)
		preview, err := a.PreviewApply(PreviewRequest{})
		if err != nil {
			t.Fatalf("PreviewApply: %v", err)
		}
		<-entered
		if err := a.CancelScanForGeneration(0); !errors.Is(err, errOperationFinished) {
			t.Fatalf("stale CancelScanForGeneration = %v, want errOperationFinished", err)
		}
		a.scanMu.Lock()
		cancelled := a.scanCancelRequested
		a.scanMu.Unlock()
		if cancelled {
			t.Fatal("stale generation marked preview cancelled")
		}
		close(release)
		done := waitForPreviewDone(t, rt)
		if done.ID != preview.ID || done.PreviewID == "" {
			t.Fatalf("preview changed after stale cancel: %+v", done)
		}
		waitRound5SlotIdle(t, a)
	})

	t.Run("apply", func(t *testing.T) {
		rt := &fakeRuntime{}
		a, finish := startParkedApply(t, rt)
		a.connGen.Store(1)
		if err := a.CancelScanForGeneration(0); !errors.Is(err, errOperationFinished) {
			t.Fatalf("stale CancelScanForGeneration during Apply = %v, want errOperationFinished", err)
		}
		a.scanMu.Lock()
		cancelled, op := a.scanCancelRequested, a.scanOp
		a.scanMu.Unlock()
		if cancelled || op != opApply {
			t.Fatalf("stale generation touched Apply: cancelled=%v op=%v", cancelled, op)
		}
		finish()
		waitRound5SlotIdle(t, a)
	})
}

func TestCancelScanForGenerationSameGenerationPreflight(t *testing.T) {
	withScanStateDir(t)
	installScanReport(t, scan.Report{Verdict: scan.VerdictAllMatch, Complete: true})
	rt := &fakeRuntime{}
	a := connectedScanApp(rt)
	a.connGen.Store(7)
	fake := a.sess.(*fakeSess)
	fake.statDirStarted = make(chan struct{})
	fake.statDirGate = make(chan struct{})
	type startResult struct {
		result ScanStartResult
		err    error
	}
	started := make(chan startResult, 1)
	go func() {
		result, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root/existing"})
		started <- startResult{result: result, err: err}
	}()
	<-fake.statDirStarted
	if err := a.CancelScanForGeneration(7); err != nil {
		t.Fatalf("same-generation preflight cancel = %v, want legacy success", err)
	}
	close(fake.statDirGate)
	got := <-started
	if got.err == nil || !strings.Contains(got.err.Error(), "cancel") {
		t.Fatalf("StartScan = (%+v, %v), want cancellation", got.result, got.err)
	}
	if got.result.ID != 0 || a.scanActive() || rt.countEvents("scan:done") != 0 {
		t.Fatalf("same-generation preflight cancel started the engine: result=%+v active=%v events=%v", got.result, a.scanActive(), rt.eventNames())
	}
}

func TestCancelScanForGenerationSameGenerationRunningScan(t *testing.T) {
	withScanStateDir(t)
	rt := &fakeRuntime{}
	a := connectedScanApp(rt)
	a.connGen.Store(7)
	parked := &parkedScanEngine{entered: make(chan struct{}), release: make(chan struct{})}
	parked.install(t)
	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"}); err != nil {
		t.Fatalf("StartScan: %v", err)
	}
	<-parked.entered
	if err := a.CancelScanForGeneration(7); err != nil {
		t.Fatalf("same-generation running cancel = %v, want legacy drain", err)
	}
	if !parked.wasCancelled() {
		t.Fatal("same-generation running scan was not cancelled")
	}
	waitRound5SlotIdle(t, a)
}
