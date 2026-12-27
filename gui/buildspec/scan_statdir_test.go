package main

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/run"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/scan"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/speccapture"
)

func TestStartScanChecksFolderOnServerBeforeClaim(t *testing.T) {
	withScanStateDir(t)
	var engineCalls atomic.Int32
	orig := scanFn
	scanFn = func(ctx context.Context, req scan.Request, progress func(run.Progress), now func() time.Time) (scan.Report, error) {
		engineCalls.Add(1)
		return scan.Report{Root: req.Root, Verdict: scan.VerdictAllMatch, Complete: true}, nil
	}
	t.Cleanup(func() { scanFn = orig })

	for _, tc := range []struct {
		name    string
		err     error
		wantMsg string
	}{
		{name: "missing", err: speccapture.ErrDirMissing, wantMsg: "The folder /root/missing does not exist on the server."},
		{name: "file", err: speccapture.ErrNotDir, wantMsg: "/root/missing is not a folder."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := &fakeRuntime{}
			a := connectedScanApp(rt)
			fake := a.sess.(*fakeSess)
			fake.statDirErrs = map[string]error{"/root/missing": tc.err}

			res, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root/missing"})
			if err == nil || err.Error() != tc.wantMsg {
				t.Fatalf("StartScan = (%+v, %v), want %q", res, err, tc.wantMsg)
			}
			if res.ID != 0 || a.scanSeq != 0 || a.scanActive() {
				t.Fatalf("refused scan claimed state: id=%d seq=%d active=%v", res.ID, a.scanSeq, a.scanActive())
			}
			if got := engineCalls.Load(); got != 0 {
				t.Fatalf("scan engine calls = %d, want 0", got)
			}
			if got := fake.statDirCalls.Load(); got != 1 {
				t.Fatalf("StatDir calls = %d, want 1", got)
			}
		})
	}

	rt := &fakeRuntime{}
	a := connectedScanApp(rt)
	res, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root/existing"})
	if err != nil {
		t.Fatalf("StartScan(existing): %v", err)
	}
	if res.ID == 0 {
		t.Fatal("existing directory did not start a scan")
	}
	_ = scanDonePayload(t, rt)
	if got := engineCalls.Load(); got != 1 {
		t.Fatalf("scan engine calls = %d, want 1", got)
	}
	fake := a.sess.(*fakeSess)
	fake.statDirMu.Lock()
	gotPath := fake.gotStatDir
	fake.statDirMu.Unlock()
	if gotPath != "/root/existing" {
		t.Fatalf("StatDir path = %q, want /root/existing", gotPath)
	}
}

func TestCancelScanDuringFolderPreflightPreventsLaunch(t *testing.T) {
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
	cancelErr := a.CancelScan()
	close(fake.statDirGate)
	got := <-started

	if cancelErr != nil {
		t.Fatalf("CancelScan during folder preflight = %v, want success", cancelErr)
	}
	if got.err == nil || !strings.Contains(got.err.Error(), "cancel") {
		t.Fatalf("StartScan = (%+v, %v), want a clear cancellation", got.result, got.err)
	}
	if got.result.ID != 0 || a.scanActive() {
		t.Fatalf("cancelled preflight launched a scan: result=%+v active=%v", got.result, a.scanActive())
	}
	if engineCalls.Load() != 0 {
		t.Fatalf("scan engine calls = %d, want 0", engineCalls.Load())
	}
	if err := a.CancelScan(); err != errNoScanRunning {
		t.Fatalf("second CancelScan = %v, want errNoScanRunning", err)
	}
}

func TestCheckScanRootRefusesBareRootWithWholeExportGuidance(t *testing.T) {
	for _, tc := range []struct {
		export      string
		wholeExport bool
	}{
		{export: "/data"},
		{export: "/data", wholeExport: true},
		{export: "/"},
		{export: "/", wholeExport: true},
	} {
		got, err := checkScanRoot("/", tc.export, tc.wholeExport)
		if err == nil || err.Error() != wholeExportRootMessage {
			t.Errorf("checkScanRoot(/, %q, %v) = (%q, %v), want %q", tc.export, tc.wholeExport, got, err, wholeExportRootMessage)
		}
	}
	if _, err := checkScanRoot("", "/data", false); err == nil || !strings.Contains(err.Error(), "choose the folder") {
		t.Errorf("empty folder refusal changed: %v", err)
	}
}
