package main

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/run"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/scan"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// parkedScanEngine is a scanFn seam standing in for a scan with a long walk
// ahead: it announces itself, waits for release, and records whether anything
// pulled the brake in the meantime. The record is what the connection tests
// assert -- a Connect or an idle tick that no longer owns the connection must
// never be the one cancelling.
type parkedScanEngine struct {
	entered   chan struct{}
	release   chan struct{}
	cancelled atomic.Bool
	once      sync.Once
}

func (p *parkedScanEngine) install(t *testing.T) {
	t.Helper()
	orig := scanFn
	scanFn = func(ctx context.Context, req scan.Request, progress func(run.Progress), now func() time.Time) (scan.Report, error) {
		p.once.Do(func() { close(p.entered) })
		select {
		case <-p.release:
			return scan.Report{
				Verdict:  scan.VerdictAllMatch,
				Complete: true,
				Counts:   scan.Counts{Enumerated: 3, Matched: 3},
			}, nil
		case <-ctx.Done():
			p.cancelled.Store(true)
			return scan.Report{Verdict: scan.VerdictIncomplete}, ctx.Err()
		}
	}
	t.Cleanup(func() { scanFn = orig })
}

// wasCancelled reports whether the scan's context was cancelled while it was
// parked.
func (p *parkedScanEngine) wasCancelled() bool { return p.cancelled.Load() }

// statGateTransport fires onStat once, on the first Stat -- which is the run's
// root identity read, before the walk admits any object. Parking there and
// cancelling reproduces the early-cancel window: the engine's context goes
// done between its setup checks, and run.Run returns context.Canceled without
// recording an interruption.
type statGateTransport struct {
	transport.Transport
	once   sync.Once
	onStat func()
}

func (s *statGateTransport) Stat(r transport.Ref) (transport.Attr, error) {
	s.once.Do(s.onStat)
	return s.Transport.Stat(r)
}

// TestStartScanCancelDuringSetupReportsCancelled: a cancel arriving the instant
// the scan starts -- before the run records cancellations at all -- must reach
// the UI as "cancelled", not "incomplete". The engine builds the Report (its
// context-cancel check), and this drives the GUI's full path: StartScan, the
// real engine through the scanFn seam, runScan's verdict handling, the save,
// and the scan:done event.
func TestStartScanCancelDuringSetupReportsCancelled(t *testing.T) {
	dir := withScanStateDir(t)
	parked := make(chan struct{})
	release := make(chan struct{})
	tr := &statGateTransport{
		Transport: buildScanTree(scanTreeOpts{dirs: 3, files: 4}),
		onStat:    func() { close(parked); <-release },
	}
	withScanTransport(t, tr)
	rt := &fakeRuntime{}
	a := connectedScanApp(rt)

	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"}); err != nil {
		t.Fatalf("StartScan: %v", err)
	}

	// Pull the brake exactly the way CancelScan does while the engine is still
	// in setup. (CancelScan itself would block draining the parked engine, so
	// this performs its two steps: mark the request, cancel the context.)
	go func() {
		<-parked
		a.scanMu.Lock()
		a.scanCancelRequested = true
		cancelFn := a.scanCancel
		a.scanMu.Unlock()
		if cancelFn != nil {
			cancelFn()
		}
		close(release)
	}()

	done := scanDonePayload(t, rt)
	if done.Report.Verdict != scan.VerdictCancelled {
		t.Errorf("event verdict = %q, want %q (incomplete=%v)", done.Report.Verdict, scan.VerdictCancelled, done.Report.Incomplete)
	}
	if done.Report.Complete {
		t.Error("Complete = true on a scan cancelled during setup")
	}

	saved, ok, err := scan.Load(dir)
	if err != nil || !ok {
		t.Fatalf("Load: ok=%v err=%v", ok, err)
	}
	if saved.Verdict != scan.VerdictCancelled {
		t.Errorf("saved verdict = %q, want %q", saved.Verdict, scan.VerdictCancelled)
	}
}
