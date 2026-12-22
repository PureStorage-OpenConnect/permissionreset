package main

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/repair"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/run"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/scan"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/session"
)

// ---------------------------------------------------------------------------
// Apply-backend fixtures. The engine (internal/repair) is faked through the
// repairFn seam exactly as scan.go's tests fake scanFn, so every case here is
// offline and drives the real gate / slot / preview-id / writer-lock logic in
// this package.
// ---------------------------------------------------------------------------

// repairFake stands in for repairFn. It records every request it is handed (so
// a test can prove StartApply/PreviewApply supplied the gate's spec+root and the
// right mode/wholeExport), can park a run to hold the slot, and can override the
// report. okReport keeps SpecSHA256 aligned with the request bytes so the
// preview-mint integrity check (report.SpecSHA256 == gate.digest) passes.
type repairFake struct {
	mu       sync.Mutex
	reqs     []repair.Request
	entered  chan struct{}
	once     sync.Once
	block    func(req repair.Request) <-chan struct{}
	override func(req repair.Request) (repair.Report, error)
}

func okRepairReport(req repair.Request) repair.Report {
	r := repair.Report{
		Mode:       req.Mode,
		Root:       req.Root,
		Server:     req.Server,
		Export:     req.Export,
		SpecSHA256: specSHA256(req.SpecYAML),
		Complete:   true,
	}
	if req.Mode == repair.ModeApply {
		r.Verdict = repair.VerdictApplied
		r.Counts = repair.Counts{Written: 8, Enumerated: 11}
	} else {
		r.Verdict = repair.VerdictPreview
		r.Counts = repair.Counts{Candidates: 8, Enumerated: 11}
		r.Sample = []string{"WOULD: setxattr nfs4_acl /root/f000"}
	}
	return r
}

func (f *repairFake) install(t *testing.T) {
	t.Helper()
	orig := repairFn
	repairFn = func(ctx context.Context, req repair.Request, progress func(run.Progress), now func() time.Time) (repair.Report, error) {
		f.mu.Lock()
		f.reqs = append(f.reqs, req)
		f.mu.Unlock()
		if f.entered != nil {
			f.once.Do(func() { close(f.entered) })
		}
		if f.block != nil {
			if ch := f.block(req); ch != nil {
				select {
				case <-ch:
				case <-ctx.Done():
					return repair.Report{Mode: req.Mode, SpecSHA256: specSHA256(req.SpecYAML), Verdict: repair.VerdictInterrupted, Complete: false}, ctx.Err()
				}
			}
		}
		if f.override != nil {
			return f.override(req)
		}
		return okRepairReport(req), nil
	}
	t.Cleanup(func() { repairFn = orig })
}

func (f *repairFake) recorded() []repair.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]repair.Request(nil), f.reqs...)
}

// installScanReport replaces scanFn with one returning a fixed report, so a
// test can drive runScan's gate decision without a transport.
func installScanReport(t *testing.T, report scan.Report) {
	t.Helper()
	orig := scanFn
	scanFn = func(ctx context.Context, req scan.Request, progress func(run.Progress), now func() time.Time) (scan.Report, error) {
		return report, nil
	}
	t.Cleanup(func() { scanFn = orig })
}

// gateApp returns a connected userspace App whose apply gate was set by a
// completed mismatched scan (via a faked scanFn). It waits for scan:done so the
// gate is published (runScan sets it before emitting) before returning.
func gateApp(t *testing.T, rt *fakeRuntime) *App {
	t.Helper()
	withScanStateDir(t)
	installScanReport(t, scan.Report{
		Verdict:    scan.VerdictMismatches,
		Complete:   true,
		Counts:     scan.Counts{Mismatched: 8, Matched: 3, Enumerated: 11},
		FinishedAt: time.Unix(1700000000, 0),
		Root:       "/root",
	})
	a := connectedScanApp(rt)
	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"}); err != nil {
		t.Fatalf("setup StartScan: %v", err)
	}
	scanDonePayload(t, rt)
	if a.gateSnapshot() == nil {
		t.Fatal("setup: expected a gate to be set by a complete mismatched scan")
	}
	return a
}

// snapshot helpers: read the handshake under scanMu so the race detector stays
// happy (the apply goroutines mutate it concurrently).
func (a *App) gateSnapshot() *applyGate {
	a.scanMu.Lock()
	defer a.scanMu.Unlock()
	if a.applyGate == nil {
		return nil
	}
	c := *a.applyGate
	return &c
}

func (a *App) previewSnapshot() *pendingPreview {
	a.scanMu.Lock()
	defer a.scanMu.Unlock()
	if a.applyPreview == nil {
		return nil
	}
	c := *a.applyPreview
	return &c
}

func (a *App) opState() (opKind, scanPhase) {
	a.scanMu.Lock()
	defer a.scanMu.Unlock()
	return a.scanOp, a.scanPhase
}

// setPreviewExpiry rewrites the stored preview's expiry (test-only) to model an
// id that has aged out.
func (a *App) setPreviewExpiry(when time.Time) bool {
	a.scanMu.Lock()
	defer a.scanMu.Unlock()
	if a.applyPreview == nil {
		return false
	}
	a.applyPreview.expiresAt = when
	return true
}

func waitForPreviewDone(t *testing.T, rt *fakeRuntime) PreviewDone {
	t.Helper()
	waitForEvents(t, rt, "apply:preview-done", 1)
	pd, ok := rt.lastPayload(t, "apply:preview-done").(PreviewDone)
	if !ok || pd.Report == nil {
		t.Fatalf("apply:preview-done payload is not a PreviewDone with a Report: %+v", pd)
	}
	return pd
}

func waitForApplyDone(t *testing.T, rt *fakeRuntime) ApplyDone {
	t.Helper()
	waitForEvents(t, rt, "apply:done", 1)
	ad, ok := rt.lastPayload(t, "apply:done").(ApplyDone)
	if !ok || ad.Report == nil {
		t.Fatalf("apply:done payload is not an ApplyDone with a Report: %+v", ad)
	}
	return ad
}

// useAlwaysFreeLock installs a writer-lock seam that always succeeds, so apply
// tests exercise the slot/gate/preview logic without a real file lock (which is
// covered in apply_lock_test.go and internal/filelock).
func useAlwaysFreeLock(t *testing.T) {
	t.Helper()
	orig := acquireApplyLock
	acquireApplyLock = func() (func() error, error) {
		return func() error { return nil }, nil
	}
	t.Cleanup(func() { acquireApplyLock = orig })
}

// ---------------------------------------------------------------------------
// 1. Explicit scan root
// ---------------------------------------------------------------------------

func TestStartScanRefusesBlankRoot(t *testing.T) {
	withScanStateDir(t)
	rt := &fakeRuntime{}
	a := connectedScanApp(rt)

	for _, root := range []string{"", "   ", "\t"} {
		res, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: root})
		if err == nil || !strings.Contains(err.Error(), "choose the folder to repair") {
			t.Errorf("StartScan(root=%q) = (%+v, %v), want the 'choose the folder to repair' refusal", root, res, err)
		}
		if res.ID != 0 {
			t.Errorf("a refused launch consumed id %d, want 0", res.ID)
		}
	}
	if a.scanActive() {
		t.Fatal("a refused launch claimed the slot")
	}
}

func TestStartScanRefusesWholeServerRoot(t *testing.T) {
	withScanStateDir(t)
	rt := &fakeRuntime{}
	a := connectedScanApp(rt)
	a.mu.Lock()
	a.connExport = "/" // export / with target / is the whole-server case the shared guard refuses
	a.mu.Unlock()

	res, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/"})
	if err == nil || err.Error() != wholeExportRootMessage {
		t.Fatalf("StartScan(/) = (%+v, %v), want the bare-root refusal", res, err)
	}
	if res.ID != 0 {
		t.Errorf("whole-server refusal consumed id %d, want 0", res.ID)
	}
}

func TestStartScanRefusesNonAbsoluteRoot(t *testing.T) {
	withScanStateDir(t)
	rt := &fakeRuntime{}
	a := connectedScanApp(rt)

	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "relative/path"}); err == nil ||
		!strings.Contains(err.Error(), "absolute server-side path") {
		t.Fatalf("StartScan(relative) = %v, want the absolute-path refusal", err)
	}
}

func TestStartScanWholeExportNeedsFlag(t *testing.T) {
	withScanStateDir(t)
	rt := &fakeRuntime{}
	a := connectedScanApp(rt)
	// Root == export ("/data") is the whole-export case.
	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/data"}); err == nil ||
		!strings.Contains(err.Error(), "whole export needs its own confirmation") {
		t.Fatalf("whole-export StartScan without the flag = %v, want the confirmation refusal", err)
	}

	// With WholeExport it launches: use a fake engine so the walk needs no tree.
	installScanReport(t, scan.Report{Verdict: scan.VerdictAllMatch, Complete: true, Counts: scan.Counts{Matched: 1}})
	res, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/data", WholeExport: true})
	if err != nil {
		t.Fatalf("whole-export StartScan WITH the flag = %v, want a launch", err)
	}
	if res.ID == 0 {
		t.Error("a launched whole-export scan must carry a nonzero id")
	}
	scanDonePayload(t, rt)
}

// ---------------------------------------------------------------------------
// 3. Apply gate: set only by complete mismatches; cleared by scan/reconnect/
//    Disconnect.
// ---------------------------------------------------------------------------

func TestGateSetOnlyByCompleteMismatches(t *testing.T) {
	cases := []struct {
		name     string
		report   scan.Report
		wantGate bool
	}{
		{"complete mismatches", scan.Report{Verdict: scan.VerdictMismatches, Complete: true, Counts: scan.Counts{Mismatched: 5}}, true},
		{"all match", scan.Report{Verdict: scan.VerdictAllMatch, Complete: true, Counts: scan.Counts{Matched: 5}}, false},
		{"nothing compared", scan.Report{Verdict: scan.VerdictNothingCompared, Complete: true}, false},
		{"incomplete", scan.Report{Verdict: scan.VerdictIncomplete, Complete: false, Counts: scan.Counts{Mismatched: 5}}, false},
		{"cancelled", scan.Report{Verdict: scan.VerdictCancelled, Complete: false}, false},
		{"mismatches but not complete", scan.Report{Verdict: scan.VerdictMismatches, Complete: false, Counts: scan.Counts{Mismatched: 5}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			withScanStateDir(t)
			installScanReport(t, tc.report)
			rt := &fakeRuntime{}
			a := connectedScanApp(rt)
			if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"}); err != nil {
				t.Fatalf("StartScan: %v", err)
			}
			scanDonePayload(t, rt)
			got := a.gateSnapshot() != nil
			if got != tc.wantGate {
				t.Fatalf("gate present = %v, want %v (verdict=%q complete=%v)", got, tc.wantGate, tc.report.Verdict, tc.report.Complete)
			}
		})
	}
}

func TestGateClearedByNewScanStart(t *testing.T) {
	rt := &fakeRuntime{}
	a := gateApp(t, rt) // gate set

	// A second scan claim clears the outstanding gate immediately (before its
	// own verdict lands).
	release := make(chan struct{})
	entered := make(chan struct{})
	var once sync.Once
	orig := scanFn
	scanFn = func(ctx context.Context, req scan.Request, progress func(run.Progress), now func() time.Time) (scan.Report, error) {
		once.Do(func() { close(entered) })
		<-release
		return scan.Report{Verdict: scan.VerdictAllMatch, Complete: true}, nil
	}
	t.Cleanup(func() { scanFn = orig })

	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"}); err != nil {
		t.Fatalf("second StartScan: %v", err)
	}
	<-entered
	if a.gateSnapshot() != nil {
		t.Fatal("a new scan start must clear the prior gate immediately")
	}
	close(release)
	// Join the second scan's goroutine: it reads the package-global scanStateDir
	// while saving, so the test must wait for its scan:done (the second one)
	// before cleanup restores that global -- else a lingering save races the
	// next test's withScanStateDir.
	waitForEvents(t, rt, "scan:done", 2)
}

func TestGateClearedByReconnectAndDisconnect(t *testing.T) {
	withCredentialFromProcess(t)

	t.Run("reconnect", func(t *testing.T) {
		rt := &fakeRuntime{}
		a := gateApp(t, rt)
		s2 := &fakeSess{root: "/root", transport: session.Userspace}
		orig := connect
		connect = func(ctx context.Context, req session.ConnectRequest, idle time.Duration, now func() time.Time) (sess, error) {
			return s2, nil
		}
		t.Cleanup(func() { connect = orig })

		if _, err := a.Connect(simpleConnectReq()); err != nil {
			t.Fatalf("reconnect: %v", err)
		}
		if a.gateSnapshot() != nil {
			t.Fatal("a reconnect must clear the apply gate (a preview id must not survive it)")
		}
	})

	t.Run("disconnect", func(t *testing.T) {
		rt := &fakeRuntime{}
		a := gateApp(t, rt)
		if err := a.Disconnect(); err != nil {
			t.Fatalf("Disconnect: %v", err)
		}
		if a.gateSnapshot() != nil {
			t.Fatal("Disconnect must clear the apply gate")
		}
		if a.previewSnapshot() != nil {
			t.Fatal("Disconnect must clear an outstanding preview")
		}
	})
}

// TestLastScanNeverFeedsGate: a report that exists only on disk (loaded by
// LastScan) can never unlock Apply. Even after a restart that reads a
// mismatched last-scan.json, a preview with no in-memory gate is refused.
func TestLastScanNeverFeedsGate(t *testing.T) {
	dir := withScanStateDir(t)
	// Persist a mismatched, complete report as if a prior session had scanned.
	rep := scan.Report{Verdict: scan.VerdictMismatches, Complete: true, Counts: scan.Counts{Mismatched: 9}, Root: "/root"}
	if err := saveScanReport(dir, rep); err != nil {
		t.Fatalf("setup save: %v", err)
	}

	rt := &fakeRuntime{}
	a := connectedScanApp(rt) // fresh App: no in-memory gate
	res, err := a.LastScan()
	if err != nil || !res.Found {
		t.Fatalf("LastScan = (%+v, %v), want the persisted report found", res, err)
	}
	if a.gateSnapshot() != nil {
		t.Fatal("loading a report must NOT set the apply gate")
	}
	if _, err := a.PreviewApply(PreviewRequest{}); err == nil {
		t.Fatal("PreviewApply against only a persisted report must be refused")
	}
}

// ---------------------------------------------------------------------------
// 4. Preview
// ---------------------------------------------------------------------------

func TestPreviewWithoutGateRefused(t *testing.T) {
	withScanStateDir(t)
	rt := &fakeRuntime{}
	a := connectedScanApp(rt) // no scan run: no gate
	fake := &repairFake{}
	fake.install(t)

	if _, err := a.PreviewApply(PreviewRequest{}); err == nil {
		t.Fatal("PreviewApply with no gate = nil, want a refusal")
	}
	if len(fake.recorded()) != 0 {
		t.Fatal("a refused preview must not call the engine")
	}
}

// TestPreviewUsesGateSpecNotRequest: the preview runs the engine with the
// GATE's spec/root/excludes, and PreviewApply returns a start id whose done
// event carries the one-time preview id. It proves the frontend supplies no
// spec or root.
func TestPreviewUsesGateSpecAndMintsID(t *testing.T) {
	rt := &fakeRuntime{}
	a := gateApp(t, rt)
	fake := &repairFake{}
	fake.install(t)

	res, err := a.PreviewApply(PreviewRequest{})
	if err != nil {
		t.Fatalf("PreviewApply: %v", err)
	}
	if res.ID == 0 {
		t.Error("preview start result must carry a nonzero id")
	}
	pd := waitForPreviewDone(t, rt)
	if pd.PreviewID == "" {
		t.Fatalf("usable preview must carry a one-time id: %+v", pd)
	}
	if len(pd.PreviewID) != 32 { // 16 bytes hex
		t.Errorf("preview id %q is not a 128-bit hex string", pd.PreviewID)
	}
	if pd.DifferedAtLastScan == nil || pd.DifferedAtLastScan.Mismatched != 8 {
		t.Errorf("differed-at-last-scan = %+v, want the scan's 8 mismatches", pd.DifferedAtLastScan)
	}

	rec := fake.recorded()
	if len(rec) != 1 {
		t.Fatalf("preview called the engine %d times, want 1", len(rec))
	}
	if rec[0].Mode != repair.ModePreview {
		t.Errorf("preview ran mode %v, want ModePreview", rec[0].Mode)
	}
	if rec[0].Root != "/root" {
		t.Errorf("preview root %q, want the gate's /root", rec[0].Root)
	}
	if string(rec[0].SpecYAML) != strings.TrimSpace(scanSpecYAML) {
		t.Errorf("preview did not run the gate's frozen spec bytes")
	}
	// The preview id is now outstanding and single.
	if pv := a.previewSnapshot(); pv == nil || pv.id != pd.PreviewID {
		t.Fatalf("expected the minted preview to be stored, got %+v", pv)
	}
}

// TestPreviewDoneCarriesFrozenScopeAndExpiry (review items 1/9): the
// preview-done payload carries the BACKEND's expiry (not a client-estimated
// one) and the frozen exclude list, so the Confirm screen can render and
// enforce the scope the preview actually walked even after the operator edits
// the form.
func TestPreviewDoneCarriesFrozenScopeAndExpiry(t *testing.T) {
	withScanStateDir(t)
	installScanReport(t, scan.Report{
		Verdict:    scan.VerdictMismatches,
		Complete:   true,
		Counts:     scan.Counts{Mismatched: 8, Matched: 3, Enumerated: 11},
		FinishedAt: time.Unix(1700000000, 0),
		Root:       "/root",
	})
	rt := &fakeRuntime{}
	a := connectedScanApp(rt)
	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root", Excludes: []string{".snapshot", "tmp ", ""}}); err != nil {
		t.Fatalf("setup StartScan: %v", err)
	}
	scanDonePayload(t, rt)
	fake := &repairFake{}
	fake.install(t)

	if _, err := a.PreviewApply(PreviewRequest{}); err != nil {
		t.Fatalf("PreviewApply: %v", err)
	}
	pd := waitForPreviewDone(t, rt)
	if pd.PreviewID == "" {
		t.Fatal("setup: the preview must mint an id")
	}
	if pd.ExpiresAt.IsZero() {
		t.Fatal("preview-done carries no backend expiry")
	}
	if d := time.Until(pd.ExpiresAt); d < previewTTL-time.Minute || d > previewTTL+time.Minute {
		t.Errorf("backend expiry is %v from now, want ~%v (the minted previewTTL)", d, previewTTL)
	}
	if len(pd.Excludes) != 2 || pd.Excludes[0] != ".snapshot" || pd.Excludes[1] != "tmp" {
		t.Errorf("frozen excludes = %v, want the scan's [.snapshot tmp]", pd.Excludes)
	}
	if pd.Report.Root != "/root" {
		t.Errorf("report root = %q, want the frozen /root", pd.Report.Root)
	}
	// A non-stored (failed) preview carries neither.
	fake2 := &repairFake{override: func(req repair.Request) (repair.Report, error) {
		r := okRepairReport(req)
		r.Complete = false
		return r, nil
	}}
	fake2.install(t)
	if _, err := a.PreviewApply(PreviewRequest{}); err != nil {
		t.Fatalf("second PreviewApply: %v", err)
	}
	waitForEvents(t, rt, "apply:preview-done", 2)
	pd2, _ := rt.lastPayload(t, "apply:preview-done").(PreviewDone)
	if !pd2.ExpiresAt.IsZero() || len(pd2.Excludes) != 0 {
		t.Errorf("a preview with no id carried expiry/excludes anyway: %+v", pd2)
	}
}

// TestPreviewIncompleteMintsNoID: a preview the engine reports as not complete
// (or with a run error) yields no id, so StartApply cannot proceed on a tree the
// preview did not fully read.
func TestPreviewIncompleteMintsNoID(t *testing.T) {
	rt := &fakeRuntime{}
	a := gateApp(t, rt)
	fake := &repairFake{override: func(req repair.Request) (repair.Report, error) {
		r := okRepairReport(req)
		r.Complete = false
		r.Incomplete = []string{"an unreadable directory"}
		return r, nil
	}}
	fake.install(t)

	if _, err := a.PreviewApply(PreviewRequest{}); err != nil {
		t.Fatalf("PreviewApply: %v", err)
	}
	pd := waitForPreviewDone(t, rt)
	if pd.PreviewID != "" {
		t.Fatalf("an incomplete preview must mint no id, got %q", pd.PreviewID)
	}
	if a.previewSnapshot() != nil {
		t.Fatal("an incomplete preview must leave no outstanding preview")
	}
}

// TestReplacementPreviewClearsOutstandingID (review item 8): a successful
// preview followed by a REPLACEMENT preview that fails or is cancelled must
// not leave the first id usable. The replacement preview clears the
// outstanding id when it claims the slot (same critical section), so a second
// dry run that ends without an id cannot silently hand the screen back an id
// from a walk the operator has already moved past.
func TestReplacementPreviewClearsOutstandingID(t *testing.T) {
	useAlwaysFreeLock(t)

	t.Run("failed replacement", func(t *testing.T) {
		rt := &fakeRuntime{}
		a := gateApp(t, rt)
		var previews int32
		fake := &repairFake{override: func(req repair.Request) (repair.Report, error) {
			if req.Mode == repair.ModePreview && atomic.AddInt32(&previews, 1) > 1 {
				return repair.Report{Mode: req.Mode}, errors.New("the second dry run failed")
			}
			return okRepairReport(req), nil
		}}
		fake.install(t)

		if _, err := a.PreviewApply(PreviewRequest{}); err != nil {
			t.Fatalf("first PreviewApply: %v", err)
		}
		pd1 := waitForPreviewDone(t, rt)
		if pd1.PreviewID == "" {
			t.Fatal("setup: the first preview must mint an id")
		}

		if _, err := a.PreviewApply(PreviewRequest{}); err != nil {
			t.Fatalf("second PreviewApply: %v", err)
		}
		waitForEvents(t, rt, "apply:preview-done", 2)
		pd2, ok := rt.lastPayload(t, "apply:preview-done").(PreviewDone)
		if !ok {
			t.Fatal("apply:preview-done payload is not a PreviewDone")
		}
		if pd2.PreviewID != "" {
			t.Fatalf("the failed replacement unexpectedly minted id %q", pd2.PreviewID)
		}
		if pd2.Error == "" {
			t.Error("the failed replacement must surface its error text")
		}

		if _, err := a.StartApply(ApplyRequest{PreviewID: pd1.PreviewID, AckRecovery: true, AckCanary: true}); !errors.Is(err, errPreviewInvalid) {
			t.Fatalf("StartApply with the FIRST preview's id after a failed replacement = %v, want errPreviewInvalid", err)
		}
	})

	t.Run("cancelled replacement", func(t *testing.T) {
		rt := &fakeRuntime{}
		a := gateApp(t, rt)
		var previews int32
		entered := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once
		fake := &repairFake{block: func(req repair.Request) <-chan struct{} {
			if req.Mode == repair.ModePreview && atomic.AddInt32(&previews, 1) > 1 {
				once.Do(func() { close(entered) })
				return release
			}
			return nil
		}}
		fake.install(t)

		if _, err := a.PreviewApply(PreviewRequest{}); err != nil {
			t.Fatalf("first PreviewApply: %v", err)
		}
		pd1 := waitForPreviewDone(t, rt)
		if pd1.PreviewID == "" {
			t.Fatal("setup: the first preview must mint an id")
		}

		if _, err := a.PreviewApply(PreviewRequest{}); err != nil {
			t.Fatalf("second PreviewApply: %v", err)
		}
		<-entered // the replacement owns the slot now
		// Join the cancelled preview's goroutine before the subtest's seams
		// unwind (idempotent with the close below).
		t.Cleanup(func() {
			once.Do(func() { close(release) })
			waitForEvents(t, rt, "apply:preview-done", 2)
		})
		if err := a.CancelScan(); err != nil {
			t.Fatalf("CancelScan the replacement preview: %v", err)
		}
		once.Do(func() { close(release) })
		waitForEvents(t, rt, "apply:preview-done", 2)

		if _, err := a.StartApply(ApplyRequest{PreviewID: pd1.PreviewID, AckRecovery: true, AckCanary: true}); !errors.Is(err, errPreviewInvalid) {
			t.Fatalf("StartApply with the FIRST preview's id after a cancelled replacement = %v, want errPreviewInvalid", err)
		}
	})
}

// ---------------------------------------------------------------------------
// 5. StartApply: acks, single-use id, expiry, gen change, whole-export, no spec
// ---------------------------------------------------------------------------

// TestApplyRequestHasOnlyFourFields: compile-and-shape level proof that the
// apply request carries no spec, root, or options -- everything comes from the
// bound preview/gate.
func TestApplyRequestHasOnlyFourFields(t *testing.T) {
	typ := reflect.TypeOf(ApplyRequest{})
	want := []string{"PreviewID", "AckRecovery", "AckCanary", "AckWholeExport"}
	if typ.NumField() != len(want) {
		var got []string
		for i := 0; i < typ.NumField(); i++ {
			got = append(got, typ.Field(i).Name)
		}
		t.Fatalf("ApplyRequest has %d fields %v, want exactly %v", typ.NumField(), got, want)
	}
	for i, name := range want {
		if typ.Field(i).Name != name {
			t.Errorf("ApplyRequest field %d = %q, want %q", i, typ.Field(i).Name, name)
		}
	}
}

// TestApplyBoundToLatestScanSpec runs two live scans with different spec
// bytes. The first scan's preview cannot cross the second scan's generation +
// digest boundary. A fresh preview and apply then use only the second scan's
// frozen bytes; StartApply has no field through which a frontend can override
// them.
func TestApplyBoundToLatestScanSpec(t *testing.T) {
	useAlwaysFreeLock(t)
	rt := &fakeRuntime{}
	a := gateApp(t, rt)
	fake := &repairFake{}
	fake.install(t)

	if _, err := a.PreviewApply(PreviewRequest{}); err != nil {
		t.Fatalf("first PreviewApply: %v", err)
	}
	oldPreview := waitForPreviewDone(t, rt)
	oldGate := a.gateSnapshot()
	if oldGate == nil || oldGate.specDigest != specSHA256([]byte(strings.TrimSpace(scanSpecYAML))) {
		t.Fatalf("first gate does not own the first scan's spec: %+v", oldGate)
	}

	const newSpec = scanSpecYAML + "\n# different capture\n"
	if _, err := a.StartScan(ScanRequest{SpecYAML: newSpec, Root: "/root"}); err != nil {
		t.Fatalf("second StartScan: %v", err)
	}
	waitForEvents(t, rt, "scan:done", 2)
	newGate := a.gateSnapshot()
	trimmedNewSpec := strings.TrimSpace(newSpec)
	if newGate == nil || newGate.scanID == oldGate.scanID || newGate.specDigest != specSHA256([]byte(trimmedNewSpec)) {
		t.Fatalf("second gate is not bound to the second scan and spec: %+v", newGate)
	}
	if _, err := a.StartApply(ApplyRequest{
		PreviewID: oldPreview.PreviewID, AckRecovery: true, AckCanary: true,
	}); !errors.Is(err, errPreviewInvalid) {
		t.Fatalf("old spec preview applied after a different scan = %v, want errPreviewInvalid", err)
	}
	if got := len(fake.recorded()); got != 1 {
		t.Fatalf("rejected old preview reached the engine %d times, want only the first preview", got)
	}

	if _, err := a.PreviewApply(PreviewRequest{}); err != nil {
		t.Fatalf("second PreviewApply: %v", err)
	}
	waitForEvents(t, rt, "apply:preview-done", 2)
	newPreview, ok := rt.lastPayload(t, "apply:preview-done").(PreviewDone)
	if !ok || newPreview.PreviewID == "" {
		t.Fatal("second scan's preview did not mint an id")
	}
	if _, err := a.StartApply(ApplyRequest{
		PreviewID: newPreview.PreviewID, AckRecovery: true, AckCanary: true,
	}); err != nil {
		t.Fatalf("fresh preview StartApply: %v", err)
	}
	waitForApplyDone(t, rt)
	recorded := fake.recorded()
	if len(recorded) != 3 {
		t.Fatalf("engine calls = %d, want old preview, new preview, new apply", len(recorded))
	}
	for i, want := range []string{strings.TrimSpace(scanSpecYAML), trimmedNewSpec, trimmedNewSpec} {
		if string(recorded[i].SpecYAML) != want {
			t.Errorf("engine call %d spec = %q, want the frozen scan spec %q", i, recorded[i].SpecYAML, want)
		}
	}
}

func TestStartApplyAcksRequired(t *testing.T) {
	useAlwaysFreeLock(t)
	rt := &fakeRuntime{}
	a := gateApp(t, rt)
	fake := &repairFake{}
	fake.install(t)

	if _, err := a.PreviewApply(PreviewRequest{}); err != nil {
		t.Fatalf("PreviewApply: %v", err)
	}
	pd := waitForPreviewDone(t, rt)

	for _, req := range []ApplyRequest{
		{PreviewID: pd.PreviewID, AckRecovery: true, AckCanary: false},
		{PreviewID: pd.PreviewID, AckRecovery: false, AckCanary: true},
		{PreviewID: pd.PreviewID},
	} {
		if _, err := a.StartApply(req); !errors.Is(err, errAcksRequired) {
			t.Errorf("StartApply(%+v) = %v, want errAcksRequired", req, err)
		}
	}
	// Missing acks must NOT burn the id: a later acked call still works.
	if a.previewSnapshot() == nil {
		t.Fatal("an ack refusal must not consume the preview")
	}
}

func TestStartApplySingleUse(t *testing.T) {
	useAlwaysFreeLock(t)
	rt := &fakeRuntime{}
	a := gateApp(t, rt)
	fake := &repairFake{}
	fake.install(t)

	if _, err := a.PreviewApply(PreviewRequest{}); err != nil {
		t.Fatalf("PreviewApply: %v", err)
	}
	pd := waitForPreviewDone(t, rt)

	first, err := a.StartApply(ApplyRequest{PreviewID: pd.PreviewID, AckRecovery: true, AckCanary: true})
	if err != nil {
		t.Fatalf("first StartApply: %v", err)
	}
	waitForApplyDone(t, rt)
	_ = first

	// The id is gone: a second StartApply with the same id is refused.
	if _, err := a.StartApply(ApplyRequest{PreviewID: pd.PreviewID, AckRecovery: true, AckCanary: true}); !errors.Is(err, errPreviewInvalid) {
		t.Fatalf("reused StartApply = %v, want errPreviewInvalid", err)
	}
}

func TestStartApplyUnknownID(t *testing.T) {
	useAlwaysFreeLock(t)
	rt := &fakeRuntime{}
	a := gateApp(t, rt)
	fake := &repairFake{}
	fake.install(t)

	if _, err := a.StartApply(ApplyRequest{PreviewID: "deadbeefdeadbeefdeadbeefdeadbeef", AckRecovery: true, AckCanary: true}); !errors.Is(err, errPreviewInvalid) {
		t.Fatalf("unknown id = %v, want errPreviewInvalid", err)
	}
}

func TestStartApplyExpiredID(t *testing.T) {
	useAlwaysFreeLock(t)
	rt := &fakeRuntime{}
	a := gateApp(t, rt)
	fake := &repairFake{}
	fake.install(t)

	if _, err := a.PreviewApply(PreviewRequest{}); err != nil {
		t.Fatalf("PreviewApply: %v", err)
	}
	pd := waitForPreviewDone(t, rt)
	if !a.setPreviewExpiry(time.Now().Add(-time.Minute)) {
		t.Fatal("no preview to expire")
	}

	if _, err := a.StartApply(ApplyRequest{PreviewID: pd.PreviewID, AckRecovery: true, AckCanary: true}); !errors.Is(err, errPreviewInvalid) {
		t.Fatalf("expired id = %v, want errPreviewInvalid", err)
	}
}

func TestStartApplyIDInvalidAfterGenChange(t *testing.T) {
	withCredentialFromProcess(t)
	useAlwaysFreeLock(t)
	rt := &fakeRuntime{}
	a := gateApp(t, rt)
	fake := &repairFake{}
	fake.install(t)

	if _, err := a.PreviewApply(PreviewRequest{}); err != nil {
		t.Fatalf("PreviewApply: %v", err)
	}
	pd := waitForPreviewDone(t, rt)

	// A reconnect bumps the generation (and clears the gate/preview).
	s2 := &fakeSess{root: "/root", transport: session.Userspace}
	orig := connect
	connect = func(ctx context.Context, req session.ConnectRequest, idle time.Duration, now func() time.Time) (sess, error) {
		return s2, nil
	}
	t.Cleanup(func() { connect = orig })
	if _, err := a.Connect(simpleConnectReq()); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	if _, err := a.StartApply(ApplyRequest{PreviewID: pd.PreviewID, AckRecovery: true, AckCanary: true}); !errors.Is(err, errPreviewInvalid) {
		t.Fatalf("id after a gen change = %v, want errPreviewInvalid", err)
	}
}

func TestStartApplyWholeExportNeedsAck(t *testing.T) {
	useAlwaysFreeLock(t)
	rt := &fakeRuntime{}

	// Build a whole-export gate: scan a root equal to the export, flagging it.
	withScanStateDir(t)
	a := connectedScanApp(rt)
	a.mu.Lock()
	a.connExport = "/root" // make the scan root (/root) the export root
	a.mu.Unlock()
	installScanReport(t, scan.Report{Verdict: scan.VerdictMismatches, Complete: true, Counts: scan.Counts{Mismatched: 4}, Root: "/root"})
	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root", WholeExport: true}); err != nil {
		t.Fatalf("whole-export StartScan: %v", err)
	}
	scanDonePayload(t, rt)

	fake := &repairFake{}
	fake.install(t)
	if _, err := a.PreviewApply(PreviewRequest{WholeExport: true}); err != nil {
		t.Fatalf("PreviewApply: %v", err)
	}
	pd := waitForPreviewDone(t, rt)

	// No whole-export ack -> refused, id not consumed.
	if _, err := a.StartApply(ApplyRequest{PreviewID: pd.PreviewID, AckRecovery: true, AckCanary: true}); !errors.Is(err, errWholeExportAck) {
		t.Fatalf("whole-export apply without the ack = %v, want errWholeExportAck", err)
	}
	if a.previewSnapshot() == nil {
		t.Fatal("the whole-export-ack refusal must not consume the preview")
	}
	// With the ack it proceeds.
	if _, err := a.StartApply(ApplyRequest{PreviewID: pd.PreviewID, AckRecovery: true, AckCanary: true, AckWholeExport: true}); err != nil {
		t.Fatalf("whole-export apply WITH the ack = %v, want a launch", err)
	}
	waitForApplyDone(t, rt)
	// The engine saw WholeExport true on both preview and apply.
	for _, r := range fake.recorded() {
		if !r.WholeExport {
			t.Errorf("a whole-export run reached the engine with WholeExport=false (mode %v)", r.Mode)
		}
	}
}

// ---------------------------------------------------------------------------
// 2/6. Slot exclusivity, Connect/Disconnect refusal, cancel, close-blocked,
//      idle tick, gate-cleared-after-apply, writer lock, LastApply.
// ---------------------------------------------------------------------------

// startParkedApply launches an apply whose engine blocks, returns once the apply
// is parked holding the slot, and returns a finish func that releases the apply
// and joins its goroutine. finish is registered as a t.Cleanup too, so the apply
// goroutine is ALWAYS joined before the test (and its state-dir / lock seams)
// unwind -- otherwise a still-running apply would read the package-global
// scanStateDir after a later test rewrote it, a cross-test data race. Callers
// that need the apply to complete mid-test call finish() themselves; it is
// idempotent.
func startParkedApply(t *testing.T, rt *fakeRuntime) (a *App, finish func()) {
	t.Helper()
	useAlwaysFreeLock(t)
	a = gateApp(t, rt)
	entered := make(chan struct{})
	release := make(chan struct{})
	var closeOnce sync.Once
	fake := &repairFake{
		entered: entered,
		block: func(req repair.Request) <-chan struct{} {
			if req.Mode == repair.ModeApply {
				return release
			}
			return nil // the preview runs to completion first, so an id exists
		},
	}
	fake.install(t)
	if _, err := a.PreviewApply(PreviewRequest{}); err != nil {
		t.Fatalf("PreviewApply: %v", err)
	}
	pd := waitForPreviewDone(t, rt)
	if _, err := a.StartApply(ApplyRequest{PreviewID: pd.PreviewID, AckRecovery: true, AckCanary: true}); err != nil {
		t.Fatalf("StartApply: %v", err)
	}
	<-entered // the apply is now parked in the engine, holding the slot

	finish = func() {
		closeOnce.Do(func() { close(release) })
		waitForApplyDone(t, rt)
	}
	t.Cleanup(finish)
	return a, finish
}

func TestSlotExclusiveWhileApplying(t *testing.T) {
	rt := &fakeRuntime{}
	a, _ := startParkedApply(t, rt) // cleanup joins the parked apply

	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"}); err == nil {
		t.Error("StartScan while applying = nil, want the slot refused")
	}
	if _, err := a.PreviewApply(PreviewRequest{}); err == nil {
		t.Error("PreviewApply while applying = nil, want the slot refused")
	}
	// A second apply must fail on the SLOT, not on preview validation: an
	// unknown id would refuse before the slot was ever consulted and prove
	// nothing. Plant a fresh preview bound to the live gate and generation
	// (the parked apply consumed the real id), so validation passes and the
	// busy-slot refusal is the only answer the claim can give.
	a.scanMu.Lock()
	gate := a.applyGate
	if gate == nil {
		a.scanMu.Unlock()
		t.Fatal("setup: the apply consumed its gate before finishing")
	}
	validID := strings.Repeat("a", 32)
	a.applyPreview = &pendingPreview{
		id:         validID,
		scanID:     gate.scanID,
		specDigest: gate.specDigest,
		connGen:    gate.connGen,
		expiresAt:  time.Now().Add(time.Minute),
	}
	a.scanMu.Unlock()
	if _, err := a.StartApply(ApplyRequest{PreviewID: validID, AckRecovery: true, AckCanary: true}); err == nil {
		t.Error("second StartApply while applying = nil, want a refusal")
	} else if errors.Is(err, errPreviewInvalid) {
		t.Errorf("second StartApply failed preview validation (%v), want the busy-slot refusal it hides", err)
	} else if !strings.Contains(err.Error(), "apply is already running") {
		t.Errorf("second StartApply = %v, want the busy-slot refusal naming the apply", err)
	}
}

func TestCancelRefusedDuringApply(t *testing.T) {
	rt := &fakeRuntime{}
	a, _ := startParkedApply(t, rt) // cleanup joins the parked apply

	if err := a.CancelScan(); !errors.Is(err, errStopNotDuringApply) {
		t.Fatalf("CancelScan during apply = %v, want errStopNotDuringApply", err)
	}
}

func TestConnectDisconnectRefusedDuringApplyAllowedDuringScan(t *testing.T) {
	withCredentialFromProcess(t)

	t.Run("during apply", func(t *testing.T) {
		rt := &fakeRuntime{}
		a, _ := startParkedApply(t, rt) // cleanup joins the parked apply

		if _, err := a.Connect(simpleConnectReq()); !errors.Is(err, errApplyRunning) {
			t.Errorf("Connect during apply = %v, want errApplyRunning", err)
		}
		if err := a.Disconnect(); !errors.Is(err, errApplyRunning) {
			t.Errorf("Disconnect during apply = %v, want errApplyRunning", err)
		}
		// The refusal must not have torn down the connection or the running apply.
		if a.session() == nil {
			t.Error("the refused Disconnect detached the session under a running apply")
		}
	})

	t.Run("during scan", func(t *testing.T) {
		rt := &fakeRuntime{}
		a := gateApp(t, rt)
		entered := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once
		orig := scanFn
		scanFn = func(ctx context.Context, req scan.Request, progress func(run.Progress), now func() time.Time) (scan.Report, error) {
			once.Do(func() { close(entered) })
			select {
			case <-release:
				return scan.Report{Verdict: scan.VerdictAllMatch, Complete: true}, nil
			case <-ctx.Done():
				return scan.Report{Verdict: scan.VerdictIncomplete}, ctx.Err()
			}
		}
		t.Cleanup(func() { scanFn = orig })

		s2 := &fakeSess{root: "/root", transport: session.Userspace}
		corig := connect
		connect = func(ctx context.Context, req session.ConnectRequest, idle time.Duration, now func() time.Time) (sess, error) {
			return s2, nil
		}
		t.Cleanup(func() { connect = corig })

		if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"}); err != nil {
			t.Fatalf("StartScan: %v", err)
		}
		<-entered // a scan runs now
		if err := a.Disconnect(); err != nil {
			t.Errorf("Disconnect during a scan = %v, want it allowed (stop-then-replace)", err)
		}
		close(release)
		_ = rt
	})
}

func TestCloseBlockedOnlyDuringApply(t *testing.T) {
	rt := &fakeRuntime{}
	a, finish := startParkedApply(t, rt)
	if !a.closeBlocked() {
		t.Fatal("the window must be blocked while an apply is running")
	}
	finish() // release the apply and join its goroutine
	if a.closeBlocked() {
		t.Fatal("the window must not be blocked after the apply finishes")
	}
	op, phase := a.opState()
	if phase != scanIdle || op != opNone {
		t.Fatalf("after finish, slot = (op=%v phase=%v), want idle", op, phase)
	}
}

func TestIdleTickDoesNotDetachDuringApplyOrPreview(t *testing.T) {
	t.Run("apply", func(t *testing.T) {
		rt := &fakeRuntime{}
		a, _ := startParkedApply(t, rt) // cleanup joins the parked apply

		// Make the session look expired; the tick must refuse to detach while
		// the apply runs.
		expired := &fakeSess{root: "/root", transport: session.Userspace, expired: true}
		a.mu.Lock()
		a.sess = expired
		a.mu.Unlock()

		a.tick()
		if a.session() != sess(expired) {
			t.Fatal("the idle tick detached the session a running apply reports through")
		}
	})

	t.Run("preview", func(t *testing.T) {
		rt := &fakeRuntime{}
		a := gateApp(t, rt)
		entered := make(chan struct{})
		release := make(chan struct{})
		var closeOnce sync.Once
		fake := &repairFake{
			entered: entered,
			block: func(req repair.Request) <-chan struct{} {
				if req.Mode == repair.ModePreview {
					return release
				}
				return nil
			},
		}
		fake.install(t)
		if _, err := a.PreviewApply(PreviewRequest{}); err != nil {
			t.Fatalf("PreviewApply: %v", err)
		}
		<-entered
		// Join the preview goroutine before the subtest's state-dir/repairFn
		// cleanups unwind, so it never leaks into a later test.
		t.Cleanup(func() {
			closeOnce.Do(func() { close(release) })
			waitForPreviewDone(t, rt)
		})

		expired := &fakeSess{root: "/root", transport: session.Userspace, expired: true}
		a.mu.Lock()
		a.sess = expired
		a.mu.Unlock()
		a.tick()
		if a.session() != sess(expired) {
			t.Fatal("the idle tick detached the session a running preview reports through")
		}
	})
}

func TestApplyDoneEmittedReportPersistedAndGateCleared(t *testing.T) {
	useAlwaysFreeLock(t)
	rt := &fakeRuntime{}
	a := gateApp(t, rt) // gateApp installs the active state dir
	dir := scanStateDir()
	fake := &repairFake{}
	fake.install(t)

	if _, err := a.PreviewApply(PreviewRequest{}); err != nil {
		t.Fatalf("PreviewApply: %v", err)
	}
	pd := waitForPreviewDone(t, rt)
	if _, err := a.StartApply(ApplyRequest{PreviewID: pd.PreviewID, AckRecovery: true, AckCanary: true}); err != nil {
		t.Fatalf("StartApply: %v", err)
	}
	ad := waitForApplyDone(t, rt)
	if ad.Report.Verdict != repair.VerdictApplied || ad.Error != "" || ad.SaveError != "" {
		t.Fatalf("apply:done = %+v, want a clean applied report", ad)
	}

	// Gate cleared after apply: a second apply needs a fresh scan + preview.
	if a.gateSnapshot() != nil {
		t.Fatal("an apply must clear the gate when it finishes")
	}
	if a.previewSnapshot() != nil {
		t.Fatal("an apply must consume its preview")
	}
	if _, err := a.StartApply(ApplyRequest{PreviewID: pd.PreviewID, AckRecovery: true, AckCanary: true}); !errors.Is(err, errPreviewInvalid) {
		t.Fatalf("re-apply after completion = %v, want errPreviewInvalid", err)
	}

	// The report persisted and LastApply returns it, flagged historical, and it
	// still does not touch the gate.
	last, err := a.LastApply()
	if err != nil || !last.Found || !last.Historical || last.Report == nil {
		t.Fatalf("LastApply = (%+v, %v), want a found, historical report", last, err)
	}
	if last.Report.Verdict != repair.VerdictApplied {
		t.Errorf("LastApply verdict = %q, want applied", last.Report.Verdict)
	}
	if a.gateSnapshot() != nil {
		t.Fatal("LastApply must never set the apply gate")
	}
	// The persisted report and the event agree.
	if reloaded, ok, _ := repair.LoadReport(dir); !ok || reloaded.Verdict != ad.Report.Verdict {
		t.Errorf("persisted report differs from the emitted one (ok=%v)", ok)
	}
}

// ---------------------------------------------------------------------------
// 6. Cross-process writer lock (GUI seam view of acquire/release)
// ---------------------------------------------------------------------------

func TestApplyWriterLockBusyRefusedAndReleasedAfterDone(t *testing.T) {
	withScanStateDir(t)
	rt := &fakeRuntime{}
	a := gateApp(t, rt)
	fake := &repairFake{}
	fake.install(t)

	if _, err := a.PreviewApply(PreviewRequest{}); err != nil {
		t.Fatalf("PreviewApply: %v", err)
	}
	pd := waitForPreviewDone(t, rt)

	var acquires, releases int32
	released := make(chan struct{})
	orig := acquireApplyLock
	acquireApplyLock = func() (func() error, error) {
		atomic.AddInt32(&acquires, 1)
		return func() error {
			if atomic.AddInt32(&releases, 1) == 1 {
				close(released)
			}
			return nil
		}, nil
	}
	t.Cleanup(func() { acquireApplyLock = orig })

	if _, err := a.StartApply(ApplyRequest{PreviewID: pd.PreviewID, AckRecovery: true, AckCanary: true}); err != nil {
		t.Fatalf("StartApply: %v", err)
	}
	if atomic.LoadInt32(&acquires) != 1 {
		t.Fatalf("acquires = %d, want 1", atomic.LoadInt32(&acquires))
	}
	waitForApplyDone(t, rt)
	select {
	case <-released:
	case <-time.After(5 * time.Second):
		t.Fatal("the writer lock was not released after the apply finished")
	}
	if atomic.LoadInt32(&releases) != 1 {
		t.Errorf("releases = %d, want 1", atomic.LoadInt32(&releases))
	}
}

func TestApplyRefusedWhenWriterLockBusy(t *testing.T) {
	withScanStateDir(t)
	rt := &fakeRuntime{}
	a := gateApp(t, rt)
	fake := &repairFake{}
	fake.install(t)

	if _, err := a.PreviewApply(PreviewRequest{}); err != nil {
		t.Fatalf("PreviewApply: %v", err)
	}
	pd := waitForPreviewDone(t, rt)

	orig := acquireApplyLock
	var acquires int32
	acquireApplyLock = func() (func() error, error) {
		atomic.AddInt32(&acquires, 1)
		return nil, errApplyLockBusy
	}
	t.Cleanup(func() { acquireApplyLock = orig })

	if _, err := a.StartApply(ApplyRequest{PreviewID: pd.PreviewID, AckRecovery: true, AckCanary: true}); !errors.Is(err, errApplyLockBusy) {
		t.Fatalf("StartApply under a busy lock = %v, want errApplyLockBusy", err)
	}
	// A busy lock must NOT burn the preview and must NOT call the engine.
	if a.previewSnapshot() == nil {
		t.Fatal("a busy writer lock consumed the preview")
	}
	if len(fake.recorded()) != 1 { // only the preview; the apply never reached the engine
		t.Fatalf("engine calls = %d, want 1 (the apply must not start under a busy lock)", len(fake.recorded()))
	}
}
