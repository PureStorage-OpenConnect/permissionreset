package main

// Regression tests from the Apply-backend code review: the races and gaps at
// the scan/preview/apply handshake (gate lifetime across a reconnect,
// cancellation landing after the engine returned, session-loss detachment,
// close-vs-claim, finish-vs-release, input invalidation, machine-scoped writer
// lock, and the two vacuous-test fixes' replacements).

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/repair"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/run"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/scan"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/session"
)

// --- review item 2 (GUI side) ---------------------------------------------

// TestCheckScanRootEmptyExportIsServerRoot: the shared guard now reads an
// empty export as "/" (the transport's own default), so root "/" without a
// named export is the whole-server refusal, not a silent pass.
func TestCheckScanRootEmptyExportIsServerRoot(t *testing.T) {
	if _, err := checkScanRoot("/", "", false); err == nil || !strings.Contains(err.Error(), "the server itself") {
		t.Errorf(`checkScanRoot("/", "", false) = %v, want the whole-server refusal`, err)
	}
	if _, err := checkScanRoot("/", "", true); err == nil || !strings.Contains(err.Error(), "the server itself") {
		t.Errorf(`checkScanRoot("/", "", true) = %v, want the whole-server refusal (the checkbox never widens to the server)`, err)
	}
	if _, err := checkScanRoot("/team", "", false); err != nil {
		t.Errorf(`checkScanRoot("/team", "", false) = %v, want a pass (a folder under an unnamed export is fine)`, err)
	}
}

// --- review item 1 ----------------------------------------------------------

// TestGateNotReissuedForSupersededConnection: an old scan whose engine had
// already returned (the finishing transition and the cancel read are done, the
// save is still running) must NOT republish its apply gate after a Connect
// replaced the connection underneath it. The gate publish re-checks the
// generation it launched with; publishing with the NEW generation would hand
// the fresh connection an unlock earned on the old one.
func TestGateNotReissuedForSupersededConnection(t *testing.T) {
	withCredentialFromProcess(t)
	withScanStateDir(t)
	rt := &fakeRuntime{}
	a := connectedScanApp(rt)

	entered := make(chan struct{})
	releaseEngine := make(chan struct{})
	var engineOnce sync.Once
	origScan := scanFn
	scanFn = func(ctx context.Context, req scan.Request, progress func(run.Progress), now func() time.Time) (scan.Report, error) {
		engineOnce.Do(func() { close(entered) })
		<-releaseEngine
		return scan.Report{Verdict: scan.VerdictMismatches, Complete: true, Counts: scan.Counts{Mismatched: 2, Enumerated: 9}}, nil
	}
	t.Cleanup(func() { scanFn = origScan })

	// Park the old scan inside its save step -- after the finishing transition
	// read the cancel flag, before the gate publish -- so the swap lands
	// exactly in that window.
	parked := make(chan struct{})
	releaseSave := make(chan struct{})
	var saveOnce sync.Once
	origSave := saveScanReport
	saveScanReport = func(dir string, r scan.Report) error {
		saveOnce.Do(func() { close(parked); <-releaseSave })
		return origSave(dir, r)
	}
	t.Cleanup(func() { saveScanReport = origSave })

	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"}); err != nil {
		t.Fatalf("StartScan: %v", err)
	}
	<-entered
	close(releaseEngine) // the engine returns its mismatched report...
	<-parked             // ...and the scan is now finishing, mid-save

	swapped := make(chan struct{})
	var swapOnce sync.Once
	origHook := connectClaimedHook
	connectClaimedHook = func() { swapOnce.Do(func() { close(swapped) }) }
	t.Cleanup(func() { connectClaimedHook = origHook })

	s2 := &fakeSess{root: "/root", transport: session.Userspace}
	origConnect := connect
	connect = func(ctx context.Context, req session.ConnectRequest, idle time.Duration, now func() time.Time) (sess, error) {
		return s2, nil
	}
	t.Cleanup(func() { connect = origConnect })

	connDone := make(chan error, 1)
	go func() {
		_, err := a.Connect(simpleConnectReq())
		connDone <- err
	}()
	<-swapped // the generation moved while the old scan sat in its save
	close(releaseSave)
	if err := <-connDone; err != nil {
		t.Fatalf("Connect: %v", err)
	}
	waitForEvents(t, rt, "scan:done", 1)
	if g := a.gateSnapshot(); g != nil {
		t.Fatalf("a scan of the replaced connection published an apply gate (scanID=%d) onto the NEW connection", g.scanID)
	}
}

// --- review item 3 ----------------------------------------------------------

// TestBeginCloseRefusesNewOperations: once the close is accepted (marked),
// StartScan/PreviewApply/StartApply all refuse and nothing reaches an engine.
func TestBeginCloseRefusesNewOperations(t *testing.T) {
	useAlwaysFreeLock(t)
	rt := &fakeRuntime{}
	a := gateApp(t, rt)
	fake := &repairFake{}
	fake.install(t)

	if a.beginClose() {
		t.Fatal("beginClose blocked the close with an idle slot")
	}
	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"}); !errors.Is(err, errAppClosing) {
		t.Errorf("StartScan after accepted close = %v, want errAppClosing", err)
	}
	if _, err := a.PreviewApply(PreviewRequest{}); !errors.Is(err, errAppClosing) {
		t.Errorf("PreviewApply after accepted close = %v, want errAppClosing", err)
	}
	if _, err := a.StartApply(ApplyRequest{PreviewID: strings.Repeat("b", 32), AckRecovery: true, AckCanary: true}); !errors.Is(err, errAppClosing) {
		t.Errorf("StartApply after accepted close = %v, want errAppClosing", err)
	}
	if len(fake.recorded()) != 0 {
		t.Errorf("an engine call ran behind the closing mark: %d", len(fake.recorded()))
	}
	if a.scanActive() {
		t.Error("a refused claim took the slot")
	}
}

// TestBeginCloseBlockedDuringApplyThenAccepted: while a writer holds the slot
// the close is refused -- atomically with the closing mark, so no new
// operation can slip in behind the writer -- and once the writer finishes the
// next close attempt passes.
func TestBeginCloseBlockedDuringApplyThenAccepted(t *testing.T) {
	rt := &fakeRuntime{}
	a, finish := startParkedApply(t, rt)

	if !a.beginClose() {
		t.Fatal("the window must refuse to close while an apply is writing")
	}
	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"}); !errors.Is(err, errAppClosing) {
		t.Errorf("StartScan after the refused close = %v, want errAppClosing (nothing may start behind the writer)", err)
	}
	finish() // release the apply and join its goroutine
	if a.beginClose() {
		t.Fatal("after the writer finished, the close must be accepted")
	}
}

// TestShutdownWaitsForActiveWriter: shutdown must not sail past an active
// writer -- the window-close refusal exists for exactly this write, and a
// teardown reached by another path has to wait for it (bounded) rather than
// exit mid-write.
func TestShutdownWaitsForActiveWriter(t *testing.T) {
	rt := &fakeRuntime{}
	a, finish := startParkedApply(t, rt)

	shutDone := make(chan struct{})
	go func() {
		a.shutdown(context.Background())
		close(shutDone)
	}()
	select {
	case <-shutDone:
		finish()
		t.Fatal("shutdown returned while an apply was still writing")
	case <-time.After(150 * time.Millisecond):
	}
	finish() // release the parked apply; shutdown must then join it
	select {
	case <-shutDone:
	case <-time.After(15 * time.Second):
		t.Fatal("shutdown never completed after the writer finished")
	}
}

// --- review item 4 ----------------------------------------------------------

// TestCancelAfterEngineReturnMintsNoPreviewID: CancelScan landing after the
// dry-run engine returned its clean report (but before the finishing
// transition) must NOT leave a usable preview id behind. The finishing
// re-check of cancel/ctx/gen/revision forbids the mint, and the event says so
// with an empty id.
func TestCancelAfterEngineReturnMintsNoPreviewID(t *testing.T) {
	rt := &fakeRuntime{}
	a := gateApp(t, rt)

	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	orig := repairFn
	repairFn = func(ctx context.Context, req repair.Request, progress func(run.Progress), now func() time.Time) (repair.Report, error) {
		once.Do(func() { close(entered) })
		<-release // the engine had ALREADY finished its clean walk inside
		return okRepairReport(req), nil
	}
	t.Cleanup(func() { repairFn = orig })

	if _, err := a.PreviewApply(PreviewRequest{}); err != nil {
		t.Fatalf("PreviewApply: %v", err)
	}
	<-entered
	cancelErr := make(chan error, 1)
	go func() { cancelErr <- a.CancelScan() }()
	time.Sleep(50 * time.Millisecond) // the cancel lands while the preview runs
	close(release)
	if err := <-cancelErr; err != nil {
		t.Fatalf("CancelScan: %v", err)
	}
	pd := waitForPreviewDone(t, rt)
	if pd.PreviewID != "" {
		t.Fatalf("a cancelled preview issued a usable id %q", pd.PreviewID)
	}
	if a.previewSnapshot() != nil {
		t.Fatal("a cancelled preview left an outstanding id behind")
	}
	if !strings.Contains(pd.Error, "cancelled") {
		t.Errorf("preview-done error = %q, want it to say the preview was cancelled", pd.Error)
	}
}

// --- review item 5 ----------------------------------------------------------

// TestSessionErrorDetachInvalidatesHandshake: handleSessionErr's detach must
// bump the connection generation and clear gate+preview atomically, so an
// issued id, the gate, and any later StartApply re-check all refuse after a
// session loss -- exactly as the idle tick's detach does.
func TestSessionErrorDetachInvalidatesHandshake(t *testing.T) {
	useAlwaysFreeLock(t)
	rt := &fakeRuntime{}
	a := gateApp(t, rt)
	fake := &repairFake{}
	fake.install(t)

	if _, err := a.PreviewApply(PreviewRequest{}); err != nil {
		t.Fatalf("PreviewApply: %v", err)
	}
	pd := waitForPreviewDone(t, rt)
	if pd.PreviewID == "" {
		t.Fatal("setup: preview should have minted an id")
	}
	genBefore := a.connGen.Load()

	s := a.session()
	if err := a.handleSessionErr(s, session.ErrSessionLost); err == nil {
		t.Fatal("handleSessionErr must return the error unchanged")
	}
	if a.connGen.Load() == genBefore {
		t.Fatal("the session-loss detach did not bump the connection generation")
	}
	if a.gateSnapshot() != nil {
		t.Error("the session-loss detach left the apply gate standing")
	}
	if a.previewSnapshot() != nil {
		t.Error("the session-loss detach left an outstanding preview id standing")
	}
	// The session itself is gone now, so StartApply may refuse even earlier
	// than the id check; either refusal proves the handshake died with the
	// session -- it must never launch a write.
	if _, err := a.StartApply(ApplyRequest{PreviewID: pd.PreviewID, AckRecovery: true, AckCanary: true}); err == nil || (!errors.Is(err, errPreviewInvalid) && !errors.Is(err, errNoSession)) {
		t.Errorf("StartApply with the old id after detach = %v, want errPreviewInvalid or errNoSession", err)
	}
}

// TestStartApplyRefusedWhenSessionDiesMidClaim: the race -- StartApply has
// snapshotted the live session, the session is lost while it acquires the
// writer lock, and its claim must then refuse instead of consuming the id to
// write through a dead connection.
func TestStartApplyRefusedWhenSessionDiesMidClaim(t *testing.T) {
	rt := &fakeRuntime{}
	a := gateApp(t, rt)
	fake := &repairFake{}
	fake.install(t)

	if _, err := a.PreviewApply(PreviewRequest{}); err != nil {
		t.Fatalf("PreviewApply: %v", err)
	}
	pd := waitForPreviewDone(t, rt)
	s := a.session()

	orig := acquireApplyLock
	acquireApplyLock = func(string) (func() error, string, error) {
		a.handleSessionErr(s, session.ErrSessionLost) // die between snapshot and claim
		return func() error { return nil }, "", nil
	}
	t.Cleanup(func() { acquireApplyLock = orig })

	if _, err := a.StartApply(ApplyRequest{PreviewID: pd.PreviewID, AckRecovery: true, AckCanary: true}); err == nil {
		t.Fatal("StartApply wrote on a session that died mid-claim")
	}
	if n := len(fake.recorded()); n != 1 { // only the preview; no apply reached the engine
		t.Errorf("engine calls = %d, want 1 (the apply must not reach the engine)", n)
	}
}

// --- review item 6 ----------------------------------------------------------

// TestInvalidatePreviewDropsOutstandingID: InvalidatePreview drops the issued
// id (a later StartApply is refused), is safe to call any time, and leaves a
// fresh preview path open.
func TestInvalidatePreviewDropsOutstandingID(t *testing.T) {
	useAlwaysFreeLock(t)
	rt := &fakeRuntime{}
	a := gateApp(t, rt)
	fake := &repairFake{}
	fake.install(t)

	if _, err := a.PreviewApply(PreviewRequest{}); err != nil {
		t.Fatalf("PreviewApply: %v", err)
	}
	pd := waitForPreviewDone(t, rt)

	a.InvalidatePreview()
	a.InvalidatePreview() // idempotent, safe with nothing outstanding
	if a.previewSnapshot() != nil {
		t.Fatal("InvalidatePreview left the outstanding id standing")
	}
	if _, err := a.StartApply(ApplyRequest{PreviewID: pd.PreviewID, AckRecovery: true, AckCanary: true}); !errors.Is(err, errPreviewInvalid) {
		t.Errorf("StartApply after InvalidatePreview = %v, want errPreviewInvalid", err)
	}
	// With no session and no gate it must still be a no-op, not a panic:
	bare := newTestApp(&fakeRuntime{})
	bare.InvalidatePreview()

	// The gate survives, so a NEW preview still issues a usable id. (Wait for
	// the SECOND preview-done: lastPayload answers the newest one, and the
	// first is already on record.)
	if _, err := a.PreviewApply(PreviewRequest{}); err != nil {
		t.Fatalf("re-PreviewApply: %v", err)
	}
	waitForEvents(t, rt, "apply:preview-done", 2)
	pd2 := waitForPreviewDone(t, rt)
	if pd2.PreviewID == "" || pd2.PreviewID == pd.PreviewID {
		t.Fatalf("a preview after InvalidatePreview must mint a FRESH id, got %q", pd2.PreviewID)
	}
	if _, err := a.StartApply(ApplyRequest{PreviewID: pd2.PreviewID, AckRecovery: true, AckCanary: true}); err != nil {
		t.Fatalf("StartApply with the fresh id: %v", err)
	}
	waitForApplyDone(t, rt)
}

// TestInvalidatePreviewMidFlightWithholdsID: a preview already walking when
// the operator invalidates may NOT store an id the handshake has moved past
// (the input-revision capture at claim time).
func TestInvalidatePreviewMidFlightWithholdsID(t *testing.T) {
	rt := &fakeRuntime{}
	a := gateApp(t, rt)

	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	orig := repairFn
	repairFn = func(ctx context.Context, req repair.Request, progress func(run.Progress), now func() time.Time) (repair.Report, error) {
		once.Do(func() { close(entered) })
		<-release
		return okRepairReport(req), nil
	}
	t.Cleanup(func() { repairFn = orig })

	if _, err := a.PreviewApply(PreviewRequest{}); err != nil {
		t.Fatalf("PreviewApply: %v", err)
	}
	<-entered
	a.InvalidatePreview() // "back from confirm" while the dry run walks
	close(release)
	pd := waitForPreviewDone(t, rt)
	if pd.PreviewID != "" {
		t.Fatalf("a preview invalidated mid-flight still issued id %q", pd.PreviewID)
	}
	if a.previewSnapshot() != nil {
		t.Fatal("a preview invalidated mid-flight stored a pending preview")
	}
}

// --- review item 13 ---------------------------------------------------------

// TestScanDoneListenerCanStartNextScan: the scan:done event fires BEFORE the
// slot releases. A listener that reacts to the event by starting the next
// scan must not get a busy refusal: the claim waits (bounded) for the
// finishing scan to release and then re-validates.
func TestScanDoneListenerCanStartNextScan(t *testing.T) {
	withScanStateDir(t)
	rt := &fakeRuntime{emitParked: make(chan string, 4), emitGo: make(chan struct{})}
	rt.parkEmit("scan:done")
	a := connectedScanApp(rt)
	installScanReport(t, scan.Report{Verdict: scan.VerdictMismatches, Complete: true, Counts: scan.Counts{Mismatched: 2, Enumerated: 9}})

	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"}); err != nil {
		t.Fatalf("StartScan: %v", err)
	}
	<-rt.emitParked // scan:done is being delivered; the slot is still held

	// Clear the gate before releasing the emit so the FOLLOW-UP scan's own
	// scan:done flows normally.
	rt.parkEmit("")
	type launch struct {
		res ScanStartResult
		err error
	}
	next := make(chan launch, 1)
	go func() { // the event listener's immediate follow-up call
		r, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"})
		next <- launch{r, err}
	}()
	time.Sleep(50 * time.Millisecond) // ensure the claim lands in the finishing window
	close(rt.emitGo)

	l := <-next
	if l.err != nil {
		t.Fatalf("the scan launched from the scan:done listener was refused: %v", l.err)
	}
	if l.res.ID == 0 {
		t.Error("the follow-up launch carried no id")
	}
	waitForEvents(t, rt, "scan:done", 2) // join the second scan before cleanup
}

// TestPreviewDoneListenerCanStartApply: the same for the one-time id -- the
// preview-done event carrying a valid id is exactly what enables Apply, and
// the apply launch must not be refused by the preview that issued it.
func TestPreviewDoneListenerCanStartApply(t *testing.T) {
	useAlwaysFreeLock(t)
	rt := &fakeRuntime{emitParked: make(chan string, 4), emitGo: make(chan struct{})}
	a := gateApp(t, rt)
	fake := &repairFake{}
	fake.install(t)
	rt.parkEmit("apply:preview-done")

	if _, err := a.PreviewApply(PreviewRequest{}); err != nil {
		t.Fatalf("PreviewApply: %v", err)
	}
	<-rt.emitParked // preview-done (with the fresh id) is being delivered
	pend := a.previewSnapshot()
	if pend == nil {
		rt.parkEmit("")
		close(rt.emitGo)
		t.Fatal("setup: the preview stored no pending id before its event")
	}
	rt.parkEmit("")

	type launch struct {
		res ApplyStartResult
		err error
	}
	next := make(chan launch, 1)
	go func() {
		r, err := a.StartApply(ApplyRequest{PreviewID: pend.id, AckRecovery: true, AckCanary: true})
		next <- launch{r, err}
	}()
	time.Sleep(50 * time.Millisecond)
	close(rt.emitGo)

	l := <-next
	if l.err != nil {
		t.Fatalf("the apply launched from the preview-done listener was refused: %v", l.err)
	}
	waitForApplyDone(t, rt)
	if n := len(fake.recorded()); n != 2 {
		t.Errorf("engine calls = %d, want 2 (preview + apply)", n)
	}
}

// TestApplyDoneListenerCanStartScan: after apply:done (which cleared the gate
// and the slot), a scan launched straight from the event must claim once the
// finishing apply releases.
func TestApplyDoneListenerCanStartScan(t *testing.T) {
	useAlwaysFreeLock(t)
	rt := &fakeRuntime{emitParked: make(chan string, 4), emitGo: make(chan struct{})}
	a := gateApp(t, rt)
	fake := &repairFake{}
	fake.install(t)

	if _, err := a.PreviewApply(PreviewRequest{}); err != nil {
		t.Fatalf("PreviewApply: %v", err)
	}
	pd := waitForPreviewDone(t, rt)
	rt.parkEmit("apply:done")
	if _, err := a.StartApply(ApplyRequest{PreviewID: pd.PreviewID, AckRecovery: true, AckCanary: true}); err != nil {
		t.Fatalf("StartApply: %v", err)
	}
	<-rt.emitParked // apply:done is being delivered; the slot is still held
	rt.parkEmit("")

	type launch struct {
		res ScanStartResult
		err error
	}
	next := make(chan launch, 1)
	go func() {
		r, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"})
		next <- launch{r, err}
	}()
	time.Sleep(50 * time.Millisecond)
	close(rt.emitGo)

	l := <-next
	if l.err != nil {
		t.Fatalf("the scan launched from the apply:done listener was refused: %v", l.err)
	}
	waitForApplyDone(t, rt)
	waitForEvents(t, rt, "scan:done", 2) // gateApp's setup scan + this one
}

// --- review item 15 ----------------------------------------------------------

// TestApplyMachineLockSharedAndContended: the writer lock lives in the
// machine-wide directory with file mode 0666 (every GUI user contends on one
// file); contention there is errApplyLockBusy, never a silent fallback; and
// the lock releases for the next apply.
func TestApplyMachineLockSharedAndContended(t *testing.T) {
	user := t.TempDir()
	mach := t.TempDir()
	origDir := applyMachineLockDir
	applyMachineLockDir = func() (string, error) { return filepath.Join(mach, "pr"), nil }
	t.Cleanup(func() { applyMachineLockDir = origDir })

	release, warn, err := acquireApplyLock(user)
	if err != nil || warn != "" {
		t.Fatalf("first acquire = (%q, %v), want success with no fallback warning", warn, err)
	}
	info, statErr := os.Stat(filepath.Join(mach, "pr", applyLockFile))
	if statErr != nil {
		t.Fatalf("the lock file is not under the machine directory: %v", statErr)
	}
	if info.Mode().Perm() != 0o666 {
		t.Errorf("lock file mode = %o, want 0666 so every user on the machine contends on it", info.Mode().Perm())
	}
	// A second window contends on the SAME file and is refused machine-wide.
	if _, w2, err2 := acquireApplyLock(user); !errors.Is(err2, errApplyLockBusy) || w2 != "" {
		t.Errorf("second acquire = (%q, %v), want errApplyLockBusy with no warning", w2, err2)
	}
	if err := release(); err != nil {
		t.Errorf("release: %v", err)
	}
	rel3, _, err3 := acquireApplyLock(user)
	if err3 != nil {
		t.Fatalf("re-acquire after release: %v", err3)
	}
	_ = rel3()
	// The per-user state dir was never used for the lock.
	if _, err := os.Stat(filepath.Join(user, applyLockFile)); err == nil {
		t.Error("a machine-wide lock must not create the per-user lock file")
	}
}

// TestApplyLockFallsBackToUserDirWithWarning: an unusable machine path drops
// the lock to the per-user state dir AND yields the warning that runApply
// carries into the report.
func TestApplyLockFallsBackToUserDirWithWarning(t *testing.T) {
	user := t.TempDir()
	origDir := applyMachineLockDir
	applyMachineLockDir = func() (string, error) { return "", errors.New("no machine directory in this test") }
	t.Cleanup(func() { applyMachineLockDir = origDir })

	release, warn, err := acquireApplyLock(user)
	if err != nil {
		t.Fatalf("fallback acquire: %v", err)
	}
	if warn != machineLockWarning {
		t.Errorf("fallback warning = %q, want %q", warn, machineLockWarning)
	}
	if _, err := os.Stat(filepath.Join(user, applyLockFile)); err != nil {
		t.Errorf("the fallback lock did not land in the user state dir: %v", err)
	}
	_ = release()
}

// TestApplyReportCarriesLockFallbackWarning: end to end -- the real default
// acquire, an unreachable machine dir, and the warning shows up in the
// emitted AND persisted apply report.
func TestApplyReportCarriesLockFallbackWarning(t *testing.T) {
	rt := &fakeRuntime{}
	a := gateApp(t, rt) // registers the state dir; read it only after
	dir := scanStateDir()
	origDir := applyMachineLockDir
	origLock := acquireApplyLock
	applyMachineLockDir = func() (string, error) { return "", errors.New("no machine directory in this test") }
	acquireApplyLock = defaultAcquireApplyLock
	t.Cleanup(func() { applyMachineLockDir = origDir; acquireApplyLock = origLock })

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
	var saw bool
	for _, w := range ad.Report.Warnings {
		if w == machineLockWarning {
			saw = true
		}
	}
	if !saw {
		t.Errorf("apply:done Warnings = %v, want the machine-lock fallback warning", ad.Report.Warnings)
	}
	saved, ok, err := repair.LoadReport(dir)
	if err != nil || !ok {
		t.Fatalf("LoadReport: ok=%v err=%v", ok, err)
	}
	var sawSaved bool
	for _, w := range saved.Warnings {
		if w == machineLockWarning {
			sawSaved = true
		}
	}
	if !sawSaved {
		t.Errorf("persisted Warnings = %v, want the machine-lock fallback warning", saved.Warnings)
	}
}
