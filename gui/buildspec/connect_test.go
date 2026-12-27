package main

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/platform"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/scan"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/session"
)

// Connect-generation tests: overlapping Connects, and Connects racing
// Disconnect/shutdown, must leave exactly one session installed and close
// every session they built but did not install exactly once.

func withCredentialFromProcess(t *testing.T) {
	t.Helper()
	orig := caps
	caps = platform.Capabilities{CredentialFromProcess: true}
	t.Cleanup(func() { caps = orig })
}

func testConnectUID() int {
	if runtime.GOOS == "windows" {
		return 1001
	}
	return -1
}

func testConnectGID() int {
	if runtime.GOOS == "windows" {
		return 1001
	}
	return -1
}

func simpleConnectReq() ConnectRequest {
	return ConnectRequest{Transport: "userspace", Server: "s", Export: "e", AuthUid: testConnectUID(), AuthGid: testConnectGID()}
}

// scriptConnects installs a connect seam whose i-th call runs plan(i) and
// returns the session (or error) plan produced. plan(i) may block to park the
// dial.
func scriptConnects(t *testing.T, plan func(call int) (sess, error)) {
	t.Helper()
	orig := connect
	var mu sync.Mutex
	calls := 0
	connect = func(ctx context.Context, req session.ConnectRequest, idle time.Duration, now func() time.Time) (sess, error) {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		return plan(n)
	}
	t.Cleanup(func() { connect = orig })
}

type connectOutcome struct {
	res ConnectResult
	err error
}

func connectAsync(a *App) <-chan connectOutcome {
	ch := make(chan connectOutcome, 1)
	go func() {
		res, err := a.Connect(simpleConnectReq())
		ch <- connectOutcome{res: res, err: err}
	}()
	return ch
}

func TestOverlappingConnectInstallsOneSessionAndClosesTheOther(t *testing.T) {
	withCredentialFromProcess(t)

	firstDialed := make(chan struct{})
	releaseFirst := make(chan struct{})
	s1 := &fakeSess{root: "/one", transport: session.Userspace}
	s2 := &fakeSess{root: "/two", transport: session.Userspace}
	scriptConnects(t, func(call int) (sess, error) {
		if call == 1 {
			close(firstDialed)
			<-releaseFirst
			return s1, nil
		}
		return s2, nil
	})

	a := newTestApp(&fakeRuntime{})
	first := connectAsync(a)
	<-firstDialed // the first attempt is parked mid-dial, claim already taken

	if _, err := a.Connect(simpleConnectReq()); err != nil {
		t.Fatalf("second Connect while the first dialled: %v", err)
	}
	close(releaseFirst)

	out := <-first
	if !errors.Is(out.err, errConnectSuperseded) {
		t.Fatalf("first Connect returned %v, want errConnectSuperseded", out.err)
	}
	if out.res.Root != "" {
		t.Errorf("superseded Connect returned a result: %+v", out.res)
	}
	if got := a.session(); got != sess(s2) {
		t.Fatalf("installed session is not the second dial's session")
	}
	if n := s1.closeCalls.Load(); n != 1 {
		t.Fatalf("superseded session closed %d times, want exactly 1", n)
	}
	if n := s2.closeCalls.Load(); n != 0 {
		t.Fatalf("installed session closed %d times, want 0", n)
	}
}

func TestConnectRacingDisconnectClosesBuiltSession(t *testing.T) {
	withCredentialFromProcess(t)

	dialed := make(chan struct{})
	release := make(chan struct{})
	built := &fakeSess{root: "/built", transport: session.Userspace}
	scriptConnects(t, func(call int) (sess, error) {
		close(dialed)
		<-release
		return built, nil
	})

	a := newTestApp(&fakeRuntime{})
	first := connectAsync(a)
	<-dialed

	if err := a.Disconnect(); err != nil {
		t.Fatalf("Disconnect while dialling: %v", err)
	}
	close(release)

	if out := <-first; !errors.Is(out.err, errConnectSuperseded) {
		t.Fatalf("Connect racing Disconnect returned %v, want errConnectSuperseded", out.err)
	}
	if n := built.closeCalls.Load(); n != 1 {
		t.Fatalf("session built against a disconnected connection closed %d times, want exactly 1", n)
	}
	if got := a.session(); got != nil {
		t.Fatal("Disconnect left a session installed")
	}
}

func TestConnectRacingShutdownClosesBuiltSession(t *testing.T) {
	withCredentialFromProcess(t)

	dialed := make(chan struct{})
	release := make(chan struct{})
	built := &fakeSess{root: "/built", transport: session.Userspace}
	scriptConnects(t, func(call int) (sess, error) {
		close(dialed)
		<-release
		return built, nil
	})

	a := newTestApp(&fakeRuntime{})
	first := connectAsync(a)
	<-dialed

	a.shutdown(context.Background())
	close(release)

	if out := <-first; !errors.Is(out.err, errConnectSuperseded) {
		t.Fatalf("Connect racing shutdown returned %v, want errConnectSuperseded", out.err)
	}
	if n := built.closeCalls.Load(); n != 1 {
		t.Fatalf("session built during shutdown closed %d times, want exactly 1", n)
	}
}

func TestConnectReplacesPreviousSessionAndStopsRunningScan(t *testing.T) {
	withCredentialFromProcess(t)

	prev := &fakeSess{root: "/old", transport: session.Userspace}
	next := &fakeSess{root: "/new", transport: session.Userspace}
	first := true
	var firstMu sync.Mutex
	scriptConnects(t, func(call int) (sess, error) {
		firstMu.Lock()
		defer firstMu.Unlock()
		if first {
			first = false
			return prev, nil
		}
		return next, nil
	})

	a := newTestApp(&fakeRuntime{})
	if _, err := a.Connect(simpleConnectReq()); err != nil {
		t.Fatalf("first Connect: %v", err)
	}

	// Put the scan state machine in the shape a running scan leaves it, the
	// same way TestDisconnectCancelsRunningScan does.
	var canceled atomic.Bool
	done := make(chan struct{})
	a.scanMu.Lock()
	a.scanPhase = scanRunning
	a.scanDone = done
	a.scanCancel = func() { canceled.Store(true); close(done) }
	a.scanMu.Unlock()

	if _, err := a.Connect(simpleConnectReq()); err != nil {
		t.Fatalf("replacement Connect: %v", err)
	}
	if !canceled.Load() {
		t.Fatal("replacement Connect installed a new session without stopping the running scan")
	}
	if n := prev.closeCalls.Load(); n != 1 {
		t.Fatalf("replaced session closed %d times, want exactly 1", n)
	}
	if got := a.session(); got != sess(next) {
		t.Fatal("replacement session was not installed")
	}
	if n := next.closeCalls.Load(); n != 0 {
		t.Fatalf("new session closed %d times, want 0", n)
	}
}

// TestSupersededConnectDoesNotCancelWinningConnectionsScan: a Connect parks
// right after claiming its generation; a second Connect claims a newer one,
// installs its session and starts a scan through it; only then does the first
// attempt resume. What it replaces is the session and the scan that existed at
// ITS claim, so it may stop neither the second connection's session nor the
// scan that connection launched afterwards.
//
// The test is deterministic because of WHEN A returns: A gets there only after
// its own teardown step, and with the bug that step was "stop whatever scan is
// running and drain it", which would have cancelled the parked scan. So a scan
// that reports clean, with no cancellation recorded, is proof the teardown never
// reached across the connection.
func TestSupersededConnectDoesNotCancelWinningConnectionsScan(t *testing.T) {
	withCredentialFromProcess(t)
	withScanStateDir(t)

	parked := &parkedScanEngine{entered: make(chan struct{}), release: make(chan struct{})}
	parked.install(t)

	replaced := &fakeSess{root: "/old", transport: session.Userspace}
	winners := &fakeSess{root: "/new", transport: session.Userspace}
	built := &fakeSess{root: "/stale", transport: session.Userspace}
	// A parks before it dials, so the first dial here is B's.
	scriptConnects(t, func(call int) (sess, error) {
		if call == 1 {
			return winners, nil
		}
		return built, nil
	})

	claimA := make(chan struct{})
	releaseA := make(chan struct{})
	// Only the first Connect (A) parks here. A sync.Once would be wrong: its
	// other callers block until the parked call returns, which is the very
	// connection B needs to keep making.
	var parkedOnce atomic.Bool
	origHook := connectClaimedHook
	connectClaimedHook = func() {
		if parkedOnce.CompareAndSwap(false, true) {
			close(claimA)
			<-releaseA
		}
	}
	t.Cleanup(func() { connectClaimedHook = origHook })

	rt := &fakeRuntime{}
	a := newTestApp(rt)
	a.sess = replaced

	superseded := connectAsync(a)
	<-claimA // A holds a claim and has torn nothing down yet

	if _, err := a.Connect(simpleConnectReq()); err != nil {
		t.Fatalf("Connect while A was parked: %v", err)
	}
	launched, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"})
	if err != nil {
		t.Fatalf("StartScan on the new connection: %v", err)
	}
	<-parked.entered // the new connection's scan is running now

	close(releaseA)
	if out := <-superseded; !errors.Is(out.err, errConnectSuperseded) {
		t.Fatalf("parked Connect returned %v, want errConnectSuperseded", out.err)
	}
	if parked.wasCancelled() {
		t.Fatal("a superseded Connect cancelled the scan of the connection that replaced it")
	}

	close(parked.release)
	done := scanDonePayload(t, rt)
	if done.ID != launched.ID {
		t.Errorf("scan:done carries id %d, want the running scan's id %d", done.ID, launched.ID)
	}
	if done.Report.Verdict != scan.VerdictAllMatch || !done.Report.Complete {
		t.Errorf("the winning scan reported %q (complete=%v), want a clean %q", done.Report.Verdict, done.Report.Complete, scan.VerdictAllMatch)
	}
	if got := a.session(); got != sess(winners) {
		t.Fatal("the winning connection's session is no longer installed")
	}
	if n := winners.closeCalls.Load(); n != 0 {
		t.Fatalf("winning session closed %d times, want 0", n)
	}
	if n := replaced.closeCalls.Load(); n != 1 {
		t.Fatalf("session replaced at A's claim closed %d times, want exactly 1", n)
	}
	if n := built.closeCalls.Load(); n != 1 {
		t.Fatalf("session A built but could not install closed %d times, want exactly 1", n)
	}
}
