package main

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/platform"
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

func simpleConnectReq() ConnectRequest {
	return ConnectRequest{Transport: "userspace", Server: "s", Export: "e", AuthUid: -1, AuthGid: -1}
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
