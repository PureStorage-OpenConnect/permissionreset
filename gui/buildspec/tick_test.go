package main

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/scan"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/session"
)

// gatedExpiredSess parks Expired() on a gate, standing in for a session whose
// own lock is held by in-flight RPC retries. tick must ask it off the App
// lock, so nothing else queues behind the park.
type gatedExpiredSess struct {
	fakeSess
	entered chan struct{}
	gate    chan struct{}
	once    sync.Once
}

func (g *gatedExpiredSess) Expired() bool {
	g.once.Do(func() { close(g.entered) })
	<-g.gate
	return true
}

// TestIdleTickExpiredDoesNotHoldAppLock: while the idle tick waits inside
// Expired(), a session read, CancelScan and Disconnect must all return
// promptly. Disconnect wins the race it is presented with -- it detaches and
// closes the session -- and the tick's re-check must then close nothing itself
// and stay silent, so the session is still closed exactly once.
func TestIdleTickExpiredDoesNotHoldAppLock(t *testing.T) {
	rt := &fakeRuntime{}
	a := newTestApp(rt)
	g := &gatedExpiredSess{entered: make(chan struct{}), gate: make(chan struct{})}
	a.sess = g

	tickDone := make(chan struct{})
	go func() {
		a.tick()
		close(tickDone)
	}()
	<-g.entered // the tick is parked inside Expired() now

	release := func() { close(g.gate) }

	sessCh := make(chan sess, 1)
	go func() { sessCh <- a.session() }()
	select {
	case got := <-sessCh:
		if got != sess(g) {
			release()
			t.Fatal("session read returned a different session while Expired() was parked")
		}
	case <-time.After(2 * time.Second):
		release()
		t.Fatal("a.session() blocked behind Expired() -- the tick holds a.mu across it")
	}

	cancelCh := make(chan error, 1)
	go func() { cancelCh <- a.CancelScan() }()
	select {
	case err := <-cancelCh:
		if !errors.Is(err, errNoScanRunning) {
			release()
			t.Fatalf("CancelScan = %v, want errNoScanRunning", err)
		}
	case <-time.After(2 * time.Second):
		release()
		t.Fatal("CancelScan blocked behind Expired()")
	}

	discCh := make(chan error, 1)
	go func() { discCh <- a.Disconnect() }()
	select {
	case err := <-discCh:
		if err != nil {
			release()
			t.Fatalf("Disconnect: %v", err)
		}
	case <-time.After(2 * time.Second):
		release()
		t.Fatal("Disconnect blocked behind Expired()")
	}

	release()
	<-tickDone

	if n := g.closeCalls.Load(); n != 1 {
		t.Fatalf("session closed %d times, want exactly 1 (by Disconnect; the tick must not close a replaced session)", n)
	}
	if got := a.session(); got != nil {
		t.Fatal("the tick re-installed or left a session Disconnect detached")
	}
	if rt.countEvents("session:lost") != 0 {
		t.Error("the tick announced session:lost for a session Disconnect had already replaced")
	}
}

// TestIdleTickDetachesExpiredSessionOffLock still closes and reports an
// expired session when nothing else moves, via the same off-lock path.
func TestIdleTickDetachesExpiredSessionOffLock(t *testing.T) {
	rt := &fakeRuntime{}
	a := newTestApp(rt)
	fake := &fakeSess{root: "/x", transport: session.Userspace, expired: true}
	a.sess = fake

	a.tick()

	if a.sess != nil {
		t.Fatal("expected session to be nilled after idle tick")
	}
	if n := fake.closeCalls.Load(); n != 1 {
		t.Fatalf("expired session closed %d times, want 1", n)
	}
	if rt.countEvents("session:lost") != 1 {
		t.Fatalf("session:lost events = %d, want 1 (events=%v)", rt.countEvents("session:lost"), rt.eventNames())
	}
}

// TestIdleTickDoesNotDetachAConnectionThatLaunchedAScan: the tick checks the
// scan slot BEFORE asking the session whether it expired, and Expired() runs
// off-lock. A scan can therefore launch while the tick is parked inside a
// session busy with RPC retries, and the tick must notice at the detach rather
// than close the session under the scan that is reporting through it.
func TestIdleTickDoesNotDetachAConnectionThatLaunchedAScan(t *testing.T) {
	withScanStateDir(t)
	parked := &parkedScanEngine{entered: make(chan struct{}), release: make(chan struct{})}
	parked.install(t)

	rt := &fakeRuntime{}
	a := newTestApp(rt)
	g := &gatedExpiredSess{entered: make(chan struct{}), gate: make(chan struct{})}
	g.root = "/root"
	g.transport = session.Userspace
	a.sess = g
	a.connServer = "array.example.com"
	a.connExport = "/data"

	tickDone := make(chan struct{})
	go func() {
		a.tick()
		close(tickDone)
	}()
	<-g.entered // the tick saw an idle slot and is parked inside Expired()

	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"}); err != nil {
		close(g.gate)
		t.Fatalf("StartScan while the tick was parked: %v", err)
	}
	<-parked.entered // a scan now runs through the very session the tick is studying

	close(g.gate) // Expired() answers: true
	<-tickDone

	if got := a.session(); got != sess(g) {
		close(parked.release)
		t.Fatal("the tick detached the session a scan is running through")
	}
	if n := g.closeCalls.Load(); n != 0 {
		close(parked.release)
		t.Fatalf("expired session closed %d times, want 0 while its scan runs", n)
	}
	if n := rt.countEvents("session:lost"); n != 0 {
		close(parked.release)
		t.Fatalf("session:lost events = %d, want 0 (the connection is still live)", n)
	}

	close(parked.release)
	done := scanDonePayload(t, rt)
	if done.Report.Verdict != scan.VerdictAllMatch || !done.Report.Complete {
		t.Errorf("scan reported %q (complete=%v), want a clean %q that no tick interrupted", done.Report.Verdict, done.Report.Complete, scan.VerdictAllMatch)
	}
}

// TestIdleTickDetachRefusesAScanLaunchInFlight is the other ordering: the tick
// wins and detaches the expired session, and a launch that had already
// snapshotted the connection but not yet claimed the scan slot is refused. The
// detach bumps the connection generation with the scan slot held, so the two
// cannot both have their way.
func TestIdleTickDetachRefusesAScanLaunchInFlight(t *testing.T) {
	withScanStateDir(t)
	rt := &fakeRuntime{}
	a := newTestApp(rt)
	fake := &fakeSess{root: "/root", transport: session.Userspace, expired: true}
	a.sess = fake
	a.connServer = "array.example.com"
	a.connExport = "/data"

	parked := make(chan struct{})
	release := make(chan struct{})
	origHook := scanLaunchHook
	scanLaunchHook = func() {
		close(parked)
		<-release
	}
	t.Cleanup(func() { scanLaunchHook = origHook })

	scanErr := make(chan error, 1)
	go func() {
		_, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"})
		scanErr <- err
	}()
	<-parked // the launch holds the old generation and has not claimed the slot

	a.tick() // so the tick detaches and closes the expired session first
	close(release)

	err := <-scanErr
	if err == nil || !strings.Contains(err.Error(), "the connection changed") {
		t.Fatalf("StartScan = %v, want the connection-changed refusal", err)
	}
	if got := a.session(); got != nil {
		t.Fatal("the tick left an expired session installed")
	}
	if n := fake.closeCalls.Load(); n != 1 {
		t.Fatalf("expired session closed %d times, want 1", n)
	}
	a.scanMu.Lock()
	phase, seq := a.scanPhase, a.scanSeq
	a.scanMu.Unlock()
	if phase != scanIdle || seq != 0 {
		t.Errorf("refused launch left phase=%v id=%d, want an idle slot and no id consumed", phase, seq)
	}
	if n := rt.countEvents("scan:done"); n != 0 {
		t.Errorf("scan:done events = %d, want 0: no scan ran", n)
	}
	if n := rt.countEvents("session:lost"); n != 1 {
		t.Errorf("session:lost events = %d, want 1 (the tick did detach)", n)
	}
}
