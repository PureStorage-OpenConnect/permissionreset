package main

import (
	"errors"
	"sync"
	"testing"
	"time"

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
