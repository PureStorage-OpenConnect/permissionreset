package nfs41

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41/xdr"
)

// The pool-close bound exists for a server that has stopped answering while a
// cancelled run drains inside its own deadline. A per-session destroy timeout
// defeats that: a pool of N silent sessions spends N times the bound before
// any connection closes, because each session gets a FRESH timeout when its
// turn comes. closeWithin now computes ONE deadline for the whole pool and
// gives each session only the time remaining when its turn comes (never a
// fresh full timeout), and after the deadline the remaining connections close
// hard with no destroy handshake. These two tests pin the single-deadline
// shape at both entry points that set the bound: closeWithin on a live client
// and the constructor's cleanup after a cancelled construction.

// TestCloseWithinBoundsWholePoolDestroyHandshake: four established sessions,
// server silent from here on. The total close must cost roughly ONE budget
// (the first destroy waits it out), not four -- and only that one destroy may
// even be sent: the sessions whose turn arrives after the deadline are closed
// hard with no handshake.
func TestCloseWithinBoundsWholePoolDestroyHandshake(t *testing.T) {
	srv := startFakeServer(t, withMaxFileSize(1<<46))
	defer srv.Close()
	cl := newTestClient(t, srv, Config{Connections: 4, Export: "/"})
	if n := srv.SessionCount(); n != 4 {
		t.Fatalf("SessionCount = %d, want 4 established sessions before the close", n)
	}

	const budget = 300 * time.Millisecond
	srv.HoldRepliesUntilSignalled()
	start := time.Now()
	err := cl.closeWithin(budget)
	elapsed := time.Since(start)
	inFlight := srv.InFlight()
	srv.ReleaseReplies()

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("closeWithin error = %v, want it to report the abandoned destroy handshake", err)
	}
	if elapsed < 150*time.Millisecond {
		t.Errorf("close returned in %s: too fast -- the first destroy never waited on the silent server at all", elapsed)
	}
	// Un-fixed code: 4 sessions x 300ms = 1.2s. Fixed: ~300ms plus the hard
	// closes, which are local. The threshold splits them with room to spare.
	if elapsed > 700*time.Millisecond {
		t.Errorf("close took %s, want one shared %s deadline for the whole pool, not one per session", elapsed, budget)
	}
	// Exactly one DESTROY reached the fake (held in flight): the sessions whose
	// turn came after the deadline sent no handshake.
	if inFlight != 1 {
		t.Errorf("held destroy requests = %d, want 1: after the shared deadline the remaining connections close hard", inFlight)
	}
}

// TestCancelledConstructionBoundsWholePoolClose drives the same rule through
// the constructor's failure path: three sessions get established, the fourth
// connection fails to dial, and by then the caller's context is cancelled and
// the server is silent -- the state a cancelled GUI scan hits when the array
// stops answering mid-open. The cleanup gets cancelCloseTimeout ONCE for the
// whole partially-built pool, not per session.
func TestCancelledConstructionBoundsWholePoolClose(t *testing.T) {
	old := cancelCloseTimeout
	cancelCloseTimeout = 300 * time.Millisecond
	defer func() { cancelCloseTimeout = old }()

	srv := startFakeServer(t, withMaxFileSize(1<<46))
	defer srv.Close()

	var logMu sync.Mutex
	var logLines []string

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	base := srv.Dialer()
	var mu sync.Mutex
	dials := 0
	var cleanupStart time.Time
	d := func(dialCtx context.Context) (net.Conn, error) {
		mu.Lock()
		dials++
		n := dials
		mu.Unlock()
		if n < 4 {
			return base(dialCtx)
		}
		// The pool loop only dials connection 4 after connections 1..3 have
		// registered and created their sessions, so from here every session in
		// the pool is established and answerable. Silence the fake, cancel the
		// construction context, mark the clock, and fail this dial: the
		// constructor now cleans up through the cancelled-close path with
		// three established sessions and a server that answers nothing.
		srv.HoldRepliesUntilSignalled()
		cancel()
		mu.Lock()
		cleanupStart = time.Now()
		mu.Unlock()
		return nil, errors.New("fake: connection 4 refused")
	}

	cfg := Config{
		Connections: 4, Export: "/", RPCTimeout: 10 * time.Second,
		Log: func(msg string) { logMu.Lock(); logLines = append(logLines, msg); logMu.Unlock() },
	}
	_, err := newClientWithDialer(ctx, cfg, d)

	mu.Lock()
	start := cleanupStart
	mu.Unlock()
	elapsed := time.Since(start)
	inFlight := srv.InFlight()
	srv.ReleaseReplies()

	if err == nil || !strings.Contains(err.Error(), "connection 4 refused") {
		t.Fatalf("newClientWithDialer = %v, want the dial failure reported", err)
	}
	if elapsed < 150*time.Millisecond {
		t.Errorf("construction cleanup took %s: too fast -- the first destroy never waited on the silent server at all", elapsed)
	}
	// Un-fixed code: 3 sessions x 300ms = 900ms (and N dials deep, N times the
	// bound). Fixed: one 300ms deadline for the whole pool.
	if elapsed > 700*time.Millisecond {
		t.Errorf("construction cleanup took %s, want the pool close bounded by one shared %s deadline, not one per session", elapsed, cancelCloseTimeout)
	}
	if inFlight != 1 {
		t.Errorf("held destroy requests = %d, want 1: only the session whose turn came inside the deadline may attempt a handshake", inFlight)
	}
	if n := srv.ConnectionCount(); n != 3 {
		t.Errorf("ConnectionCount = %d, want 3: a failed construction closes what it opened and dials nothing more", n)
	}
	logMu.Lock()
	defer logMu.Unlock()
	var sawCleanupWarn bool
	for _, l := range logLines {
		if strings.Contains(l, "cleanup after client construction failed") {
			sawCleanupWarn = true
		}
	}
	if !sawCleanupWarn {
		t.Errorf("construction log = %v, want the abandoned destroy handshake reported", logLines)
	}
}

// TestCloseWithinHardClosesSocketsDespiteLockedEntry is finding 4: a live RPC
// holds its entry's lifecycle lock for reading for exactly as long as its
// server takes to answer, and closeWithin used to take that lock with an
// unhedged Lock() on every entry. One RPC parked on a wedged array therefore
// kept EVERY socket in the pool open -- the whole point of the close budget
// defeated by the one call it cannot evict. The close must instead try-lock
// each entry only until the deadline and, past it, skip that entry's destroy
// handshake and close its socket anyway from the lock-free published handle.
//
// The gate is the lock itself: the test holds entry 0's read lock (what an
// in-flight RPC looks like from the outside) and keeps holding it across the
// whole close, so any code that still blocks on entry 0's write lock fails
// this test by never returning.
func TestCloseWithinHardClosesSocketsDespiteLockedEntry(t *testing.T) {
	srv := startFakeServer(t, withMaxFileSize(1<<46))
	defer srv.Close()
	cl := newTestClient(t, srv, Config{Connections: 2, Export: "/"})
	if n := srv.SessionCount(); n != 2 {
		t.Fatalf("SessionCount = %d, want 2 established sessions before the close", n)
	}

	cl.pool[0].lifecycle.RLock()
	defer cl.pool[0].lifecycle.RUnlock()

	const budget = 200 * time.Millisecond
	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- cl.closeWithin(budget) }()

	var closeErr error
	select {
	case closeErr = <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("closeWithin is still parked on entry 0's lifecycle lock %s after the %s budget: an in-flight RPC must not keep the pool's sockets open", time.Since(start), budget)
	}
	elapsed := time.Since(start)
	if elapsed < 150*time.Millisecond {
		t.Errorf("close returned in %s: too fast -- the budgeted try-lock on the gated entry never waited as designed", elapsed)
	}
	if elapsed > 1500*time.Millisecond {
		t.Errorf("close took %s, want the %s budget plus hard closes, not another full wait", elapsed, budget)
	}
	_ = closeErr // the gated destroy's absence and the hard closes are the subject, not their error text

	// Entry 0's socket must be gone WHILE its lifecycle lock is still held
	// (the deferred RUnlock has not run): poll the fake's live-connection set
	// until both connections have dropped, so the proof is the sockets, not
	// the returned error.
	deadline := time.Now().Add(2 * time.Second)
	for srv.openConns() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("open connections = %d with entry 0's lock still held: the forced close at the deadline never reached the gated socket", srv.openConns())
		}
		time.Sleep(2 * time.Millisecond)
	}
	// Nothing waits on a handshake either, and none was even sent: the gated
	// entry's destroy was skipped, and the other entry's turn came after the
	// shared deadline had already been spent on the gate.
	if n := srv.InFlight(); n != 0 {
		t.Errorf("held requests = %d, want 0: past the deadline, handshakes are skipped and sockets just close", n)
	}
	if n := srv.CallCount(uint32(xdr.OP_DESTROY_SESSION)); n != 0 {
		t.Errorf("DESTROY_SESSION count = %d, want 0: the budget went to the gated entry's lock wait, so no handshake should have started", n)
	}
	// ConnectionCount is the lifetime accept count: 2 means the close caused
	// no redial on its way past the locked entry.
	if n := srv.ConnectionCount(); n != 2 {
		t.Errorf("ConnectionCount = %d, want 2: a bounded close must not redial", n)
	}
}

// openConns reports the fake server's currently-open TCP connections, as
// opposed to ConnectionCount's lifetime accept total.
func (s *fakeServer) openConns() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.conns)
}
