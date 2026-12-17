package nfs41

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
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
