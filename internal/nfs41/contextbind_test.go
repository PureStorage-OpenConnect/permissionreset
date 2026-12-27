package nfs41

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41/xdr"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// These tests pin the contract of Client.WithContext / transport.ContextBinder:
// a cancelled caller context stops the network work itself — an in-flight
// READDIR RPC, the per-page retry backoff, and the READDIR pagination loop —
// rather than only being noticed at the next Transport method boundary. The
// fake server's reply hold is the block primitive: a held reply is an RPC the
// client is genuinely waiting on, so a cancel that does not thread into the
// call stays observable as a hang.

func newBoundTestClient(t *testing.T, srv *fakeServer, cfg Config) (*Client, context.Context, context.CancelFunc) {
	t.Helper()
	cl, err := newTestClientErr(t, srv, cfg)
	if err != nil {
		t.Fatalf("newTestClientErr: %v", err)
	}
	t.Cleanup(func() { cl.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return cl, ctx, cancel
}

// TestWithContextCancelsInFlightReadDir: the fake is holding every reply, so
// the READDIR is an RPC parked mid-flight. Cancelling the bound context must
// end the call with the context's error promptly — well inside the 5s RPC
// timeout — instead of leaving the caller waiting for a reply that will not
// come.
func TestWithContextCancelsInFlightReadDir(t *testing.T) {
	srv := startFakeServer(t, withMaxFileSize(1<<46))
	srv.AddTree(map[string][]fakeEntry{"/": makeNumberedEntries(10)})
	defer srv.Close()

	cl, ctx, cancel := newBoundTestClient(t, srv, Config{Connections: 1, Export: "/"})
	root, err := cl.Root()
	if err != nil {
		t.Fatalf("Root: %v", err)
	}
	view := cl.WithContext(ctx)

	srv.HoldRepliesUntilSignalled()
	errCh := make(chan error, 1)
	go func() {
		_, err := view.ReadDir(root)
		errCh <- err
	}()
	if !srv.WaitForInFlight(1, 5*time.Second) {
		srv.ReleaseReplies()
		t.Fatal("the bound ReadDir never reached the fake server")
	}

	cancel()
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			srv.ReleaseReplies()
			t.Fatalf("cancelling mid-RPC returned %v, want context.Canceled", err)
		}
	case <-time.After(1500 * time.Millisecond):
		srv.ReleaseReplies()
		t.Fatal("cancelling the bound context did not stop an in-flight READDIR within 1.5s")
	}
	srv.ReleaseReplies()
}

// TestWithContextCancelsReadDirPagination: a wide directory enumerated in
// small pages, with the fake alternating held/free so the walk spends its
// life between pages. The cancel lands mid-pagination; the call must return
// with context.Canceled quickly, proving the pagination loop (not just the
// first page) runs under the bound context.
func TestWithContextCancelsReadDirPagination(t *testing.T) {
	srv := startFakeServer(t, withMaxFileSize(1<<46))
	srv.AddTree(map[string][]fakeEntry{"/": makeNumberedEntries(400)})
	srv.SetReaddirPageSize(2)
	defer srv.Close()

	cl, ctx, cancel := newBoundTestClient(t, srv, Config{Connections: 1, Export: "/"})
	root, err := cl.Root()
	if err != nil {
		t.Fatalf("Root: %v", err)
	}
	view := cl.WithContext(ctx)

	// Park page 1, let it answer, park the rest: the client now sits in the
	// pagination loop with a live RPC or a fresh one a few microseconds away,
	// repeatedly, until the test cancels.
	srv.HoldRepliesUntilSignalled()
	errCh := make(chan error, 1)
	go func() {
		_, err := view.ReadDir(root)
		errCh <- err
	}()
	if !srv.WaitForInFlight(1, 5*time.Second) {
		srv.ReleaseReplies()
		t.Fatal("the bound ReadDir never reached the fake server")
	}
	srv.ReleaseReplies()
	srv.HoldRepliesUntilSignalled()

	cancel()
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			srv.ReleaseReplies()
			t.Fatalf("cancelling mid-pagination returned %v, want context.Canceled", err)
		}
	case <-time.After(1500 * time.Millisecond):
		srv.ReleaseReplies()
		t.Fatal("cancelling the bound context did not stop READDIR pagination within 1.5s")
	}
	srv.ReleaseReplies()
}

// TestWithContextAbortsRetryBackoff: the server answers READDIR with
// NFS4ERR_DELAY — dispRetry — for a budget of 100 attempts, and the backoff's
// first sleep is far longer than the test's patience. Cancelling must abort
// the waitForBackoff sleep instead of letting the retry loop doze through it.
func TestWithContextAbortsRetryBackoff(t *testing.T) {
	srv := startFakeServer(t, withMaxFileSize(1<<46))
	srv.AddTree(map[string][]fakeEntry{"/": makeNumberedEntries(4)})
	defer srv.Close()

	cl, ctx, cancel := newBoundTestClient(t, srv, Config{
		Connections:    1,
		Export:         "/",
		RetryBudget:    100,
		RetryBaseDelay: 30 * time.Second,
	})
	root, err := cl.Root()
	if err != nil {
		t.Fatalf("Root: %v", err)
	}
	view := cl.WithContext(ctx)

	srv.InjectN(opREADDIR, NFS4ERR_DELAY, 1<<20)
	errCh := make(chan error, 1)
	go func() {
		_, err := view.ReadDir(root)
		errCh <- err
	}()
	// Wait for the DELAY to have actually been ANSWERED, not merely been in
	// flight: a fake that replies instantly leaves WaitForInFlight racing a
	// call that is already over. Once one injection has landed, the retry loop
	// is inside its (30s) backoff sleep, which is the state this test cancels.
	deadline := time.Now().Add(5 * time.Second)
	for srv.ConsumedInjections(opREADDIR) < 1 {
		if time.Now().After(deadline) {
			t.Fatal("the bound ReadDir never took an injected DELAY from the fake server")
		}
		time.Sleep(2 * time.Millisecond)
	}

	cancel()
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelling a retry-backoff sleep returned %v, want context.Canceled", err)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("cancelling the bound context did not abort the retry backoff within 1.5s (30s sleep pending)")
	}
}

// TestWithContextBoundClientFailsFastAfterCancel: once the context is done,
// every RPC-issuing method on the view must fail with the context error
// without reaching the server at all — GETATTR and the batch path included,
// not just READDIR.
// TestWithContextCancelsBehindSessionLifecycleLock is finding 3. A session
// rebuild or destroy holds Session.lifecycle for writing across a DESTROY/CREATE
// exchange with the server; a plain read-lock acquisition by a concurrent op
// would therefore make a cancelled view wait out that RPC even though it has
// abandoned the work. The acquisition itself must honour cancellation.
//
// The rebuild is simulated by taking the write lock directly and parking on a
// gate, so the only thing the cancelled op can be waiting on is the shared-lock
// acquisition.
func TestWithContextCancelsBehindSessionLifecycleLock(t *testing.T) {
	srv := startFakeServer(t, withMaxFileSize(1<<46))
	srv.AddTree(map[string][]fakeEntry{"/": makeNumberedEntries(4)})
	defer srv.Close()

	cl, ctx, cancel := newBoundTestClient(t, srv, Config{Connections: 1, Export: "/"})
	sess := cl.pool[0].session

	writeHeld := make(chan struct{})
	release := make(chan struct{})
	go func() {
		sess.lifecycle.Lock()
		close(writeHeld)
		<-release
		sess.lifecycle.Unlock()
	}()
	<-writeHeld

	errCh := make(chan error, 1)
	go func() {
		_, _, err := sess.Do(ctx, []xdr.Nfs_argop4{OpPutFH([]byte(fakeRootFH))})
		errCh <- err
	}()

	// Give the call time to reach the blocked acquisition. If it completed in
	// that window it never waited on the lock and the test would prove nothing,
	// so fail loudly rather than measuring a cancellation nobody waited on.
	time.Sleep(100 * time.Millisecond)
	select {
	case err := <-errCh:
		close(release)
		t.Fatalf("Session.Do completed while the lifecycle write lock was held: %v", err)
	default:
	}
	cancel()

	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			close(release)
			t.Fatalf("cancelling behind the session lifecycle lock returned %v, want context.Canceled", err)
		}
	case <-time.After(1500 * time.Millisecond):
		close(release)
		t.Fatal("a cancelled op is still parked behind the session lifecycle write lock after 1.5s")
	}
	close(release)
}

// TestUncancelledCallerQueuesBehindLifecycleLockThenProceeds is the other half
// of the cancel-aware acquisition: a caller that does NOT cancel must still be
// excluded by the lifecycle write lock and run once it is released. Without
// this, "return promptly on cancel" could be smuggled in as "skip the lock".
func TestUncancelledCallerQueuesBehindLifecycleLockThenProceeds(t *testing.T) {
	srv := startFakeServer(t, withMaxFileSize(1<<46))
	defer srv.Close()
	cl, _, _ := newBoundTestClient(t, srv, Config{Connections: 1, Export: "/"})
	sess := cl.pool[0].session

	writeHeld := make(chan struct{})
	release := make(chan struct{})
	released := make(chan struct{})
	go func() {
		sess.lifecycle.Lock()
		close(writeHeld)
		<-release
		sess.lifecycle.Unlock()
		close(released)
	}()
	<-writeHeld

	errCh := make(chan error, 1)
	go func() {
		_, _, err := sess.Do(context.Background(), []xdr.Nfs_argop4{OpPutFH([]byte(fakeRootFH))})
		errCh <- err
	}()

	time.Sleep(100 * time.Millisecond)
	select {
	case err := <-errCh:
		close(release)
		t.Fatalf("Session.Do bypassed the held lifecycle write lock: %v", err)
	default:
	}

	close(release)
	<-released
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Session.Do after the lock was released: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Session.Do never proceeded after the lifecycle write lock was released")
	}
}

// TestWithContextCancelsBehindEntryRebuildLock is the same property one level
// up: rebuildEntry holds the pool entry's lifecycle lock for writing across the
// whole rebuild (and, on the dead-connection path, a redial). A cancelled op
// routed through retryCall must not queue behind it either.
func TestWithContextCancelsBehindEntryRebuildLock(t *testing.T) {
	srv := startFakeServer(t, withMaxFileSize(1<<46))
	srv.AddTree(map[string][]fakeEntry{"/": makeNumberedEntries(4)})
	defer srv.Close()

	cl, ctx, cancel := newBoundTestClient(t, srv, Config{Connections: 1, Export: "/"})
	root, err := cl.Root()
	if err != nil {
		t.Fatalf("Root: %v", err)
	}
	view := cl.WithContext(ctx)
	entry := cl.pool[0]

	writeHeld := make(chan struct{})
	release := make(chan struct{})
	go func() {
		entry.lifecycle.Lock()
		close(writeHeld)
		<-release
		entry.lifecycle.Unlock()
	}()
	<-writeHeld

	errCh := make(chan error, 1)
	go func() {
		_, err := view.Stat(root)
		errCh <- err
	}()

	time.Sleep(100 * time.Millisecond)
	select {
	case err := <-errCh:
		close(release)
		t.Fatalf("view.Stat completed while the entry lifecycle write lock was held: %v", err)
	default:
	}
	cancel()

	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			close(release)
			t.Fatalf("cancelling behind the entry rebuild lock returned %v, want context.Canceled", err)
		}
	case <-time.After(1500 * time.Millisecond):
		close(release)
		t.Fatal("a cancelled op is still parked behind the entry lifecycle write lock after 1.5s")
	}
	close(release)
}

func TestWithContextBoundClientFailsFastAfterCancel(t *testing.T) {
	srv := startFakeServer(t, withMaxFileSize(1<<46))
	srv.AddTree(map[string][]fakeEntry{"/": makeNumberedEntries(4)})
	defer srv.Close()

	cl, ctx, cancel := newBoundTestClient(t, srv, Config{Connections: 1, Export: "/"})
	root, err := cl.Root()
	if err != nil {
		t.Fatalf("Root: %v", err)
	}
	view := cl.WithContext(ctx)
	cancel()

	if _, err := view.Stat(root); !errors.Is(err, context.Canceled) {
		t.Errorf("Stat after cancel = %v, want context.Canceled", err)
	}
	if _, err := view.GetACL(root); !errors.Is(err, context.Canceled) {
		t.Errorf("GetACL after cancel = %v, want context.Canceled", err)
	}
	if _, err := view.GetACLBatch([]transport.Ref{root}); !errors.Is(err, context.Canceled) {
		t.Errorf("GetACLBatch after cancel = %v, want context.Canceled", err)
	}
	if err := view.SetACL(root, []byte{0, 0, 0, 0, 0, 0, 0, 1}); !errors.Is(err, context.Canceled) {
		t.Errorf("SetACL after cancel = %v, want context.Canceled", err)
	}
}
