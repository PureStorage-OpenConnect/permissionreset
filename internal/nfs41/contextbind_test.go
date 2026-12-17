package nfs41

import (
	"context"
	"errors"
	"testing"
	"time"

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
