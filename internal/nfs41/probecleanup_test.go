package nfs41

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// A disposable probe whose CREATE reply is lost is the one probe the cleanup
// func can never reach: the create "failed", so ProbeTarget returns an error
// and hands the caller nothing to defer. The directory it left in the tree is
// therefore cleaned up inside the probe policy itself, on a fresh bounded
// context -- but only under the token proof: the ambiguous cleanup removes a
// name that carries probeName's random token, because no other client could
// have chosen it, and the REMOVE is empty-directory only. A name without that
// proof (the crypto/rand fallback) is warned about, never removed. A cleanup
// that also fails has to say which name to delete by hand. These tests drive
// that contract at both levels the review named: the injectable policy seams,
// and the fake RPC server with a cancel landing between the server creating
// the probe and the client seeing the reply.

// probeChildName returns the name of the single disposable-probe child under
// dir, or "" when there is none. The name is random, so the fake tree — not a
// prediction — is where a test learns it.
func probeChildName(srv *fakeServer, dir string) string {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	for _, e := range srv.tree[dir] {
		if strings.HasPrefix(e.Name, probeDirPrefix) {
			return e.Name
		}
	}
	return ""
}

// probeChildNames returns every disposable-probe child under dir, in creation
// order. Tests that leave one probe behind on purpose need all of them;
// probeChildName stops at the first.
func probeChildNames(srv *fakeServer, dir string) []string {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	var names []string
	for _, e := range srv.tree[dir] {
		if strings.HasPrefix(e.Name, probeDirPrefix) {
			names = append(names, e.Name)
		}
	}
	return names
}

// tokenProbeName builds a name of exactly the shape probeName's crypto/rand
// branch produces -- the prefix plus 32 hex digits -- so a seam test can hand
// the policy a name whose token proof (nameHasProbeToken) is deterministic.
func tokenProbeName(digits byte) string {
	token := strings.Repeat(string(digits), 32)
	return probeDirPrefix + token
}

// fallbackProbeName builds a name of the shape probeName's crypto/rand-failure
// fallback produces -- the prefix plus a decimal timestamp -- which carries no
// token proof.
func fallbackProbeName() string {
	return probeDirPrefix + "1700000000000000000"
}

// TestProbeTargetWithIndeterminateCreateRemovesProbe: a mkdir failure that
// wraps context.Canceled proves nothing about what the server did — the cancel
// may have landed after the CREATE executed — and the name carries probeName's
// random token, so no other client could have chosen it. That combination is
// the ambiguous case the policy may clean up: it must attempt a removal of
// that same name before failing closed.
func TestProbeTargetWithIndeterminateCreateRemovesProbe(t *testing.T) {
	name := tokenProbeName('a')
	wrapped := fmt.Errorf("nfs41: mkdir %s in /root: %w", name, context.Canceled)
	var removed []string
	_, _, cleanup, err := probeTargetWith(
		func() (transport.Ref, error) { return transport.Ref{Path: "/root"}, nil },
		func(transport.Ref, string) (transport.Ref, error) { return transport.Ref{}, wrapped },
		func(dirRef transport.Ref, name string) error {
			removed = append(removed, dirRef.Path+"/"+name)
			return nil
		},
		func() string { return name },
		nil,
	)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want it to still wrap context.Canceled", err)
	}
	if cleanup != nil {
		t.Error("cleanup != nil, want nil: the probe failed, there is no probe to clean up later")
	}
	if len(removed) != 1 || removed[0] != "/root/"+name {
		t.Fatalf("removal attempts = %v, want [/root/%s]", removed, name)
	}
}

// TestProbeTargetWithAmbiguousCreateWithoutTokenNameNeverRemoves: the same
// lost-reply uncertainty, but under a name the policy cannot prove it chose
// (probeName's timestamp fallback shape, guessable by anyone). Occupancy is
// then all a REMOVE would gamble on, so the policy removes nothing and says
// what may be sitting in the tree instead.
func TestProbeTargetWithAmbiguousCreateWithoutTokenNameNeverRemoves(t *testing.T) {
	name := fallbackProbeName()
	wrapped := fmt.Errorf("nfs41: mkdir %s in /root: %w", name, context.Canceled)
	var removed []string
	_, _, cleanup, err := probeTargetWith(
		func() (transport.Ref, error) { return transport.Ref{Path: "/root"}, nil },
		func(transport.Ref, string) (transport.Ref, error) { return transport.Ref{}, wrapped },
		func(dirRef transport.Ref, name string) error {
			removed = append(removed, dirRef.Path+"/"+name)
			return nil
		},
		func() string { return name },
		nil,
	)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want it to still wrap context.Canceled", err)
	}
	if cleanup != nil {
		t.Error("cleanup != nil, want nil: the probe failed, there is no probe to clean up later")
	}
	if len(removed) != 0 {
		t.Fatalf("removal attempts = %v, want none: an unprovable name is not ours to delete", removed)
	}
	if !strings.Contains(err.Error(), "could not be proven to be ours") {
		t.Errorf("err = %v, want it to warn about the possibly leftover probe path", err)
	}
	if !strings.Contains(err.Error(), "/root/"+name) {
		t.Errorf("err = %v, want it to name the possibly leftover path /root/%s", err, name)
	}
}

// TestProbeTargetWithDefinitiveCreateFailureDoesNotRemove: NFS4ERR_ACCESS is a
// real answer that nothing was created, and a name collision is answered by
// the retry loop, not by a delete. Removing on these paths could delete an
// object the probe never created — for the collision name, an object that is
// somebody else's.
func TestProbeTargetWithDefinitiveCreateFailureDoesNotRemove(t *testing.T) {
	for _, createErr := range []error{
		&StatusError{Op: "create", Status: NFS4ERR_ACCESS},
		&StatusError{Op: "create", Status: NFS4ERR_NOTSUPP},
	} {
		removed := false
		_, _, _, err := probeTargetWith(
			func() (transport.Ref, error) { return transport.Ref{Path: "/root"}, nil },
			func(transport.Ref, string) (transport.Ref, error) { return transport.Ref{}, createErr },
			func(transport.Ref, string) error { removed = true; return nil },
			func() string { return "probe" },
			nil,
		)
		if err == nil {
			t.Fatalf("createErr %v: want a probe failure", createErr)
		}
		if removed {
			t.Errorf("createErr %v: a definitive refusal must not trigger a remove", createErr)
		}
	}
}

// TestProbeTargetWithIndeterminateCreateCleanupFailureWarns: when the
// best-effort removal of a may-have-landed probe also fails, the error must
// name the leftover probe for manual deletion and say it failed, while still
// wrapping the create error and still refusing to fall back to a live object.
// A NOENT answer is the exception: it proves the name is already gone, which
// is the desired postcondition, not a warning.
func TestProbeTargetWithIndeterminateCreateCleanupFailureWarns(t *testing.T) {
	wrapped := fmt.Errorf("nfs41: mkdir: %w", context.Canceled)

	// Token names both times: this test is about the ambiguous cleanup's
	// removal FAILING, and a name without the token never reaches a removal.
	leftoverName := tokenProbeName('b')
	_, _, _, err := probeTargetWith(
		func() (transport.Ref, error) { return transport.Ref{Path: "/root"}, nil },
		func(transport.Ref, string) (transport.Ref, error) { return transport.Ref{}, wrapped },
		func(transport.Ref, string) error { return errors.New("remove: connection reset") },
		func() string { return leftoverName },
		nil,
	)
	if err == nil {
		t.Fatal("want an error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "WARNING") {
		t.Errorf("error = %q, want a WARNING the operator can grep", msg)
	}
	if !strings.Contains(msg, "/root/"+leftoverName) {
		t.Errorf("error = %q, want it to name the leftover probe by full path", msg)
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %q, want it to still wrap the create's context error", msg)
	}

	// NOENT: already gone, so no warning — just the ordinary fail-closed error.
	_, _, _, err = probeTargetWith(
		func() (transport.Ref, error) { return transport.Ref{Path: "/root"}, nil },
		func(transport.Ref, string) (transport.Ref, error) { return transport.Ref{}, wrapped },
		func(transport.Ref, string) error { return &StatusError{Op: "remove", Status: NFS4ERR_NOENT} },
		func() string { return tokenProbeName('c') },
		nil,
	)
	if err == nil {
		t.Fatal("want an error")
	}
	if strings.Contains(err.Error(), "WARNING") {
		t.Errorf("NOENT removal must not warn, got %q", err)
	}
}

// TestProbeTargetWithConnClosedCreateRemovesProbe covers the other
// indeterminate shape named in the review: the reply was lost because the
// connection died after the request went out.
func TestProbeTargetWithConnClosedCreateRemovesProbe(t *testing.T) {
	wrapped := fmt.Errorf("nfs41: mkdir: %w", ErrConnClosed)
	var removed bool
	_, _, _, err := probeTargetWith(
		func() (transport.Ref, error) { return transport.Ref{Path: "/root"}, nil },
		func(transport.Ref, string) (transport.Ref, error) { return transport.Ref{}, wrapped },
		func(transport.Ref, string) error { removed = true; return nil },
		func() string { return tokenProbeName('d') },
		nil,
	)
	if !errors.Is(err, ErrConnClosed) {
		t.Fatalf("err = %v, want it to wrap ErrConnClosed", err)
	}
	if !removed {
		t.Fatal("a lost reply must still attempt a removal of the probe name")
	}
}

// TestProbeCreateReplyLostThenCancelledRemovesProbe is the end-to-end version
// against the fake server. Sequence:
//
//  1. the client sends the probe CREATE;
//  2. the fake executes it (the directory exists server-side) and throws the
//     reply away;
//  3. the test waits for proof the drop fired, then cancels the view's context;
//  4. the Call returns with the context error — outcome indeterminate — and the
//     probe policy must send a REMOVE for that name on a fresh context,
//     because the run context it just lost would have refused to send anything.
//
// The assertion that no probe remains is made against the fake's tree, so the
// REMOVE must have landed with the right name, not merely been attempted.
func TestProbeCreateReplyLostThenCancelledRemovesProbe(t *testing.T) {
	srv := startFakeServer(t, withMaxFileSize(1<<46), withDropReplyAfter(opCREATE, 1))
	defer srv.Close()

	cl, ctx, cancel := newBoundTestClient(t, srv, Config{Connections: 1, Export: "/"})
	view := cl.WithContext(ctx)

	type probeResult struct {
		err error
	}
	done := make(chan probeResult, 1)
	go func() {
		_, _, cleanup, err := view.ProbeTarget(transport.Ref{})
		if cleanup != nil {
			t.Errorf("cleanup != nil despite a failed create")
		}
		done <- probeResult{err: err}
	}()

	deadline := time.Now().Add(5 * time.Second)
	for srv.ConsumedReplyDrops(opCREATE) < 1 {
		if time.Now().After(deadline) {
			t.Fatal("the fake never dropped a CREATE reply; the probe CREATE never reached it")
		}
		time.Sleep(2 * time.Millisecond)
	}
	name := probeChildName(srv, "/")
	if name == "" {
		t.Fatal("the CREATE landed and was dropped, but the fake tree has no probe child to clean up")
	}

	cancel()
	select {
	case res := <-done:
		if !errors.Is(res.err, context.Canceled) {
			t.Fatalf("ProbeTarget after a lost-reply cancel = %v, want it to wrap context.Canceled", res.err)
		}
		if strings.Contains(res.err.Error(), "WARNING") {
			t.Errorf("the cleanup was expected to succeed, but the error warns: %v", res.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ProbeTarget never returned after the cancel")
	}

	deadline = time.Now().Add(5 * time.Second)
	for probeChildName(srv, "/") != "" {
		if time.Now().After(deadline) {
			t.Fatalf("probe %s still in the fake tree: the cleanup REMOVE never landed", name)
		}
		time.Sleep(2 * time.Millisecond)
	}
	if n := srv.CallCount(opREMOVE); n != 1 {
		t.Errorf("REMOVE count = %d, want 1: exactly the cleanup removal", n)
	}
}

// TestProbeCreateCleanupFailureWarnsAgainstFake is the same lost-reply
// sequence with the REMOVE refused: the returned error must warn, name the
// leftover probe, and the leftover must indeed still be in the tree — the
// warning would be dishonest otherwise.
func TestProbeCreateCleanupFailureWarnsAgainstFake(t *testing.T) {
	srv := startFakeServer(t, withMaxFileSize(1<<46), withDropReplyAfter(opCREATE, 1))
	defer srv.Close()
	srv.InjectOnce(opREMOVE, NFS4ERR_ACCESS)

	cl, ctx, cancel := newBoundTestClient(t, srv, Config{Connections: 1, Export: "/"})
	view := cl.WithContext(ctx)

	done := make(chan error, 1)
	go func() {
		_, _, _, err := view.ProbeTarget(transport.Ref{})
		done <- err
	}()

	deadline := time.Now().Add(5 * time.Second)
	for srv.ConsumedReplyDrops(opCREATE) < 1 {
		if time.Now().After(deadline) {
			t.Fatal("the fake never dropped a CREATE reply")
		}
		time.Sleep(2 * time.Millisecond)
	}
	name := probeChildName(srv, "/")
	if name == "" {
		t.Fatal("expected a probe child before the cancel")
	}
	cancel()

	var err error
	select {
	case err = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("ProbeTarget never returned after the cancel")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want it to wrap context.Canceled", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "WARNING") || !strings.Contains(msg, "/"+name) {
		t.Fatalf("err = %q, want a WARNING naming %q", msg, "/"+name)
	}
	if n := srv.ConsumedInjections(opREMOVE); n != 1 {
		t.Errorf("injected REMOVE consumed %d times, want 1: the cleanup never sent a REMOVE", n)
	}
	if got := probeChildName(srv, "/"); got != name {
		t.Errorf("leftover probe = %q, want it to still be %q (the refused REMOVE must not have deleted it)", got, name)
	}
}

// TestProbeCleanupRunsOnFreshBoundedContextAfterCancel: a probe created
// successfully and then abandoned by a cancelled run must still be removed,
// and its REMOVE must be neither (a) refused instantly because it inherited the
// dead run context, nor (b) an unbounded wait on a silent server that eats the
// caller's drain budget. probeCleanupTimeout is shrunk here so the bound is
// observable in well under a second; the real default is 5s and the GUI drain
// deadline it must fit inside is 30s.
func TestProbeCleanupRunsOnFreshBoundedContextAfterCancel(t *testing.T) {
	old := probeCleanupTimeout
	probeCleanupTimeout = 150 * time.Millisecond
	defer func() { probeCleanupTimeout = old }()

	srv := startFakeServer(t, withMaxFileSize(1<<46))
	defer srv.Close()

	cl, ctx, cancel := newBoundTestClient(t, srv, Config{Connections: 1, Export: "/"})
	view := cl.WithContext(ctx)

	target, _, cleanup, err := view.ProbeTarget(transport.Ref{})
	if err != nil {
		t.Fatalf("ProbeTarget: %v", err)
	}
	if cleanup == nil {
		t.Fatal("cleanup = nil after a successful create")
	}
	cancel()

	// The server goes silent for the cleanup REMOVE: with a context.Background()
	// cleanup this call would sit out the full 5s RPCTimeout (production: 30s);
	// with the cancelled run ctx it would fail before sending. The fresh bounded
	// context must fail on ITS deadline, inside probeCleanupTimeout.
	srv.HoldRepliesUntilSignalled()
	start := time.Now()
	cerr := cleanup()
	elapsed := time.Since(start)
	srv.ReleaseReplies()

	if cerr == nil {
		t.Fatal("cleanup() = nil, want the bounded cleanup failure against a silent server")
	}
	if !errors.Is(cerr, context.DeadlineExceeded) {
		t.Errorf("cleanup error = %v, want context.DeadlineExceeded from the fresh cleanup context", cerr)
	}
	if errors.Is(cerr, context.Canceled) {
		t.Errorf("cleanup error = %v, must not carry the cancelled RUN context's error", cerr)
	}
	if !strings.Contains(cerr.Error(), target.Path) {
		t.Errorf("cleanup error = %v, want it to name the leftover probe %s", cerr, target.Path)
	}
	if elapsed < 50*time.Millisecond {
		t.Errorf("cleanup returned in %s: too fast, the REMOVE never waited on the server at all", elapsed)
	}
	if elapsed > 2*time.Second {
		t.Errorf("cleanup took %s, want within its %s bound and far inside a 30s drain", elapsed, probeCleanupTimeout)
	}
}

// TestCloseThroughCancelledViewBoundsDestroyHandshake: a cancelled scan closes
// its transport through the cancelled view while its caller drains on a fixed
// deadline. Against a server that stopped answering, the courtesy DESTROY must
// be cut short by cancelCloseTimeout and the connection closed hard, so the
// close fits inside the drain rather than consuming it.
func TestCloseThroughCancelledViewBoundsDestroyHandshake(t *testing.T) {
	old := cancelCloseTimeout
	cancelCloseTimeout = 100 * time.Millisecond
	defer func() { cancelCloseTimeout = old }()

	srv := startFakeServer(t, withMaxFileSize(1<<46))
	defer srv.Close()

	cl, ctx, cancel := newBoundTestClient(t, srv, Config{Connections: 1, Export: "/"})
	root, err := cl.Root()
	if err != nil {
		t.Fatalf("Root: %v", err)
	}
	view := cl.WithContext(ctx)

	// Silence the server AFTER the session is up: every reply from here on is
	// read but never answered, which is the shape of a wedged array.
	srv.HoldRepliesUntilSignalled()
	cancel()

	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- view.Close() }()

	var closeErr error
	select {
	case closeErr = <-done:
	case <-time.After(2 * time.Second):
		srv.ReleaseReplies()
		t.Fatalf("Close on a cancelled view did not return within 2s of a silent server (bound %s)", cancelCloseTimeout)
	}
	elapsed := time.Since(start)
	srv.ReleaseReplies()

	if elapsed > 1*time.Second {
		t.Errorf("Close took %s, want the %s destroy bound to cut it short", elapsed, cancelCloseTimeout)
	}
	// The close must be honest about the handshake it gave up on: the destroy
	// timeout is reported, not swallowed.
	if !errors.Is(closeErr, context.DeadlineExceeded) {
		t.Errorf("Close error = %v, want it to report the bounded destroy handshake", closeErr)
	}
	// And the connection was closed hard: further use is refused as closed,
	// and no reconnect happened to get there.
	if _, err := view.Stat(root); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Errorf("Stat after close = %v, want a client-is-closed refusal", err)
	}
	if n := srv.ConnectionCount(); n != 1 {
		t.Errorf("ConnectionCount = %d, want 1: a cancelled close must not dial again", n)
	}
}
