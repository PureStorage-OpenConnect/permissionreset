package nfs41

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41/xdr"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// A disposable probe whose CREATE reply is lost is the one probe no cleanup
// func can ever reach: the create "failed", so ProbeTarget returns an error
// and hands the caller nothing to defer. The policy deliberately does NOT
// clean it up itself: with no reply received, nothing proves that whatever
// now answers to that name is this probe's, and a lookup-then-remove would
// act on suspicion, not proof. Removal is licensed by exactly one event --
// a CREATE reply this client actually received -- so every ambiguous outcome
// (cancel after hand-off, lost reply, connection closed after send, reply
// that failed to decode, a retry answered EXIST after an earlier ambiguous
// attempt) removes NOTHING and instead warns through the warn seam, naming
// the path an operator may have to delete by hand. The name's shape changes
// nothing: a token name proves this run chose the name, not that the server
// created what sits at it. These tests drive that contract at both levels:
// the injectable policy seams, and the fake RPC server with the cancel or
// lost reply landing between the server executing the probe CREATE and the
// client seeing the answer.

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
// the policy the same name shape production generates. The shape no longer
// licenses anything by itself; the policy warns and never removes whatever
// the name is.
func tokenProbeName(digits byte) string {
	token := strings.Repeat(string(digits), 32)
	return probeDirPrefix + token
}

// fallbackProbeName builds a name of the shape probeName's crypto/rand-failure
// fallback produces -- the prefix plus a decimal timestamp.
func fallbackProbeName() string {
	return probeDirPrefix + "1700000000000000000"
}

// TestProbeTargetWithIndeterminateCreateWarnsAndNeverRemoves: a mkdir failure
// that wraps context.Canceled proves nothing about what the server did -- the
// cancel may have landed after the CREATE executed -- so the outcome is
// ambiguous. The policy must fail closed, warn with the possible leftover's
// path so an operator can delete it by hand, and send no REMOVE: a name this
// run generated is not proof the server created whatever now occupies it.
func TestProbeTargetWithIndeterminateCreateWarnsAndNeverRemoves(t *testing.T) {
	name := tokenProbeName('a')
	wrapped := fmt.Errorf("nfs41: mkdir %s in /root: %w", name, context.Canceled)
	var removed []string
	var warnings []string
	_, _, cleanup, err := probeTargetWith(
		func() (transport.Ref, error) { return transport.Ref{Path: "/root"}, nil },
		func(transport.Ref, string) (transport.Ref, error) { return transport.Ref{}, wrapped },
		func(dirRef transport.Ref, name string, created transport.Ref) error {
			removed = append(removed, dirRef.Path+"/"+name)
			return nil
		},
		func() string { return name },
		func(msg string) { warnings = append(warnings, msg) },
	)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want it to still wrap context.Canceled", err)
	}
	if cleanup != nil {
		t.Error("cleanup != nil, want nil: the probe failed, there is no probe to clean up later")
	}
	if len(removed) != 0 {
		t.Fatalf("removal attempts = %v, want none: an ambiguous create is never removed", removed)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "WARNING") || !strings.Contains(warnings[0], "/root/"+name) {
		t.Fatalf("warnings = %v, want one WARNING naming /root/%s", warnings, name)
	}
	if !strings.Contains(warnings[0], "may have been left behind by an interrupted probe") {
		t.Errorf("warning = %q, want it to say the probe may have been left behind by an interrupted probe", warnings[0])
	}
	if !strings.Contains(warnings[0], "delete it by hand if it is an empty directory with a probe name") {
		t.Errorf("warning = %q, want it to tell the operator to delete an empty probe-named directory by hand", warnings[0])
	}
}

// TestProbeTargetWithAmbiguousCreateUnderFallbackNameWarnsLikeAnyName: the
// same lost-reply uncertainty under probeName's timestamp-fallback shape.
// Fallback names behave exactly like token names -- warn, never remove --
// because neither shape licenses a removal on an unproven create.
func TestProbeTargetWithAmbiguousCreateUnderFallbackNameWarnsLikeAnyName(t *testing.T) {
	name := fallbackProbeName()
	wrapped := fmt.Errorf("nfs41: mkdir %s in /root: %w", name, context.Canceled)
	var removed []string
	var warnings []string
	_, _, cleanup, err := probeTargetWith(
		func() (transport.Ref, error) { return transport.Ref{Path: "/root"}, nil },
		func(transport.Ref, string) (transport.Ref, error) { return transport.Ref{}, wrapped },
		func(dirRef transport.Ref, name string, created transport.Ref) error {
			removed = append(removed, dirRef.Path+"/"+name)
			return nil
		},
		func() string { return name },
		func(msg string) { warnings = append(warnings, msg) },
	)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want it to still wrap context.Canceled", err)
	}
	if cleanup != nil {
		t.Error("cleanup != nil, want nil: the probe failed, there is no probe to clean up later")
	}
	if len(removed) != 0 {
		t.Fatalf("removal attempts = %v, want none: nothing licenses a removal here", removed)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "/root/"+name) {
		t.Fatalf("warnings = %v, want one WARNING naming /root/%s", warnings, name)
	}
}

// TestProbeTargetWithDefinitiveCreateFailureDoesNotRemoveOrWarn: NFS4ERR_ACCESS
// is a real answer that nothing was created, and a name collision is answered
// by the retry loop, not by a delete. Removing on these paths could delete an
// object the probe never created -- for the collision name, an object that is
// somebody else's -- and warning about them would train the operator to
// ignore warnings that name nothing real.
func TestProbeTargetWithDefinitiveCreateFailureDoesNotRemoveOrWarn(t *testing.T) {
	for _, createErr := range []error{
		&StatusError{Op: "create", Status: NFS4ERR_ACCESS},
		&StatusError{Op: "create", Status: NFS4ERR_NOTSUPP},
	} {
		removed := false
		var warnings []string
		_, _, _, err := probeTargetWith(
			func() (transport.Ref, error) { return transport.Ref{Path: "/root"}, nil },
			func(transport.Ref, string) (transport.Ref, error) { return transport.Ref{}, createErr },
			func(transport.Ref, string, transport.Ref) error { removed = true; return nil },
			func() string { return "probe" },
			func(msg string) { warnings = append(warnings, msg) },
		)
		if err == nil {
			t.Fatalf("createErr %v: want a probe failure", createErr)
		}
		if removed {
			t.Errorf("createErr %v: a definitive refusal must not trigger a remove", createErr)
		}
		if len(warnings) != 0 {
			t.Errorf("createErr %v: a definitive refusal created nothing, so there is no leftover to warn about: %v", createErr, warnings)
		}
	}
}

// TestProbeCleanupToleratesNoSuchEntry: the cleanup func of a proven create
// targets a directory this run demonstrably created, so its REMOVE is plain.
// A NOENT answer means it is already gone -- the desired postcondition, not a
// failure to report.
func TestProbeCleanupToleratesNoSuchEntry(t *testing.T) {
	_, _, cleanup, err := probeTargetWith(
		func() (transport.Ref, error) { return transport.Ref{Path: "/root"}, nil },
		func(dirRef transport.Ref, name string) (transport.Ref, error) {
			return transport.Ref{Path: dirRef.Path + "/" + name}, nil
		},
		func(transport.Ref, string, transport.Ref) error {
			return &StatusError{Op: "remove", Status: NFS4ERR_NOENT}
		},
		func() string { return "probe-noent" },
		nil,
	)
	if err != nil {
		t.Fatalf("probeTargetWith: %v", err)
	}
	if cerr := cleanup(); cerr != nil {
		t.Fatalf("cleanup() = %v, want nil: NOENT answers \"already gone\"", cerr)
	}
}

// TestProbeTargetWithConnClosedCreateWarnsAndNeverRemoves covers the other
// indeterminate shape named in the review: the reply was lost because the
// connection died after the request went out. Ambiguous like any other lost
// reply: warn, never remove.
func TestProbeTargetWithConnClosedCreateWarnsAndNeverRemoves(t *testing.T) {
	wrapped := fmt.Errorf("nfs41: mkdir: %w", ErrConnClosed)
	var removed bool
	var warnings []string
	name := tokenProbeName('d')
	_, _, _, err := probeTargetWith(
		func() (transport.Ref, error) { return transport.Ref{Path: "/root"}, nil },
		func(transport.Ref, string) (transport.Ref, error) { return transport.Ref{}, wrapped },
		func(transport.Ref, string, transport.Ref) error { removed = true; return nil },
		func() string { return name },
		func(msg string) { warnings = append(warnings, msg) },
	)
	if !errors.Is(err, ErrConnClosed) {
		t.Fatalf("err = %v, want it to wrap ErrConnClosed", err)
	}
	if removed {
		t.Fatal("a lost reply must not attempt a removal: no reply received proves nothing is ours to remove")
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "/root/"+name) {
		t.Fatalf("warnings = %v, want one WARNING naming /root/%s", warnings, name)
	}
}

// TestProbeCreateReplyLostThenCancelledNeverRemovesAndWarns is the end-to-end
// version against the fake server. Sequence:
//
//  1. the client sends the probe CREATE;
//  2. the fake executes it (the directory exists server-side) and throws the
//     reply away;
//  3. the test waits for proof the drop fired, then cancels the view's context;
//  4. the Call returns with the context error -- outcome indeterminate.
//
// The policy must then fail closed WITHOUT sending a REMOVE: whether the
// directory now at that name is this probe's leftover cannot be proven from
// a reply that never arrived, so the tree is left exactly as it is and the
// warning -- to the log and to the typed ProbeWarnings channel -- names the
// path an operator may have to delete by hand.
func TestProbeCreateReplyLostThenCancelledNeverRemovesAndWarns(t *testing.T) {
	var logMu sync.Mutex
	var logLines []string
	var warnMu sync.Mutex
	var probeWarnings []string
	srv := startFakeServer(t, withMaxFileSize(1<<46), withDropReplyAfter(opCREATE, 1))
	defer srv.Close()

	cl, ctx, cancel := newBoundTestClient(t, srv, Config{
		Connections: 1, Export: "/",
		Log:           func(msg string) { logMu.Lock(); logLines = append(logLines, msg); logMu.Unlock() },
		ProbeWarnings: func(msg string) { warnMu.Lock(); probeWarnings = append(probeWarnings, msg); warnMu.Unlock() },
	})
	view := cl.WithContext(ctx)

	done := make(chan error, 1)
	go func() {
		_, _, cleanup, err := view.ProbeTarget(transport.Ref{})
		if cleanup != nil {
			t.Errorf("cleanup != nil despite a failed create")
		}
		done <- err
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
		t.Fatal("the CREATE landed and was dropped, but the fake tree has no probe child")
	}

	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("ProbeTarget after a lost-reply cancel = %v, want it to wrap context.Canceled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ProbeTarget never returned after the cancel")
	}

	if n := srv.CallCount(opREMOVE); n != 0 {
		t.Errorf("REMOVE count = %d, want 0: an ambiguous create is never removed, not even lookup-then-remove", n)
	}
	// The zero has to be a zero REMOVE reached without probing the name first:
	// a LOOKUP here would mean the policy is back to resolving an entry it
	// cannot prove before deciding what to delete, and only the removal path
	// resolves names at all.
	if n := srv.CallCount(uint32(xdr.OP_LOOKUP)); n != 0 {
		t.Errorf("LOOKUP count = %d, want 0: an ambiguous outcome sends nothing for the name, not even a lookup", n)
	}
	if got := probeChildName(srv, "/"); got != name {
		t.Errorf("tree probe = %q, want the leftover %q untouched (a removed entry would make the warning a lie)", got, name)
	}
	// The warning must reach BOTH channels the client offers: the log (which
	// run routes to stderr, satisfying the CLI's WARNING line) and the typed
	// probe-warning channel (which run collects into Result for the GUI).
	want := "may have been left behind by an interrupted probe"
	logMu.Lock()
	var sawLog bool
	for _, l := range logLines {
		if strings.Contains(l, want) && strings.Contains(l, "/"+name) {
			sawLog = true
		}
	}
	logMu.Unlock()
	if !sawLog {
		t.Errorf("log = %v, want a warning naming /%s", logLines, name)
	}
	warnMu.Lock()
	var sawTyped bool
	for _, l := range probeWarnings {
		if strings.Contains(l, want) && strings.Contains(l, "/"+name) {
			sawTyped = true
		}
	}
	warnMu.Unlock()
	if !sawTyped {
		t.Errorf("ProbeWarnings = %v, want the same warning naming /%s", probeWarnings, name)
	}
}

// TestProvenCreateCleanupFailureWarnsAgainstFake: the case removal IS licensed
// for -- a CREATE whose reply was received -- with the cleanup's REMOVE
// refused. The cleanup func's error must name the leftover probe for manual
// deletion, and the leftover must indeed still be in the tree; the policy
// still sends no other REMOVE.
func TestProvenCreateCleanupFailureWarnsAgainstFake(t *testing.T) {
	srv := startFakeServer(t, withMaxFileSize(1<<46))
	defer srv.Close()
	srv.InjectOnce(opREMOVE, NFS4ERR_ACCESS)

	cl := newTestClient(t, srv, Config{Connections: 1, Export: "/"})

	target, _, cleanup, err := cl.ProbeTarget(transport.Ref{})
	if err != nil {
		t.Fatalf("ProbeTarget: %v", err)
	}
	name := probeChildName(srv, "/")
	if name == "" {
		t.Fatal("the fake tree has no probe child after a successful create")
	}
	cerr := cleanup()
	if cerr == nil {
		t.Fatal("cleanup() = nil, want the refused removal surfaced (PS-01: cleanup failures propagate)")
	}
	if !strings.Contains(cerr.Error(), target.Path) {
		t.Errorf("cleanup error = %v, want it to name the leftover %s", cerr, target.Path)
	}
	if n := srv.CallCount(opREMOVE); n != 1 {
		t.Errorf("REMOVE count = %d, want 1: the refused cleanup removal, nothing else", n)
	}
	if got := probeChildName(srv, "/"); got != name {
		t.Errorf("tree probe = %q, want the refused probe %q still there", got, name)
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

// TestPossibleLeftoverProbeWarningUnderRootIsOneSlash: the warning's path is the
// one thing the operator acts on, and a probe whose parent IS the export root
// has a parent path of "/". Joining the two like mkdir does reads
// "/.permissionreset-probe-..."; concatenating them reads
// "//.permissionreset-probe-...", which is not the path ls shows and not a path
// that pastes into a shell. The root is not an edge case here: probing the
// export root is what ProbeTarget(transport.Ref{}) does.
func TestPossibleLeftoverProbeWarningUnderRootIsOneSlash(t *testing.T) {
	name := tokenProbeName('e')
	got := possibleLeftoverProbeWarning("/", name)
	if !strings.Contains(got, "/"+name) {
		t.Errorf("warning = %q, want it to name /%s", got, name)
	}
	if strings.Contains(got, "//"+name) {
		t.Errorf("warning = %q, want no doubled slash for a probe directly under the export root", got)
	}
	// Joining must not cost a real parent its own path either.
	if got := possibleLeftoverProbeWarning("/data", name); !strings.Contains(got, "/data/"+name) || strings.Contains(got, "//"+name) {
		t.Errorf("warning = %q, want it to name /data/%s", got, name)
	}
}

// TestProbeTargetWithAmbiguousCreateUnderRootWarnsTheJoinedPath is the same
// line one level up, as the policy emits it: the path in the operator's warning
// for a probe created in the export root carries one slash, not two.
func TestProbeTargetWithAmbiguousCreateUnderRootWarnsTheJoinedPath(t *testing.T) {
	name := tokenProbeName('f')
	wrapped := fmt.Errorf("nfs41: mkdir %s in /: %w", name, context.Canceled)
	var warnings []string
	_, _, _, err := probeTargetWith(
		func() (transport.Ref, error) { return transport.Ref{Path: "/"}, nil },
		func(transport.Ref, string) (transport.Ref, error) { return transport.Ref{}, wrapped },
		func(transport.Ref, string, transport.Ref) error {
			t.Error("the remove seam must not be reached for an ambiguous create")
			return nil
		},
		func() string { return name },
		func(msg string) { warnings = append(warnings, msg) },
	)
	if err == nil {
		t.Fatal("probeTargetWith = nil, want the fail-closed create error")
	}
	if len(warnings) != 1 {
		t.Fatalf("warnings = %v, want exactly one", warnings)
	}
	if !strings.Contains(warnings[0], "/"+name) || strings.Contains(warnings[0], "//"+name) {
		t.Errorf("warning = %q, want it to name /%s with no doubled slash", warnings[0], name)
	}
}
