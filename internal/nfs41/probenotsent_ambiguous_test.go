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

// The probe create path must clean up exactly the uncertainty, never more and
// never less. Two shapes the review pinned:
//
//   - An error the RPC layer proved was never sent (ErrNotSent wrapping the
//     cancel) says nothing reached the server. Removing the probe name then
//     could only delete an entry that pre-existed under the generated name --
//     somebody else's object. No cleanup.
//   - A reply lost AFTER the create sent leaves the opposite doubt, and a
//     session rebuild's retry answers the same CREATE with EXIST. That EXIST
//     is this probe's own leftover, not a stranger's collision: the policy
//     must remove the name rather than move on to a fresh one and abandon it.

// TestProbeTargetWithNotSentCreateNeverRemoves: the generated name is
// claimed to pre-exist in the tree (the mkdir seam records what the fake tree
// holds); a create refused before sending must leave that entry untouched.
func TestProbeTargetWithNotSentCreateNeverRemoves(t *testing.T) {
	notSent := fmt.Errorf("%w: %w", ErrNotSent, context.Canceled)
	var removed []string
	_, _, _, err := probeTargetWith(
		func() (transport.Ref, error) { return transport.Ref{Path: "/root"}, nil },
		func(transport.Ref, string) (transport.Ref, error) { return transport.Ref{}, notSent },
		func(dirRef transport.Ref, name string) error {
			removed = append(removed, dirRef.Path+"/"+name)
			return nil
		},
		func() string { return ".permissionreset-probe-preexisting" },
	)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want it to still wrap the caller's cancellation", err)
	}
	if len(removed) != 0 {
		t.Fatalf("removal attempts = %v, want none: a never-sent CREATE proves the server has nothing of ours under that name", removed)
	}
}

// TestProbeTargetWithExistAfterAmbiguousAttemptRemovesOwnProbe: the seam
// shape of a lost reply. mkdir's own recovery already rebuilt and retried, so
// what reaches the policy is an EXIST on the very name whose first attempt
// may have executed (annotateAmbiguous is what carries the ambiguity across
// that internal retry). The policy must remove that name -- its own
// leftover -- before continuing to a fresh one.
func TestProbeTargetWithExistAfterAmbiguousAttemptRemovesOwnProbe(t *testing.T) {
	existAfterAmbiguity := annotateAmbiguous(
		fmt.Errorf("nfs41: mkdir probe-1 in /root: %w", &StatusError{Op: "mkdir probe-1", Status: NFS4ERR_EXIST}),
		true)
	var mkdirNames, removed []string
	var i int
	names := []string{"probe-1", "probe-2"}
	target, _, cleanup, err := probeTargetWith(
		func() (transport.Ref, error) { return transport.Ref{Path: "/root"}, nil },
		func(dirRef transport.Ref, name string) (transport.Ref, error) {
			mkdirNames = append(mkdirNames, name)
			if name == "probe-1" {
				return transport.Ref{}, existAfterAmbiguity
			}
			return transport.Ref{Path: dirRef.Path + "/" + name}, nil
		},
		func(dirRef transport.Ref, name string) error {
			removed = append(removed, dirRef.Path+"/"+name)
			return nil
		},
		func() string { n := names[i]; i++; return n },
	)
	if err != nil {
		t.Fatalf("probeTargetWith: %v", err)
	}
	if cleanup == nil {
		t.Fatal("cleanup = nil, want one after the fresh-name create succeeded")
	}
	if fmt.Sprint(mkdirNames) != "[probe-1 probe-2]" {
		t.Errorf("mkdir names = %v, want [probe-1 probe-2]", mkdirNames)
	}
	if fmt.Sprint(removed) != "[/root/probe-1]" {
		t.Errorf("removals = %v, want the ambiguous earlier name removed exactly once: [/root/probe-1]", removed)
	}
	if target.Path != "/root/probe-2" {
		t.Errorf("target = %q, want the fresh probe", target.Path)
	}
	if err := cleanup(); err != nil {
		t.Errorf("cleanup: %v", err)
	}
	if fmt.Sprint(removed) != "[/root/probe-1 /root/probe-2]" {
		t.Errorf("removals after cleanup = %v, want both probes accounted for", removed)
	}
}

// TestProbeTargetWithExistWithoutAmbiguityNeverRemoves: the other half of the
// same rule. A plain collision (no ambiguity marker) is somebody else's entry
// and no amount of probing gives this client the right to remove it.
func TestProbeTargetWithExistWithoutAmbiguityNeverRemoves(t *testing.T) {
	var removed []string
	_, _, _, err := probeTargetWith(
		func() (transport.Ref, error) { return transport.Ref{Path: "/root"}, nil },
		func(transport.Ref, string) (transport.Ref, error) {
			return transport.Ref{}, &StatusError{Op: "mkdir", Status: NFS4ERR_EXIST}
		},
		func(dirRef transport.Ref, name string) error {
			removed = append(removed, name)
			return nil
		},
		func() string { return "probe" },
	)
	if err == nil {
		t.Fatal("want the collision-exhaustion error")
	}
	if len(removed) != 0 {
		t.Errorf("removals = %v, want none: a collision is not ours to delete", removed)
	}
}

// TestProbeCreateLostReplyRebuiltRetryRemovesOwnProbe is the end-to-end shape
// of a lost CREATE reply against the fake server:
//
//  1. the client sends the probe CREATE; the fake executes it (the directory
//     is in the tree) and throws the reply away;
//  2. the test drops the connection, so the parked call fails with
//     ErrConnClosed while the caller's context is still live -- the retry
//     policy rebuilds and resends;
//  3. the resent CREATE answers EXIST: the server is reporting the effect of
//     the FIRST attempt. Before the ambiguity was carried across retries, the
//     probe policy read that as a stranger's collision, moved to a fresh name
//     and abandoned the first probe in the tree forever.
//
// Now: the first probe must be gone by the time ProbeTarget returns, and the
// probe it hands back is the only one left, removable by its own cleanup.
func TestProbeCreateLostReplyRebuiltRetryRemovesOwnProbe(t *testing.T) {
	srv := startFakeServer(t, withMaxFileSize(1<<46), withDropReplyAfter(opCREATE, 1))
	defer srv.Close()

	cl := newTestClient(t, srv, Config{Connections: 1, Export: "/"})

	type probeResult struct {
		target  transport.Ref
		cleanup func() error
		err     error
	}
	done := make(chan probeResult, 1)
	go func() {
		target, _, cleanup, err := cl.ProbeTarget(transport.Ref{})
		done <- probeResult{target: target, cleanup: cleanup, err: err}
	}()

	deadline := time.Now().Add(5 * time.Second)
	for srv.ConsumedReplyDrops(opCREATE) < 1 {
		if time.Now().After(deadline) {
			t.Fatal("the fake never dropped a CREATE reply; the probe CREATE never reached it")
		}
		time.Sleep(2 * time.Millisecond)
	}
	lost := probeChildName(srv, "/")
	if lost == "" {
		t.Fatal("the CREATE landed and was dropped, but the fake tree has no probe child")
	}

	// Kill the connection under the parked call. With the context live, the
	// retry loop rebuilds the session and resends: the server answers the
	// resend with EXIST, the effect of the attempt whose reply was lost.
	srv.DropConnection()

	var res probeResult
	select {
	case res = <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("ProbeTarget never returned after the lost reply")
	}
	if res.err != nil {
		t.Fatalf("ProbeTarget = %v, want the collision-retry to carry the probe through", res.err)
	}
	if res.cleanup == nil {
		t.Fatal("cleanup = nil, want one for the probe that succeeded")
	}
	if res.target.Path == "/"+lost {
		t.Fatalf("the probe handed back is the lost-reply one (%q), want a fresh name", res.target.Path)
	}
	// The abandoned probe must be gone and the live one the only child: the
	// REMOVE count at this point is exactly the cleanup of the leftover.
	if n := srv.CallCount(opREMOVE); n != 1 {
		t.Errorf("REMOVE count after ProbeTarget = %d, want 1 (the leftover's removal)", n)
	}
	if name := probeChildName(srv, "/"); name != strings.TrimPrefix(res.target.Path, "/") {
		t.Errorf("tree probe = %q, want only the returned probe %q", name, res.target.Path)
	}
	if err := res.cleanup(); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	if name := probeChildName(srv, "/"); name != "" {
		t.Errorf("probe %q still in the fake tree after cleanup", name)
	}
	if n := srv.CallCount(opREMOVE); n != 2 {
		t.Errorf("total REMOVE count = %d, want 2: the leftover plus this cleanup", n)
	}
}

// TestCancelledConstructionBoundsDestroyHandshake: cancellation landing in
// the middle of construction -- after the session exists, while the export
// gate's GETATTR is in flight -- makes the constructor fail and clean up.
// That cleanup is unwinding inside a caller that is already draining on its
// own deadline, so its DESTROY handshake must be bounded by
// cancelCloseTimeout, not by the full RPC timeout (30s in production, which
// is exactly the GUI's whole drain budget). The fake drops the gate reply
// (the construction is then genuinely parked on it), goes silent for anything
// after, and the test cancels: the constructor must come back in roughly
// cancelCloseTimeout.
func TestCancelledConstructionBoundsDestroyHandshake(t *testing.T) {
	old := cancelCloseTimeout
	cancelCloseTimeout = 100 * time.Millisecond
	defer func() { cancelCloseTimeout = old }()

	const opGETATTR = uint32(xdr.OP_GETATTR)
	srv := startFakeServer(t, withMaxFileSize(1<<46), withDropReplyAfter(opGETATTR, 1))
	defer srv.Close()

	var logMu sync.Mutex
	var logLines []string
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		// RPCTimeout stands in for production's 30s: un-fixed code waits the
		// full destroy bound here, which the elapsed assertion below reads as
		// the bug.
		cfg := Config{
			Connections: 1, Export: "/", RPCTimeout: 10 * time.Second,
			Log: func(msg string) { logMu.Lock(); logLines = append(logLines, msg); logMu.Unlock() },
		}
		_, err := newClientWithDialer(ctx, cfg, srv.Dialer())
		errCh <- err
	}()

	deadline := time.Now().Add(5 * time.Second)
	for srv.ConsumedReplyDrops(opGETATTR) < 1 {
		if time.Now().After(deadline) {
			srv.ReleaseReplies()
			t.Fatal("the fake never dropped the gate GETATTR reply; construction never parked there")
		}
		time.Sleep(2 * time.Millisecond)
	}
	// Silence from here on: the DESTROY of the cleanup is a reply that never
	// comes, which is the shape of the wedged array this bound exists for.
	srv.HoldRepliesUntilSignalled()

	start := time.Now()
	cancel()
	var ctorErr error
	select {
	case ctorErr = <-errCh:
	case <-time.After(3 * time.Second):
		srv.ReleaseReplies()
		t.Fatalf("constructor did not return within 3s of the cancel; the destroy handshake was not bounded by %s", cancelCloseTimeout)
	}
	elapsed := time.Since(start)
	srv.ReleaseReplies()

	if !errors.Is(ctorErr, context.Canceled) {
		t.Errorf("constructor error = %v, want it to wrap the cancellation", ctorErr)
	}
	if elapsed < 50*time.Millisecond {
		t.Errorf("constructor returned in %s: too fast -- the DESTROY never waited on the silent server at all", elapsed)
	}
	if elapsed > 2*time.Second {
		t.Errorf("constructor returned in %s after the cancel, want the %s destroy bound to cut it short of the 10s RPC timeout", elapsed, cancelCloseTimeout)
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
		t.Errorf("construction log = %v, want the bounded destroy's failure reported (the handshake was attempted and given up on)", logLines)
	}
	if n := srv.ConnectionCount(); n != 1 {
		t.Errorf("ConnectionCount = %d, want 1: a cancelled construction must not redial", n)
	}
}
