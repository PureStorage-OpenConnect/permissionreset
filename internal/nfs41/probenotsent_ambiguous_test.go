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

// The probe create path must clean up exactly the uncertainty it can prove,
// never more and never less. The rules the review pinned:
//
//   - An error the RPC layer proved was never sent (ErrNotSent wrapping the
//     cancel) says nothing reached the server. Removing the probe name then
//     could only delete an entry that pre-existed under the generated name --
//     somebody else's object. No cleanup.
//   - A reply lost AFTER the create sent leaves the opposite doubt, and a
//     session rebuild's retry answers the same CREATE with EXIST. That EXIST
//     is consistent with the leftover being this probe's own -- but EXIST
//     proves occupancy, not ownership, and an unrelated client could have
//     claimed the name between the attempts, so removing on it is not
//     licensed. The probe moves to a fresh name and warns about the one it
//     abandons, so an operator can delete the leftover by hand.

// TestProbeTargetWithNotSentCreateNeverRemoves: the generated name is
// claimed to pre-exist in the tree (the mkdir seam records what the fake tree
// holds); a create refused before sending must leave that entry untouched.
func TestProbeTargetWithNotSentCreateNeverRemoves(t *testing.T) {
	notSent := fmt.Errorf("%w: %w", ErrNotSent, context.Canceled)
	var removed, warnings []string
	_, _, _, err := probeTargetWith(
		func() (transport.Ref, error) { return transport.Ref{Path: "/root"}, nil },
		func(transport.Ref, string) (transport.Ref, error) { return transport.Ref{}, notSent },
		func(dirRef transport.Ref, name string, created transport.Ref) error {
			removed = append(removed, dirRef.Path+"/"+name)
			return nil
		},
		func() string { return ".permissionreset-probe-preexisting" },
		func(msg string) { warnings = append(warnings, msg) },
	)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want it to still wrap the caller's cancellation", err)
	}
	if len(removed) != 0 {
		t.Fatalf("removal attempts = %v, want none: a never-sent CREATE proves the server has nothing of ours under that name", removed)
	}
	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none: a provably-never-sent CREATE left nothing in the tree to warn about", warnings)
	}
}

// TestProbeTargetWithExistAfterAmbiguousAttemptNeverRemovesButWarns: the seam
// shape of a lost reply. mkdir's own recovery already rebuilt and retried, so
// what reaches the policy is an EXIST on the very name whose first attempt
// may have executed (annotateAmbiguous is what carries the ambiguity across
// that internal retry). The entry blocking the name is plausibly this probe's
// leftover -- but EXIST only proves occupancy, so the policy must remove
// NOTHING, move on to a fresh name exactly as an ordinary collision does, and
// warn about the path it abandons.
func TestProbeTargetWithExistAfterAmbiguousAttemptNeverRemovesButWarns(t *testing.T) {
	existAfterAmbiguity := annotateAmbiguous(
		fmt.Errorf("nfs41: mkdir probe-1 in /root: %w", &StatusError{Op: "mkdir probe-1", Status: NFS4ERR_EXIST}),
		true)
	var mkdirNames, removed, warnings []string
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
		func(dirRef transport.Ref, name string, created transport.Ref) error {
			removed = append(removed, dirRef.Path+"/"+name)
			return nil
		},
		func() string { n := names[i]; i++; return n },
		func(msg string) { warnings = append(warnings, msg) },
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
	if len(removed) != 0 {
		t.Errorf("removals during probing = %v, want none: EXIST proves occupancy, not ownership, and the entry at that name could be another client's", removed)
	}
	if target.Path != "/root/probe-2" {
		t.Errorf("target = %q, want the fresh probe", target.Path)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "/root/probe-1") || !strings.Contains(warnings[0], "WARNING") {
		t.Errorf("warnings = %v, want one WARNING naming the abandoned path /root/probe-1", warnings)
	}
	if err := cleanup(); err != nil {
		t.Errorf("cleanup: %v", err)
	}
	if fmt.Sprint(removed) != "[/root/probe-2]" {
		t.Errorf("removals after cleanup = %v, want exactly the probe this run created: [/root/probe-2]", removed)
	}
}

// TestProbeTargetWithExistWithoutAmbiguityNeverRemoves: the other half of the
// same rule. A plain collision (no ambiguity marker) is somebody else's entry
// and no amount of probing gives this client the right to remove it -- or to
// bother the operator about it.
func TestProbeTargetWithExistWithoutAmbiguityNeverRemoves(t *testing.T) {
	var removed, warnings []string
	_, _, _, err := probeTargetWith(
		func() (transport.Ref, error) { return transport.Ref{Path: "/root"}, nil },
		func(transport.Ref, string) (transport.Ref, error) {
			return transport.Ref{}, &StatusError{Op: "mkdir", Status: NFS4ERR_EXIST}
		},
		func(dirRef transport.Ref, name string, created transport.Ref) error {
			removed = append(removed, name)
			return nil
		},
		func() string { return "probe" },
		func(msg string) { warnings = append(warnings, msg) },
	)
	if err == nil {
		t.Fatal("want the collision-exhaustion error")
	}
	if len(removed) != 0 {
		t.Errorf("removals = %v, want none: a collision is not ours to delete", removed)
	}
	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none: an ordinary collision is nothing the operator needs to hear about", warnings)
	}
}

// TestProbeCreateLostReplyRebuiltRetryAbandonsProbeAndWarns is the end-to-end
// shape of a lost CREATE reply against the fake server:
//
//  1. the client sends the probe CREATE; the fake executes it (the directory
//     is in the tree) and throws the reply away;
//  2. the test drops the connection, so the parked call fails with
//     ErrConnClosed while the caller's context is still live -- the retry
//     policy rebuilds and resends;
//  3. the resent CREATE answers EXIST: the server is reporting the effect of
//     the FIRST attempt -- or could be reporting anything else that claimed
//     the name since. EXIST cannot tell the two apart.
//
// The policy must therefore NOT remove the blocked name (deleting a stranger's
// directory is the failure mode that outranks abandoning litter), reach the
// probe through a fresh name, and warn, in the client log, about the path it
// had to abandon.
func TestProbeCreateLostReplyRebuiltRetryAbandonsProbeAndWarns(t *testing.T) {
	var logMu sync.Mutex
	var logLines []string
	srv := startFakeServer(t, withMaxFileSize(1<<46), withDropReplyAfter(opCREATE, 1))
	defer srv.Close()

	cl := newTestClient(t, srv, Config{
		Connections: 1, Export: "/",
		Log: func(msg string) { logMu.Lock(); logLines = append(logLines, msg); logMu.Unlock() },
	})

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
	// resend with EXIST, an answer about the name, not about who occupies it.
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
	// The occupied name must NOT have been removed: no REMOVE has been sent
	// at all by this point.
	if n := srv.CallCount(opREMOVE); n != 0 {
		t.Errorf("REMOVE count after ProbeTarget = %d, want 0: an occupied name is never removed on EXIST alone", n)
	}
	// Both the abandoned name and the live probe are in the tree.
	names := probeChildNames(srv, "/")
	freshName := strings.TrimPrefix(res.target.Path, "/")
	if !strings.Contains(strings.Join(names, " "), lost) || !strings.Contains(strings.Join(names, " "), freshName) {
		t.Errorf("tree probes = %v, want both the abandoned %q and the live %q", names, lost, freshName)
	}
	// And the operator was told about the leftover, with its path.
	logMu.Lock()
	var sawLeftoverWarn bool
	for _, l := range logLines {
		if strings.Contains(l, "may have been left behind by an interrupted probe") && strings.Contains(l, "/"+lost) {
			sawLeftoverWarn = true
		}
	}
	logMu.Unlock()
	if !sawLeftoverWarn {
		t.Errorf("construction log = %v, want a warning naming the abandoned probe /%s", logLines, lost)
	}
	if err := res.cleanup(); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	// The cleanup of the live probe is the only removal this probe makes; the
	// abandoned name stays exactly as warned.
	if n := srv.CallCount(opREMOVE); n != 1 {
		t.Errorf("total REMOVE count = %d, want 1: only this run's own successful probe is ever removed", n)
	}
	if name := probeChildName(srv, "/"); name != lost {
		t.Errorf("tree probe after cleanup = %q, want the abandoned probe %q still there (it was warned about, not deleted)", name, lost)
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
