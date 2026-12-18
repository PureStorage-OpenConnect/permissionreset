package main

// Connect-identity and session-generation tests (second review pass, items 13
// and 25): the credential a typed Connect sends carries NO inherited
// process groups unless the operator typed them, the Connect result names the
// effective identity and the generation it installed under, and every
// session:lost event is tagged with the generation that died so the frontend
// can tell a stale teardown from the live session's own.

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/session"
)

// captureConnect installs a connect seam that records the session.ConnectRequest
// each call was built with and returns a fresh fake session.
func captureConnect(t *testing.T, built *[]session.ConnectRequest, s *fakeSess) {
	t.Helper()
	orig := connect
	connect = func(ctx context.Context, req session.ConnectRequest, idle time.Duration, now func() time.Time) (sess, error) {
		*built = append(*built, req)
		return s, nil
	}
	t.Cleanup(func() { connect = orig })
}

// TestTypedConnectSendsNoInheritedGroups (item 25): uid/gid typed, Auxiliary
// gids blank => an EMPTY auxiliary list, even on a platform whose process
// carries a real group list (macOS/Linux). The desktop's groups are never
// silently inherited behind an identity the operator named.
func TestTypedConnectSendsNoInheritedGroups(t *testing.T) {
	withCredentialFromProcess(t)
	var built []session.ConnectRequest
	captureConnect(t, &built, &fakeSess{root: "/root", transport: session.Userspace})

	a := newTestApp(&fakeRuntime{})
	res, err := a.Connect(ConnectRequest{Transport: "userspace", Server: "s", Export: "/data", AuthUid: 1001, AuthGid: 1001})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if len(built) != 1 || built[0].Auth == nil {
		t.Fatalf("connect did not build a typed credential: %+v", built)
	}
	if n := len(built[0].Auth.AuxGIDs); n != 0 {
		t.Errorf("AuxGIDs = %v, want EMPTY: a typed uid/gid must not inherit this process's groups (the test process runs in %d)", built[0].Auth.AuxGIDs, len(nfs41.CurrentAuthSys().AuxGIDs))
	}
	if built[0].Auth.UID != 1001 || built[0].Auth.GID != 1001 {
		t.Errorf("typed uid/gid lost: %+v", *built[0].Auth)
	}
	if res.Identity != "uid 1001, gid 1001, no extra groups" {
		t.Errorf("identity line = %q, want the exact effective identity", res.Identity)
	}
}

// TestTypedConnectUsesEnteredGroups: what the operator DOES type is the
// auxiliary list, verbatim, and the identity line names it.
func TestTypedConnectUsesEnteredGroups(t *testing.T) {
	withCredentialFromProcess(t)
	var built []session.ConnectRequest
	captureConnect(t, &built, &fakeSess{root: "/root", transport: session.Userspace})

	a := newTestApp(&fakeRuntime{})
	res, err := a.Connect(ConnectRequest{Transport: "userspace", Server: "s", Export: "/data", AuthUid: 1001, AuthGid: 1001, AuthGids: "10,20"})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	got := built[0].Auth.AuxGIDs
	if len(got) != 2 || got[0] != 10 || got[1] != 20 {
		t.Errorf("AuxGIDs = %v, want [10 20]", got)
	}
	if res.Identity != "uid 1001, gid 1001, extra groups 10, 20" {
		t.Errorf("identity line = %q, want the entered groups named", res.Identity)
	}
}

// TestConnectResultCarriesGenerationAndSessionLostTagged (item 13): Connect
// reports the generation it installed under, a session-loss detach tags its
// session:lost with THAT generation (the one that died, not the bumped one),
// and the idle-tick detach does the same.
func TestConnectResultCarriesGenerationAndSessionLostTagged(t *testing.T) {
	withCredentialFromProcess(t)
	rt := &fakeRuntime{}
	s1 := &fakeSess{root: "/root", transport: session.Userspace}
	orig := connect
	connect = func(ctx context.Context, req session.ConnectRequest, idle time.Duration, now func() time.Time) (sess, error) {
		return s1, nil
	}
	t.Cleanup(func() { connect = orig })

	a := newTestApp(rt)
	res, err := a.Connect(simpleConnectReq())
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	gen := a.connGen.Load()
	if res.Gen != gen || gen == 0 {
		t.Fatalf("Connect result gen = %d, want the installed generation %d", res.Gen, gen)
	}

	// Session error: the event names the generation that just died.
	if err := a.handleSessionErr(s1, session.ErrSessionLost); err == nil {
		t.Fatal("handleSessionErr must return the error")
	}
	ev, ok := rt.lastPayload(t, "session:lost").(SessionLostEvent)
	if !ok {
		t.Fatalf("session:lost payload is not a SessionLostEvent: %+v", rt.lastPayload(t, "session:lost"))
	}
	if ev.Gen != gen {
		t.Errorf("session:lost gen = %d, want the dead generation %d", ev.Gen, gen)
	}
	if !strings.Contains(ev.Reason, session.ErrSessionLost.Error()) {
		t.Errorf("session:lost reason = %q, want the session error text", ev.Reason)
	}

	// Reconnect: the new session carries a NEWER generation...
	s2 := &fakeSess{root: "/root", transport: session.Userspace, expired: true}
	orig2 := connect
	connect = func(ctx context.Context, req session.ConnectRequest, idle time.Duration, now func() time.Time) (sess, error) {
		return s2, nil
	}
	t.Cleanup(func() { connect = orig2 })
	res2, err := a.Connect(simpleConnectReq())
	if err != nil {
		t.Fatalf("re-Connect: %v", err)
	}
	if res2.Gen != a.connGen.Load() || res2.Gen <= gen {
		t.Fatalf("re-Connect gen = %d, want the newer installed generation %d", res2.Gen, a.connGen.Load())
	}
	// ...and the idle-tick teardown is tagged with the generation IT detached.
	a.tick()
	ev2, ok := rt.lastPayload(t, "session:lost").(SessionLostEvent)
	if !ok {
		t.Fatal("idle-tick session:lost payload is not a SessionLostEvent")
	}
	if ev2.Gen != res2.Gen || ev2.Reason != "idle timeout" {
		t.Errorf("idle-tick session:lost = %+v, want gen %d with reason 'idle timeout'", ev2, res2.Gen)
	}
}

// TestIdentityDisplayNothingTyped: with nothing typed the line names the
// process credential on a platform that has one (and never claims a typed
// uid/gid it did not get).
func TestIdentityDisplayNothingTyped(t *testing.T) {
	withCredentialFromProcess(t)
	line := identityDisplay(nil)
	if !strings.HasPrefix(line, "uid ") || !strings.Contains(line, "gid ") {
		t.Errorf("nothing-typed identity = %q, want the process uid/gid named", line)
	}
	if line == "uid 1001, gid 1001, no extra groups" {
		t.Error("identity display invented a typed credential")
	}
}
