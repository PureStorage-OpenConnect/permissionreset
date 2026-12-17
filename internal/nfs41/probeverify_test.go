package nfs41

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// The ambiguous-probe cleanup has two extra guarantees on top of the token
// proof, one from each of two review findings:
//
//   - A REMOVE for a probe name is sent only after LOOKUP+GETATTR proved the
//     entry is a directory (removeProbeVerified). The verify and the REMOVE
//     are not atomic, and the code says so: what makes the window safe is the
//     128 random bits in the name, not the gap between the two calls.
//   - An ambiguity marked by retryCall is STICKY: it outranks a later
//     ErrNotSent on the same call, both where retryCall builds its final
//     error and where probeTargetWith classifies it. A CREATE that executed
//     with a dropped reply, was followed by a successful rebuild, and then
//     lost its retry to a pre-send cancel must still reach the verified
//     removal -- never the silent skip that honoring the later ErrNotSent
//     produced.
//
// requestMayHaveExecuted is now a whitelist of non-execution proofs with a
// may-have-executed default, so a reply decode failure or an unrecognized
// error classifies as doubt, not innocence.

// TestRemoveProbeVerifiedRemovesOnlyAfterProvingDirectory drives the client's
// real cleanup path against the fake server: a missing entry is the desired
// postcondition and costs no REMOVE; a directory is verified (LOOKUP+GETATTR)
// and removed; a regular file or a symlink under the exact probe name is
// removed NEVER -- a probe CREATE only produces directories, so a
// non-directory at that name cannot be this run's -- and earns a warning that
// names the path.
func TestRemoveProbeVerifiedRemovesOnlyAfterProvingDirectory(t *testing.T) {
	t.Run("missing entry is success without REMOVE", func(t *testing.T) {
		srv := startFakeServer(t, withMaxFileSize(1<<46))
		defer srv.Close()
		cl := newTestClient(t, srv, Config{Connections: 1, Export: "/"})

		name := tokenProbeName('f')
		if err := cl.removeProbeVerified(context.Background(), transport.Ref{Path: "/"}, name); err != nil {
			t.Fatalf("removeProbeVerified of an absent entry = %v, want nil (the desired postcondition)", err)
		}
		if n := srv.CallCount(opREMOVE); n != 0 {
			t.Errorf("REMOVE count = %d, want 0: nothing exists under the name, so nothing may be removed", n)
		}
	})

	t.Run("directory is verified then removed", func(t *testing.T) {
		srv := startFakeServer(t, withMaxFileSize(1<<46))
		defer srv.Close()
		cl := newTestClient(t, srv, Config{Connections: 1, Export: "/"})

		name := tokenProbeName('e')
		dir := transport.Ref{Path: "/"}
		if _, err := cl.mkdir(context.Background(), dir, name, nil, 0o700); err != nil {
			t.Fatalf("seed mkdir: %v", err)
		}
		if err := cl.removeProbeVerified(context.Background(), dir, name); err != nil {
			t.Fatalf("removeProbeVerified = %v, want nil", err)
		}
		if n := srv.CallCount(opREMOVE); n != 1 {
			t.Errorf("REMOVE count = %d, want 1", n)
		}
		if got := probeChildName(srv, "/"); got != "" {
			t.Errorf("tree still holds probe %q after verified removal", got)
		}
	})

	for _, shape := range []struct {
		label string
		entry fakeEntry
	}{
		{"regular file", fakeEntry{Name: "", IsDir: false}},
		{"symlink", fakeEntry{Name: "", IsDir: false, IsSymlink: true}},
	} {
		t.Run(shape.label+" is never removed and warns", func(t *testing.T) {
			srv := startFakeServer(t, withMaxFileSize(1<<46))
			defer srv.Close()
			var logMu sync.Mutex
			var logLines []string
			cl := newTestClient(t, srv, Config{
				Connections: 1, Export: "/",
				Log: func(msg string) { logMu.Lock(); logLines = append(logLines, msg); logMu.Unlock() },
			})

			name := tokenProbeName('a')
			e := shape.entry
			e.Name = name
			srv.AddTree(map[string][]fakeEntry{"/": {e}})

			err := cl.removeProbeVerified(context.Background(), transport.Ref{Path: "/"}, name)
			if err == nil {
				t.Fatal("removeProbeVerified = nil, want an error: the entry was left in place, which the caller must hear about")
			}
			if n := srv.CallCount(opREMOVE); n != 0 {
				t.Errorf("REMOVE count = %d, want 0: a non-directory cannot have been created by this probe", n)
			}
			logMu.Lock()
			defer logMu.Unlock()
			var sawWarn bool
			for _, l := range logLines {
				if strings.Contains(l, "WARNING") && strings.Contains(l, "/"+name) && strings.Contains(l, "not a directory") {
					sawWarn = true
				}
			}
			if !sawWarn {
				t.Errorf("log = %v, want a WARNING naming %s/%s", logLines, "/", name)
			}
			if got := probeChildName(srv, "/"); got != name {
				t.Errorf("tree probe = %q, want the non-directory %q untouched (a removed entry would make the warning a lie)", got, name)
			}
		})
	}
}

// TestRequestMayHaveExecutedIsWhitelist pins the inversion: only a proof of
// non-execution answers "definitely not executed", and every error the
// whitelist has not met -- a reply that failed to decode, a connection lost
// after hand-off, a bare unknown error, a server fault status -- answers
// "may have executed".
func TestRequestMayHaveExecutedIsWhitelist(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"ErrNotSent alone", fmt.Errorf("%w: %w", ErrNotSent, context.Canceled), false},
		{"ErrNotSent with per-RPC deadline", fmt.Errorf("nfs41: acquire session slot: %w: %w", ErrNotSent, context.DeadlineExceeded), false},
		{"decoded DELAY proves not executed", &StatusError{Op: "mkdir", Status: NFS4ERR_DELAY}, false},
		{"decoded GRACE proves not executed", &StatusError{Op: "mkdir", Status: NFS4ERR_GRACE}, false},
		{"decoded ACCESS proves refusal", &StatusError{Op: "mkdir", Status: NFS4ERR_ACCESS}, false},
		{"decoded EXIST proves refusal to create again", &StatusError{Op: "mkdir", Status: NFS4ERR_EXIST}, false},
		{"GARBAGE_ARGS refused before any op", fmt.Errorf("rpc: xid 7: %w", ErrGarbageArgs), false},
		{"bare cancel after hand-off", context.Canceled, true},
		{"deadline after hand-off", context.DeadlineExceeded, true},
		{"connection lost after hand-off", fmt.Errorf("nfs41: session COMPOUND: %w", ErrConnClosed), true},
		{"reply that failed to decode", errors.New("nfs41: parse session COMPOUND: truncated attribute value"), true},
		{"unrecognized error", errors.New("something this client has never seen"), true},
		{"server fault says nothing about execution", &StatusError{Op: "mkdir", Status: uint32(10006)}, true},
		{"sticky marker beats ErrNotSent", annotateAmbiguous(fmt.Errorf("%w: %w", ErrNotSent, context.Canceled), true), true},
	}
	for _, c := range cases {
		if got := requestMayHaveExecuted(c.err); got != c.want {
			t.Errorf("%s: requestMayHaveExecuted(%v) = %v, want %v", c.name, c.err, got, c.want)
		}
	}
}

// TestStickyAmbiguitySurvivesSlotWaitExitAndTriggersRemoval is the end of the
// chain finding 3 describes, run one seam above the wire so it is
// deterministic: attempt 1 loses its reply to a dead connection (ambiguous),
// the rebuild the retry then performs reports success, and the retry itself
// dies at the session slot wait to a cancel -- an exit whose own error, from
// slotTable.acquire, is an honest ErrNotSent about THAT attempt. retryCall
// must carry the ambiguity forward through that ErrNotSent, and
// probeTargetWith must let the marker win over it, producing a (verified)
// removal instead of a silent skip.
func TestStickyAmbiguitySurvivesSlotWaitExitAndTriggersRemoval(t *testing.T) {
	c := &Client{retry: RetryPolicy{Budget: 4, BaseDelay: time.Millisecond}}
	entry := &poolEntry{session: &Session{}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	call := 0
	_, err := retryCall[int](c, ctx, entry, "mkdir probe", func(context.Context) (uint32, int, error) {
		call++
		switch call {
		case 1:
			// The connection died after the CREATE was handed to the writer:
			// ambiguous. Advancing the generation makes rebuildEntry take its
			// "someone already rebuilt this entry" success path, which is the
			// scenario's other half (the rebuild succeeded) without dragging
			// the session machinery in.
			entry.generation++
			return 0, 0, fmt.Errorf("nfs41: session COMPOUND: %w", ErrConnClosed)
		default:
			// The retry cancels while parked for a slot: exactly the error
			// slotTable.acquire returns on that exit, cancel and all.
			cancel()
			return 0, 0, fmt.Errorf("nfs41: acquire session slot: %w: %w", ErrNotSent, context.Canceled)
		}
	}, nil)
	if call != 2 {
		t.Fatalf("attempt closure ran %d times, want 2", call)
	}
	if !errors.Is(err, ErrNotSent) {
		t.Errorf("err = %v, want it to still carry ErrNotSent for the attempt that was never sent", err)
	}
	if !errors.Is(err, errEarlierAttemptMayHaveExecuted) {
		t.Errorf("err = %v, want the sticky ambiguity marker: the first attempt may have executed and a later pre-send exit must not erase that", err)
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want the cancellation preserved", err)
	}
	if !createMayHaveLanded(err) {
		t.Errorf("createMayHaveLanded(%v) = false, want true: ambiguity outranks the later ErrNotSent", err)
	}

	// And the policy acts on it: the same error, under a token name, reaches
	// the verified removal instead of the silent skip.
	name := tokenProbeName('b')
	var removed []string
	_, _, _, perr := probeTargetWith(
		func() (transport.Ref, error) { return transport.Ref{Path: "/root"}, nil },
		func(transport.Ref, string) (transport.Ref, error) { return transport.Ref{}, err },
		func(dirRef transport.Ref, got string) error {
			removed = append(removed, dirRef.Path+"/"+got)
			return nil
		},
		func() string { return name },
		nil,
	)
	if perr == nil {
		t.Fatal("probeTargetWith = nil error, want the fail-closed create error")
	}
	if len(removed) != 1 || removed[0] != "/root/"+name {
		t.Fatalf("removals = %v, want [/root/%s]: a may-have-landed CREATE under a token name is cleaned up", removed, name)
	}
}

// TestProbeTargetWithErrNotSentWithoutMarkerStillNeverRemoves guards the
// other side of the ordering: dropping ErrNotSent's veto because the marker
// now wins sometimes would let a provably-never-sent create start deleting
// pre-existing entries again.
func TestProbeTargetWithErrNotSentWithoutMarkerStillNeverRemoves(t *testing.T) {
	notSent := fmt.Errorf("nfs41: acquire session slot: %w: %w", ErrNotSent, context.Canceled)
	var removed []string
	_, _, _, _ = probeTargetWith(
		func() (transport.Ref, error) { return transport.Ref{Path: "/root"}, nil },
		func(transport.Ref, string) (transport.Ref, error) { return transport.Ref{}, notSent },
		func(dirRef transport.Ref, name string) error {
			removed = append(removed, dirRef.Path+"/"+name)
			return nil
		},
		func() string { return tokenProbeName('c') },
		nil,
	)
	if len(removed) != 0 {
		t.Errorf("removals = %v, want none: without the marker, ErrNotSent still proves this probe sent nothing", removed)
	}
}
