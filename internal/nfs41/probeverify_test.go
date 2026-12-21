package nfs41

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41/xdr"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// The probe's removal rules are decided by what the client can PROVE, and
// the two halves of this file pin both sides of that line:
//
//   - Removal is licensed by one proof: a CREATE reply this client received.
//     That reply says this probe created a DIRECTORY, at the moment the create
//     was answered, and the cleanup therefore still re-resolves the NAME before
//     deleting: another client can rename the probe away and plant a file or a
//     symlink at the freed name, and a REMOVE sent on the reply alone would
//     delete that object -- which this probe never created -- instead. So the
//     licensed removal is a LOOKUP+GETATTR followed by a REMOVE for a directory
//     only; a name that resolves to anything else is left alone and reported.
//     (Dropping that gate in favour of "the reply already proves it" was the
//     regression this test exists to keep fixed.) A NOENT answer means the
//     probe is already gone -- the desired postcondition, not a failure to
//     report.
//   - An ambiguity marked by retryCall is STICKY: it outranks a later
//     ErrNotSent on the same call, both where retryCall builds its final
//     error and where the policy classifies it. What it produces is a
//     WARNING naming the possible leftover, never a removal and not even a
//     lookup: a may-have-landed CREATE is exactly the case where the client
//     cannot prove the entry at that name is its own, so it sends nothing at
//     all for it.
//
// requestMayHaveExecuted is a whitelist of non-execution proofs with a
// may-have-executed default, so a reply decode failure or an unrecognized
// error classifies as doubt, not innocence.

// TestProvenCreateCleanupResolvesTheNameThenRemovesTheDirectory: the cleanup of
// a create whose reply was received is the one removal the policy licenses, and
// it spends exactly one LOOKUP to make sure the name still answers to the
// directory that reply created before sending the one REMOVE.
func TestProvenCreateCleanupResolvesTheNameThenRemovesTheDirectory(t *testing.T) {
	srv := startFakeServer(t, withMaxFileSize(1<<46))
	defer srv.Close()
	cl := newTestClient(t, srv, Config{Connections: 1, Export: "/"})

	lookupsBefore := srv.CallCount(uint32(xdr.OP_LOOKUP))
	removesBefore := srv.CallCount(opREMOVE)

	_, _, cleanup, err := cl.ProbeTarget(transport.Ref{})
	if err != nil {
		t.Fatalf("ProbeTarget: %v", err)
	}
	if got := probeChildName(srv, "/"); got == "" {
		t.Fatal("the fake tree has no probe child after a successful create")
	}
	if err := cleanup(); err != nil {
		t.Fatalf("cleanup: %v", err)
	}

	if d := srv.CallCount(uint32(xdr.OP_LOOKUP)) - lookupsBefore; d != 1 {
		t.Errorf("LOOKUP delta = %d, want 1: the cleanup resolves the name once, to prove the entry is still a directory, before removing it", d)
	}
	if d := srv.CallCount(opREMOVE) - removesBefore; d != 1 {
		t.Errorf("REMOVE delta = %d, want 1", d)
	}
	if got := probeChildName(srv, "/"); got != "" {
		t.Errorf("tree still holds probe %q after cleanup", got)
	}
}

// TestProvenCreateCleanupSendsNoRemoveForANameThatIsNoLongerADirectory is the
// regression: between this client's proven CREATE and its cleanup, another
// client renamed the probe directory away and planted a regular file at the
// freed name. The CREATE reply proves what existed when the create was
// answered and nothing about what answers to the name now, so the cleanup must
// resolve the name, find a non-directory, send NO REMOVE, leave the file alone,
// and tell the operator what it found -- in the warning channel the run shows,
// not only in the error it returns.
func TestProvenCreateCleanupSendsNoRemoveForANameThatIsNoLongerADirectory(t *testing.T) {
	var logged, typed []string
	srv := startFakeServer(t, withMaxFileSize(1<<46))
	defer srv.Close()
	cl := newTestClient(t, srv, Config{
		Connections:   1,
		Export:        "/",
		Log:           func(msg string) { logged = append(logged, msg) },
		ProbeWarnings: func(msg string) { typed = append(typed, msg) },
	})

	_, _, cleanup, err := cl.ProbeTarget(transport.Ref{})
	if err != nil {
		t.Fatalf("ProbeTarget: %v", err)
	}
	name := probeChildName(srv, "/")
	if name == "" {
		t.Fatal("the fake tree has no probe child after a successful create")
	}
	if !srv.ReplaceChild("/", name, fakeEntry{IsDir: false, Size: 7}) {
		t.Fatal("the fake could not replace the probe child")
	}

	removesBefore := srv.CallCount(opREMOVE)
	cerr := cleanup()
	if cerr == nil {
		t.Fatal("cleanup = nil, want the refusal surfaced: the name is a file now, not this probe's directory")
	}
	if !strings.Contains(cerr.Error(), name) {
		t.Errorf("cleanup error = %v, want it to name %s", cerr, name)
	}
	if d := srv.CallCount(opREMOVE) - removesBefore; d != 0 {
		t.Errorf("REMOVE delta = %d, want 0: a name that resolves to a file licenses no removal, whatever the create reply proved about it", d)
	}
	if got := probeChildName(srv, "/"); got != name {
		t.Errorf("tree entry at the probe name = %q, want the planted file left untouched at %q", got, name)
	}
	for _, got := range [][]string{logged, typed} {
		var saw bool
		for _, line := range got {
			if strings.HasPrefix(line, "WARNING: probe path /"+name) && strings.Contains(line, "is not a directory") {
				saw = true
			}
		}
		if !saw {
			t.Errorf("warnings = %v, want a WARNING naming /%s and saying the entry is not a directory", got, name)
		}
	}
}

func TestProvenCreateCleanupRefusesDifferentDirectoryAtSameName(t *testing.T) {
	var logged, typed []string
	srv := startFakeServer(t, withMaxFileSize(1<<46))
	defer srv.Close()
	cl := newTestClient(t, srv, Config{
		Connections:   1,
		Export:        "/",
		Log:           func(msg string) { logged = append(logged, msg) },
		ProbeWarnings: func(msg string) { typed = append(typed, msg) },
	})

	target, _, cleanup, err := cl.ProbeTarget(transport.Ref{})
	if err != nil {
		t.Fatalf("ProbeTarget: %v", err)
	}
	name := probeChildName(srv, "/")
	if name == "" {
		t.Fatal("the fake tree has no probe child after a successful create")
	}
	if !srv.ReplaceChild("/", name, fakeEntry{IsDir: true, FH: "different-object"}) {
		t.Fatal("the fake could not replace the probe child")
	}
	removesBefore := srv.CallCount(opREMOVE)
	cerr := cleanup()
	if cerr == nil {
		t.Fatal("cleanup = nil, want refusal for a different filehandle")
	}
	if d := srv.CallCount(opREMOVE) - removesBefore; d != 0 {
		t.Errorf("REMOVE delta = %d, want 0 for replacement object", d)
	}
	for _, got := range [][]string{logged, typed} {
		var saw bool
		for _, line := range got {
			if strings.Contains(line, target.Path) && strings.Contains(line, "WARNING") {
				saw = true
			}
		}
		if !saw {
			t.Errorf("warnings = %v, want leftover-probe WARNING naming %s", got, target.Path)
		}
	}
}

// TestProvenCreateCleanupToleratesVanishedProbe: if the probe directory is
// gone by cleanup time, the REMOVE answers NOENT and the desired
// postcondition holds -- cleanup reports success, not a failure.
func TestProvenCreateCleanupToleratesVanishedProbe(t *testing.T) {
	srv := startFakeServer(t, withMaxFileSize(1<<46))
	defer srv.Close()
	cl := newTestClient(t, srv, Config{Connections: 1, Export: "/"})

	_, _, cleanup, err := cl.ProbeTarget(transport.Ref{})
	if err != nil {
		t.Fatalf("ProbeTarget: %v", err)
	}
	name := probeChildName(srv, "/")
	if name == "" {
		t.Fatal("the fake tree has no probe child after a successful create")
	}
	// Somebody else's doing, from the client's point of view: the entry is
	// already gone before the cleanup REMOVE runs.
	if err := cl.remove(context.Background(), transport.Ref{Path: "/"}, name); err != nil {
		t.Fatalf("manual removal of the probe child: %v", err)
	}
	if err := cleanup(); err != nil {
		t.Errorf("cleanup = %v, want nil: NOENT answers \"already gone\", the desired postcondition", err)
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

// TestStickyAmbiguitySurvivesSlotWaitExitAndWarnsNeverRemoves is the end of
// the chain finding 3 describes, run one seam above the wire so it is
// deterministic: attempt 1 loses its reply to a dead connection (ambiguous),
// the rebuild the retry then performs reports success, and the retry itself
// dies at the session slot wait to a cancel -- an exit whose own error, from
// slotTable.acquire, is an honest ErrNotSent about THAT attempt. retryCall
// must carry the ambiguity forward through that ErrNotSent, and
// probeTargetWith must let the marker win over it. What the marker now buys
// is the leftover WARNING, not a removal: the CREATE may have landed, and the
// client cannot prove that whatever sits at the name is its own.
func TestStickyAmbiguitySurvivesSlotWaitExitAndWarnsNeverRemoves(t *testing.T) {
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

	// And the policy acts on it -- with the warning, not a removal: the
	// marker outranks ErrNotSent so the may-have-landed CREATE is never
	// silently skipped, and it licenses nothing beyond saying so.
	name := tokenProbeName('b')
	var removed, warnings []string
	_, _, _, perr := probeTargetWith(
		func() (transport.Ref, error) { return transport.Ref{Path: "/root"}, nil },
		func(transport.Ref, string) (transport.Ref, error) { return transport.Ref{}, err },
		func(dirRef transport.Ref, got string, created transport.Ref) error {
			removed = append(removed, dirRef.Path+"/"+got)
			return nil
		},
		func() string { return name },
		func(msg string) { warnings = append(warnings, msg) },
	)
	if perr == nil {
		t.Fatal("probeTargetWith = nil error, want the fail-closed create error")
	}
	if len(removed) != 0 {
		t.Fatalf("removals = %v, want none: an ambiguous CREATE is warned about, never removed", removed)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "/root/"+name) {
		t.Fatalf("warnings = %v, want one WARNING naming /root/%s: the marker must outrank the later ErrNotSent", warnings, name)
	}
}

// TestProbeTargetWithErrNotSentWithoutMarkerStillNeverRemoves guards the
// other side of the ordering: dropping ErrNotSent's veto because the marker
// now wins sometimes would let a provably-never-sent create start removing
// (or falsely warning about) pre-existing entries again.
func TestProbeTargetWithErrNotSentWithoutMarkerStillNeverRemoves(t *testing.T) {
	notSent := fmt.Errorf("nfs41: acquire session slot: %w: %w", ErrNotSent, context.Canceled)
	var removed, warnings []string
	_, _, _, _ = probeTargetWith(
		func() (transport.Ref, error) { return transport.Ref{Path: "/root"}, nil },
		func(transport.Ref, string) (transport.Ref, error) { return transport.Ref{}, notSent },
		func(dirRef transport.Ref, name string, created transport.Ref) error {
			removed = append(removed, dirRef.Path+"/"+name)
			return nil
		},
		func() string { return tokenProbeName('c') },
		func(msg string) { warnings = append(warnings, msg) },
	)
	if len(removed) != 0 {
		t.Errorf("removals = %v, want none: without the marker, ErrNotSent still proves this probe sent nothing", removed)
	}
	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none: a create that provably never reached the server left nothing behind", warnings)
	}
}
