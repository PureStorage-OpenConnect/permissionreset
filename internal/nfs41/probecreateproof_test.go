package nfs41

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41/xdr"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// "The COMPOUND succeeded" and "the directory was created" are two different
// facts, and only one of them is the one the probe policy acts on. Both of the
// findings here come from collapsing them:
//
//   - A success reply that carries no successful CREATE result. The COMPOUND
//     status is NFS4_OK, the trailing GETFH hands back a filehandle, and the one
//     operation the client asked about is simply not answered. mkdir used to call
//     that a create, and ProbeTarget then handed out a cleanup for a directory
//     nothing proved it made. It now reports the create as unproven, which the
//     policy reads as an ambiguous outcome: warn about the possible leftover,
//     remove nothing, send no lookup.
//
//   - The mirror image: a FAILED COMPOUND that does contain a successful CREATE,
//     because a trailing operation after the create was refused. The COMPOUND
//     status names the first failure -- that trailing GETFH -- and says nothing
//     about the create in front of it, so a status-only reading calls this
//     "definitely not executed" (both NFS4ERR_RESOURCE and NFS4ERR_REP_TOO_BIG
//     are refusals). The entry the server really did make then sits in the tree
//     unnamed while a retry's EXIST looks like an ordinary collision. retryCall
//     now reads the per-operation results and marks the call ambiguous, which is
//     sticky for the rest of that call exactly like a lost reply is.

// createResult builds one CREATE result the way the fake server does, so the
// tests below can describe a reply op by op.
func createResult(status xdr.Nfsstat4) xdr.Nfs_resop4 {
	r := xdr.Nfs_resop4{Resop: xdr.OP_CREATE}
	r.Opcreate().Status = status
	return r
}

// resGetFH builds one successful GETFH result carrying fh.
func resGetFH(fh string) xdr.Nfs_resop4 {
	r := xdr.Nfs_resop4{Resop: xdr.OP_GETFH}
	r.Opgetfh().Status = xdr.NFS4_OK
	*r.Opgetfh().Resok4() = xdr.GETFH4resok{Object: []byte(fh)}
	return r
}

// TestCreateResultProvesSuccessReadsTheCreateNotTheCompound pins the predicate:
// only an OP_CREATE answered NFS4_OK counts, and neither a missing CREATE result
// nor a CREATE answered with an error does -- however well-formed the rest of
// the reply is.
func TestCreateResultProvesSuccessReadsTheCreateNotTheCompound(t *testing.T) {
	cases := []struct {
		name    string
		results []xdr.Nfs_resop4
		want    bool
	}{
		{
			name:    "create answered OK",
			results: []xdr.Nfs_resop4{createResult(xdr.NFS4_OK), resGetFH("/probe")},
			want:    true,
		},
		{
			name:    "no create result at all",
			results: []xdr.Nfs_resop4{resGetFH("/probe"), resGetFH("/probe")},
			want:    false,
		},
		{
			name:    "create answered with an error",
			results: []xdr.Nfs_resop4{createResult(xdr.NFS4ERR_SERVERFAULT), resGetFH("/probe")},
			want:    false,
		},
		{
			name:    "no results",
			results: nil,
			want:    false,
		},
	}
	for _, c := range cases {
		if got := createResultProvesSuccess(c.results); got != c.want {
			t.Errorf("%s: createResultProvesSuccess = %v, want %v", c.name, got, c.want)
		}
	}
}

// assertUnprovenCreateIsWarnedAboutAndNeverRemoved is the contract every shape
// of "the reply did not prove the create" shares, whatever layer noticed: the
// probe fails closed with no cleanup func, nothing in the tree is touched, and
// each name the server may have created is warned about by name.
func assertUnprovenCreateIsWarnedAboutAndNeverRemoved(t *testing.T, srv *fakeServer, logged, typed []string) {
	t.Helper()
	names := probeChildNames(srv, "/")
	if len(names) == 0 {
		t.Fatal("the fake ran no CREATE, so this test no longer describes a create that may have landed unanswered")
	}
	if n := srv.CallCount(opREMOVE); n != 0 {
		t.Errorf("REMOVE count = %d, want 0: an unproven create licenses no removal", n)
	}
	if n := srv.CallCount(uint32(xdr.OP_LOOKUP)); n != 0 {
		t.Errorf("LOOKUP count = %d, want 0: an unproven create is not investigated before it is left alone", n)
	}
	for _, got := range [][]string{logged, typed} {
		// The log carries the client's other notices too (the slot-grant line,
		// for one), so only the operator-facing warnings count here.
		var warnings []string
		for _, line := range got {
			if strings.HasPrefix(line, "WARNING:") {
				warnings = append(warnings, line)
			}
		}
		if len(warnings) != len(names) {
			t.Errorf("warnings = %v, want one per abandoned probe name %v", warnings, names)
			continue
		}
		for _, name := range names {
			var saw bool
			for _, line := range got {
				if strings.Contains(line, "may have been left behind by an interrupted probe") && strings.Contains(line, "/"+name) {
					saw = true
				}
			}
			if !saw {
				t.Errorf("warnings = %v, want one naming /%s as a possible leftover", got, name)
			}
		}
	}
	// Everything the server made under a probe name is still there, untouched.
	if got := probeChildNames(srv, "/"); len(got) != len(names) {
		t.Errorf("probe children = %v, want the abandoned %v exactly", got, names)
	}
}

// TestProbeCreateReplyWithoutCreateResultIsUnprovenAndNeverRemoved drives the
// shape end to end: the fake runs the CREATE and then leaves its result out of an
// otherwise successful reply. The client must not present that as a probe it
// created -- no cleanup func, no REMOVE, no lookup on the name -- and must warn
// about the path the way it warns about any create it cannot account for. The
// session layer notices the short reply first, which is why the create reaches
// the policy as ambiguous rather than as a success.
func TestProbeCreateReplyWithoutCreateResultIsUnprovenAndNeverRemoved(t *testing.T) {
	var logged, typed []string
	srv := startFakeServer(t, withMaxFileSize(1<<46), withOmittedResult(opCREATE))
	defer srv.Close()
	cl := newTestClient(t, srv, Config{
		Connections:   1,
		Export:        "/",
		RetryBudget:   2,
		Log:           func(msg string) { logged = append(logged, msg) },
		ProbeWarnings: func(msg string) { typed = append(typed, msg) },
	})

	target, _, cleanup, err := cl.ProbeTarget(transport.Ref{})
	if err == nil {
		t.Fatalf("ProbeTarget = %q, want a failure: the reply proved nothing about the create", target.Path)
	}
	if cleanup != nil {
		t.Error("cleanup != nil, want nil: a create nothing proved licenses no removal")
	}
	assertUnprovenCreateIsWarnedAboutAndNeverRemoved(t, srv, logged, typed)
}

// TestProbeCreateResultContradictingTheCompoundIsUnproven is the reply the
// session layer accepts and only the create check can refuse: every result is
// there, the COMPOUND status is NFS4_OK, GETFH hands back a filehandle, and the
// CREATE result in the middle of it says it did not succeed. mkdir must not call
// that a proven create, must not hand out a cleanup for it, and the policy must
// warn about the name and leave it alone.
func TestProbeCreateResultContradictingTheCompoundIsUnproven(t *testing.T) {
	var logged, typed []string
	srv := startFakeServer(t, withMaxFileSize(1<<46), withContradictoryCreateResult(uint32(xdr.NFS4ERR_SERVERFAULT)))
	defer srv.Close()
	cl := newTestClient(t, srv, Config{
		Connections:   1,
		Export:        "/",
		RetryBudget:   2,
		Log:           func(msg string) { logged = append(logged, msg) },
		ProbeWarnings: func(msg string) { typed = append(typed, msg) },
	})

	_, _, cleanup, err := cl.ProbeTarget(transport.Ref{})
	if err == nil {
		t.Fatal("ProbeTarget = nil error, want a failure: the CREATE result in the reply denies the create")
	}
	if !strings.Contains(err.Error(), "no successful CREATE result") {
		t.Errorf("error = %v, want it to name the missing CREATE proof, not just the collision it led to", err)
	}
	if cleanup != nil {
		t.Error("cleanup != nil, want nil: nothing in that reply proved a directory this client made")
	}
	assertUnprovenCreateIsWarnedAboutAndNeverRemoved(t, srv, logged, typed)
}

// TestRetryCallMarksAmbiguityWhenAFailedCompoundCreatedTheEntry is the second
// finding at the layer that owns it: a COMPOUND refused on its trailing GETFH,
// with the CREATE inside it answered NFS4_OK. The status alone is a proof of
// non-execution; the results say otherwise, and the results win. The ambiguity
// then rides the retry's EXIST, which is what lets the probe policy warn about
// the path instead of writing the entry off as somebody else's collision.
func TestRetryCallMarksAmbiguityWhenAFailedCompoundCreatedTheEntry(t *testing.T) {
	c := &Client{retry: RetryPolicy{Budget: 3, BaseDelay: time.Millisecond}}
	entry := &poolEntry{session: &Session{}}

	call := 0
	_, err := retryCall[[]xdr.Nfs_resop4](c, context.Background(), entry, "mkdir probe", func(context.Context) (uint32, []xdr.Nfs_resop4, error) {
		call++
		if call == 1 {
			// The directory exists on the server; the GETFH that was going to
			// name it for the client did not run to completion.
			return NFS4ERR_RESOURCE, []xdr.Nfs_resop4{
				createResult(xdr.NFS4_OK),
				errResult(uint32(xdr.OP_GETFH), NFS4ERR_RESOURCE),
			}, nil
		}
		// The retry resends the whole compound, and the create collides with the
		// entry the first attempt made.
		return NFS4ERR_EXIST, []xdr.Nfs_resop4{createResult(xdr.NFS4ERR_EXIST)}, nil
	}, nil)
	if call != 2 {
		t.Fatalf("attempt closure ran %d times, want 2", call)
	}
	if !IsExist(err) {
		t.Errorf("err = %v, want the retry's NFS4ERR_EXIST", err)
	}
	if !errors.Is(err, errEarlierAttemptMayHaveExecuted) {
		t.Errorf("err = %v, want the sticky ambiguity marker: the first attempt created the entry and the compound status hides that", err)
	}
	if !createMayHaveLanded(err) {
		t.Errorf("createMayHaveLanded(%v) = false, want true", err)
	}
}

// TestRetryCallDoesNotClaimAmbiguityWhenTheCreateWasRefused guards the opposite
// direction: a compound whose CREATE itself was refused created nothing, and
// reading its results must not invent doubt that costs the run a warning it
// would have to ignore.
func TestRetryCallDoesNotClaimAmbiguityWhenTheCreateWasRefused(t *testing.T) {
	c := &Client{retry: RetryPolicy{Budget: 2, BaseDelay: time.Millisecond}}
	entry := &poolEntry{session: &Session{}}

	_, err := retryCall[[]xdr.Nfs_resop4](c, context.Background(), entry, "mkdir probe", func(context.Context) (uint32, []xdr.Nfs_resop4, error) {
		return NFS4ERR_RESOURCE, []xdr.Nfs_resop4{
			errResult(opCREATE, NFS4ERR_RESOURCE),
		}, nil
	}, nil)
	if err == nil {
		t.Fatal("retryCall = nil error, want the refusal")
	}
	if errors.Is(err, errEarlierAttemptMayHaveExecuted) {
		t.Errorf("err = %v, want no ambiguity marker: no CREATE in that reply succeeded", err)
	}
	if createMayHaveLanded(err) {
		t.Errorf("createMayHaveLanded(%v) = true, want false", err)
	}
}

// TestProbeCreateLandedThenTrailingOpRefusedWarnsAboutThatPath is the whole
// finding against the fake: the probe's CREATE runs, its GETFH is refused once,
// the retry inside mkdir answers EXIST against the entry the first attempt made,
// and the policy moves on to a fresh name. What must survive is the warning about
// the name it is abandoning -- the one the server really did create -- and what
// must not happen is any removal or lookup on it.
func TestProbeCreateLandedThenTrailingOpRefusedWarnsAboutThatPath(t *testing.T) {
	var logged, typed []string
	srv := startFakeServer(t, withMaxFileSize(1<<46))
	defer srv.Close()
	cl := newTestClient(t, srv, Config{
		Connections:    1,
		Export:         "/",
		RetryBudget:    3,
		RetryBaseDelay: time.Millisecond,
		Log:            func(msg string) { logged = append(logged, msg) },
		ProbeWarnings:  func(msg string) { typed = append(typed, msg) },
	})
	srv.InjectOnce(uint32(xdr.OP_GETFH), NFS4ERR_RESOURCE)

	_, _, _, err := cl.ProbeTarget(transport.Ref{})
	if err != nil {
		t.Fatalf("ProbeTarget: %v", err)
	}
	names := probeChildNames(srv, "/")
	if len(names) != 2 {
		t.Fatalf("probe children = %v, want the abandoned one plus the one the probe went on to create", names)
	}
	abandoned := names[0]
	for _, got := range [][]string{logged, typed} {
		var warnings []string
		for _, line := range got {
			if strings.HasPrefix(line, "WARNING:") {
				warnings = append(warnings, line)
			}
		}
		if len(warnings) != 1 {
			t.Fatalf("warnings = %v, want exactly one, naming the abandoned path /%s", warnings, abandoned)
		}
		if !strings.Contains(warnings[0], "/"+abandoned) {
			t.Errorf("warning = %q, want it to name /%s: that is the entry the server created", warnings[0], abandoned)
		}
		if strings.Contains(warnings[0], "//") {
			t.Errorf("warning = %q, want a path under the export root with one leading slash", warnings[0])
		}
	}
	if n := srv.CallCount(opREMOVE); n != 0 {
		t.Errorf("REMOVE count = %d, want 0: the abandoned name is warned about, never removed", n)
	}
	if n := srv.CallCount(uint32(xdr.OP_LOOKUP)); n != 0 {
		t.Errorf("LOOKUP count = %d, want 0: an ambiguous outcome sends nothing for the name", n)
	}
	if got := probeChildName(srv, "/"); got != abandoned {
		t.Errorf("first probe child = %q, want the abandoned %q left in the tree", got, abandoned)
	}
}
