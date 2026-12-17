package nfs41

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41/xdr"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// A cancellation that lands between the parent-lookup and the first CREATE of
// a probe must be reported as a provably-never-sent failure, or the probe
// cleanup reads it as "sent, outcome unknown" and sends a REMOVE for a CREATE
// the server never saw -- which can only ever target an entry that was
// somebody else's all along. The retry path (retryCall), the session
// lifecycle acquisition, and the slot wait all sit before any write to the
// wire, so each of them wraps BOTH ErrNotSent and the context error (the
// shape Conn.Call's own admission checks established). These tests pin the
// rule at each layer the cancel can land on, and end to end at the probe: the
// server must see no CREATE and no REMOVE.

// TestMkdirPreSendCancelWrapsNotSentAndContext: with the parent's filehandle
// already in hand (filehandleForRef serves it from cache, exactly as the probe
// path does after its directory lookup), a cancelled context fails mkdir at
// the retry loop's first pre-send check -- the one point between "about to
// create" and "written" -- and the error must carry both ErrNotSent and the
// cancellation.
func TestMkdirPreSendCancelWrapsNotSentAndContext(t *testing.T) {
	srv := startFakeServer(t, withMaxFileSize(1<<46))
	defer srv.Close()
	cl := newTestClient(t, srv, Config{Connections: 1, Export: "/"})

	root := cl.currentRef(cl.exportRoot)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := cl.mkdir(ctx, root, tokenProbeName('e'), nil, 0o700)
	if err == nil {
		t.Fatal("mkdir on a cancelled context = nil error, want the cancellation")
	}
	if !errors.Is(err, ErrNotSent) {
		t.Errorf("err = %v, want it to wrap ErrNotSent: nothing was written, and the probe cleanup must be able to tell", err)
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want it to still wrap context.Canceled", err)
	}
	if n := srv.CallCount(opCREATE); n != 0 {
		t.Errorf("CREATE count = %d, want 0: the create never reached the server", n)
	}
}

// TestSessionDoPreSendCancelIsNotSent pins the same rule one layer down: a
// cancellation meeting Session.Do or Session.DoFast before the lifecycle
// acquisition is a not-sent failure too, because both checks precede any
// write. (Do and DoFast take the same pre-write checks; test both so the
// READDIR fast path cannot drift from the session path.)
func TestSessionDoPreSendCancelIsNotSent(t *testing.T) {
	srv := startFakeServer(t, withMaxFileSize(1<<46))
	defer srv.Close()
	cl := newTestClient(t, srv, Config{Connections: 1, Export: "/"})

	entry, err := cl.pickEntry()
	if err != nil {
		t.Fatalf("pickEntry: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	ops := []xdr.Nfs_argop4{OpPutFH(cl.exportRoot.FH)}
	_, _, err = entry.session.Do(ctx, ops)
	if !errors.Is(err, ErrNotSent) || !errors.Is(err, context.Canceled) {
		t.Errorf("Session.Do pre-send error = %v, want it to wrap both ErrNotSent and context.Canceled", err)
	}
	_, _, _, err = entry.session.DoFast(ctx, ops)
	if !errors.Is(err, ErrNotSent) || !errors.Is(err, context.Canceled) {
		t.Errorf("Session.DoFast pre-send error = %v, want it to wrap both ErrNotSent and context.Canceled", err)
	}
}

// TestSlotAcquirePreSendCancelIsNotSent pins the slot wait: every slot busy
// plus a cancelled context abandons before any request is written, so this
// exit carries ErrNotSent as well.
func TestSlotAcquirePreSendCancelIsNotSent(t *testing.T) {
	srv := startFakeServer(t, withMaxFileSize(1<<46), withSlots(1))
	defer srv.Close()
	cl := newTestClient(t, srv, Config{Connections: 1, Export: "/"})

	entry, err := cl.pickEntry()
	if err != nil {
		t.Fatalf("pickEntry: %v", err)
	}
	table := entry.session.slots
	occupied, err := table.acquire(context.Background())
	if err != nil {
		t.Fatalf("acquire the only slot: %v", err)
	}
	defer table.reclaim(occupied)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := table.acquire(ctx); !errors.Is(err, ErrNotSent) || !errors.Is(err, context.Canceled) {
		t.Errorf("acquire on a cancelled context = %v, want both ErrNotSent and context.Canceled", err)
	}
}

// TestProbeTargetPreSendCancelSendsNoRemove is the end-to-end statement of
// the finding: the parent's filehandle is in hand (its lookup happened at
// construction; the probe resolves it without another round trip), the run
// then cancels, and the CREATE is never written. The probe must fail with the
// labelled error and the fake server must show no CREATE and, above all, no
// REMOVE: cleanup is for a reply that was lost, not for a request that was
// never sent.
func TestProbeTargetPreSendCancelSendsNoRemove(t *testing.T) {
	srv := startFakeServer(t, withMaxFileSize(1<<46))
	defer srv.Close()
	cl, ctx, cancel := newBoundTestClient(t, srv, Config{Connections: 1, Export: "/"})
	view := cl.WithContext(ctx)

	// Cancel before the probe starts: by the time mkdir runs, the context is
	// already done at retryCall's first pre-send check. This is the exact
	// interleaving the review named (cancellation landing in the gap after the
	// parent lookup and before the first CREATE), reached deterministically
	// rather than raced.
	cancel()
	_, _, cleanup, err := view.ProbeTarget(transport.Ref{})
	if err == nil {
		t.Fatal("ProbeTarget on a cancelled view = nil error, want the cancellation")
	}
	if cleanup != nil {
		t.Error("cleanup != nil, want nil: there is no probe this run created")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want it to wrap context.Canceled", err)
	}
	if !errors.Is(err, ErrNotSent) {
		t.Errorf("err = %v, want it to report the create as provably never sent", err)
	}
	if n := srv.CallCount(opCREATE); n != 0 {
		t.Errorf("CREATE count = %d, want 0", n)
	}
	if n := srv.CallCount(opREMOVE); n != 0 {
		t.Errorf("REMOVE count = %d, want 0: nothing was created, so nothing was ours to remove", n)
	}
	if !strings.Contains(err.Error(), "disposable probing is required") {
		t.Errorf("err = %v, want the fail-closed explanation to survive", err)
	}
}
