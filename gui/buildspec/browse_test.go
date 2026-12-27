package main

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/session"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/speccapture"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

func browseTestApp(t *testing.T, fake *fakeSess) *App {
	t.Helper()
	return browseTestAppWithRuntime(t, fake, &fakeRuntime{})
}

func browseTestAppWithRuntime(t *testing.T, fake *fakeSess, rt *fakeRuntime) *App {
	t.Helper()
	withFakeConnect(t, fake)
	a := newTestApp(rt)
	_, err := a.Connect(ConnectRequest{
		Transport: "userspace",
		Server:    "s",
		Export:    "e",
		AuthUid:   testConnectUID(),
		AuthGid:   testConnectGID(),
	})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	return a
}

func proveForTest(t *testing.T, a *App, dir string) {
	t.Helper()
	if _, err := a.ProveReads(dir); err != nil {
		t.Fatalf("ProveReads(%q): %v", dir, err)
	}
}

func proofForTest(a *App) *proofRecord {
	a.proofMu.Lock()
	defer a.proofMu.Unlock()
	return a.proof
}

func waitBrowseSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal(what)
	}
}

func TestReadObjectWithoutProof(t *testing.T) {
	fake := &fakeSess{root: "/export"}
	a := browseTestApp(t, fake)

	_, err := a.ReadObject("/export/p/f")
	if !errors.Is(err, errNoProof) {
		t.Fatalf("ReadObject error = %v, want errNoProof", err)
	}
	if got := fake.reads.Load(); got != 0 {
		t.Fatalf("session ReadObject calls = %d, want 0", got)
	}
}

func TestProveReadsThenRead(t *testing.T) {
	fake := &fakeSess{
		root: "/export",
		readView: speccapture.ObjectView{
			Kind: transport.KindRegular,
			Mode: 0o660,
			DACL: []string{"A::OWNER@:rwatTcCy"},
			SACL: []string{"U:S:EVERYONE@:r"},
			Owner: speccapture.OwnerInfo{
				Uid: 1001, UidState: speccapture.OwnerStateOK,
				Gid: 2001, GidState: speccapture.OwnerStateOK,
			},
		},
	}
	a := browseTestApp(t, fake)

	proof, err := a.ProveReads("/export/p")
	if err != nil {
		t.Fatalf("ProveReads: %v", err)
	}
	if proof.ProbeDir != "/export/p" || fake.gotProbeDir != "/export/p" {
		t.Fatalf("proof probe dir = %q, session got %q", proof.ProbeDir, fake.gotProbeDir)
	}
	result, err := a.ReadObject("/export/p/f")
	if err != nil {
		t.Fatalf("ReadObject: %v", err)
	}
	if result.Path != "/export/p/f" || result.Kind != "file" || result.Mode != 0o660 {
		t.Fatalf("object identity = %+v", result)
	}
	if result.Owner.Uid != "1001" || result.Owner.Gid != "2001" ||
		result.Owner.UidState != "ok" || result.Owner.GidState != "ok" {
		t.Fatalf("owner = %+v, want decimal ids 1001/2001 with ok states", result.Owner)
	}
	if len(result.Dacl) != 1 || len(result.Sacl) != 1 || fake.reads.Load() != 1 {
		t.Fatalf("DACL/SACL/read count = %d/%d/%d", len(result.Dacl), len(result.Sacl), fake.reads.Load())
	}
}

func TestReadObjectEarlyReplacementDropsProof(t *testing.T) {
	fake := &fakeSess{
		root: "/export",
		readErr: fmt.Errorf("resolve object: %w: %w",
			speccapture.ErrProofReplaced, nfs41.ErrSessionReplaced),
	}
	a := browseTestApp(t, fake)
	proveForTest(t, a, "/export/p")

	_, err := a.ReadObject("/export/p/f")
	if !errors.Is(err, errNoProof) {
		t.Fatalf("ReadObject error = %v, want errNoProof", err)
	}
	if got := fake.aclReads.Load(); got != 0 {
		t.Fatalf("GetACL calls = %d, want 0", got)
	}
	if proof := proofForTest(a); proof != nil {
		t.Fatalf("proof survived session replacement: %+v", proof)
	}
	if a.session() != sess(fake) || fake.wasClosed() {
		t.Fatal("proof replacement detached an otherwise live session")
	}
}

func TestReadObjectReplacementOutranksObjectChange(t *testing.T) {
	fake := &fakeSess{
		root: "/export",
		readErr: fmt.Errorf("final lookup: %w: %w",
			speccapture.ErrObjectChanged, speccapture.ErrProofReplaced),
	}
	a := browseTestApp(t, fake)
	proveForTest(t, a, "/export/p")

	_, err := a.ReadObject("/export/p/f")
	if !errors.Is(err, errNoProof) {
		t.Fatalf("ReadObject error = %v, want replacement to drop proof", err)
	}
	if proof := proofForTest(a); proof != nil {
		t.Fatalf("proof survived replacement: %+v", proof)
	}
}

func TestBuildSpecProofReplacedDropsBrowseProof(t *testing.T) {
	fake := &fakeSess{
		root:       "/export",
		captureErr: fmt.Errorf("capture after reconnect: %w", speccapture.ErrProofReplaced),
	}
	a := browseTestApp(t, fake)
	proveForTest(t, a, "/export/p")

	_, err := a.BuildSpec(BuildRequest{Folder: "/export/d", File: "/export/f", ProbeDir: "/export/p"})
	if !errors.Is(err, errNoProof) {
		t.Fatalf("BuildSpec error = %v, want errNoProof", err)
	}
	if proof := proofForTest(a); proof != nil {
		t.Fatalf("browse proof survived capture session replacement: %+v", proof)
	}
}

func TestProofMaxAge(t *testing.T) {
	for _, tc := range []struct {
		name    string
		age     time.Duration
		expired bool
	}{
		{name: "just under limit", age: 14*time.Minute + 59*time.Second},
		{name: "at limit", age: 15 * time.Minute, expired: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeSess{
				root:     "/export",
				readView: speccapture.ObjectView{Kind: transport.KindRegular},
			}
			a := browseTestApp(t, fake)
			provedAt := time.Unix(1700000000, 0)
			now := provedAt
			a.now = func() time.Time { return now }
			proveForTest(t, a, "/export/p")
			now = provedAt.Add(tc.age)

			_, err := a.ReadObject("/export/p/f")
			if tc.expired {
				if !errors.Is(err, errNoProof) {
					t.Fatalf("ReadObject error = %v, want errNoProof", err)
				}
				if got := fake.reads.Load(); got != 0 {
					t.Fatalf("fake ACL reads = %d, want 0", got)
				}
				if proof := proofForTest(a); proof != nil {
					t.Fatalf("expired proof record survived: %+v", proof)
				}
				return
			}
			if err != nil {
				t.Fatalf("ReadObject at %v: %v", tc.age, err)
			}
			if got := fake.reads.Load(); got != 1 {
				t.Fatalf("fake ACL reads = %d, want 1", got)
			}
		})
	}
}

func TestReadDoesNotExtendProofMaxAge(t *testing.T) {
	fake := &fakeSess{
		root:     "/export",
		readView: speccapture.ObjectView{Kind: transport.KindRegular},
	}
	a := browseTestApp(t, fake)
	provedAt := time.Unix(1700000000, 0)
	now := provedAt
	a.now = func() time.Time { return now }
	proveForTest(t, a, "/export/p")

	now = provedAt.Add(10 * time.Minute)
	if _, err := a.ReadObject("/export/p/f"); err != nil {
		t.Fatalf("ReadObject at minute 10: %v", err)
	}
	now = provedAt.Add(15 * time.Minute)
	if _, err := a.ReadObject("/export/p/f"); !errors.Is(err, errNoProof) {
		t.Fatalf("ReadObject at minute 15 = %v, want errNoProof", err)
	}
	if got := fake.reads.Load(); got != 1 {
		t.Fatalf("fake ACL reads = %d, want only the minute-10 read", got)
	}
	if proof := proofForTest(a); proof != nil {
		t.Fatalf("expired proof record survived: %+v", proof)
	}
}

func TestProofEndsOnReconnect(t *testing.T) {
	fake := &fakeSess{root: "/export"}
	a := browseTestApp(t, fake)
	proveForTest(t, a, "/export/p")

	if _, err := a.Connect(ConnectRequest{
		Transport: "userspace", Server: "s", Export: "e", AuthUid: testConnectUID(), AuthGid: testConnectGID(),
	}); err != nil {
		t.Fatalf("reconnect: %v", err)
	}
	if _, err := a.ReadObject("/export/p/f"); !errors.Is(err, errNoProof) {
		t.Fatalf("ReadObject after reconnect = %v, want errNoProof", err)
	}
	if got := fake.reads.Load(); got != 0 {
		t.Fatalf("session reads after reconnect = %d, want 0", got)
	}
}

func TestProofEndsOnDisconnect(t *testing.T) {
	fake := &fakeSess{root: "/export"}
	a := browseTestApp(t, fake)
	proveForTest(t, a, "/export/p")

	if err := a.Disconnect(); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	if _, err := a.ReadObject("/export/p/f"); !errors.Is(err, errNoProof) {
		t.Fatalf("ReadObject after Disconnect = %v, want errNoProof", err)
	}
	if got := fake.reads.Load(); got != 0 {
		t.Fatalf("session reads after Disconnect = %d, want 0", got)
	}
}

func TestProofEndsOnIdleTimeout(t *testing.T) {
	fake := &fakeSess{root: "/export"}
	a := browseTestApp(t, fake)
	proveForTest(t, a, "/export/p")

	fake.expired = true
	a.tick()
	if proof := proofForTest(a); proof != nil {
		t.Fatalf("proof survived idle timeout: %+v", proof)
	}
	if _, err := a.ReadObject("/export/p/f"); !errors.Is(err, errNoProof) {
		t.Fatalf("ReadObject after idle timeout = %v, want errNoProof", err)
	}
	if got := fake.reads.Load(); got != 0 {
		t.Fatalf("session reads after idle timeout = %d, want 0", got)
	}
}

func TestQueuedReadRevalidatesProofAtDispatch(t *testing.T) {
	fake := &fakeSess{
		root:        "/export",
		readView:    speccapture.ObjectView{Kind: transport.KindRegular},
		readStarted: make(chan struct{}),
		readGate:    make(chan struct{}),
	}
	a := browseTestApp(t, fake)
	proveForTest(t, a, "/export/p")

	firstDone := make(chan error, 1)
	go func() {
		_, err := a.ReadObject("/export/p/first")
		firstDone <- err
	}()
	waitBrowseSignal(t, fake.readStarted, "first ReadObject did not park")
	secondValidated := make(chan struct{})
	originalHook := readValidatedHook
	readValidatedHook = func() { close(secondValidated) }
	t.Cleanup(func() { readValidatedHook = originalHook })
	secondDone := make(chan error, 1)
	go func() {
		_, err := a.ReadObject("/export/p/second")
		secondDone <- err
	}()
	waitBrowseSignal(t, secondValidated, "second ReadObject did not pass initial proof validation")

	fake.proveErr = errors.New("replacement proof failed")
	if _, err := a.ProveReads("/export/replacement"); !errors.Is(err, fake.proveErr) {
		t.Fatalf("replacement ProveReads error = %v, want proof failure", err)
	}
	close(fake.readGate)
	for i, done := range []chan error{firstDone, secondDone} {
		select {
		case err := <-done:
			if !errors.Is(err, errNoProof) {
				t.Errorf("ReadObject %d error = %v, want errNoProof", i+1, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("ReadObject %d did not return", i+1)
		}
	}
	if got := fake.aclReads.Load(); got != 1 {
		t.Fatalf("fake ACL reads = %d, want zero for the queued read", got)
	}
}

func TestExportsDiscoveryFailureKeepsSessionAndProof(t *testing.T) {
	statusErr := &nfs41.StatusError{Op: "GETATTR", Status: nfs41.NFS4ERR_BADSESSION}
	fake := &fakeSess{
		root:       "/export",
		exportsErr: fmt.Errorf("discover exports: %w", errors.Join(statusErr, session.ErrSessionLost)),
		readView:   speccapture.ObjectView{Kind: transport.KindRegular},
	}
	a := browseTestApp(t, fake)
	proveForTest(t, a, "/export/p")

	_, err := a.Exports()
	if !errors.Is(err, statusErr) {
		t.Fatalf("Exports error = %v, want wrapped BADSESSION", err)
	}
	if a.sess != fake {
		t.Fatal("discovery failure detached the installed session")
	}
	if fake.wasClosed() {
		t.Fatal("discovery failure closed the installed session")
	}
	if proof := proofForTest(a); proof == nil {
		t.Fatal("discovery failure dropped the browse proof")
	}
	if _, err := a.ReadObject("/export/p/f"); err != nil {
		t.Fatalf("ReadObject after discovery failure: %v", err)
	}
	if got := fake.aclReads.Load(); got != 1 {
		t.Fatalf("GetACL calls after discovery failure = %d, want 1", got)
	}
}

func TestReadInFlightAcrossReconnect(t *testing.T) {
	fake := &fakeSess{
		root:        "/export",
		readView:    speccapture.ObjectView{Kind: transport.KindRegular},
		readStarted: make(chan struct{}),
		readGate:    make(chan struct{}),
	}
	a := browseTestApp(t, fake)
	proveForTest(t, a, "/export/p")

	type readOutcome struct {
		result ObjectResult
		err    error
	}
	done := make(chan readOutcome, 1)
	go func() {
		result, err := a.ReadObject("/export/p/f")
		done <- readOutcome{result: result, err: err}
	}()
	select {
	case <-fake.readStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("ReadObject did not reach the parked session read")
	}
	if _, err := a.Connect(ConnectRequest{
		Transport: "userspace", Server: "s", Export: "e", AuthUid: testConnectUID(), AuthGid: testConnectGID(),
	}); err != nil {
		close(fake.readGate)
		t.Fatalf("reconnect: %v", err)
	}
	close(fake.readGate)

	select {
	case outcome := <-done:
		if !errors.Is(outcome.err, errNoProof) {
			t.Fatalf("in-flight ReadObject error = %v, want errNoProof", outcome.err)
		}
		if outcome.result.Path != "" {
			t.Fatalf("in-flight ReadObject returned old data: %+v", outcome.result)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight ReadObject did not return")
	}
	if got := fake.reads.Load(); got != 1 {
		t.Fatalf("session reads = %d, want 1", got)
	}
}

func TestProveReadsPaddedPath(t *testing.T) {
	fake := &fakeSess{root: "/export"}
	a := browseTestApp(t, fake)

	_, err := a.ProveReads("/export/a /")
	if err == nil || err.Error() != paddedPathMessage {
		t.Fatalf("ProveReads padded error = %v, want %q", err, paddedPathMessage)
	}
	if got := fake.proves.Load(); got != 0 {
		t.Fatalf("session ProveReads calls = %d, want 0", got)
	}
}

func TestProofClaimSnapshotPrecedesConnectionReplacement(t *testing.T) {
	old := &fakeSess{root: "/export"}
	a := browseTestApp(t, old)
	replacement := &fakeSess{root: "/export"}
	connect = func(context.Context, session.ConnectRequest, time.Duration, func() time.Time) (sess, error) {
		return replacement, nil
	}

	started := make(chan struct{})
	release := make(chan struct{})
	originalHook := proveClaimedHook
	proveClaimedHook = func() {
		close(started)
		<-release
	}
	t.Cleanup(func() { proveClaimedHook = originalHook })
	proveDone := make(chan error, 1)
	go func() {
		_, err := a.ProveReads("/export/p")
		proveDone <- err
	}()
	waitBrowseSignal(t, started, "ProveReads did not reach its claim hook")
	if _, err := a.Connect(ConnectRequest{
		Transport: "userspace", Server: "s", Export: "e", AuthUid: testConnectUID(), AuthGid: testConnectGID(),
	}); err != nil {
		close(release)
		t.Fatalf("replacement Connect: %v", err)
	}
	close(release)
	select {
	case <-proveDone:
	case <-time.After(5 * time.Second):
		t.Fatal("old ProveReads did not return")
	}
	if got := replacement.proves.Load(); got != 0 {
		t.Fatalf("new session ProveReads calls = %d, want 0", got)
	}
}

func TestFailedProofForNewFolderDropsOld(t *testing.T) {
	fake := &fakeSess{root: "/export"}
	a := browseTestApp(t, fake)
	proveForTest(t, a, "/export/a")

	fake.proveErr = errors.New("proof failed")
	if _, err := a.ProveReads("/export/b"); !errors.Is(err, fake.proveErr) {
		t.Fatalf("second ProveReads error = %v, want proof failure", err)
	}
	if _, err := a.ReadObject("/export/a/f"); !errors.Is(err, errNoProof) {
		t.Fatalf("ReadObject after failed new-folder proof = %v, want errNoProof", err)
	}
	if got := fake.reads.Load(); got != 0 {
		t.Fatalf("session reads after failed proof = %d, want 0", got)
	}
}

func TestFailedProofSameFolderDropsRecord(t *testing.T) {
	fake := &fakeSess{root: "/export"}
	a := browseTestApp(t, fake)
	proveForTest(t, a, "/export/a")

	fake.proveErr = errors.New("proof failed")
	if _, err := a.ProveReads("/export/a"); !errors.Is(err, fake.proveErr) {
		t.Fatalf("second ProveReads error = %v, want proof failure", err)
	}
	if _, err := a.ReadObject("/export/a/f"); !errors.Is(err, errNoProof) {
		t.Fatalf("ReadObject after failed same-folder proof = %v, want errNoProof", err)
	}
	if got := fake.reads.Load(); got != 0 {
		t.Fatalf("session reads after failed proof = %d, want 0", got)
	}
}

func TestStaleProofSuccessDoesNotRestoreAfterNewerFailure(t *testing.T) {
	fake := &fakeSess{root: "/export"}
	a := browseTestApp(t, fake)
	fake.proveBlockDir = "/export/a"
	fake.proveStarted = make(chan struct{})
	fake.proveGate = make(chan struct{})
	fake.proveErrs = map[string]error{"/export/b": errors.New("newer proof failed")}

	firstDone := make(chan error, 1)
	go func() {
		_, err := a.ProveReads("/export/a")
		firstDone <- err
	}()
	waitBrowseSignal(t, fake.proveStarted, "first ProveReads did not park")
	_, secondErr := a.ProveReads("/export/b")
	close(fake.proveGate)
	var firstErr error
	select {
	case firstErr = <-firstDone:
	case <-time.After(5 * time.Second):
		t.Fatal("first ProveReads did not return")
	}

	if secondErr == nil || secondErr.Error() != "newer proof failed" {
		t.Fatalf("newer ProveReads error = %v, want its proof failure", secondErr)
	}
	if !errors.Is(firstErr, errNoProof) {
		t.Errorf("stale ProveReads error = %v, want errNoProof", firstErr)
	}
	if proof := proofForTest(a); proof != nil {
		t.Errorf("stale success restored proof after newer failure: %+v", proof)
	}
	if _, err := a.ReadObject("/export/a/f"); !errors.Is(err, errNoProof) {
		t.Errorf("ReadObject after stale success = %v, want errNoProof", err)
	}
	if got := fake.reads.Load(); got != 0 {
		t.Errorf("session reads after stale success = %d, want 0", got)
	}
}

func TestNewProofStartDropsOldRecord(t *testing.T) {
	fake := &fakeSess{root: "/export"}
	a := browseTestApp(t, fake)
	proveForTest(t, a, "/export/a")
	fake.proveBlockDir = "/export/b"
	fake.proveStarted = make(chan struct{})
	fake.proveGate = make(chan struct{})

	secondDone := make(chan error, 1)
	go func() {
		_, err := a.ProveReads("/export/b")
		secondDone <- err
	}()
	waitBrowseSignal(t, fake.proveStarted, "second ProveReads did not park")
	proofWhileParked := proofForTest(a)
	_, readWhileParkedErr := a.ReadObject("/export/a/f")
	close(fake.proveGate)
	select {
	case err := <-secondDone:
		if err != nil {
			t.Fatalf("second ProveReads: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second ProveReads did not return")
	}

	if proofWhileParked != nil {
		t.Errorf("old proof survived new proof start: %+v", proofWhileParked)
	}
	if !errors.Is(readWhileParkedErr, errNoProof) {
		t.Errorf("ReadObject during new proof = %v, want errNoProof", readWhileParkedErr)
	}
}

func TestDisconnectDoesNotEraseNewProof(t *testing.T) {
	old := &fakeSess{root: "/export"}
	a := browseTestApp(t, old)
	proveForTest(t, a, "/export/old")
	replacement := &fakeSess{
		root:     "/export",
		readView: speccapture.ObjectView{Kind: transport.KindRegular},
	}
	connect = func(context.Context, session.ConnectRequest, time.Duration, func() time.Time) (sess, error) {
		return replacement, nil
	}

	parked := make(chan struct{})
	release := make(chan struct{})
	originalHook := disconnectClaimedHook
	disconnectClaimedHook = func() {
		close(parked)
		<-release
	}
	t.Cleanup(func() { disconnectClaimedHook = originalHook })
	disconnectDone := make(chan error, 1)
	go func() { disconnectDone <- a.Disconnect() }()
	waitBrowseSignal(t, parked, "Disconnect did not reach its post-detach point")

	_, connectErr := a.Connect(ConnectRequest{
		Transport: "userspace", Server: "s", Export: "e", AuthUid: testConnectUID(), AuthGid: testConnectGID(),
	})
	var proveErr error
	if connectErr == nil {
		_, proveErr = a.ProveReads("/export/new")
	}
	close(release)
	select {
	case err := <-disconnectDone:
		if err != nil {
			t.Errorf("Disconnect: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Disconnect did not return")
	}
	if connectErr != nil {
		t.Fatalf("replacement Connect: %v", connectErr)
	}
	if proveErr != nil {
		t.Fatalf("replacement ProveReads: %v", proveErr)
	}
	if proof := proofForTest(a); proof == nil || proof.s != sess(replacement) || proof.probeDir != "/export/new" {
		t.Fatalf("Disconnect erased replacement proof: %+v", proof)
	}
	if _, err := a.ReadObject("/export/new/f"); err != nil {
		t.Errorf("ReadObject with replacement proof: %v", err)
	}
}

func TestShutdownBlocksNewProof(t *testing.T) {
	fake := &fakeSess{root: "/export"}
	a := browseTestApp(t, fake)
	applyDone := make(chan struct{})
	a.scanMu.Lock()
	a.scanPhase = scanRunning
	a.scanOp = opApply
	a.scanDone = applyDone
	a.scanMu.Unlock()

	gen := a.connGen.Load()
	shutdownDone := make(chan struct{})
	go func() {
		a.shutdown(context.Background())
		close(shutdownDone)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for a.connGen.Load() == gen && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if a.connGen.Load() == gen {
		close(applyDone)
		t.Fatal("shutdown did not start")
	}

	_, proveErr := a.ProveReads("/export/closing")
	_, readErr := a.ReadObject("/export/closing/f")
	close(applyDone)
	select {
	case <-shutdownDone:
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown did not return")
	}

	if !errors.Is(proveErr, errAppClosing) {
		t.Errorf("ProveReads during shutdown = %v, want errAppClosing", proveErr)
	}
	if !errors.Is(readErr, errNoProof) {
		t.Errorf("ReadObject during shutdown = %v, want errNoProof", readErr)
	}
	if got := fake.proves.Load(); got != 0 {
		t.Errorf("session proofs during shutdown = %d, want 0", got)
	}
	if got := fake.reads.Load(); got != 0 {
		t.Errorf("session reads during shutdown = %d, want 0", got)
	}
}

func TestLostSessionDuringInvalidatedReadStillDetaches(t *testing.T) {
	rt := &fakeRuntime{}
	fake := &fakeSess{
		root:        "/export",
		readErr:     session.ErrSessionLost,
		readStarted: make(chan struct{}),
		readGate:    make(chan struct{}),
	}
	a := browseTestAppWithRuntime(t, fake, rt)
	proveForTest(t, a, "/export/a")

	readDone := make(chan error, 1)
	go func() {
		_, err := a.ReadObject("/export/a/f")
		readDone <- err
	}()
	waitBrowseSignal(t, fake.readStarted, "ReadObject did not park")
	proveForTest(t, a, "/export/b") // replace the record while the old read is parked
	close(fake.readGate)
	var readErr error
	select {
	case readErr = <-readDone:
	case <-time.After(5 * time.Second):
		t.Fatal("invalidated ReadObject did not return")
	}

	if !errors.Is(readErr, session.ErrSessionLost) {
		t.Errorf("invalidated ReadObject error = %v, want ErrSessionLost", readErr)
	}
	if got := a.session(); got != nil {
		t.Errorf("lost session remains installed: %T", got)
	}
	if proof := proofForTest(a); proof != nil {
		t.Errorf("lost session retained proof: %+v", proof)
	}
	if got := fake.closeCalls.Load(); got != 1 {
		t.Errorf("lost session Close calls = %d, want 1", got)
	}
	if got := rt.countEvents("session:lost"); got != 1 {
		t.Errorf("session:lost events = %d, want 1", got)
	}
}

func TestBuildSpecUnchanged(t *testing.T) {
	fake := &fakeSess{
		root:       "/export",
		captureRes: &speccapture.Result{YAML: []byte("rules: []\n")},
	}
	a := browseTestApp(t, fake)
	proveForTest(t, a, "/export/p")

	built, err := a.BuildSpec(BuildRequest{Folder: "/export/d", File: "/export/f", ProbeDir: "/export/p"})
	if err != nil {
		t.Fatalf("BuildSpec: %v", err)
	}
	if !built.DACLOnly || fake.gotDir != "/export/d" || fake.gotFile != "/export/f" {
		t.Fatalf("BuildSpec result/arguments = %+v, dir=%q file=%q", built, fake.gotDir, fake.gotFile)
	}
	if fake.gotOpts.ProbeDir != "/export/p" || fake.gotOpts.WithDACL || fake.gotOpts.AcceptUnprovenRead {
		t.Fatalf("BuildSpec options = %+v, want probe with both unsafe options off", fake.gotOpts)
	}
	if got := fake.proves.Load(); got != 1 {
		t.Fatalf("ProveReads calls = %d, want only the browse proof", got)
	}
	a.proofMu.Lock()
	proof := a.proof
	gen := a.connGen.Load()
	a.proofMu.Unlock()
	if proof == nil || proof.probeDir != "/export/p" || proof.s != sess(fake) || proof.gen != gen {
		t.Fatalf("BuildSpec changed the live proof record: %+v", proof)
	}
}
