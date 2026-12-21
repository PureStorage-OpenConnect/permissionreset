package main

import (
	"errors"
	"testing"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/speccapture"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

func browseTestApp(t *testing.T, fake *fakeSess) *App {
	t.Helper()
	withFakeConnect(t, fake)
	a := newTestApp(&fakeRuntime{})
	_, err := a.Connect(ConnectRequest{
		Transport: "userspace",
		Server:    "s",
		Export:    "e",
		AuthUid:   -1,
		AuthGid:   -1,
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

func TestProofEndsOnReconnect(t *testing.T) {
	fake := &fakeSess{root: "/export"}
	a := browseTestApp(t, fake)
	proveForTest(t, a, "/export/p")

	if _, err := a.Connect(ConnectRequest{
		Transport: "userspace", Server: "s", Export: "e", AuthUid: -1, AuthGid: -1,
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
	if _, err := a.ReadObject("/export/p/f"); !errors.Is(err, errNoProof) {
		t.Fatalf("ReadObject after idle timeout = %v, want errNoProof", err)
	}
	if got := fake.reads.Load(); got != 0 {
		t.Fatalf("session reads after idle timeout = %d, want 0", got)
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
		Transport: "userspace", Server: "s", Export: "e", AuthUid: -1, AuthGid: -1,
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
