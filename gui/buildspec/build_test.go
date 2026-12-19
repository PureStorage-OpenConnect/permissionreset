package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/session"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/speccapture"
)

// plainResult is a DACL-only capture result: no audit ACEs on either exemplar.
func plainResult() *speccapture.Result {
	return &speccapture.Result{
		DirACEs:  []string{"A::OWNER@:rwaDxtTcCoy"},
		FileACEs: []string{"A::OWNER@:rw"},
		DirMode:  0o750,
		FileMode: 0o644,
		YAML:     []byte("protocol: nfsv4\n"),
	}
}

// auditedResult is a capture whose directory exemplar carries an audit ACE.
func auditedResult() *speccapture.Result {
	r := plainResult()
	r.DirSACL = []string{"U:SF:EVERYONE@:rwaD"}
	return r
}

func TestBuildSpecRefusesEmptyProbe(t *testing.T) {
	fake := &fakeSess{captureRes: plainResult()}
	a := newTestApp(&fakeRuntime{})
	a.sess = fake

	_, err := a.BuildSpec(BuildRequest{Folder: "/export/d", File: "/export/d/f"})
	if err == nil {
		t.Fatal("expected the missing-probe refusal")
	}
	if !strings.Contains(err.Error(), "pick a probe folder") {
		t.Errorf("error = %q, want the pick-a-probe-folder sentence", err)
	}
	if fake.gotDir != "" {
		t.Error("Capture must not run when the probe is missing")
	}
}

func TestBuildSpecNeedsSession(t *testing.T) {
	a := newTestApp(&fakeRuntime{})
	_, err := a.BuildSpec(BuildRequest{Folder: "/d", File: "/f", ProbeDir: "/p"})
	if err != errNoSession {
		t.Errorf("err = %v, want errNoSession", err)
	}
}

// TestBuildSpecProbesAndForcesSafeOptions pins the call the session receives:
// the exemplar pair, the probe folder, and both unsafe options held off --
// WithDACL false and AcceptUnprovenRead false whatever the caller meant.
func TestBuildSpecProbesAndForcesSafeOptions(t *testing.T) {
	fake := &fakeSess{captureRes: plainResult()}
	rt := &fakeRuntime{}
	a := newTestApp(rt)
	a.sess = fake

	if _, err := a.BuildSpec(BuildRequest{Folder: "/export/projects", File: "/export/projects/plan.xlsx", ProbeDir: "/export/projects"}); err != nil {
		t.Fatalf("BuildSpec: %v", err)
	}
	if fake.gotDir != "/export/projects" || fake.gotFile != "/export/projects/plan.xlsx" {
		t.Errorf("exemplars = %q, %q", fake.gotDir, fake.gotFile)
	}
	// Options is not comparable (it carries an OnProof func), so the three
	// fields BuildSpec sets are checked one by one.
	if fake.gotOpts.ProbeDir != "/export/projects" || fake.gotOpts.WithDACL || fake.gotOpts.AcceptUnprovenRead {
		t.Errorf("options = %+v, want ProbeDir set, WithDACL and AcceptUnprovenRead false", fake.gotOpts)
	}
	// Busy events bracket the call exactly like Capture's do.
	names := rt.eventNames()
	if len(names) < 2 || names[0] != "busy" || names[len(names)-1] != "busy" {
		t.Errorf("events = %v, want busy first and last", names)
	}
}

func TestBuildSpecPlainResultIsDACLOnly(t *testing.T) {
	fake := &fakeSess{captureRes: plainResult()}
	a := newTestApp(&fakeRuntime{})
	a.sess = fake

	res, err := a.BuildSpec(BuildRequest{Folder: "/d", File: "/f", ProbeDir: "/p"})
	if err != nil {
		t.Fatalf("BuildSpec: %v", err)
	}
	if !res.DACLOnly {
		t.Errorf("DACLOnly = false, want true for a result with no audit ACEs")
	}
	if res.Refusal != "" {
		t.Errorf("Refusal = %q, want empty", res.Refusal)
	}
	if res.Yaml != "protocol: nfsv4\n" || len(res.DirAces) != 1 {
		t.Errorf("capture fields not carried through: %+v", res)
	}
}

// TestBuildSpecCarriesModes pins the mode pass-through: BuildSpec's result
// carries the exemplars' mode bits from the capture (design section 13.2
// shows "mode as read from the server"), and they reach the frontend under
// dirMode / fileMode.
func TestBuildSpecCarriesModes(t *testing.T) {
	fake := &fakeSess{captureRes: plainResult()}
	a := newTestApp(&fakeRuntime{})
	a.sess = fake

	res, err := a.BuildSpec(BuildRequest{Folder: "/d", File: "/f", ProbeDir: "/p"})
	if err != nil {
		t.Fatalf("BuildSpec: %v", err)
	}
	if res.DirMode != 0o750 {
		t.Errorf("DirMode = 0%o, want 0750", res.DirMode)
	}
	if res.FileMode != 0o644 {
		t.Errorf("FileMode = 0%o, want 0644", res.FileMode)
	}

	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"dirMode", "fileMode"} {
		if _, ok := top[name]; !ok {
			t.Errorf("BuildResult JSON missing %q: %s", name, raw)
		}
	}
}

// TestBuildSpecRefusesAuditExemplar pins the refusal shape: the spec still
// arrives (so Save spec for CLI works from this very result), the flow does
// not continue, and nothing was stripped.
func TestBuildSpecRefusesAuditExemplar(t *testing.T) {
	fake := &fakeSess{captureRes: auditedResult()}
	a := newTestApp(&fakeRuntime{})
	a.sess = fake

	res, err := a.BuildSpec(BuildRequest{Folder: "/d", File: "/f", ProbeDir: "/p"})
	if err != nil {
		t.Fatalf("BuildSpec: %v (refusal travels in the result, not the error)", err)
	}
	if res.DACLOnly {
		t.Error("DACLOnly = true on an audit-carrying result")
	}
	if !strings.Contains(res.Refusal, "audit entries (SACL)") || !strings.Contains(res.Refusal, "command line") {
		t.Errorf("Refusal = %q, want the plain save-spec-for-the-CLI sentence", res.Refusal)
	}
	if res.Yaml == "" || !res.HasSacl {
		t.Errorf("spec must still come back: yaml=%q hasSacl=%v", res.Yaml, res.HasSacl)
	}
}

func TestBuildSpecSessionErrorDetaches(t *testing.T) {
	fake := &fakeSess{captureErr: session.ErrSessionLost}
	rt := &fakeRuntime{}
	a := newTestApp(rt)
	a.sess = fake

	_, err := a.BuildSpec(BuildRequest{Folder: "/d", File: "/f", ProbeDir: "/p"})
	if err != session.ErrSessionLost {
		t.Fatalf("err = %v, want the session error unchanged", err)
	}
	if a.sess != nil {
		t.Error("lost session must be detached, exactly like Capture's")
	}
	if !fake.wasClosed() {
		t.Error("lost session must be closed")
	}
	if rt.countEvents("session:lost") != 1 {
		t.Errorf("events = %v, want one session:lost", rt.eventNames())
	}
}

// TestBuildResultJSONNames pins the wire shape: BuildResult embeds
// CaptureResult, so the frontend reads the spec block under the same names
// Capture has always used, plus the two new fields.
func TestBuildResultJSONNames(t *testing.T) {
	fake := &fakeSess{captureRes: plainResult()}
	a := newTestApp(&fakeRuntime{})
	a.sess = fake
	res, err := a.BuildSpec(BuildRequest{Folder: "/d", File: "/f", ProbeDir: "/p"})
	if err != nil {
		t.Fatal(err)
	}

	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"yaml", "dirAces", "fileAces", "dirSacl", "fileSacl", "dirMode", "fileMode", "hasSacl", "keepsDacl", "notes", "identity", "daclOnly", "refusal"} {
		if _, ok := top[name]; !ok {
			t.Errorf("BuildResult JSON missing %q: %s", name, raw)
		}
	}

	// The embedded names must match CaptureResult exactly.
	capRaw, err := json.Marshal(res.CaptureResult)
	if err != nil {
		t.Fatal(err)
	}
	var capTop map[string]json.RawMessage
	if err := json.Unmarshal(capRaw, &capTop); err != nil {
		t.Fatal(err)
	}
	for name := range capTop {
		if _, ok := top[name]; !ok {
			t.Errorf("CaptureResult field %q not present on BuildResult", name)
		}
	}
}
