package main

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/auditproof"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/session"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/speccapture"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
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

func TestBuildSpecRefusesKernelTransportBeforeCapture(t *testing.T) {
	fake := &fakeSess{transport: session.Kernel, captureRes: plainResult()}
	a := newTestApp(&fakeRuntime{})
	a.sess = fake

	_, err := a.BuildSpec(BuildRequest{Folder: "/export/d", File: "/export/f", ProbeDir: "/export/p"})
	if err == nil || err.Error() != "browse reads need the userspace transport" {
		t.Fatalf("BuildSpec error = %v, want userspace-only refusal", err)
	}
	if fake.gotDir != "" || fake.gotFile != "" {
		t.Fatalf("kernel capture ran with exemplars %q and %q; want zero reads", fake.gotDir, fake.gotFile)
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

// TestBuildSpecCarriesOwners pins the owner pass-through end to end. The Go
// result carries each exemplar's owner ids and per-field states, and the
// BuildResult JSON is decoded into map[string]any — a decode with NO struct
// tags and therefore no case-insensitive key folding — so the wire shape is
// pinned by exact key name (dirOwner, fileOwner; uid, gid, uidState,
// gidState) and every value, for BOTH exemplars including the gids. Ids are
// decimal strings ("" for any non-"ok" field): a float64 JSON number cannot
// hold an int64 id, and a value that arrives as a number decodes to float64
// here, so it fails the string comparison below.
//
// It also pins the normalization: a state the engine did not label "ok" or
// "name" (a Result that never attempted the read leaves the zero value)
// ships as "unavailable", and ids are carried ONLY for "ok" fields so a name
// or a failed read can never display a number.
func TestBuildSpecCarriesOwners(t *testing.T) {
	fake := &fakeSess{captureRes: plainResult()}
	fake.captureRes.DirOwner = speccapture.OwnerInfo{Uid: 1000, Gid: 100, UidState: "ok", GidState: "ok"}
	// The file exemplar's owner is a server-side name; its group is numeric.
	fake.captureRes.FileOwner = speccapture.OwnerInfo{Gid: 101, UidState: "name", GidState: "ok"}
	a := newTestApp(&fakeRuntime{})
	a.sess = fake

	res, err := a.BuildSpec(BuildRequest{Folder: "/d", File: "/f", ProbeDir: "/p"})
	if err != nil {
		t.Fatalf("BuildSpec: %v", err)
	}
	if res.DirOwner.Uid != "1000" || res.DirOwner.Gid != "100" ||
		res.DirOwner.UidState != "ok" || res.DirOwner.GidState != "ok" {
		t.Errorf("DirOwner = %+v, want \"1000\"/\"100\" both ok", res.DirOwner)
	}
	if res.FileOwner.UidState != "name" {
		t.Errorf("FileOwner.UidState = %q, want name", res.FileOwner.UidState)
	}
	if res.FileOwner.Uid != "" {
		t.Errorf("FileOwner.Uid = %q, want \"\": a name field carries no id", res.FileOwner.Uid)
	}
	if res.FileOwner.Gid != "101" || res.FileOwner.GidState != "ok" {
		t.Errorf("FileOwner group = %q/%q, want \"101\"/ok", res.FileOwner.Gid, res.FileOwner.GidState)
	}

	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, ex := range []struct {
		key  string
		want map[string]any
	}{
		{"dirOwner", map[string]any{"uid": "1000", "gid": "100", "uidState": "ok", "gidState": "ok"}},
		{"fileOwner", map[string]any{"uid": "", "gid": "101", "uidState": "name", "gidState": "ok"}},
	} {
		obj, ok := doc[ex.key].(map[string]any)
		if !ok {
			t.Fatalf("BuildResult JSON key %q missing or not an object: %s", ex.key, raw)
		}
		for k, want := range ex.want {
			got, present := obj[k]
			if !present {
				t.Errorf("%s has no exact key %q (wire: %s)", ex.key, k, raw)
				continue
			}
			if got != want {
				t.Errorf("%s.%s = %#v (%T), want %#v", ex.key, k, got, got, want)
			}
		}
		// Exact names only: a re-tagged or folded key must not pass.
		for _, bad := range []string{"Uid", "Gid", "UID", "uidState ", "DirOwner", "FileOwner"} {
			if _, ok := obj[bad]; ok {
				t.Errorf("%s carries wrongly-cased/spaced key %q: %s", ex.key, bad, raw)
			}
		}
	}
	for _, top := range []string{"dirOwner", "fileOwner"} {
		if _, ok := doc[top]; !ok {
			t.Errorf("BuildResult JSON missing %q: %s", top, raw)
		}
	}

	// Normalization: a Result whose owner read never ran (zero OwnerInfo)
	// ships every field as "unavailable" with an empty id string, not as an
	// empty word or a zero the frontend would have to guess about.
	zero := toCaptureResult(&speccapture.Result{YAML: []byte("protocol: nfsv4\n")})
	for _, o := range []OwnerInfo{zero.DirOwner, zero.FileOwner} {
		if o.UidState != "unavailable" || o.GidState != "unavailable" {
			t.Errorf("zero-value owner states = %+v, want all unavailable", o)
		}
		if o.Uid != "" || o.Gid != "" {
			t.Errorf("zero-value owner ids = %+v, want both \"\"", o)
		}
	}
	// An "ok" state keeps its id as a decimal string; a "name" state drops
	// even a bogus number (never invent an id, never ship the -1 sentinel).
	dropped := toOwnerInfo(speccapture.OwnerInfo{Uid: -1, Gid: 5, UidState: "name", GidState: "ok"})
	if dropped.Uid != "" || dropped.Gid != "5" {
		t.Errorf("dropped = %+v, want uid \"\" (name field) and gid \"5\" kept (ok field)", dropped)
	}
}

// TestBuildSpecOwnerIDsAreExactDecimalStrings: an int64 id beyond float64's
// exact-integer range must cross the Go->JS boundary losslessly. The wire
// value is pinned as the decimal STRING, digit for digit, via the tagless
// map[string]any decode (a JSON number would decode to a rounded float64
// and fail the string comparison; the raw bytes are checked too, since only
// there is "9007199254740993" vs its rounded print distinguishable).
func TestBuildSpecOwnerIDsAreExactDecimalStrings(t *testing.T) {
	fake := &fakeSess{captureRes: plainResult()}
	fake.captureRes.DirOwner = speccapture.OwnerInfo{Uid: 9007199254740993, Gid: 9007199254740995, UidState: "ok", GidState: "ok"}
	fake.captureRes.FileOwner = speccapture.OwnerInfo{Gid: 9223372036854775807, UidState: "name", GidState: "ok"}
	a := newTestApp(&fakeRuntime{})
	a.sess = fake

	res, err := a.BuildSpec(BuildRequest{Folder: "/d", File: "/f", ProbeDir: "/p"})
	if err != nil {
		t.Fatalf("BuildSpec: %v", err)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, ex := range []struct {
		key  string
		want map[string]any
	}{
		{"dirOwner", map[string]any{"uid": "9007199254740993", "gid": "9007199254740995", "uidState": "ok", "gidState": "ok"}},
		{"fileOwner", map[string]any{"uid": "", "gid": "9223372036854775807", "uidState": "name", "gidState": "ok"}},
	} {
		obj, ok := doc[ex.key].(map[string]any)
		if !ok {
			t.Fatalf("%s not an object: %s", ex.key, raw)
		}
		for k, want := range ex.want {
			if obj[k] != want {
				t.Errorf("%s.%s = %#v (%T), want %#v: %s", ex.key, k, obj[k], obj[k], want, raw)
			}
		}
	}
	// The raw JSON spells the ids as quoted decimal strings — not bare (and
	// silently rounded) numbers.
	for _, want := range []string{`"uid":"9007199254740993"`, `"gid":"9007199254740995"`, `"gid":"9223372036854775807"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("BuildResult JSON lacks %s: %s", want, raw)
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

func TestBuildSpecFailedCaptureProofEndsBrowseProof(t *testing.T) {
	for _, proofErr := range []error{auditproof.ErrAuditPrivilege, auditproof.ErrAuditNotRetained} {
		t.Run(proofErr.Error(), func(t *testing.T) {
			fake := &fakeSess{root: "/export", captureErr: proofErr}
			a := browseTestApp(t, fake)
			proveForTest(t, a, "/export/p")

			_, err := a.BuildSpec(BuildRequest{Folder: "/export/d", File: "/export/f", ProbeDir: "/export/p"})
			if !errors.Is(err, proofErr) {
				t.Fatalf("BuildSpec error = %v, want %v", err, proofErr)
			}
			if fake.gotOpts.ProbeDir != "/export/p" || fake.gotOpts.WithDACL || fake.gotOpts.AcceptUnprovenRead {
				t.Fatalf("BuildSpec options = %+v, want probe with both unsafe options off", fake.gotOpts)
			}
			if proof := proofForTest(a); proof != nil {
				t.Fatalf("browse proof survived failed capture proof: %+v", proof)
			}
			if _, err := a.ReadObject("/export/p/f"); !errors.Is(err, errNoProof) {
				t.Fatalf("ReadObject error = %v, want errNoProof", err)
			}
			if got := fake.reads.Load(); got != 0 {
				t.Fatalf("fake ACL reads = %d, want 0", got)
			}
		})
	}
}

func TestBuildSpecAuditCleanupLossRevokesProofAndDetaches(t *testing.T) {
	fake := &fakeSess{
		root:       "/export",
		captureErr: errors.Join(auditproof.ErrAuditPrivilege, session.ErrSessionLost),
	}
	rt := &fakeRuntime{}
	a := newTestApp(rt)
	a.sess = fake
	proveForTest(t, a, "/export/p")

	_, err := a.BuildSpec(BuildRequest{Folder: "/export/d", File: "/export/f", ProbeDir: "/export/p"})
	if !errors.Is(err, auditproof.ErrAuditPrivilege) || !errors.Is(err, session.ErrSessionLost) {
		t.Fatalf("BuildSpec error = %v, want both audit rejection and session loss", err)
	}
	if proof := proofForTest(a); proof != nil {
		t.Fatalf("browse proof survived audit rejection with cleanup loss: %+v", proof)
	}
	if a.sess != nil || !fake.wasClosed() {
		t.Fatalf("lost capture session was not detached and closed: sess=%v closed=%v", a.sess, fake.wasClosed())
	}
	if got := rt.countEvents("session:lost"); got != 1 {
		t.Fatalf("session:lost events = %d, want 1", got)
	}
}

func TestCaptureRevocationInvalidatesOutstandingProofInstallation(t *testing.T) {
	fake := &fakeSess{
		root:          "/export",
		captureErr:    auditproof.ErrAuditNotRetained,
		proveBlockDir: "/export/pending",
		proveStarted:  make(chan struct{}),
		proveGate:     make(chan struct{}),
	}
	a := browseTestApp(t, fake)
	proveDone := make(chan error, 1)
	go func() {
		_, err := a.ProveReads("/export/pending")
		proveDone <- err
	}()
	waitBrowseSignal(t, fake.proveStarted, "ProveReads did not park before installation")

	if _, err := a.BuildSpec(BuildRequest{Folder: "/export/d", File: "/export/f", ProbeDir: "/export/p"}); !errors.Is(err, auditproof.ErrAuditNotRetained) {
		close(fake.proveGate)
		t.Fatalf("BuildSpec error = %v, want ErrAuditNotRetained", err)
	}
	close(fake.proveGate)
	select {
	case err := <-proveDone:
		if !errors.Is(err, errNoProof) {
			t.Errorf("proof installation after revocation error = %v, want errNoProof", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ProveReads did not return")
	}
	if proof := proofForTest(a); proof != nil {
		t.Fatalf("proof installed after capture revocation: %+v", proof)
	}
}

func TestBuildSpecFailedCaptureRevokesBeforeQueuedReadAdmission(t *testing.T) {
	fake := &fakeSess{
		root:                "/export",
		captureErr:          auditproof.ErrAuditNotRetained,
		captureStarted:      make(chan struct{}),
		captureGate:         make(chan struct{}),
		captureReadAdmitted: make(chan struct{}),
		readView:            speccapture.ObjectView{Kind: transport.KindRegular},
	}
	a := browseTestApp(t, fake)
	proveForTest(t, a, "/export/p")

	captureDone := make(chan error, 1)
	go func() {
		_, err := a.BuildSpec(BuildRequest{Folder: "/export/d", File: "/export/f", ProbeDir: "/export/p"})
		captureDone <- err
	}()
	select {
	case <-fake.captureStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("BuildSpec capture did not park")
	}

	validated := make(chan struct{})
	originalHook := readValidatedHook
	readValidatedHook = func() { close(validated) }
	t.Cleanup(func() { readValidatedHook = originalHook })
	readDone := make(chan error, 1)
	go func() {
		_, err := a.ReadObject("/export/p/f")
		readDone <- err
	}()
	select {
	case <-validated:
	case <-time.After(5 * time.Second):
		t.Fatal("queued ReadObject did not pass initial proof validation")
	}
	close(fake.captureGate)

	select {
	case err := <-readDone:
		if !errors.Is(err, errNoProof) {
			t.Fatalf("queued ReadObject error = %v, want errNoProof", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("queued ReadObject did not return")
	}
	select {
	case err := <-captureDone:
		if !errors.Is(err, auditproof.ErrAuditNotRetained) {
			t.Fatalf("BuildSpec error = %v, want ErrAuditNotRetained", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("BuildSpec did not return")
	}
	if got := fake.aclReads.Load(); got != 0 {
		t.Fatalf("queued read GetACL calls = %d, want 0", got)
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
	for _, name := range []string{"yaml", "dirAces", "fileAces", "dirSacl", "fileSacl", "dirMode", "fileMode", "dirOwner", "fileOwner", "hasSacl", "keepsDacl", "notes", "identity", "daclOnly", "refusal"} {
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
