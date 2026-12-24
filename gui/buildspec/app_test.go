package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/auditproof"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/platform"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/run"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/scan"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/session"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/speccapture"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// fakeRuntime is a runtimeSeam for tests, recording emitted events and
// scripting dialog results. Events can arrive from a background scan goroutine,
// so recording and reading both take mu; eventNames/payload use them.
type fakeRuntime struct {
	mu       sync.Mutex
	events   []string
	payloads map[string][][]interface{}
	savePath string
	saveErr  error
	dirPath  string
	dirErr   error
	filePath string
	fileErr  error

	// emitGate, when set (parkEmit), makes the next emit of that event name
	// pause BEFORE recording: it signals emitParked and waits for emitGo. That
	// reproduces the window between "the operation announced its completion"
	// and "the operation released the slot" -- exactly where a frontend
	// reacting to the event used to meet a busy refusal. The channels are set
	// at construction; the gate itself is guarded by mu.
	emitGate   string
	emitParked chan string
	emitGo     chan struct{}
}

func (f *fakeRuntime) parkEmit(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.emitGate = name
}

func (f *fakeRuntime) gateFor(name string) (chan string, chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.emitGate != name || f.emitParked == nil {
		return nil, nil
	}
	return f.emitParked, f.emitGo
}

func (f *fakeRuntime) EventsEmit(ctx context.Context, name string, data ...interface{}) {
	if parked, goCh := f.gateFor(name); parked != nil {
		parked <- name
		<-goCh
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, name)
	if f.payloads == nil {
		f.payloads = map[string][][]interface{}{}
	}
	f.payloads[name] = append(f.payloads[name], data)
}

func (f *fakeRuntime) eventNames() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.events...)
}

// lastPayload returns the data of the most recent event named name, waiting up
// to 15s for one to arrive (a scan reports from its own goroutine).
func (f *fakeRuntime) lastPayload(t *testing.T, name string) interface{} {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		f.mu.Lock()
		ems := f.payloads[name]
		f.mu.Unlock()
		if len(ems) > 0 && len(ems[len(ems)-1]) > 0 {
			return ems[len(ems)-1][0]
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %q event within 15s; events=%v", name, f.eventNames())
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func (f *fakeRuntime) countEvents(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, e := range f.events {
		if e == name {
			n++
		}
	}
	return n
}

func (f *fakeRuntime) SaveFileDialog(ctx context.Context, options wailsruntime.SaveDialogOptions) (string, error) {
	return f.savePath, f.saveErr
}

func (f *fakeRuntime) OpenDirectoryDialog(ctx context.Context, options wailsruntime.OpenDialogOptions) (string, error) {
	return f.dirPath, f.dirErr
}

func (f *fakeRuntime) OpenFileDialog(ctx context.Context, options wailsruntime.OpenDialogOptions) (string, error) {
	return f.filePath, f.fileErr
}

// fakeSess is a sess for tests. BuildSpec reads only through Capture; the
// revision-4 object browser proves once through ProveReads, then reads one
// object through ReadObject.
type fakeSess struct {
	root                string
	transport           session.Transport
	entries             []session.Entry
	truncated           bool
	listErr             error
	exportsErr          error
	statDirErr          error
	statDirErrs         map[string]error
	statDirCalls        atomic.Int32
	statDirMu           sync.Mutex
	gotStatDir          string
	statDirStarted      chan struct{}
	statDirStartOnce    sync.Once
	statDirGate         chan struct{}
	captureRes          *speccapture.Result
	captureErr          error
	captureMu           sync.Mutex
	captureStarted      chan struct{}
	captureStartOnce    sync.Once
	captureGate         chan struct{}
	captureReadAdmitted chan struct{}
	captureReadOnce     sync.Once
	gotOpts             speccapture.Options
	gotDir              string // exemplar args last passed to Capture
	gotFile             string
	proveErr            error
	proveErrs           map[string]error
	proveBlockDir       string
	proveStarted        chan struct{}
	proveGate           chan struct{}
	probeMu             sync.Mutex
	readCallMu          sync.Mutex
	readView            speccapture.ObjectView
	readErr             error
	gotProbeDir         string
	expired             bool
	proves              atomic.Int32
	reads               atomic.Int32
	aclReads            atomic.Int32
	closeCalls          atomic.Int32  // counted atomically: Close can land from any goroutine
	listGate            chan struct{} // when non-nil, ListDir blocks until it is closed
	readStarted         chan struct{} // when non-nil, closed as ReadObject parks
	readStartOnce       sync.Once
	readGate            chan struct{} // when non-nil, ReadObject blocks until it is closed
}

func (f *fakeSess) wasClosed() bool { return f.closeCalls.Load() > 0 }

func (f *fakeSess) Root() string                 { return f.root }
func (f *fakeSess) Transport() session.Transport { return f.transport }
func (f *fakeSess) ListDir(p string, limit int) ([]session.Entry, bool, error) {
	if f.listGate != nil {
		<-f.listGate
	}
	return f.entries, f.truncated, f.listErr
}
func (f *fakeSess) Exports(ctx context.Context) ([]string, bool, error) {
	return nil, false, f.exportsErr
}
func (f *fakeSess) StatDir(p string) error {
	f.statDirCalls.Add(1)
	f.statDirMu.Lock()
	f.gotStatDir = p
	f.statDirMu.Unlock()
	if f.statDirStarted != nil {
		f.statDirStartOnce.Do(func() { close(f.statDirStarted) })
	}
	if f.statDirGate != nil {
		<-f.statDirGate
	}
	if err := f.statDirErrs[p]; err != nil {
		return err
	}
	return f.statDirErr
}
func (f *fakeSess) signalCaptureReadAdmitted() {
	if f.captureReadAdmitted != nil {
		f.captureReadOnce.Do(func() { close(f.captureReadAdmitted) })
	}
}
func (f *fakeSess) Capture(dir, file string, opts speccapture.Options, onProofFailure func()) (*speccapture.Result, error) {
	f.captureMu.Lock()
	f.gotOpts = opts
	f.gotDir, f.gotFile = dir, file
	if f.captureStarted != nil {
		f.captureStartOnce.Do(func() { close(f.captureStarted) })
	}
	if f.captureGate != nil {
		<-f.captureGate
	}
	if f.captureErr != nil && onProofFailure != nil &&
		(errors.Is(f.captureErr, auditproof.ErrAuditPrivilege) || errors.Is(f.captureErr, auditproof.ErrAuditNotRetained) ||
			errors.Is(f.captureErr, speccapture.ErrProofReplaced)) {
		onProofFailure()
	}
	f.captureMu.Unlock()
	// Model the schedule where a queued read wins admission after the session
	// lock opens but before Capture returns to App.BuildSpec.
	if f.captureReadAdmitted != nil {
		<-f.captureReadAdmitted
	}
	return f.captureRes, f.captureErr
}
func (f *fakeSess) ProveReads(dir string) (auditproof.Proof, speccapture.ProofDomain, error) {
	f.proves.Add(1)
	f.probeMu.Lock()
	f.gotProbeDir = dir
	f.probeMu.Unlock()
	if f.proveBlockDir != "" && dir == f.proveBlockDir {
		close(f.proveStarted)
		<-f.proveGate
	}
	if err := f.proveErrs[dir]; err != nil {
		return auditproof.Proof{}, speccapture.ProofDomain{}, err
	}
	if f.proveErr != nil {
		return auditproof.Proof{}, speccapture.ProofDomain{}, f.proveErr
	}
	return auditproof.Proof{}, speccapture.ProofDomain{FSID: 41}, nil
}
func (f *fakeSess) ReadObject(p string, domain speccapture.ProofDomain, admit func() error) (speccapture.ObjectView, error) {
	f.captureMu.Lock()
	defer f.captureMu.Unlock()
	f.readCallMu.Lock()
	defer f.readCallMu.Unlock()
	f.reads.Add(1)
	if admit != nil {
		if err := admit(); err != nil {
			f.signalCaptureReadAdmitted()
			return speccapture.ObjectView{}, err
		}
	}
	if errors.Is(f.readErr, speccapture.ErrProofReplaced) {
		f.signalCaptureReadAdmitted()
		return speccapture.ObjectView{}, f.readErr
	}
	f.aclReads.Add(1)
	f.signalCaptureReadAdmitted()
	if f.readStarted != nil {
		f.readStartOnce.Do(func() { close(f.readStarted) })
	}
	if f.readGate != nil {
		<-f.readGate
	}
	return f.readView, f.readErr
}
func (f *fakeSess) Expired() bool { return f.expired }
func (f *fakeSess) Close() error  { f.closeCalls.Add(1); return nil }

func newTestApp(rt *fakeRuntime) *App {
	return &App{rt: rt, ctx: context.Background(), emitCtx: context.Background(), now: time.Now}
}

func TestCapabilities(t *testing.T) {
	orig := caps
	origVersion := version
	defer func() { caps = orig; version = origVersion }()

	caps = platform.Capabilities{OS: "linux", KernelTransport: true, CredentialFromProcess: true}
	version = "1.2.3"

	a := newTestApp(&fakeRuntime{})
	got := a.Capabilities()
	if got.OS != "linux" || !got.KernelTransport || !got.CredentialFromProcess || got.Version != "1.2.3" {
		t.Fatalf("unexpected capabilities: %+v", got)
	}
}

func withFakeConnect(t *testing.T, fake *fakeSess) {
	t.Helper()
	origConnect := connect
	connect = func(ctx context.Context, req session.ConnectRequest, idle time.Duration, now func() time.Time) (sess, error) {
		fake.transport = req.Transport
		return fake, nil
	}
	t.Cleanup(func() { connect = origConnect })
}

func TestConnectBuildsNilAuthWhenNothingTypedAndCredentialFromProcess(t *testing.T) {
	origCaps := caps
	defer func() { caps = origCaps }()
	caps = platform.Capabilities{CredentialFromProcess: true}

	fake := &fakeSess{root: "/export"}
	origConnect := connect
	var gotAuth *nfs41.AuthSys
	connect = func(ctx context.Context, req session.ConnectRequest, idle time.Duration, now func() time.Time) (sess, error) {
		gotAuth = req.Auth
		return fake, nil
	}
	defer func() { connect = origConnect }()

	a := newTestApp(&fakeRuntime{})
	res, err := a.Connect(ConnectRequest{Transport: "userspace", Server: "s", Export: "e", AuthUid: testConnectUID(), AuthGid: testConnectGID()})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if runtime.GOOS == "windows" {
		if gotAuth == nil {
			t.Fatal("Windows requires an explicit uid/gid, got nil Auth")
		}
		if gotAuth.UID != 1001 || gotAuth.GID != 1001 {
			t.Fatalf("Windows fixture identity = uid %d, gid %d; want 1001, 1001", gotAuth.UID, gotAuth.GID)
		}
	} else if gotAuth != nil {
		t.Fatalf("expected nil Auth with nothing typed, got %+v", gotAuth)
	}
	if res.Root != "/export" {
		t.Fatalf("unexpected root: %q", res.Root)
	}
}

func TestConnectRefusesMissingUidGidWhenNoProcessCredential(t *testing.T) {
	origCaps := caps
	defer func() { caps = origCaps }()
	caps = platform.Capabilities{CredentialFromProcess: false}

	a := newTestApp(&fakeRuntime{})
	_, err := a.Connect(ConnectRequest{Transport: "userspace", Server: "s", Export: "e", AuthUid: testConnectUID(), AuthGid: testConnectGID()})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if got := err.Error(); got == "" {
		t.Fatalf("expected non-empty error message")
	}
}

func TestConnectClosesPreviousSession(t *testing.T) {
	origCaps := caps
	defer func() { caps = origCaps }()
	caps = platform.Capabilities{CredentialFromProcess: true}

	prev := &fakeSess{root: "/old"}
	next := &fakeSess{root: "/new"}
	origConnect := connect
	first := true
	connect = func(ctx context.Context, req session.ConnectRequest, idle time.Duration, now func() time.Time) (sess, error) {
		if first {
			first = false
			return prev, nil
		}
		return next, nil
	}
	defer func() { connect = origConnect }()

	a := newTestApp(&fakeRuntime{})
	if _, err := a.Connect(ConnectRequest{Transport: "userspace", Server: "s", Export: "e", AuthUid: testConnectUID(), AuthGid: testConnectGID()}); err != nil {
		t.Fatalf("first connect: %v", err)
	}
	if _, err := a.Connect(ConnectRequest{Transport: "userspace", Server: "s", Export: "e", AuthUid: testConnectUID(), AuthGid: testConnectGID()}); err != nil {
		t.Fatalf("second connect: %v", err)
	}
	if !prev.wasClosed() {
		t.Fatal("expected previous session to be closed")
	}
	if n := prev.closeCalls.Load(); n != 1 {
		t.Fatalf("previous session closed %d times, want exactly 1", n)
	}
	if next.wasClosed() {
		t.Fatal("the newly installed session must not be closed")
	}
}

func TestListDirMapsEntriesAndPassesLimit(t *testing.T) {
	fake := &fakeSess{
		entries: []session.Entry{
			{Name: "a", IsDir: true},
			{Name: "b.txt", IsSymlink: true},
		},
		truncated: true,
	}
	a := newTestApp(&fakeRuntime{})
	a.sess = fake

	res, err := a.ListDir("/x", 10)
	if err != nil {
		t.Fatalf("ListDir: %v", err)
	}
	if !res.Truncated {
		t.Fatal("expected truncated true")
	}
	if len(res.Entries) != 2 || res.Entries[0].Name != "a" || !res.Entries[0].IsDir {
		t.Fatalf("unexpected entries: %+v", res.Entries)
	}
	if !res.Entries[1].IsSymlink {
		t.Fatalf("expected entry 1 symlink")
	}
}

// TestCaptureMapsResult pins the speccapture → JSON mapping. It runs through
// BuildSpec, the flow's only capture path (the legacy App.Capture binding was
// removed with the single-screen UI); the embedded CaptureResult carries the
// same fields the old binding returned.
func TestCaptureMapsResult(t *testing.T) {
	fake := &fakeSess{
		captureRes: &speccapture.Result{
			DirACEs:  []string{"d1"},
			FileACEs: []string{"f1"},
			YAML:     []byte("rules: []\n"),
			Identity: speccapture.IdentityReport{
				Special: 1, Named: 2, NumericUser: 3, NumericGroup: 4,
				SACL: speccapture.KindCounts{Special: 1},
				Principals: []speccapture.Principal{
					{Who: "9224117", Group: true, Kind: speccapture.KindNumericGroup, DirDACL: true, FileDACL: true},
					{Who: "EVERYONE@", Kind: speccapture.KindSpecial, DirSACL: true},
				},
			},
		},
	}
	a := newTestApp(&fakeRuntime{})
	a.sess = fake

	built, err := a.BuildSpec(BuildRequest{Folder: "/d", File: "/f", ProbeDir: "/p"})
	if err != nil {
		t.Fatalf("BuildSpec: %v", err)
	}
	res := built.CaptureResult
	if res.Yaml != "rules: []\n" || len(res.DirAces) != 1 || len(res.FileAces) != 1 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if res.Identity.Special != 1 || res.Identity.Named != 2 || res.Identity.NumericUser != 3 || res.Identity.NumericGroup != 4 {
		t.Fatalf("unexpected identity: %+v", res.Identity)
	}
	if res.Identity.Sacl.Special != 1 || len(res.Identity.Principals) != 2 {
		t.Fatalf("SACL counts or principals not mapped: %+v", res.Identity)
	}
	if p := res.Identity.Principals[0]; p.Who != "9224117" || !p.Group || p.Kind != "numeric group" || p.Where != "directory DACL, file DACL" {
		t.Fatalf("principal 0 = %+v", p)
	}
}

func TestListDirSessionLostEmitsAndNilsSession(t *testing.T) {
	fake := &fakeSess{listErr: session.ErrSessionLost}
	rt := &fakeRuntime{}
	a := newTestApp(rt)
	a.sess = fake

	_, err := a.ListDir("/x", 10)
	if !errors.Is(err, session.ErrSessionLost) {
		t.Fatalf("expected ErrSessionLost, got %v", err)
	}
	if a.sess != nil {
		t.Fatal("expected session to be nilled")
	}
	found := false
	for _, e := range rt.events {
		if e == "session:lost" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected session:lost event, got %v", rt.events)
	}
}

func TestSaveSpecRefusesExistingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "spec.yaml")
	if err := os.WriteFile(path, []byte("existing"), 0644); err != nil {
		t.Fatal(err)
	}
	rt := &fakeRuntime{savePath: path}
	a := newTestApp(rt)

	_, err := a.SaveSpec("new content", "spec.yaml")
	if err == nil {
		t.Fatal("expected error for existing file")
	}
}

func TestSaveSpecWritesNewFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "spec.yaml")
	rt := &fakeRuntime{savePath: path}
	a := newTestApp(rt)

	res, err := a.SaveSpec("content", "spec.yaml")
	if err != nil {
		t.Fatalf("SaveSpec: %v", err)
	}
	if res.Path != path {
		t.Fatalf("unexpected path: %q", res.Path)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0644 {
		t.Fatalf("unexpected mode: %v", info.Mode())
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "content" {
		t.Fatalf("unexpected content: %q", got)
	}
}

func TestSaveSpecCancelledReturnsEmptyPathWithoutWriting(t *testing.T) {
	rt := &fakeRuntime{savePath: ""}
	a := newTestApp(rt)

	res, err := a.SaveSpec("content", "spec.yaml")
	if err != nil {
		t.Fatalf("SaveSpec: %v", err)
	}
	if res.Path != "" {
		t.Fatalf("expected empty path, got %q", res.Path)
	}
}

func TestChooseScratchRefusedOnUserspace(t *testing.T) {
	fake := &fakeSess{transport: session.Userspace}
	a := newTestApp(&fakeRuntime{})
	a.sess = fake

	_, err := a.ChooseScratch()
	if err == nil {
		t.Fatal("expected error on userspace transport")
	}
}

func TestIdleTickerEmitsSessionLost(t *testing.T) {
	fake := &fakeSess{expired: true}
	rt := &fakeRuntime{}
	a := newTestApp(rt)
	a.sess = fake

	a.tick()

	if a.sess != nil {
		t.Fatal("expected session to be nilled after idle tick")
	}
	if !fake.wasClosed() {
		t.Fatal("expected session to be closed")
	}
	found := false
	for _, e := range rt.events {
		if e == "session:lost" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected session:lost event, got %v", rt.events)
	}
}

// TestBuildSpecMapsSaclAndNeverAsksUnsafeOptions replaces the old
// Capture/Verify option-forwarding test: the bindings that could ask for
// --with-dacl or an unproven read are removed, and BuildSpec — the only
// capture path — must map the audit fields through (the refusal still hands
// the spec back) while NEVER forwarding WithDACL or AcceptUnprovenRead to the
// session. The refusal side of an audit result is pinned in build_test.go.
func TestBuildSpecMapsSaclAndNeverAsksUnsafeOptions(t *testing.T) {
	fake := &fakeSess{
		captureRes: &speccapture.Result{
			DirSACL:   []string{"U:fdS:EVERYONE@:wadD"},
			KeepsDACL: true,
			YAML:      []byte("rules: []\n"),
		},
	}
	a := newTestApp(&fakeRuntime{})
	a.sess = fake

	res, err := a.BuildSpec(BuildRequest{Folder: "/d", File: "/f", ProbeDir: "/p"})
	if err != nil {
		t.Fatalf("BuildSpec: %v", err)
	}
	if !res.HasSacl || !res.KeepsDacl || len(res.DirSacl) != 1 {
		t.Fatalf("SACL fields not mapped: %+v", res)
	}
	if fake.gotOpts.WithDACL {
		t.Fatal("BuildSpec passed WithDACL=true")
	}
	if fake.gotOpts.AcceptUnprovenRead {
		t.Fatal("BuildSpec passed AcceptUnprovenRead=true; the probe folder is the proof")
	}
}

// The GUI's plan is the CLI's: the same bytes as build-spec --sacl-plan's
// golden file, apart from the source path it records.
func TestSaclPlanMatchesCLIGolden(t *testing.T) {
	path := filepath.Join("..", "..", "cmd", "build_spec", "testdata", "saclplan.yaml")
	a := newTestApp(&fakeRuntime{filePath: path})

	res, err := a.SaclPlan()
	if err != nil {
		t.Fatalf("SaclPlan: %v", err)
	}
	want, err := os.ReadFile(filepath.Join("..", "..", "cmd", "build_spec", "testdata", "saclplan.golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	src, _ := json.Marshal(path)
	got := strings.Replace(res.JSON, `"source": `+string(src), `"source": "testdata/saclplan.yaml"`, 1)
	if w := strings.ReplaceAll(string(want), "\r\n", "\n"); got != w {
		t.Errorf("plan differs from the CLI golden file:\n--- got\n%s\n--- want\n%s", got, w)
	}
	if res.SpecPath != path || res.Rules != 4 {
		t.Errorf("SpecPath=%q Rules=%d", res.SpecPath, res.Rules)
	}
	if strings.Join(res.Refused, ",") != "rule[2],rule[3]" {
		t.Errorf("Refused = %v, want [rule[2] rule[3]]", res.Refused)
	}
}

func TestSaclPlanCancelledAndInvalid(t *testing.T) {
	a := newTestApp(&fakeRuntime{})
	if res, err := a.SaclPlan(); err != nil || res.SpecPath != "" {
		t.Fatalf("cancelled: res=%+v err=%v", res, err)
	}
	bad := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(bad, []byte("protocol: nfsv4\nrules: [\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	a = newTestApp(&fakeRuntime{filePath: bad})
	if _, err := a.SaclPlan(); err == nil {
		t.Fatal("expected an error for an invalid spec")
	}
}

func TestSavePlanRefusesExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plan.json")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := newTestApp(&fakeRuntime{savePath: path})
	if _, err := a.SavePlan("{}\n", "plan.json"); err == nil {
		t.Fatal("expected refusal to overwrite")
	}
	if b, _ := os.ReadFile(path); string(b) != "old" {
		t.Fatalf("existing file changed: %q", b)
	}
}

// ---------------------------------------------------------------------------
// Scan: in-memory transport fixtures (the internal/scan fakes are unexported
// and live in another module, so this package carries its own small copy) plus
// the StartScan/CancelScan/LastScan tests.
// ---------------------------------------------------------------------------

const scanSpecYAML = "protocol: posix\ndefault:\n  mode: \"0755\"\nrules:\n" +
	"  - match:\n      type: directory\n    mode: \"0755\"\n" +
	"  - match:\n      type: file\n    mode: \"0644\"\n"

// scanTree is a portable in-memory transport.Transport. A path in `denied`
// fails its ReadDir with permission denied (an unreadable subtree); onRead,
// when set, fires under no lock after each ReadDir with the running count so a
// test can gate or cancel the walk mid-tree.
type scanTree struct {
	root   string
	dirs   map[string][]transport.Dirent
	attrs  map[string]transport.Attr
	denied map[string]error

	mu     sync.Mutex
	reads  int
	onRead func(n int)
}

func (f *scanTree) Root() (transport.Ref, error) { return transport.Ref{Path: f.root}, nil }

func (f *scanTree) ReadDir(r transport.Ref) ([]transport.Dirent, error) {
	f.mu.Lock()
	f.reads++
	n := f.reads
	hook := f.onRead
	f.mu.Unlock()
	if hook != nil {
		hook(n)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err, ok := f.denied[r.Path]; ok {
		return nil, err
	}
	ents, ok := f.dirs[r.Path]
	if !ok {
		return nil, fmt.Errorf("scanTree: no such directory: %s", r.Path)
	}
	return ents, nil
}

func (f *scanTree) ReadDirSetACL(ref transport.Ref, acl []byte) ([]transport.Dirent, bool, error) {
	ents, err := f.ReadDir(ref)
	if err != nil {
		return nil, false, err
	}
	return ents, len(acl) > 0, nil
}

func (f *scanTree) Stat(r transport.Ref) (transport.Attr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.attrs[r.Path]
	if !ok {
		return transport.Attr{}, fmt.Errorf("scanTree: no attrs for %s", r.Path)
	}
	return a, nil
}

func (f *scanTree) SetACL(transport.Ref, []byte) error   { return nil }
func (f *scanTree) GetACL(transport.Ref) ([]byte, error) { return nil, nil }
func (f *scanTree) GetACLBatch(refs []transport.Ref) ([][]byte, error) {
	return make([][]byte, len(refs)), nil
}
func (f *scanTree) Chmod(transport.Ref, uint32) error   { return nil }
func (f *scanTree) Chown(transport.Ref, int, int) error { return nil }
func (f *scanTree) Close() error                        { return nil }
func (f *scanTree) ProbeTarget(transport.Ref) (transport.Ref, bool, func() error, error) {
	return transport.Ref{Path: f.root + "/probe"}, true, func() error { return nil }, nil
}

type scanTreeOpts struct {
	dirs       int
	files      int
	deniedDir  string
	mismatchAt string
	onRead     func(int)
}

func buildScanTree(o scanTreeOpts) *scanTree {
	const root = "/root"
	f := &scanTree{
		root:  root,
		dirs:  map[string][]transport.Dirent{},
		attrs: map[string]transport.Attr{root: {Mode: 0o755, IsDir: true, Kind: transport.KindDirectory, FSID: 7}},
	}
	rootEnts := make([]transport.Dirent, 0, o.dirs)
	for d := 0; d < o.dirs; d++ {
		dirPath := fmt.Sprintf("%s/d%04d", root, d)
		rootEnts = append(rootEnts, transport.Dirent{
			Name: fmt.Sprintf("d%04d", d), Ref: transport.Ref{Path: dirPath},
			IsDir: true, AttrsKnown: true, Mode: 0o755, FSID: 7,
		})
		children := make([]transport.Dirent, o.files)
		for i := 0; i < o.files; i++ {
			filePath := fmt.Sprintf("%s/f%03d", dirPath, i)
			mode := uint32(0o644)
			if filePath == o.mismatchAt {
				mode = 0o600
			}
			children[i] = transport.Dirent{
				Name: fmt.Sprintf("f%03d", i), Ref: transport.Ref{Path: filePath},
				AttrsKnown: true, Mode: mode, FSID: 7,
			}
		}
		f.dirs[dirPath] = children
		f.attrs[dirPath] = transport.Attr{Mode: 0o755, IsDir: true, Kind: transport.KindDirectory, FSID: 7}
	}
	f.dirs[root] = rootEnts
	if o.deniedDir != "" {
		f.denied = map[string]error{o.deniedDir: os.ErrPermission}
	}
	f.onRead = o.onRead
	return f
}

// recordingScanTransport flags every mutating transport operation, so a scan
// that wrote anything fails the test cleanly instead of crashing a worker.
type recordingScanTransport struct {
	transport.Transport
	mu     sync.Mutex
	writes int
	reads  int
	ops    []string
}

func (r *recordingScanTransport) noteWrite(op string) {
	r.mu.Lock()
	r.writes++
	r.ops = append(r.ops, op)
	r.mu.Unlock()
}

func (r *recordingScanTransport) SetACL(ref transport.Ref, acl []byte) error {
	r.noteWrite("SetACL")
	return r.Transport.SetACL(ref, acl)
}
func (r *recordingScanTransport) Chmod(ref transport.Ref, mode uint32) error {
	r.noteWrite("Chmod")
	return r.Transport.Chmod(ref, mode)
}
func (r *recordingScanTransport) Chown(ref transport.Ref, uid, gid int) error {
	r.noteWrite("Chown")
	return r.Transport.Chown(ref, uid, gid)
}
func (r *recordingScanTransport) ProbeTarget(ref transport.Ref) (transport.Ref, bool, func() error, error) {
	r.noteWrite("ProbeTarget")
	return r.Transport.ProbeTarget(ref)
}
func (r *recordingScanTransport) ReadDirSetACL(ref transport.Ref, acl []byte) ([]transport.Dirent, bool, error) {
	if len(acl) > 0 {
		r.noteWrite("ReadDirSetACL")
	}
	return r.Transport.ReadDirSetACL(ref, acl)
}
func (r *recordingScanTransport) ReadDir(ref transport.Ref) ([]transport.Dirent, error) {
	r.mu.Lock()
	r.reads++
	r.mu.Unlock()
	return r.Transport.ReadDir(ref)
}
func (r *recordingScanTransport) offending() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.ops...)
}
func (r *recordingScanTransport) readCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reads
}

// withScanStateDir points the persisted-report directory at a tempdir.
func withScanStateDir(t *testing.T) string {
	t.Helper()
	orig := scanStateDir
	dir := t.TempDir()
	scanStateDir = func() string { return dir }
	t.Cleanup(func() { scanStateDir = orig })
	return dir
}

// withScanTransport routes the App's scanFn through the real engine while
// injecting tr as scan.Request.Transport -- scan's documented seam, so run.Run
// walks the in-memory tree and never dials a server.
func withScanTransport(t *testing.T, tr transport.Transport) {
	t.Helper()
	orig := scanFn
	scanFn = func(ctx context.Context, req scan.Request, progress func(run.Progress), now func() time.Time) (scan.Report, error) {
		req.Transport = tr
		return scan.Scan(ctx, req, progress, now)
	}
	t.Cleanup(func() { scanFn = orig })
}

// connectedScanApp returns an App bound to a userspace fake session rooted at
// /root, with the connection identity StartScan snapshots.
func connectedScanApp(rt *fakeRuntime) *App {
	a := newTestApp(rt)
	a.sess = &fakeSess{root: "/root", transport: session.Userspace}
	a.connServer = "array.example.com"
	a.connExport = "/data"
	return a
}

func scanDonePayload(t *testing.T, rt *fakeRuntime) ScanDone {
	t.Helper()
	done, ok := rt.lastPayload(t, "scan:done").(ScanDone)
	if !ok || done.Report == nil {
		t.Fatalf("scan:done payload is not a ScanDone with a Report: %+v", done)
	}
	return done
}

func TestStartScanEmitsProgressDoneAndSavedReportIsReloadable(t *testing.T) {
	withScanStateDir(t)
	withScanTransport(t, buildScanTree(scanTreeOpts{dirs: 3, files: 4}))
	rt := &fakeRuntime{}
	a := connectedScanApp(rt)

	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"}); err != nil {
		t.Fatalf("StartScan: %v", err)
	}
	done := scanDonePayload(t, rt)
	if done.Error != "" {
		t.Fatalf("clean tree should carry no error text: %q", done.Error)
	}
	if done.Report.Verdict != scan.VerdictAllMatch {
		t.Errorf("verdict = %q, want %q", done.Report.Verdict, scan.VerdictAllMatch)
	}
	if !done.Report.Complete {
		t.Errorf("Complete = false on a clean walk: %v", done.Report.Incomplete)
	}
	if rt.countEvents("scan:progress") == 0 {
		t.Errorf("no scan:progress events; saw %v", rt.eventNames())
	}

	res, err := a.LastScan()
	if err != nil || !res.Found {
		t.Fatalf("LastScan = (%+v, %v), want a found report", res, err)
	}
	if res.Report.Verdict != done.Report.Verdict || res.Report.Counts != done.Report.Counts {
		t.Errorf("saved report differs from the event: %+v vs %+v", res.Report, done.Report)
	}
	// The claim is released once the scan unwinds.
	a.scanMu.Lock()
	running := a.scanCancel != nil
	a.scanMu.Unlock()
	if running {
		t.Error("scan claim still held after scan:done")
	}
}

func TestStartScanCountsMatchDirectEngineRun(t *testing.T) {
	withScanStateDir(t)
	mismatch := "/root/d0001/f002"
	withScanTransport(t, buildScanTree(scanTreeOpts{dirs: 4, files: 10, mismatchAt: mismatch}))
	rt := &fakeRuntime{}
	a := connectedScanApp(rt)

	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"}); err != nil {
		t.Fatalf("StartScan: %v", err)
	}
	done := scanDonePayload(t, rt)
	if done.Report.Verdict != scan.VerdictMismatches {
		t.Fatalf("verdict = %q, want %q", done.Report.Verdict, scan.VerdictMismatches)
	}

	// The same tree, walked directly through the engine, is the reference count.
	direct, _ := scan.Scan(context.Background(), scan.Request{
		Root: "/root", SpecYAML: []byte(scanSpecYAML),
		Transport: buildScanTree(scanTreeOpts{dirs: 4, files: 10, mismatchAt: mismatch}),
		Workers:   2,
	}, nil, nil)
	g := done.Report.Counts
	if g.Enumerated != direct.Counts.Enumerated || g.Matched != direct.Counts.Matched ||
		g.Mismatched != direct.Counts.Mismatched || g.Errors != direct.Counts.Errors {
		t.Errorf("GUI counts %+v differ from direct engine counts %+v", g, direct.Counts)
	}
	if g.Mismatched != 1 {
		t.Errorf("Mismatched = %d, want 1", g.Mismatched)
	}
}

func TestStartScanIsReadOnly(t *testing.T) {
	withScanStateDir(t)
	rec := &recordingScanTransport{Transport: buildScanTree(scanTreeOpts{dirs: 5, files: 8})}
	withScanTransport(t, rec)
	rt := &fakeRuntime{}
	a := connectedScanApp(rt)

	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"}); err != nil {
		t.Fatalf("StartScan: %v", err)
	}
	_ = scanDonePayload(t, rt)
	if ops := rec.offending(); len(ops) != 0 {
		t.Errorf("Scan performed mutating transport calls, want none: %v", ops)
	}
	if rec.readCount() == 0 {
		t.Error("recording transport saw no reads, so the run did nothing: the write check proves nothing")
	}
}

func TestStartScanUnreadableSubtreeIsIncomplete(t *testing.T) {
	dir := withScanStateDir(t)
	withScanTransport(t, buildScanTree(scanTreeOpts{dirs: 4, files: 10, deniedDir: "/root/d0002"}))
	rt := &fakeRuntime{}
	a := connectedScanApp(rt)

	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"}); err != nil {
		t.Fatalf("StartScan: %v", err)
	}
	done := scanDonePayload(t, rt)
	if done.Report.Complete {
		t.Errorf("Complete = true despite an unreadable directory: %v", done.Report.Incomplete)
	}
	if done.Report.Verdict != scan.VerdictIncomplete {
		t.Errorf("event verdict = %q, want %q", done.Report.Verdict, scan.VerdictIncomplete)
	}
	if done.Report.Counts.UnreadableDirs < 1 {
		t.Errorf("UnreadableDirs = %d, want >= 1", done.Report.Counts.UnreadableDirs)
	}

	// The saved file carries the same verdict (what a restart will show).
	saved, ok, err := scan.Load(dir)
	if err != nil || !ok {
		t.Fatalf("Load: ok=%v err=%v", ok, err)
	}
	if saved.Verdict != scan.VerdictIncomplete || saved.Complete {
		t.Errorf("saved verdict/complete = %q/%v, want %q/false", saved.Verdict, saved.Complete, scan.VerdictIncomplete)
	}
}

func TestCancelScanStopsRunningScanAndSavesCancelled(t *testing.T) {
	dir := withScanStateDir(t)
	var once sync.Once
	started := make(chan struct{})
	resume := make(chan struct{})
	tr := buildScanTree(scanTreeOpts{dirs: 200, files: 40, onRead: func(n int) {
		if n >= 6 {
			once.Do(func() { close(started) })
			<-resume
		}
	}})
	withScanTransport(t, tr)
	rt := &fakeRuntime{}
	a := connectedScanApp(rt)

	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"}); err != nil {
		t.Fatalf("StartScan: %v", err)
	}
	<-started

	// CancelScan now blocks until the scan has fully drained (engine returned,
	// report saved and emitted). The walk is parked in the gated ReadDir, so
	// let it unblock a beat after the cancel pulls the brake; the engine then
	// returns a cancelled verdict and CancelScan returns.
	go func() {
		time.Sleep(100 * time.Millisecond)
		close(resume)
	}()
	if err := a.CancelScan(); err != nil {
		t.Fatalf("CancelScan: %v", err)
	}
	// By the time CancelScan returned, scan:done was already emitted.
	if rt.countEvents("scan:done") == 0 {
		t.Fatal("CancelScan returned before scan:done was emitted (it must drain)")
	}

	done := scanDonePayload(t, rt)
	if done.Report.Verdict != scan.VerdictCancelled {
		t.Errorf("verdict = %q, want %q", done.Report.Verdict, scan.VerdictCancelled)
	}
	if done.Report.Complete {
		t.Error("Complete = true on a cancelled scan")
	}
	saved, ok, err := scan.Load(dir)
	if err != nil || !ok {
		t.Fatalf("Load: ok=%v err=%v", ok, err)
	}
	if saved.Verdict != scan.VerdictCancelled {
		t.Errorf("saved verdict = %q, want %q", saved.Verdict, scan.VerdictCancelled)
	}
}

// TestCancelScanReturnsOnlyAfterSaveAndEmit pins the drain contract precisely:
// CancelScan must not return until the report is saved AND scan:done emitted.
// The gate parks the walk; once the cancel lands we release it, and the scan's
// save+emit finish the drain. We assert scan:done is present the instant
// CancelScan returns -- the old code returned nil at the brake-pull, so the
// event could still be in flight.
func TestCancelScanReturnsOnlyAfterSaveAndEmit(t *testing.T) {
	withScanStateDir(t)
	var once sync.Once
	started := make(chan struct{})
	resume := make(chan struct{})
	tr := buildScanTree(scanTreeOpts{dirs: 200, files: 40, onRead: func(n int) {
		if n >= 6 {
			once.Do(func() { close(started) })
			<-resume
		}
	}})
	withScanTransport(t, tr)
	rt := &fakeRuntime{}
	a := connectedScanApp(rt)

	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"}); err != nil {
		t.Fatalf("StartScan: %v", err)
	}
	<-started
	go func() {
		time.Sleep(50 * time.Millisecond)
		close(resume)
	}()

	// Instrument save completion: runScan emits scan:done AFTER a successful
	// save, so observing scan:done proves the save step already ran.
	cancelled := make(chan error, 1)
	go func() { cancelled <- a.CancelScan() }()
	select {
	case err := <-cancelled:
		if err != nil {
			t.Fatalf("CancelScan: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("CancelScan did not return after the walk was released")
	}
	if rt.countEvents("scan:done") == 0 {
		t.Fatal("CancelScan returned before the report was saved and emitted")
	}
}

// TestCancelScanWhileFinishingErrors: once the engine has returned (phase
// scanFinishing) but the save+emit drain is still running, CancelScan must
// refuse with errScanFinishing rather than falsely claim it stopped the scan.
func TestCancelScanWhileFinishingErrors(t *testing.T) {
	withScanStateDir(t)
	scanReturned := make(chan struct{})
	saveGate := make(chan struct{})
	var closeOnce sync.Once
	origSave := saveScanReport
	saveScanReport = func(dir string, r scan.Report) error {
		closeOnce.Do(func() { close(scanReturned) })
		<-saveGate
		return origSave(dir, r)
	}
	t.Cleanup(func() { saveScanReport = origSave })
	withScanTransport(t, buildScanTree(scanTreeOpts{dirs: 3, files: 4}))
	rt := &fakeRuntime{}
	a := connectedScanApp(rt)

	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"}); err != nil {
		t.Fatalf("StartScan: %v", err)
	}
	<-scanReturned // engine returned; phase is now scanFinishing, save is parked

	if err := a.CancelScan(); !errors.Is(err, errScanFinishing) {
		t.Fatalf("CancelScan during finishing = %v, want errScanFinishing", err)
	}
	close(saveGate) // let the drain finish so the goroutine unwinds
	_ = scanDonePayload(t, rt)
}

// TestCancelledScanNeverGreenEvenIfEngineRanClean: the engine's own cancel
// check can miss a cancel that lands after it built a clean verdict -- the
// race from the review, where the operator saw "Cancelling" followed by a
// green report. runScan's downgrade is the backstop: whatever scanFn hands
// back, a cancelled scan context forces the verdict to cancelled.
func TestCancelledScanNeverGreenEvenIfEngineRanClean(t *testing.T) {
	dir := withScanStateDir(t)
	origFn := scanFn
	engineDone := make(chan struct{})
	scanFn = func(ctx context.Context, req scan.Request, progress func(run.Progress), now func() time.Time) (scan.Report, error) {
		// Walk "to completion" first, then notice the cancel exactly like a
		// slow engine racing a late button press: ctx is done, yet the report
		// handed back is green.
		<-ctx.Done()
		progress(run.Progress{Elapsed: time.Millisecond})
		close(engineDone)
		return scan.Report{
			Root:     req.Root,
			Complete: true,
			Verdict:  scan.VerdictAllMatch,
		}, nil
	}
	t.Cleanup(func() { scanFn = origFn })
	rt := &fakeRuntime{}
	a := connectedScanApp(rt)

	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"}); err != nil {
		t.Fatalf("StartScan: %v", err)
	}
	if err := a.CancelScan(); err != nil {
		t.Fatalf("CancelScan: %v", err)
	}
	<-engineDone

	done := scanDonePayload(t, rt)
	if done.Report.Verdict == scan.VerdictAllMatch || done.Report.Complete {
		t.Fatalf("a cancelled scan reported green: verdict=%q complete=%v", done.Report.Verdict, done.Report.Complete)
	}
	if done.Report.Verdict != scan.VerdictCancelled {
		t.Errorf("verdict = %q, want %q", done.Report.Verdict, scan.VerdictCancelled)
	}
	var named bool
	for _, r := range done.Report.Incomplete {
		if strings.Contains(r, cancelDowngradeReason) {
			named = true
		}
	}
	if !named {
		t.Errorf("downgraded report does not say why: %v", done.Report.Incomplete)
	}
	saved, ok, err := scan.Load(dir)
	if err != nil || !ok {
		t.Fatalf("saved report missing: ok=%v err=%v", ok, err)
	}
	if saved.Verdict != scan.VerdictCancelled || saved.Complete {
		t.Errorf("saved verdict/complete = %q/%v, want cancelled/false", saved.Verdict, saved.Complete)
	}
	// Progress still flowed while the scan wound down.
	if rt.countEvents("scan:progress") == 0 {
		t.Error("no scan:progress event from the drain phase")
	}
}

func TestStartScanSecondWhileRunningErrors(t *testing.T) {
	withScanStateDir(t)
	var once sync.Once
	started := make(chan struct{})
	resume := make(chan struct{})
	tr := buildScanTree(scanTreeOpts{dirs: 200, files: 40, onRead: func(n int) {
		if n >= 6 {
			once.Do(func() { close(started) })
			<-resume
		}
	}})
	withScanTransport(t, tr)
	rt := &fakeRuntime{}
	a := connectedScanApp(rt)

	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"}); err != nil {
		t.Fatalf("StartScan: %v", err)
	}
	<-started

	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"}); err == nil {
		t.Fatal("second StartScan while one runs should error")
	}

	// Wind the first scan down so no goroutine outlives the test. CancelScan
	// waits for the drain, so it runs beside the release of the blocked read.
	cancelErr := make(chan error, 1)
	go func() { cancelErr <- a.CancelScan() }()
	time.Sleep(50 * time.Millisecond)
	close(resume)
	if err := <-cancelErr; err != nil {
		t.Fatalf("CancelScan: %v", err)
	}
	_ = scanDonePayload(t, rt)
}

func TestStartScanRefusedWithoutSessionOrOnKernel(t *testing.T) {
	withScanStateDir(t)
	a := newTestApp(&fakeRuntime{})
	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"}); err == nil {
		t.Fatal("StartScan with no session should error")
	}

	rt := &fakeRuntime{}
	a = newTestApp(rt)
	a.sess = &fakeSess{root: "/mnt/fb", transport: session.Kernel}
	_, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"})
	if err == nil {
		t.Fatal("StartScan on the kernel transport should error")
	}
	if !strings.Contains(err.Error(), "userspace") {
		t.Errorf("kernel refusal should name the userspace requirement: %v", err)
	}

	// Connected, but no spec: refused with a clear message.
	a = connectedScanApp(rt)
	if _, err := a.StartScan(ScanRequest{}); err == nil {
		t.Fatal("StartScan with an empty spec should error")
	}
}

func TestLastScanSurvivesNewApp(t *testing.T) {
	withScanStateDir(t)
	withScanTransport(t, buildScanTree(scanTreeOpts{dirs: 3, files: 5, mismatchAt: "/root/d0000/f001"}))
	rt := &fakeRuntime{}
	a := connectedScanApp(rt)

	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"}); err != nil {
		t.Fatalf("StartScan: %v", err)
	}
	done := scanDonePayload(t, rt)

	// A brand-new App -- no session, nothing but the state dir -- sees the
	// report: the restart path the frontend calls on startup.
	a2 := newTestApp(&fakeRuntime{})
	res, err := a2.LastScan()
	if err != nil || !res.Found {
		t.Fatalf("LastScan after restart = (%+v, %v), want the saved report", res, err)
	}
	if res.Report.Verdict != done.Report.Verdict || res.Report.Counts != done.Report.Counts {
		t.Errorf("restarted report differs: %+v vs %+v", res.Report.Counts, done.Report.Counts)
	}
	if res.Report.Root != "/root" {
		t.Errorf("report root = %q, want /root", res.Report.Root)
	}

	// No saved scan at all: found=false, no error.
	scanStateDir = func() string { return t.TempDir() }
	res, err = a2.LastScan()
	if err != nil || res.Found {
		t.Fatalf("LastScan with no saved scan = (%+v, %v), want (not found, nil)", res, err)
	}
}

// TestStartScanInvalidSpecSavesAndEmitsIncompleteReport: a spec that will not
// parse used to reach the UI as an empty report (verdict "", zero counts)
// beside an error string, and the empty report was what got persisted for the
// restart view. scan.Scan now returns a populated incomplete report, and
// runScan must save and emit it like any other outcome.
func TestStartScanInvalidSpecSavesAndEmitsIncompleteReport(t *testing.T) {
	dir := withScanStateDir(t)
	rt := &fakeRuntime{}
	a := connectedScanApp(rt)

	if _, err := a.StartScan(ScanRequest{SpecYAML: "protocol: posix\n\tthis is not valid yaml\n", Root: "/root"}); err != nil {
		t.Fatalf("StartScan: %v", err)
	}
	done := scanDonePayload(t, rt)
	if done.Report.Verdict != scan.VerdictIncomplete {
		t.Errorf("emitted verdict = %q, want %q", done.Report.Verdict, scan.VerdictIncomplete)
	}
	if done.Report.Complete {
		t.Error("emitted report Complete = true on a spec that never parsed")
	}
	if done.Report.Root != "/root" || done.Report.Server != "array.example.com" || done.Report.Export != "/data" {
		t.Errorf("report lost the request identity: root=%q server=%q export=%q", done.Report.Root, done.Report.Server, done.Report.Export)
	}
	var named bool
	for _, r := range done.Report.Incomplete {
		if strings.Contains(r, "parse") {
			named = true
		}
	}
	if !named {
		t.Errorf("Incomplete reasons do not name the parse error: %v", done.Report.Incomplete)
	}
	if done.Error == "" {
		t.Error("scan:done Error is empty; the parse failure must be surfaced beside the report")
	}

	// The restart view sees the same incomplete report, not an empty one.
	saved, ok, err := scan.Load(dir)
	if err != nil || !ok {
		t.Fatalf("saved report missing: ok=%v err=%v", ok, err)
	}
	if saved.Verdict != scan.VerdictIncomplete || saved.Complete {
		t.Errorf("saved verdict/complete = %q/%v, want %q/false", saved.Verdict, saved.Complete, scan.VerdictIncomplete)
	}
}

// TestStartScanRefusedExcludeSurfacesReason: run.Run refuses a bad exclude
// pattern before the walk, printing the reason to ErrOut and returning only
// the generic run failure. The saved and emitted report must carry the
// specific "ERROR: ..." line, so the panel says WHY nothing was checked.
func TestStartScanRefusedExcludeSurfacesReason(t *testing.T) {
	dir := withScanStateDir(t)
	withScanTransport(t, buildScanTree(scanTreeOpts{dirs: 2, files: 3}))
	rt := &fakeRuntime{}
	a := connectedScanApp(rt)

	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root", Excludes: []string{"/abs/pattern"}}); err != nil {
		t.Fatalf("StartScan: %v", err)
	}
	done := scanDonePayload(t, rt)
	if done.Report.Verdict != scan.VerdictIncomplete || done.Report.Complete {
		t.Fatalf("verdict/complete = %q/%v, want %q/false", done.Report.Verdict, done.Report.Complete, scan.VerdictIncomplete)
	}
	var inReasons, inProblems bool
	for _, r := range done.Report.Incomplete {
		if strings.HasPrefix(r, "ERROR:") && strings.Contains(r, "absolute exclude pattern") {
			inReasons = true
		}
	}
	for _, p := range done.Report.Problems {
		if strings.HasPrefix(p, "ERROR:") && strings.Contains(p, "absolute exclude pattern") {
			inProblems = true
		}
	}
	if !inReasons {
		t.Errorf("Incomplete reasons lack the ErrOut refusal line: %v", done.Report.Incomplete)
	}
	if !inProblems {
		t.Errorf("Problems lack the ErrOut refusal line: %v", done.Report.Problems)
	}
	if done.Error == "" {
		t.Error("scan:done Error is empty; verdict incomplete with zero enumerated must carry the run error text")
	}
	saved, ok, err := scan.Load(dir)
	if err != nil || !ok {
		t.Fatalf("saved report missing: ok=%v err=%v", ok, err)
	}
	if len(saved.Incomplete) == 0 {
		t.Error("saved report has no incomplete reasons")
	}
}

func TestIdleTickSkippedWhileScanRuns(t *testing.T) {
	rt := &fakeRuntime{}
	a := newTestApp(rt)
	fake := &fakeSess{expired: true, transport: session.Userspace}
	a.sess = fake
	a.scanMu.Lock()
	a.scanPhase = scanRunning
	a.scanCancel = func() {}
	a.scanMu.Unlock()

	a.tick()

	if a.sess == nil {
		t.Fatal("idle tick closed the session while a scan ran")
	}
	if fake.wasClosed() {
		t.Fatal("idle tick closed the session backend while a scan ran")
	}
}

func TestDisconnectCancelsRunningScan(t *testing.T) {
	rt := &fakeRuntime{}
	a := newTestApp(rt)
	a.sess = &fakeSess{root: "/root", transport: session.Userspace}
	var canceled atomic.Bool
	done := make(chan struct{})
	a.scanMu.Lock()
	a.scanPhase = scanRunning
	a.scanDone = done
	a.scanCancel = func() { canceled.Store(true); close(done) }
	a.scanMu.Unlock()

	if err := a.Disconnect(); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	if !canceled.Load() {
		t.Fatal("Disconnect did not cancel the running scan")
	}
}

// TestStartScanNothingComparedWarnsAndSaves: a spec that never compared
// anything must arrive in the event AND the persisted report with the
// nothing-compared verdict and its warning, so the panel (and the restart
// view) render it in warning style, never green.
func TestStartScanNothingComparedWarnsAndSaves(t *testing.T) {
	withScanStateDir(t)
	withScanTransport(t, buildScanTree(scanTreeOpts{dirs: 2, files: 3}))
	rt := &fakeRuntime{}
	a := connectedScanApp(rt)

	const noConstraintSpec = "protocol: posix\ndefault: {}\nrules:\n" +
		"  - match:\n      type: file\n      pattern: \"nomatch-zqx*\"\n    mode: \"0600\"\n"
	if _, err := a.StartScan(ScanRequest{SpecYAML: noConstraintSpec, Root: "/root"}); err != nil {
		t.Fatalf("StartScan: %v", err)
	}
	done := scanDonePayload(t, rt)
	if done.Error != "" {
		t.Errorf("a zero-comparison scan is not a run failure: %q", done.Error)
	}
	if done.Report.Verdict != scan.VerdictNothingCompared {
		t.Errorf("emitted verdict = %q, want %q", done.Report.Verdict, scan.VerdictNothingCompared)
	}
	if len(done.Report.Warnings) == 0 || !strings.Contains(done.Report.Warnings[0], "No objects were compared") {
		t.Errorf("emitted warnings = %v, want the no-comparisons warning", done.Report.Warnings)
	}
	// The report text names the command line equivalent, so a GUI operator
	// and a script driver read one outcome: the same validate exits 4.
	if len(done.Report.Warnings) == 0 || !strings.Contains(done.Report.Warnings[0], "exit 4") {
		t.Errorf("emitted warnings = %v, want the warning to name the command line's exit 4", done.Report.Warnings)
	}
	if done.Report.Counts.NoConstraint == 0 {
		t.Error("NoConstraint count missing from the emitted report")
	}

	res, err := a.LastScan()
	if err != nil || !res.Found || res.Report == nil {
		t.Fatalf("LastScan = (%+v, %v), want the saved report", res, err)
	}
	if res.Report.Verdict != scan.VerdictNothingCompared {
		t.Errorf("saved verdict = %q, want %q", res.Report.Verdict, scan.VerdictNothingCompared)
	}
	if len(res.Report.Warnings) != len(done.Report.Warnings) ||
		(len(res.Report.Warnings) > 0 && res.Report.Warnings[0] != done.Report.Warnings[0]) {
		t.Errorf("saved warnings %v differ from emitted %v", res.Report.Warnings, done.Report.Warnings)
	}
	if res.Report.Counts.NoConstraint != done.Report.Counts.NoConstraint {
		t.Errorf("saved NoConstraint = %d, want %d", res.Report.Counts.NoConstraint, done.Report.Counts.NoConstraint)
	}
}

// TestBlockedListDirDoesNotBlockCancelOrProgress: a ListDir stuck on a slow
// server must not hold a lock the scan's cancel, progress or completion path
// needs.
func TestBlockedListDirDoesNotBlockCancelOrProgress(t *testing.T) {
	withScanStateDir(t)
	var once sync.Once
	started := make(chan struct{})
	resume := make(chan struct{})
	tr := buildScanTree(scanTreeOpts{dirs: 200, files: 40, onRead: func(n int) {
		if n >= 6 {
			once.Do(func() { close(started) })
			<-resume
		}
	}})
	withScanTransport(t, tr)
	rt := &fakeRuntime{}
	a := connectedScanApp(rt)
	gate := make(chan struct{})
	a.mu.Lock()
	fs, ok := a.sess.(*fakeSess)
	a.mu.Unlock()
	if !ok {
		t.Fatal("connectedScanApp must use a *fakeSess")
	}
	fs.listGate = gate

	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"}); err != nil {
		t.Fatalf("StartScan: %v", err)
	}
	<-started

	listDone := make(chan struct{})
	go func() {
		defer close(listDone)
		_, _ = a.ListDir("/", 10)
	}()
	time.Sleep(100 * time.Millisecond) // ListDir is now parked in the fake

	cancelErr := make(chan error, 1)
	go func() { cancelErr <- a.CancelScan() }()
	time.Sleep(50 * time.Millisecond)
	close(resume)
	select {
	case err := <-cancelErr:
		if err != nil {
			t.Fatalf("CancelScan: %v", err)
		}
	case <-time.After(5 * time.Second):
		close(gate)
		t.Fatal("CancelScan blocked behind a ListDir that holds the app lock")
	}
	if rt.countEvents("scan:done") == 0 {
		t.Error("scan:done not emitted while ListDir was blocked")
	}
	close(gate)
	<-listDone
}

// A ListDir that fails with ErrSessionLost AFTER a reconnect belongs to the old
// session: it must not close or clear the new one.
func TestStaleSessionLossDoesNotTouchNewSession(t *testing.T) {
	rt := &fakeRuntime{}
	a := newTestApp(rt)
	old := &fakeSess{root: "/old", transport: session.Userspace, listErr: session.ErrSessionLost, listGate: make(chan struct{})}
	a.sess = old

	errCh := make(chan error, 1)
	go func() {
		_, err := a.ListDir("/", 10)
		errCh <- err
	}()
	time.Sleep(50 * time.Millisecond) // parked in the old session's ListDir

	fresh := &fakeSess{root: "/new", transport: session.Userspace}
	a.mu.Lock()
	a.sess = fresh
	a.mu.Unlock()

	close(old.listGate)
	if err := <-errCh; !errors.Is(err, session.ErrSessionLost) {
		t.Fatalf("ListDir error = %v, want ErrSessionLost", err)
	}
	a.mu.Lock()
	cur := a.sess
	a.mu.Unlock()
	if cur != sess(fresh) {
		t.Fatal("the stale failure detached the new session")
	}
	if fresh.wasClosed() {
		t.Fatal("the stale failure closed the new session")
	}
	if rt.countEvents("session:lost") != 0 {
		t.Error("a stale failure emitted session:lost for the new session")
	}
}

// A StartScan that snapshotted the endpoint before Disconnect must not claim
// the scan slot after it.
func TestStartScanRefusedWhenConnectionChangedBeforeClaim(t *testing.T) {
	withScanStateDir(t)
	rt := &fakeRuntime{}
	a := connectedScanApp(rt)
	gen := a.connGen.Load()
	if err := a.Disconnect(); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	_, err := a.launchScan(context.Background(), gen, &fakeSess{root: "/root", transport: session.Userspace}, ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"}, "array.example.com", "/data", nil)
	if err == nil {
		t.Fatal("launchScan claimed the slot against a connection that was torn down")
	}
	if a.scanActive() {
		t.Fatal("a scan is active after a refused launch")
	}
}

// TestCancelledScanKeepsProbeLeftoverWarning pins the GUI half of the
// ambiguous-probe contract: a scan whose probe CREATE reply was lost carries
// a leftover warning (the directory it did not remove because it could not
// prove was its own). Such a scan is normally cancelled -- that is how the
// reply gets lost -- and runScan's forced downgrade to "cancelled" must not
// swallow the warning: both the emitted scan:done event and the saved
// last-scan.json keep it, so the panel and the restart view name the path an
// operator must delete by hand. The engine here races the cancel exactly
// like TestCancelledScanNeverGreenEvenIfEngineRanClean, returning a green
// verdict plus the warning after ctx is done.
func TestCancelledScanKeepsProbeLeftoverWarning(t *testing.T) {
	dir := withScanStateDir(t)
	origFn := scanFn
	engineDone := make(chan struct{})
	const warn = "WARNING: probe directory /share/data/.permissionreset-probe-" +
		"00000000000000000000000000000000 may have been left behind by an interrupted probe; " +
		"it was not removed because it could not be proven to be ours; delete it by hand if it " +
		"is an empty directory with a probe name"
	scanFn = func(ctx context.Context, req scan.Request, progress func(run.Progress), now func() time.Time) (scan.Report, error) {
		<-ctx.Done()
		close(engineDone)
		return scan.Report{
			Root:     req.Root,
			Complete: true,
			Verdict:  scan.VerdictAllMatch,
			Warnings: []string{warn},
		}, nil
	}
	t.Cleanup(func() { scanFn = origFn })
	rt := &fakeRuntime{}
	a := connectedScanApp(rt)

	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"}); err != nil {
		t.Fatalf("StartScan: %v", err)
	}
	if err := a.CancelScan(); err != nil {
		t.Fatalf("CancelScan: %v", err)
	}
	<-engineDone

	done := scanDonePayload(t, rt)
	if done.Report.Verdict != scan.VerdictCancelled {
		t.Fatalf("emitted verdict = %q, want cancelled", done.Report.Verdict)
	}
	var sawEmitted bool
	for _, w := range done.Report.Warnings {
		if w == warn {
			sawEmitted = true
		}
	}
	if !sawEmitted {
		t.Errorf("emitted Warnings = %v, want the probe-leftover line", done.Report.Warnings)
	}
	saved, ok, err := scan.Load(dir)
	if err != nil || !ok {
		t.Fatalf("saved report missing: ok=%v err=%v", ok, err)
	}
	if saved.Verdict != scan.VerdictCancelled {
		t.Errorf("saved verdict = %q, want cancelled", saved.Verdict)
	}
	var sawSaved bool
	for _, w := range saved.Warnings {
		if w == warn {
			sawSaved = true
		}
	}
	if !sawSaved {
		t.Errorf("saved Warnings = %v, want the probe-leftover line", saved.Warnings)
	}
}
