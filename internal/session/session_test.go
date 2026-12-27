package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/auditproof"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs4acl"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/speccapture"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// fakeBackend implements the session package's backend interface without any
// real filesystem or network access.
type fakeBackend struct {
	attrs map[string]transport.Attr
	acls  map[string][]byte

	readDirErr error
	statErr    map[string]error
	entries    []transport.Dirent
	truncated  bool
	dropAudit  bool

	closeCalls int32
	lastLimit  int
	calls      []string

	mu       sync.Mutex
	inFlight int32
	maxConc  int32
}

func (f *fakeBackend) enterConc() func() {
	n := atomic.AddInt32(&f.inFlight, 1)
	f.mu.Lock()
	if n > f.maxConc {
		f.maxConc = n
	}
	f.mu.Unlock()
	return func() { atomic.AddInt32(&f.inFlight, -1) }
}

func (f *fakeBackend) record(call string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
}

func (f *fakeBackend) Stat(ref transport.Ref) (transport.Attr, error) {
	f.record("Stat:" + ref.Path)
	if err := f.statErr[ref.Path]; err != nil {
		return transport.Attr{}, err
	}
	a, ok := f.attrs[ref.Path]
	if !ok {
		return transport.Attr{}, fmt.Errorf("no attr for %q", ref.Path)
	}
	return a, nil
}

func (f *fakeBackend) GetACL(ref transport.Ref) ([]byte, error) {
	f.record("GetACL:" + ref.Path)
	b, ok := f.acls[ref.Path]
	if !ok {
		return nil, fmt.Errorf("no ACL for %q", ref.Path)
	}
	return b, nil
}

func (f *fakeBackend) ProbeTarget(dir transport.Ref) (transport.Ref, bool, func() error, error) {
	f.record("Create:" + dir.Path)
	target := transport.Ref{Path: dir.Path + "/.probe"}
	f.acls[target.Path] = mustEncodeACL([]string{"A::OWNER@:r"})
	return target, false, func() error {
		f.record("Remove:" + target.Path)
		delete(f.acls, target.Path)
		return nil
	}, nil
}

func (f *fakeBackend) SetACL(ref transport.Ref, acl []byte) error {
	f.record("SetACL:" + ref.Path)
	if f.dropAudit {
		acl, _, _, _ = nfs4acl.SplitACL(acl)
	}
	f.acls[ref.Path] = acl
	return nil
}

func (f *fakeBackend) ReadDirLimited(ref transport.Ref, limit int) ([]transport.Dirent, bool, error) {
	f.record("ReadDir:" + ref.Path)
	defer f.enterConc()()
	// Small sleep so concurrent callers overlap if they were not serialized.
	time.Sleep(time.Millisecond)
	if f.readDirErr != nil {
		return nil, false, f.readDirErr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	entries := f.entries
	truncated := f.truncated
	if limit > 0 && len(entries) > limit {
		entries = entries[:limit]
		truncated = true
	}
	f.lastLimit = limit
	return entries, truncated, nil
}

func (f *fakeBackend) Verifier() speccapture.ReplayVerifier {
	f.record("Verifier")
	return nil
}

func (f *fakeBackend) Close() error {
	f.record("Close")
	atomic.AddInt32(&f.closeCalls, 1)
	return nil
}

var _ backend = (*fakeBackend)(nil)

type ownerErrorBackend struct {
	*fakeBackend
	ownerErr    error
	recheckErr  error
	recheckPath string
	aclCalls    map[string]int
}

func (b *ownerErrorBackend) Owner(ref transport.Ref) (int64, int64, error) {
	b.record("Owner:" + ref.Path)
	if b.ownerErr != nil {
		return 0, 0, b.ownerErr
	}
	return 1000, 100, nil
}

func (b *ownerErrorBackend) GetACL(ref transport.Ref) ([]byte, error) {
	if b.aclCalls == nil {
		b.aclCalls = make(map[string]int)
	}
	b.aclCalls[ref.Path]++
	if ref.Path == b.recheckPath && b.aclCalls[ref.Path] >= 2 && b.recheckErr != nil {
		b.record("GetACL:" + ref.Path)
		return nil, b.recheckErr
	}
	return b.fakeBackend.GetACL(ref)
}

type finalLookupErrorBackend struct {
	*ownerErrorBackend
	resolveCalls   map[string]int
	finalPath      string
	finalErr       error
	epoch          uint64
	rebuildOnFinal bool
}

func (b *finalLookupErrorBackend) ResolveFresh(p string) (transport.Ref, error) {
	if b.resolveCalls == nil {
		b.resolveCalls = make(map[string]int)
	}
	b.resolveCalls[p]++
	if b.resolveCalls[p] == 2 && p == b.finalPath {
		if b.rebuildOnFinal {
			b.epoch++
		}
		if b.finalErr != nil {
			return transport.Ref{}, b.finalErr
		}
	}
	return transport.Ref{Path: p, FH: []byte("pinned:" + p), Pinned: true}, nil
}

func (b *finalLookupErrorBackend) ProofEpoch() uint64   { return b.epoch }
func (b *finalLookupErrorBackend) FenceACLReads(uint64) {}
func (b *finalLookupErrorBackend) ClearACLFence()       {}

type rawReplacementBackend struct{ *fakeBackend }

func (b *rawReplacementBackend) ResolveFresh(string) (transport.Ref, error) {
	return transport.Ref{}, nfs41.ErrSessionReplaced
}

type auditRejectCleanupBackend struct {
	*fakeBackend
	cleanupErr error
}

func (b *auditRejectCleanupBackend) ProbeTarget(dir transport.Ref) (transport.Ref, bool, func() error, error) {
	target := transport.Ref{Path: dir.Path + "/.probe"}
	b.acls[target.Path] = mustEncodeACL([]string{"A::OWNER@:r"})
	return target, false, func() error { return b.cleanupErr }, nil
}

func (b *auditRejectCleanupBackend) SetACL(transport.Ref, []byte) error {
	return syscall.EACCES
}

type gatedReadBackend struct {
	*fakeBackend
	started     chan struct{}
	gate        chan struct{}
	startOnce   sync.Once
	getACLCalls atomic.Int32
}

func (b *gatedReadBackend) GetACL(ref transport.Ref) ([]byte, error) {
	b.getACLCalls.Add(1)
	b.startOnce.Do(func() { close(b.started) })
	<-b.gate
	return b.fakeBackend.GetACL(ref)
}

var testProofDomain = speccapture.ProofDomain{FSID: 41}

func mustEncodeACL(aces []string) []byte {
	raw, err := nfs4acl.ParseACLSpec(aces)
	if err != nil {
		panic(fmt.Sprintf("ParseACLSpec: %v", err))
	}
	return raw
}

func newFakeSessionBackend(root string) *fakeBackend {
	dir := root + "/dir"
	file := root + "/file.txt"
	return &fakeBackend{
		attrs: map[string]transport.Attr{
			dir:  {Kind: transport.KindDirectory, IsDir: true, FSID: testProofDomain.FSID},
			file: {Kind: transport.KindRegular, FSID: testProofDomain.FSID},
		},
		acls: map[string][]byte{
			dir:  mustEncodeACL([]string{"A:fd:OWNER@:rwaDxtTcCoy"}),
			file: mustEncodeACL([]string{"A::OWNER@:rwaTcCoy"}),
		},
	}
}

func withFakeBackend(t *testing.T, b backend, root string, transportKind Transport) {
	t.Helper()
	saved := newBackend
	newBackend = func(ctx context.Context, req ConnectRequest) (backend, string, error) {
		return b, root, nil
	}
	t.Cleanup(func() { newBackend = saved })
	_ = transportKind
}

func connectFake(t *testing.T, b backend, root string, transportKind Transport, idle time.Duration, now func() time.Time) *Session {
	t.Helper()
	withFakeBackend(t, b, root, transportKind)
	req := ConnectRequest{Transport: transportKind}
	switch transportKind {
	case Userspace:
		req.Server = "192.0.2.1"
		req.Export = root
	case Kernel:
		req.MountPath = root
	}
	s, err := Connect(context.Background(), req, idle, now)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	return s
}

func TestConnectUserspaceRequiresServerAndExport(t *testing.T) {
	if _, err := Connect(context.Background(), ConnectRequest{Transport: Userspace, Export: "/x"}, 0, nil); err == nil {
		t.Fatal("expected error for empty Server")
	}
	if _, err := Connect(context.Background(), ConnectRequest{Transport: Userspace, Server: "h"}, 0, nil); err == nil {
		t.Fatal("expected error for empty Export")
	}
}

func TestConnectKernelRequiresMountPath(t *testing.T) {
	if _, err := Connect(context.Background(), ConnectRequest{Transport: Kernel}, 0, nil); err == nil {
		t.Fatal("expected error for empty MountPath")
	}
}

func TestListDirDefaultLimit(t *testing.T) {
	b := newFakeSessionBackend("/vol")
	b.entries = make([]transport.Dirent, 10)
	s := connectFake(t, b, "/vol", Kernel, 0, nil)
	if _, _, err := s.ListDir("/vol", 0); err != nil {
		t.Fatalf("ListDir: %v", err)
	}
	if b.lastLimit != defaultListLimit {
		t.Fatalf("lastLimit = %d, want %d", b.lastLimit, defaultListLimit)
	}
}

func TestListDirClampsLimit(t *testing.T) {
	b := newFakeSessionBackend("/vol")
	s := connectFake(t, b, "/vol", Kernel, 0, nil)
	if _, _, err := s.ListDir("/vol", 7000); err != nil {
		t.Fatalf("ListDir: %v", err)
	}
	if b.lastLimit != maxListLimit {
		t.Fatalf("lastLimit = %d, want %d", b.lastLimit, maxListLimit)
	}
}

func TestListDirTruncatedPassthrough(t *testing.T) {
	b := newFakeSessionBackend("/vol")
	b.entries = []transport.Dirent{{Name: "a"}, {Name: "b"}, {Name: "c"}}
	b.truncated = true
	s := connectFake(t, b, "/vol", Kernel, 0, nil)
	entries, truncated, err := s.ListDir("/vol", 2)
	if err != nil {
		t.Fatalf("ListDir: %v", err)
	}
	if !truncated {
		t.Fatal("expected truncated = true")
	}
	if len(entries) != 2 || entries[0].Name != "a" || entries[1].Name != "b" {
		t.Fatalf("unexpected entries: %+v", entries)
	}
}

func TestListDirPathOutsideRootRejected(t *testing.T) {
	b := newFakeSessionBackend("/vol")
	s := connectFake(t, b, "/vol", Kernel, 0, nil)
	if _, _, err := s.ListDir("/other", 0); err == nil {
		t.Fatal("expected rejection of path outside root")
	}
}

func TestListDirRootAllowed(t *testing.T) {
	b := newFakeSessionBackend("/vol")
	s := connectFake(t, b, "/vol", Kernel, 0, nil)
	if _, _, err := s.ListDir("/vol", 0); err != nil {
		t.Fatalf("ListDir at root: %v", err)
	}
}

func TestCaptureRootRejectedAsExemplar(t *testing.T) {
	b := newFakeSessionBackend("/vol")
	s := connectFake(t, b, "/vol", Kernel, 0, nil)
	if _, err := s.Capture("/vol", "/vol/file.txt", speccapture.Options{AcceptUnprovenRead: true}, nil); err == nil {
		t.Fatal("expected root rejected as exemplar")
	}
}

func TestCapturePassthrough(t *testing.T) {
	b := newFakeSessionBackend("/vol")
	s := connectFake(t, b, "/vol", Kernel, 0, nil)
	res, err := s.Capture("/vol/dir", "/vol/file.txt", speccapture.Options{AcceptUnprovenRead: true}, nil)
	if err != nil {
		t.Fatalf("Capture: %v", err)
	}
	if len(res.DirACEs) == 0 || len(res.FileACEs) == 0 {
		t.Fatalf("unexpected result: %+v", res)
	}
}

// The capture options reach speccapture: with an audit ACE on the exemplars, the
// default keeps each object's DACL and WithDACL writes it as acl: too.
func TestCaptureOptionsPassthrough(t *testing.T) {
	b := newFakeSessionBackend("/vol")
	b.acls["/vol/dir"] = mustEncodeACL([]string{"A:fd:OWNER@:rwaDxtTcCoy", "U:fdS:EVERYONE@:wadD"})
	s := connectFake(t, b, "/vol", Kernel, 0, nil)
	for _, withDACL := range []bool{false, true} {
		res, err := s.Capture("/vol/dir", "/vol/file.txt", speccapture.Options{AcceptUnprovenRead: true, WithDACL: withDACL}, nil)
		if err != nil {
			t.Fatalf("withDACL=%v: Capture: %v", withDACL, err)
		}
		if !res.HasSACL() || res.KeepsDACL == withDACL {
			t.Errorf("withDACL=%v: HasSACL=%v KeepsDACL=%v", withDACL, res.HasSACL(), res.KeepsDACL)
		}
	}
}

func TestCaptureProofFailureCallbackRunsUnderSessionLock(t *testing.T) {
	b := newFakeSessionBackend("/vol")
	b.dropAudit = true
	s := connectFake(t, b, "/vol", Userspace, 0, nil)
	started := make(chan struct{})
	release := make(chan struct{})
	captureDone := make(chan error, 1)
	go func() {
		_, err := s.Capture("/vol/dir", "/vol/file.txt", speccapture.Options{ProbeDir: "/vol/dir"}, func() {
			close(started)
			<-release
		})
		captureDone <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("capture proof failure callback did not run")
	}
	expiredDone := make(chan struct{})
	go func() {
		s.Expired()
		close(expiredDone)
	}()
	select {
	case <-expiredDone:
		t.Fatal("session lock was released before the proof-failure callback returned")
	case <-time.After(30 * time.Millisecond):
	}
	close(release)
	select {
	case err := <-captureDone:
		if !errors.Is(err, auditproof.ErrAuditNotRetained) {
			t.Fatalf("Capture error = %v, want ErrAuditNotRetained", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Capture did not return")
	}
	select {
	case <-expiredDone:
	case <-time.After(5 * time.Second):
		t.Fatal("session lock remained held after Capture returned")
	}
}

func TestCaptureArgumentOrderErrorNotSessionLost(t *testing.T) {
	b := newFakeSessionBackend("/vol")
	s := connectFake(t, b, "/vol", Kernel, 0, nil)
	_, err := s.Capture("/vol/file.txt", "/vol/dir", speccapture.Options{AcceptUnprovenRead: true}, nil)
	if err == nil {
		t.Fatal("expected reversed-argument error")
	}
	if errors.Is(err, ErrSessionLost) {
		t.Fatalf("argument-order error misclassified as ErrSessionLost: %v", err)
	}
}

func TestCaptureOutsideRootRejected(t *testing.T) {
	b := newFakeSessionBackend("/vol")
	s := connectFake(t, b, "/vol", Kernel, 0, nil)
	if _, err := s.Capture("/other/dir", "/vol/file.txt", speccapture.Options{AcceptUnprovenRead: true}, nil); err == nil {
		t.Fatal("expected rejection")
	}
}

func TestSessionKernelBrowseMethodsFailClosed(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	b := newFakeSessionBackend(root)
	s := connectFake(t, b, root, Kernel, 0, nil)

	_, _, proveErr := s.ProveReads(filepath.Join(root, "dir"))
	_, readErr := s.ReadObject(filepath.Join(root, "file.txt"), testProofDomain, nil)
	for name, err := range map[string]error{"ProveReads": proveErr, "ReadObject": readErr} {
		if err == nil || !strings.Contains(err.Error(), "browse reads need the userspace transport") {
			t.Errorf("%s error = %v, want userspace-transport refusal", name, err)
		}
	}
	b.mu.Lock()
	calls := append([]string(nil), b.calls...)
	b.mu.Unlock()
	if len(calls) != 0 {
		t.Fatalf("kernel browse backend calls = %v, want none", calls)
	}
}

func TestSessionProveReadsRefusesRoot(t *testing.T) {
	for _, tc := range []struct {
		name          string
		transportKind Transport
		realRoot      bool
	}{
		{name: "kernel_missing_root", transportKind: Kernel},
		{name: "userspace", transportKind: Userspace},
		{name: "kernel_real_root", transportKind: Kernel, realRoot: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := "/vol"
			if tc.realRoot {
				root = t.TempDir()
			}
			b := newFakeSessionBackend(root)
			s := connectFake(t, b, root, tc.transportKind, 0, nil)
			if _, err := s.browsePath(s.Root(), true); err == nil {
				t.Fatal("expected session root to be rejected")
			}
			if len(b.calls) != 0 {
				t.Fatalf("backend calls = %v, want none", b.calls)
			}
		})
	}
}

func TestSessionProveReadsOutsideRoot(t *testing.T) {
	for _, tc := range []struct {
		name          string
		transportKind Transport
		realRoot      bool
	}{
		{name: "kernel_missing_root", transportKind: Kernel},
		{name: "userspace", transportKind: Userspace},
		{name: "kernel_real_root", transportKind: Kernel, realRoot: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := "/vol"
			if tc.realRoot {
				root = t.TempDir()
			}
			b := newFakeSessionBackend(root)
			s := connectFake(t, b, root, tc.transportKind, 0, nil)
			if _, err := s.browsePath("/elsewhere", true); err == nil {
				t.Fatal("expected path outside the session root to be rejected")
			}
			if len(b.calls) != 0 {
				t.Fatalf("backend calls = %v, want none", b.calls)
			}
		})
	}
}

func TestSessionReadObjectOutsideRoot(t *testing.T) {
	for _, tc := range []struct {
		name          string
		transportKind Transport
		realRoot      bool
	}{
		{name: "kernel_missing_root", transportKind: Kernel},
		{name: "userspace", transportKind: Userspace},
		{name: "kernel_real_root", transportKind: Kernel, realRoot: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := "/vol"
			if tc.realRoot {
				root = t.TempDir()
			}
			b := newFakeSessionBackend(root)
			s := connectFake(t, b, root, tc.transportKind, 0, nil)
			if _, err := s.browsePath("/elsewhere", false); err == nil {
				t.Fatal("expected path outside the session root to be rejected")
			}
			if len(b.calls) != 0 {
				t.Fatalf("backend calls = %v, want none", b.calls)
			}
		})
	}
}

func TestSessionProveReadsRefusesSymlinkToRoot(t *testing.T) {
	root := t.TempDir()
	b := newFakeSessionBackend(root)
	s := connectFake(t, b, root, Kernel, 0, nil)
	link := filepath.Join(root, "link")
	if err := os.Symlink(root, link); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	b.attrs[link] = transport.Attr{Kind: transport.KindDirectory, IsDir: true}

	if _, err := s.browsePath(link, true); err == nil {
		t.Fatal("expected proof through a symlink to the session root to be rejected")
	}
	if len(b.calls) != 0 {
		t.Fatalf("backend calls = %v, want none", b.calls)
	}
}

func TestSessionReadObjectRefusesParentSymlinkOutsideRoot(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	b := newFakeSessionBackend(root)
	s := connectFake(t, b, root, Kernel, 0, nil)
	jump := filepath.Join(root, "jump")
	if err := os.Symlink(outside, jump); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	aliased := filepath.Join(jump, "file.txt")
	b.attrs[aliased] = transport.Attr{Kind: transport.KindRegular}
	b.acls[aliased] = mustEncodeACL([]string{"A::OWNER@:r"})

	if _, err := s.browsePath(aliased, false); err == nil {
		t.Fatal("expected read through a parent symlink outside the session root to be rejected")
	}
	if len(b.calls) != 0 {
		t.Fatalf("backend calls = %v, want none", b.calls)
	}
}

func TestSessionProveReadsSendsCleanPath(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "dir")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	b := newFakeSessionBackend(root)
	s := connectFake(t, b, root, Kernel, 0, nil)
	unclean := dir + "/unused/../."

	clean, err := s.browsePath(unclean, true)
	if err != nil {
		t.Fatalf("browsePath: %v", err)
	}
	if clean != dir {
		t.Fatalf("browsePath = %q, want cleaned path %q", clean, dir)
	}
	if len(b.calls) != 0 {
		t.Fatalf("browsePath backend calls = %v, want none", b.calls)
	}
}

func TestSessionReadObjectSendsCleanPath(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	b := newFakeSessionBackend(root)
	s := connectFake(t, b, root, Kernel, 0, nil)
	if err := os.Symlink(outside, filepath.Join(root, "jump")); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	file := filepath.Join(root, "file.txt")

	clean, err := s.browsePath(root+"/jump/../file.txt", false)
	if err != nil {
		t.Fatalf("browsePath: %v", err)
	}
	if clean != file {
		t.Fatalf("browsePath = %q, want cleaned path %q", clean, file)
	}
	if len(b.calls) != 0 {
		t.Fatalf("browsePath backend calls = %v, want none", b.calls)
	}
}

func TestSessionKernelResolvedNestedPathsAccepted(t *testing.T) {
	root := t.TempDir()
	nested := filepath.Join(root, "dir", "nested")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	file := filepath.Join(nested, "file.txt")
	b := newFakeSessionBackend(root)
	b.attrs[nested] = transport.Attr{Kind: transport.KindDirectory, IsDir: true, FSID: testProofDomain.FSID}
	b.attrs[file] = transport.Attr{Kind: transport.KindRegular, FSID: testProofDomain.FSID}
	b.acls[file] = mustEncodeACL([]string{"A::OWNER@:r"})
	s := connectFake(t, b, root, Kernel, 0, nil)

	if clean, err := s.browsePath(nested, true); err != nil || clean != nested {
		t.Fatalf("probe browsePath = %q, %v; want %q", clean, err, nested)
	}
	if clean, err := s.browsePath(file, false); err != nil || clean != file {
		t.Fatalf("object browsePath = %q, %v; want %q", clean, err, file)
	}
}

func TestSessionReadObjectRootAllowed(t *testing.T) {
	root := t.TempDir()
	b := newFakeSessionBackend(root)
	s := connectFake(t, b, root, Kernel, 0, nil)

	clean, err := s.browsePath(root, false)
	if err != nil || clean != root {
		t.Fatalf("root browsePath = %q, %v; want %q", clean, err, root)
	}
	if len(b.calls) != 0 {
		t.Fatalf("browsePath backend calls = %v, want none", b.calls)
	}
}

func TestSessionReadObjectRefreshesIdle(t *testing.T) {
	root := t.TempDir()
	b := newFakeSessionBackend(root)
	cur := time.Unix(0, 0)
	clock := func() time.Time { return cur }
	s := connectFake(t, b, root, Userspace, 10*time.Second, clock)
	cur = cur.Add(8 * time.Second)
	if _, err := s.ReadObject(filepath.Join(root, "file.txt"), testProofDomain, nil); err != nil {
		t.Fatalf("ReadObject: %v", err)
	}
	cur = cur.Add(4 * time.Second)
	if s.Expired() {
		t.Fatal("expected a recent ReadObject to keep the session active")
	}
}

func TestSessionReadObjectRevalidatesAdmissionAtDispatch(t *testing.T) {
	base := newFakeSessionBackend("/vol")
	backend := &gatedReadBackend{
		fakeBackend: base,
		started:     make(chan struct{}),
		gate:        make(chan struct{}),
	}
	s := connectFake(t, backend, "/vol", Userspace, 0, nil)
	revoked := errors.New("proof revoked")
	var invalid atomic.Bool

	firstDone := make(chan error, 1)
	go func() {
		_, err := s.ReadObject("/vol/file.txt", testProofDomain, nil)
		firstDone <- err
	}()
	select {
	case <-backend.started:
	case <-time.After(5 * time.Second):
		t.Fatal("first read did not reach the backend")
	}

	secondDone := make(chan error, 1)
	go func() {
		_, err := s.ReadObject("/vol/file.txt", testProofDomain, func() error {
			if invalid.Load() {
				return revoked
			}
			return nil
		})
		secondDone <- err
	}()
	invalid.Store(true)
	close(backend.gate)
	if err := <-firstDone; err != nil {
		t.Fatalf("first ReadObject: %v", err)
	}
	if err := <-secondDone; !errors.Is(err, revoked) {
		t.Fatalf("queued ReadObject error = %v, want admission revocation", err)
	}
	if got := backend.getACLCalls.Load(); got != 1 {
		t.Fatalf("backend GetACL calls = %d, want only the first read", got)
	}
}

func TestSessionReadObjectAfterClose(t *testing.T) {
	b := newFakeSessionBackend("/vol")
	s := connectFake(t, b, "/vol", Kernel, 0, nil)
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := s.ReadObject("/vol/file.txt", testProofDomain, nil); !errors.Is(err, ErrExpired) {
		t.Fatalf("ReadObject err = %v, want ErrExpired", err)
	}
}

func TestVerifyOutsideRootRejected(t *testing.T) {
	b := newFakeSessionBackend("/vol")
	s := connectFake(t, b, "/vol", Kernel, 0, nil)
	if _, err := s.Verify("/other/scratch", "/vol/dir", "/vol/file.txt", speccapture.Options{AcceptUnprovenRead: true}); err == nil {
		t.Fatal("expected rejection")
	}
}

func TestReadDirEOFClassifiedAsSessionLost(t *testing.T) {
	b := newFakeSessionBackend("/vol")
	b.readDirErr = io.EOF
	s := connectFake(t, b, "/vol", Kernel, 0, nil)
	_, _, err := s.ListDir("/vol", 0)
	if !errors.Is(err, ErrSessionLost) {
		t.Fatalf("err = %v, want ErrSessionLost", err)
	}
}

func TestReadObjectOwnerSessionLoss(t *testing.T) {
	dead := &nfs41.StatusError{Op: "GETATTR", Status: nfs41.NFS4ERR_DEADSESSION}
	b := &ownerErrorBackend{fakeBackend: newFakeSessionBackend("/vol"), ownerErr: dead}
	s := connectFake(t, b, "/vol", Userspace, 0, nil)
	_, err := s.ReadObject("/vol/file.txt", testProofDomain, nil)
	if !errors.Is(err, ErrSessionLost) {
		t.Fatalf("ReadObject error = %v, want ErrSessionLost from Owner", err)
	}
}

func TestReadObjectRecheckSessionLoss(t *testing.T) {
	dead := &nfs41.StatusError{Op: "GETATTR", Status: nfs41.NFS4ERR_DEADSESSION}
	b := &ownerErrorBackend{
		fakeBackend: newFakeSessionBackend("/vol"),
		recheckErr:  dead,
		recheckPath: "/vol/file.txt",
	}
	s := connectFake(t, b, "/vol", Userspace, 0, nil)
	_, err := s.ReadObject("/vol/file.txt", testProofDomain, nil)
	if !errors.Is(err, ErrSessionLost) {
		t.Fatalf("ReadObject error = %v, want ErrSessionLost from ACL re-read", err)
	}
}

func TestCaptureOwnerSessionLoss(t *testing.T) {
	dead := &nfs41.StatusError{Op: "GETATTR", Status: nfs41.NFS4ERR_DEADSESSION}
	b := &ownerErrorBackend{fakeBackend: newFakeSessionBackend("/vol"), ownerErr: dead}
	s := connectFake(t, b, "/vol", Userspace, 0, nil)
	_, err := s.Capture("/vol/dir", "/vol/file.txt", speccapture.Options{ProbeDir: "/vol/dir"}, nil)
	if !errors.Is(err, ErrSessionLost) {
		t.Fatalf("Capture error = %v, want ErrSessionLost from Owner", err)
	}
}

func TestCaptureRecheckSessionLoss(t *testing.T) {
	dead := &nfs41.StatusError{Op: "GETATTR", Status: nfs41.NFS4ERR_DEADSESSION}
	b := &ownerErrorBackend{
		fakeBackend: newFakeSessionBackend("/vol"),
		recheckErr:  dead,
		recheckPath: "/vol/dir",
	}
	s := connectFake(t, b, "/vol", Userspace, 0, nil)
	_, err := s.Capture("/vol/dir", "/vol/file.txt", speccapture.Options{ProbeDir: "/vol/dir"}, nil)
	if !errors.Is(err, ErrSessionLost) {
		t.Fatalf("Capture error = %v, want ErrSessionLost from ACL re-read", err)
	}
}

func TestCaptureAuditFailureWithCleanupLossRevokesProofAndReportsLoss(t *testing.T) {
	loss := &nfs41.StatusError{Op: "REMOVE", Status: nfs41.NFS4ERR_DEADSESSION}
	b := &auditRejectCleanupBackend{fakeBackend: newFakeSessionBackend("/vol"), cleanupErr: loss}
	s := connectFake(t, b, "/vol", Userspace, 0, nil)
	revoked := false
	_, err := s.Capture("/vol/dir", "/vol/file.txt", speccapture.Options{ProbeDir: "/vol/dir"}, func() {
		revoked = true
	})
	if !revoked {
		t.Fatal("Capture did not revoke the failed proof before reporting cleanup loss")
	}
	if !errors.Is(err, ErrSessionLost) {
		t.Fatalf("Capture error = %v, want ErrSessionLost from cleanup", err)
	}
	if !errors.Is(err, auditproof.ErrAuditPrivilege) {
		t.Fatalf("Capture error = %v, want ErrAuditPrivilege retained", err)
	}
	var gotLoss *nfs41.StatusError
	if !errors.As(err, &gotLoss) || gotLoss != loss {
		t.Fatalf("Capture error = %v, want cleanup DEADSESSION retained", err)
	}
}

func TestReadObjectTerminalLossOutranksFinalLookupChange(t *testing.T) {
	for _, recheck := range []bool{false, true} {
		t.Run(fmt.Sprintf("recheck=%v", recheck), func(t *testing.T) {
			dead := &nfs41.StatusError{Op: "GETATTR", Status: nfs41.NFS4ERR_DEADSESSION}
			owner := &ownerErrorBackend{fakeBackend: newFakeSessionBackend("/vol")}
			if recheck {
				owner.recheckErr, owner.recheckPath = dead, "/vol/file.txt"
			} else {
				owner.ownerErr = dead
			}
			b := &finalLookupErrorBackend{
				ownerErrorBackend: owner,
				finalPath:         "/vol/file.txt",
				finalErr:          speccapture.ErrObjectChanged,
			}
			s := connectFake(t, b, "/vol", Userspace, 0, nil)
			_, err := s.ReadObject("/vol/file.txt", testProofDomain, nil)
			if !errors.Is(err, ErrSessionLost) {
				t.Fatalf("ReadObject error = %v, want saved terminal loss, not final object change", err)
			}
			if errors.Is(err, speccapture.ErrObjectChanged) {
				t.Fatalf("final object change hid terminal loss: %v", err)
			}
		})
	}
}

func TestCaptureTerminalLossOutranksFinalLookupChange(t *testing.T) {
	for _, recheck := range []bool{false, true} {
		t.Run(fmt.Sprintf("recheck=%v", recheck), func(t *testing.T) {
			dead := &nfs41.StatusError{Op: "GETATTR", Status: nfs41.NFS4ERR_DEADSESSION}
			owner := &ownerErrorBackend{fakeBackend: newFakeSessionBackend("/vol")}
			if recheck {
				owner.recheckErr, owner.recheckPath = dead, "/vol/file.txt"
			} else {
				owner.ownerErr = dead
			}
			b := &finalLookupErrorBackend{
				ownerErrorBackend: owner,
				finalPath:         "/vol/file.txt",
				finalErr:          speccapture.ErrObjectChanged,
			}
			s := connectFake(t, b, "/vol", Userspace, 0, nil)
			_, err := s.Capture("/vol/dir", "/vol/file.txt", speccapture.Options{ProbeDir: "/vol/dir"}, nil)
			if !errors.Is(err, ErrSessionLost) {
				t.Fatalf("Capture error = %v, want saved terminal loss, not final object change", err)
			}
			if errors.Is(err, speccapture.ErrObjectChanged) {
				t.Fatalf("final object change hid terminal loss: %v", err)
			}
		})
	}
}

func TestReadObjectSavedTerminalLossOutranksFinalLookupNoent(t *testing.T) {
	for _, recheck := range []bool{false, true} {
		t.Run(fmt.Sprintf("recheck=%v", recheck), func(t *testing.T) {
			dead := &nfs41.StatusError{Op: "GETATTR", Status: nfs41.NFS4ERR_DEADSESSION}
			owner := &ownerErrorBackend{fakeBackend: newFakeSessionBackend("/vol")}
			if recheck {
				owner.recheckErr, owner.recheckPath = dead, "/vol/file.txt"
			} else {
				owner.ownerErr = dead
			}
			b := &finalLookupErrorBackend{
				ownerErrorBackend: owner,
				finalPath:         "/vol/file.txt",
				finalErr:          &nfs41.StatusError{Op: "LOOKUP", Status: nfs41.NFS4ERR_NOENT},
			}
			s := connectFake(t, b, "/vol", Userspace, 0, nil)
			_, err := s.ReadObject("/vol/file.txt", testProofDomain, nil)
			if !errors.Is(err, ErrSessionLost) {
				t.Fatalf("ReadObject error = %v, want saved DEADSESSION to outrank final NOENT", err)
			}
		})
	}
}

func TestCaptureSavedTerminalLossOutranksFinalLookupNoent(t *testing.T) {
	for _, recheck := range []bool{false, true} {
		t.Run(fmt.Sprintf("recheck=%v", recheck), func(t *testing.T) {
			dead := &nfs41.StatusError{Op: "GETATTR", Status: nfs41.NFS4ERR_DEADSESSION}
			owner := &ownerErrorBackend{fakeBackend: newFakeSessionBackend("/vol")}
			if recheck {
				owner.recheckErr, owner.recheckPath = dead, "/vol/file.txt"
			} else {
				owner.ownerErr = dead
			}
			b := &finalLookupErrorBackend{
				ownerErrorBackend: owner,
				finalPath:         "/vol/file.txt",
				finalErr:          &nfs41.StatusError{Op: "LOOKUP", Status: nfs41.NFS4ERR_NOENT},
			}
			s := connectFake(t, b, "/vol", Userspace, 0, nil)
			_, err := s.Capture("/vol/dir", "/vol/file.txt", speccapture.Options{ProbeDir: "/vol/dir"}, nil)
			if !errors.Is(err, ErrSessionLost) {
				t.Fatalf("Capture error = %v, want saved DEADSESSION to outrank final NOENT", err)
			}
		})
	}
}

func TestProofReplacementOutranksSavedTerminalLoss(t *testing.T) {
	for _, capture := range []bool{false, true} {
		name := "ReadObject"
		finalPath := "/vol/file.txt"
		if capture {
			name = "Capture"
			finalPath = "/vol/dir"
		}
		t.Run(name, func(t *testing.T) {
			dead := &nfs41.StatusError{Op: "GETATTR", Status: nfs41.NFS4ERR_DEADSESSION}
			owner := &ownerErrorBackend{fakeBackend: newFakeSessionBackend("/vol"), ownerErr: dead}
			b := &finalLookupErrorBackend{
				ownerErrorBackend: owner,
				finalPath:         finalPath,
				rebuildOnFinal:    true,
			}
			s := connectFake(t, b, "/vol", Userspace, 0, nil)

			var err error
			if capture {
				owner.attrs["/vol/scratch"] = owner.attrs["/vol/dir"]
				owner.acls["/vol/scratch"] = owner.acls["/vol/dir"]
				_, err = s.Capture("/vol/dir", "/vol/file.txt", speccapture.Options{ProbeDir: "/vol/scratch"}, nil)
			} else {
				_, err = s.ReadObject("/vol/file.txt", testProofDomain, nil)
			}
			if !errors.Is(err, speccapture.ErrProofReplaced) {
				t.Fatalf("%s error = %v, want ErrProofReplaced", name, err)
			}
			if errors.Is(err, ErrSessionLost) {
				t.Fatalf("%s error = %v, saved loss detached a recovered session", name, err)
			}
			if !errors.Is(err, dead) {
				t.Fatalf("%s error = %v, want saved DEADSESSION retained", name, err)
			}
			if s.Expired() {
				t.Fatalf("%s closed or expired the recovered session", name)
			}
		})
	}
}

func TestReadObjectNormalizesRawSessionReplacement(t *testing.T) {
	b := &rawReplacementBackend{fakeBackend: newFakeSessionBackend("/vol")}
	s := connectFake(t, b, "/vol", Userspace, 0, nil)

	_, err := s.ReadObject("/vol/file.txt", testProofDomain, nil)
	if !errors.Is(err, speccapture.ErrProofReplaced) {
		t.Fatalf("ReadObject error = %v, want raw ErrSessionReplaced normalized", err)
	}
	if !errors.Is(err, nfs41.ErrSessionReplaced) {
		t.Fatalf("ReadObject error = %v, want raw replacement retained", err)
	}
	if errors.Is(err, ErrSessionLost) {
		t.Fatalf("ReadObject error = %v, replacement is not session loss", err)
	}
}

func TestReadObjectOrdinaryOwnerErrorStaysUnavailable(t *testing.T) {
	b := &ownerErrorBackend{fakeBackend: newFakeSessionBackend("/vol"), ownerErr: errors.New("owner unsupported")}
	s := connectFake(t, b, "/vol", Userspace, 0, nil)
	view, err := s.ReadObject("/vol/file.txt", testProofDomain, nil)
	if err != nil {
		t.Fatalf("ReadObject: %v", err)
	}
	if view.Owner.UidState != speccapture.OwnerStateUnavailable || view.Owner.GidState != speccapture.OwnerStateUnavailable {
		t.Fatalf("owner = %+v, want both fields unavailable", view.Owner)
	}
}

func TestReadObjectTerminalOwnerLossOutranksACLFormat(t *testing.T) {
	b := &ownerErrorBackend{
		fakeBackend: newFakeSessionBackend("/vol"),
		ownerErr:    context.DeadlineExceeded,
	}
	b.acls["/vol/file.txt"] = []byte{0}
	s := connectFake(t, b, "/vol", Userspace, 0, nil)
	_, err := s.ReadObject("/vol/file.txt", testProofDomain, nil)
	if !errors.Is(err, ErrSessionLost) {
		t.Fatalf("ReadObject error = %v, want owner timeout classified as ErrSessionLost", err)
	}
}

func TestCaptureTerminalOwnerLossOutranksACLFormat(t *testing.T) {
	dead := &nfs41.StatusError{Op: "GETATTR", Status: nfs41.NFS4ERR_DEADSESSION}
	b := &ownerErrorBackend{fakeBackend: newFakeSessionBackend("/vol"), ownerErr: dead}
	b.acls["/vol/dir"] = []byte{0}
	s := connectFake(t, b, "/vol", Userspace, 0, nil)
	_, err := s.Capture("/vol/dir", "/vol/file.txt", speccapture.Options{ProbeDir: "/vol/dir"}, nil)
	if !errors.Is(err, ErrSessionLost) {
		t.Fatalf("Capture error = %v, want owner DEADSESSION classified as ErrSessionLost", err)
	}
}

func TestClassifyLostTerminalNFSSessionErrors(t *testing.T) {
	plainStatus := &nfs41.StatusError{Op: "GETATTR", Status: nfs41.NFS4ERR_NOENT}
	deadStatus := &nfs41.StatusError{Op: "REMOVE", Status: nfs41.NFS4ERR_DEADSESSION}
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "dead session", err: &nfs41.StatusError{Op: "GETATTR", Status: nfs41.NFS4ERR_DEADSESSION}},
		{name: "bad session", err: &nfs41.StatusError{Op: "GETATTR", Status: nfs41.NFS4ERR_BADSESSION}},
		{name: "closed connection", err: nfs41.ErrConnClosed},
		{name: "dead session joined with failed rebuild", err: fmt.Errorf("original: %w; rebuild: %w",
			&nfs41.StatusError{Op: "GETATTR", Status: nfs41.NFS4ERR_DEADSESSION},
			&nfs41.SessionCreateError{Status: nfs41.NFS4ERR_RESOURCE})},
		{name: "plain status joined before dead session", err: errors.Join(plainStatus, deadStatus)},
		{name: "plain status wrapped before dead session", err: fmt.Errorf("probe: %w; cleanup: %w", plainStatus, deadStatus)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := classifyLost(fmt.Errorf("read object: %w", tc.err))
			if !errors.Is(err, ErrSessionLost) {
				t.Fatalf("classifyLost(%v) = %v, want ErrSessionLost", tc.err, err)
			}
		})
	}
}

func TestIdleExpiry(t *testing.T) {
	b := newFakeSessionBackend("/vol")
	cur := time.Unix(0, 0)
	clock := func() time.Time { return cur }
	s := connectFake(t, b, "/vol", Kernel, 10*time.Second, clock)
	cur = cur.Add(11 * time.Second)
	if !s.Expired() {
		t.Fatal("expected session expired")
	}
	if _, _, err := s.ListDir("/vol", 0); !errors.Is(err, ErrExpired) {
		t.Fatalf("err = %v, want ErrExpired", err)
	}
}

func TestOperationCompletionRefreshesIdle(t *testing.T) {
	b := &gatedReadBackend{
		fakeBackend: newFakeSessionBackend("/vol"),
		started:     make(chan struct{}),
		gate:        make(chan struct{}),
	}
	cur := time.Unix(0, 0)
	clock := func() time.Time { return cur }
	s := connectFake(t, b, "/vol", Userspace, 10*time.Second, clock)

	done := make(chan error, 1)
	go func() {
		_, err := s.ReadObject("/vol/file.txt", testProofDomain, nil)
		done <- err
	}()
	select {
	case <-b.started:
	case <-time.After(5 * time.Second):
		t.Fatal("ReadObject did not reach the backend")
	}
	cur = cur.Add(11 * time.Second)
	close(b.gate)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ReadObject: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReadObject did not return")
	}
	if s.Expired() {
		t.Fatal("session expired immediately after an admitted operation completed")
	}
}

func TestConcurrentListDirSerializes(t *testing.T) {
	b := newFakeSessionBackend("/vol")
	s := connectFake(t, b, "/vol", Kernel, 0, nil)
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := s.ListDir("/vol", 0); err != nil {
				t.Errorf("ListDir: %v", err)
			}
		}()
	}
	wg.Wait()
	if b.maxConc != 1 {
		t.Fatalf("max concurrency = %d, want 1", b.maxConc)
	}
}

func TestExportsKernelUnsupported(t *testing.T) {
	b := newFakeSessionBackend("/vol")
	s := connectFake(t, b, "/vol", Kernel, 0, nil)
	names, supported, err := s.Exports(context.Background())
	if err != nil {
		t.Fatalf("Exports: %v", err)
	}
	if supported || names != nil {
		t.Fatalf("Exports = %v, %v, want nil, false", names, supported)
	}
}

func TestExportsUserspaceDelegatesToDiscover(t *testing.T) {
	b := newFakeSessionBackend("/vol")
	s := connectFake(t, b, "/vol", Userspace, 0, nil)
	savedDiscover := discover
	discover = func(ctx context.Context, cfg nfs41.Config) ([]string, error) {
		return []string{"/b", "/a"}, nil
	}
	t.Cleanup(func() { discover = savedDiscover })
	names, supported, err := s.Exports(context.Background())
	if err != nil {
		t.Fatalf("Exports: %v", err)
	}
	if !supported {
		t.Fatal("expected supported = true")
	}
	if len(names) != 2 || names[0] != "/a" || names[1] != "/b" {
		t.Fatalf("names = %v, want sorted [/a /b]", names)
	}
}

func TestExportsUnsupportedError(t *testing.T) {
	b := newFakeSessionBackend("/vol")
	s := connectFake(t, b, "/vol", Userspace, 0, nil)
	savedDiscover := discover
	discover = func(ctx context.Context, cfg nfs41.Config) ([]string, error) {
		return nil, nfs41.ErrDiscoveryUnsupported
	}
	t.Cleanup(func() { discover = savedDiscover })
	names, supported, err := s.Exports(context.Background())
	if err != nil {
		t.Fatalf("Exports: %v", err)
	}
	if supported || names != nil {
		t.Fatalf("Exports = %v, %v, want nil, false", names, supported)
	}
}

func TestExportsSessionErrorDoesNotClassifyInstalledSession(t *testing.T) {
	b := newFakeSessionBackend("/vol")
	s := connectFake(t, b, "/vol", Userspace, 0, nil)
	savedDiscover := discover
	statusErr := &nfs41.StatusError{Op: "GETATTR", Status: nfs41.NFS4ERR_BADSESSION}
	discover = func(ctx context.Context, cfg nfs41.Config) ([]string, error) {
		return nil, fmt.Errorf("discover exports: %w", statusErr)
	}
	t.Cleanup(func() { discover = savedDiscover })
	names, supported, err := s.Exports(context.Background())
	if names != nil || supported {
		t.Fatalf("Exports = %v, %v, want nil, false", names, supported)
	}
	if !errors.Is(err, statusErr) {
		t.Fatalf("Exports error = %v, want wrapped BADSESSION", err)
	}
	if errors.Is(err, ErrSessionLost) {
		t.Fatalf("discovery connection error classified as installed-session loss: %v", err)
	}
}

func TestCloseTwice(t *testing.T) {
	b := newFakeSessionBackend("/vol")
	s := connectFake(t, b, "/vol", Kernel, 0, nil)
	if err := s.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if b.closeCalls != 1 {
		t.Fatalf("backend Close called %d times, want 1", b.closeCalls)
	}
}

// TestVerifyProvesTheBypassInScratch: Verify uses its scratch folder as the
// probe directory, so a backend that cannot create a probe is refused before
// the exemplars are read, even without an explicit ProbeDir.
func TestVerifyProvesTheBypassInScratch(t *testing.T) {
	b := newFakeSessionBackend("/vol")
	s := connectFake(t, b, "/vol", Kernel, 0, nil)
	_, err := s.Verify("/vol/scratch", "/vol/dir", "/vol/file.txt", speccapture.Options{})
	if err == nil || !strings.Contains(err.Error(), `probe directory "/vol/scratch"`) {
		t.Fatalf("Verify err = %v, want the scratch folder used as the probe directory", err)
	}
}

// TestCaptureRefusesAnUnprovenRead: a plain Capture with neither a probe
// directory nor an accepted risk is refused.
func TestCaptureRefusesAnUnprovenRead(t *testing.T) {
	b := newFakeSessionBackend("/vol")
	s := connectFake(t, b, "/vol", Kernel, 0, nil)
	if _, err := s.Capture("/vol/dir", "/vol/file.txt", speccapture.Options{}, nil); !errors.Is(err, speccapture.ErrUnprovenRead) {
		t.Fatalf("Capture err = %v, want ErrUnprovenRead", err)
	}
}
