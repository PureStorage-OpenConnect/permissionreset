package repair

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs4acl"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/run"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/spec"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/stats"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

func mustParseSpec(t *testing.T, yaml string) *spec.Spec {
	t.Helper()
	s, err := spec.Parse([]byte(yaml), "test")
	if err != nil {
		t.Fatalf("parse spec: %v", err)
	}
	return s
}

// aclSpec is an ACL-only nfsv4 spec (guard 4 makes anything else refuse): one
// ACE on every object the run reaches, dirs and files alike, so NoRule is 0
// and the Candidates/Written/Skipped tallies cover the whole tree. EVERYONE@
// is a special id the userspace write path resolves without touching local
// NSS, which keeps every test here offline.
const aclSpec = "protocol: nfsv4\ndefault:\n  acl:\n    - \"A::EVERYONE@:rxtncy\"\nrules:\n"

// fake is a portable in-memory transport (shaped like internal/scan's and
// internal/run's progress-test fakes) with two additions this package needs:
// it STORES the ACL a write applies (so a second apply with Compare sees the
// tree the first one left behind and skips it), and it RECORDS every mutating
// call as "op path" (so the preview test can pin that none happen, and a
// counting test can prove which objects were written). A subdir path
// present in denied fails its ReadDir with permission denied forever -- even
// after the prepass chmod "fixes" it -- which is how these tests model an
// unreadable subtree offline. onRead, if set, fires with the running read
// count after each ReadDir, so a test can cancel mid-walk.
type fake struct {
	root   string
	dirs   map[string][]transport.Dirent
	attrs  map[string]transport.Attr
	denied map[string]error

	mu     sync.Mutex
	acls   map[string][]byte
	reads  int
	writes int
	ops    []string
	onRead func(n int)
}

func (f *fake) Root() (transport.Ref, error) { return transport.Ref{Path: f.root}, nil }

func (f *fake) ReadDir(r transport.Ref) ([]transport.Dirent, error) {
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
		return nil, fmt.Errorf("fake: no such directory: %s", r.Path)
	}
	return ents, nil
}

func (f *fake) ReadDirSetACL(ref transport.Ref, acl []byte) ([]transport.Dirent, bool, error) {
	if len(acl) > 0 {
		f.noteWrite("ReadDirSetACL", ref.Path, acl)
	}
	ents, err := f.ReadDir(ref)
	if err != nil {
		return nil, false, err
	}
	return ents, len(acl) > 0, nil
}

func (f *fake) Stat(r transport.Ref) (transport.Attr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.attrs[r.Path]
	if !ok {
		return transport.Attr{}, fmt.Errorf("fake: no attrs for %s", r.Path)
	}
	return a, nil
}

// noteWrite records one mutation and stores the ACL it wrote, so GetACL after
// a SetACL answers with exactly what landed.
func (f *fake) noteWrite(op, path string, acl []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes++
	f.ops = append(f.ops, op+" "+path)
	if acl != nil {
		if f.acls == nil {
			f.acls = map[string][]byte{}
		}
		f.acls[path] = append([]byte(nil), acl...)
	}
}

func (f *fake) SetACL(ref transport.Ref, acl []byte) error {
	f.noteWrite("SetACL", ref.Path, acl)
	return nil
}

// GetACL answers with whatever a previous write stored, and with baseACL
// before any write: a fresh tree holds a real, parseable ACL that DIFFERS from
// the spec's, which is the honest starting shape -- the apply preflight's
// audit-bypass proof parses what it reads, so an empty answer is a refusal,
// not a blank slate (the trap internal/run's aclOnlyTransport documents).
func (f *fake) GetACL(ref transport.Ref) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if a, ok := f.acls[ref.Path]; ok {
		return a, nil
	}
	return baseACL(), nil
}

func (f *fake) GetACLBatch(refs []transport.Ref) ([][]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([][]byte, len(refs))
	for i, r := range refs {
		if a, ok := f.acls[r.Path]; ok {
			out[i] = a
		} else {
			out[i] = baseACL()
		}
	}
	return out, nil
}

// baseACL is the tree's initial ACL: one allow ACE for a numeric principal,
// unrelated to the spec's EVERYONE@ line so every object starts "different"
// and the first apply writes, while the second (against the echo store)
// skips.
func baseACL() []byte {
	return nfs4acl.Encode([]nfs4acl.ACE{
		{Type: nfs4acl.TypeAllow, Who: "1402", Mask: nfs4acl.MaskReadData},
	})
}

func (f *fake) Chmod(ref transport.Ref, mode uint32) error {
	f.noteWrite("Chmod", ref.Path, nil)
	return nil
}
func (f *fake) Chown(ref transport.Ref, uid, gid int) error {
	f.noteWrite("Chown", ref.Path, nil)
	return nil
}
func (f *fake) Close() error { return nil }

// ProbeTarget hands back a disposable probe path whose ACL echoes through the
// same store, so the apply preflight's audit-bypass proof can complete offline
// (the shape internal/run's aclOnlyTransport pins).
func (f *fake) ProbeTarget(transport.Ref) (transport.Ref, bool, func() error, error) {
	f.noteWrite("ProbeTarget", f.root+"/probe", nil)
	return transport.Ref{Path: f.root + "/probe"}, true, func() error { return nil }, nil
}

func (f *fake) mutating() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.ops...)
}

func (f *fake) readCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reads
}

// treeOpts configures a generated tree (as in scan's tests).
type treeOpts struct {
	dirs      int
	files     int
	deniedDir string    // directory path whose ReadDir always fails
	onRead    func(int) // fired after each ReadDir with the running count
}

func buildTree(o treeOpts) *fake {
	const root = "/root"
	f := &fake{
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
			children[i] = transport.Dirent{
				Name: fmt.Sprintf("f%03d", i), Ref: transport.Ref{Path: filePath},
				AttrsKnown: true, Mode: 0o644, FSID: 7,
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

func mustSpec(t *testing.T) *spec.Spec {
	t.Helper()
	s, err := spec.Parse([]byte(aclSpec), "test")
	if err != nil {
		t.Fatalf("parse spec: %v", err)
	}
	return s
}

func fixedClock(t *testing.T) func() time.Time {
	t.Helper()
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	var n int64
	return func() time.Time {
		n++
		return base.Add(time.Duration(n) * time.Second)
	}
}

// TestPreviewWritesNothing: a preview over a recording transport must trigger
// NO mutating transport operation -- not SetACL, not Chmod/Chown, not the
// readdir-fold write, not even the disposable probe (which creates an object).
// Reads must have happened, or the assertion would prove nothing.
func TestPreviewWritesNothing(t *testing.T) {
	tr := buildTree(treeOpts{dirs: 5, files: 8})
	rep, err := Run(context.Background(), Request{
		Root: "/root", Spec: mustSpec(t), Mode: ModePreview, Transport: tr, Workers: 2,
	}, nil, fixedClock(t))
	if err != nil {
		t.Fatalf("preview: %v (incomplete=%v)", err, rep.Incomplete)
	}
	if ops := tr.mutating(); len(ops) != 0 {
		t.Errorf("preview performed mutating transport calls, want none: %v", ops)
	}
	if tr.readCount() == 0 {
		t.Fatal("recording transport saw no reads, so the run did nothing: the write check proves nothing")
	}
	if rep.Verdict != VerdictPreview {
		t.Errorf("Verdict = %q, want %q", rep.Verdict, VerdictPreview)
	}
	if rep.Counts.Written != 0 {
		t.Errorf("Written = %d on a preview, want 0 -- a preview never writes", rep.Counts.Written)
	}
	if rep.Counts.Candidates == 0 {
		t.Errorf("Candidates = 0 on a tree the spec covers, want the upper-bound would-change tally")
	}
	if len(rep.Sample) == 0 {
		t.Fatal("Sample empty: the preview must surface concrete would-change lines")
	}
	for _, s := range rep.Sample {
		if !strings.HasPrefix(s, "WOULD:") {
			t.Errorf("Sample line %q is not a WOULD record", s)
		}
	}
}

// TestPreviewSampleCappedAtTwenty: Sample is bounded -- a big tree yields at
// most maxSampleLines (20) lines, so the GUI panel and the report cannot grow
// with the tree.
func TestPreviewSampleCappedAtTwenty(t *testing.T) {
	tr := buildTree(treeOpts{dirs: 3, files: 12}) // 36 files + dirs: far past the cap
	rep, err := Run(context.Background(), Request{
		Root: "/root", Spec: mustSpec(t), Mode: ModePreview, Transport: tr, Workers: 2,
	}, nil, fixedClock(t))
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if len(rep.Sample) != maxSampleLines {
		t.Errorf("len(Sample) = %d, want the cap %d", len(rep.Sample), maxSampleLines)
	}
	if rep.Counts.Candidates <= maxSampleLines {
		t.Errorf("Candidates = %d, want more than the sample cap for this tree", rep.Counts.Candidates)
	}
}

// TestApplyWritesThenNothingToChange: apply #1 over a tree holding no ACLs
// writes every covered object (VerdictApplied, Written == the applied tally);
// apply #2 with Compare over the SAME fake (which echoes SetACL into GetACL,
// so the tree now holds exactly what the spec wants) writes nothing and skips
// everything (VerdictNothingToChange, Written 0, AlreadyCorrect == pass 1's
// Written). That second pass is the design's promise: Compare skips what
// already matches instead of rewriting it.
func TestApplyWritesThenNothingToChange(t *testing.T) {
	tr := buildTree(treeOpts{dirs: 3, files: 4})

	first, err := Run(context.Background(), Request{
		Root: "/root", Spec: mustSpec(t), Mode: ModeApply, Transport: tr, Workers: 2,
	}, nil, fixedClock(t))
	if err != nil {
		t.Fatalf("apply pass 1: %v (incomplete=%v problems=%v)", err, first.Incomplete, first.Problems)
	}
	if first.Verdict != VerdictApplied {
		t.Errorf("pass 1 Verdict = %q, want %q", first.Verdict, VerdictApplied)
	}
	if first.Counts.Written == 0 {
		t.Fatal("pass 1 wrote nothing over an ACL-less tree")
	}
	if !first.Complete || len(first.Incomplete) != 0 {
		t.Errorf("pass 1 should be complete: complete=%v reasons=%v", first.Complete, first.Incomplete)
	}
	if first.Sample != nil {
		t.Errorf("apply leaked a Sample: %v -- Sample is preview-only", first.Sample)
	}

	second, err := Run(context.Background(), Request{
		Root: "/root", Spec: mustSpec(t), Mode: ModeApply, Transport: tr, Workers: 2,
	}, nil, fixedClock(t))
	if err != nil {
		t.Fatalf("apply pass 2: %v (incomplete=%v problems=%v)", err, second.Incomplete, second.Problems)
	}
	if second.Verdict != VerdictNothingToChange {
		t.Errorf("pass 2 Verdict = %q, want %q", second.Verdict, VerdictNothingToChange)
	}
	if second.Counts.Written != 0 {
		t.Errorf("pass 2 Written = %d, want 0 (Compare must skip already-correct objects)", second.Counts.Written)
	}
	if second.Counts.AlreadyCorrect != first.Counts.Written {
		t.Errorf("pass 2 AlreadyCorrect = %d, want pass 1's Written %d", second.Counts.AlreadyCorrect, first.Counts.Written)
	}
	if !second.Complete {
		t.Errorf("pass 2 should be complete: reasons=%v", second.Incomplete)
	}
}

// TestApplyUnreadableDirectoryIsPartlyApplied: a subtree whose ReadDir is
// denied makes the apply partly-applied, never green, and names the cause.
// The engine's dir-fix chmod may touch the denied dir (a repair run writes);
// the denial here models a directory the fix cannot make listable.
func TestApplyUnreadableDirectoryIsPartlyApplied(t *testing.T) {
	rep, err := Run(context.Background(), Request{
		Root: "/root", Spec: mustSpec(t), Mode: ModeApply,
		Transport: buildTree(treeOpts{dirs: 4, files: 6, deniedDir: "/root/d0002"}),
		Workers:   2,
	}, nil, fixedClock(t))
	if err == nil {
		t.Error("apply over an unreadable subtree returned nil error, want a run failure")
	}
	if rep.Verdict != VerdictPartlyApplied {
		t.Errorf("Verdict = %q, want %q", rep.Verdict, VerdictPartlyApplied)
	}
	if rep.Complete {
		t.Errorf("Complete = true despite an unreadable directory; reasons=%v", rep.Incomplete)
	}
	if rep.Counts.UnreadableDirs < 1 {
		t.Errorf("UnreadableDirs = %d, want >= 1", rep.Counts.UnreadableDirs)
	}
	var named bool
	for _, r := range rep.Incomplete {
		if strings.Contains(r, "unreadable director") {
			named = true
		}
	}
	if !named {
		t.Errorf("Incomplete reasons do not name unreadable directories: %v", rep.Incomplete)
	}
}

// TestApplyCancelledIsInterruptedNeverGreen: a cancel mid-walk lands on
// "interrupted" with the honest sentence -- some changes may already be
// written -- never a green verdict, and never a claim of what remains.
func TestApplyCancelledIsInterruptedNeverGreen(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	tr := buildTree(treeOpts{dirs: 200, files: 40, onRead: func(n int) {
		if n == 12 {
			cancel()
		}
	}})

	rep, err := Run(ctx, Request{Root: "/root", Spec: mustSpec(t), Mode: ModeApply, Transport: tr, Workers: 1}, nil, fixedClock(t))
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want one wrapping context.Canceled", err)
	}
	if rep.Verdict != VerdictInterrupted {
		t.Errorf("Verdict = %q, want %q", rep.Verdict, VerdictInterrupted)
	}
	if rep.Verdict == VerdictApplied || rep.Verdict == VerdictNothingToChange {
		t.Errorf("green verdict after cancel: %q", rep.Verdict)
	}
	if rep.Complete {
		t.Error("Complete = true on a cancelled apply")
	}
	var named bool
	for _, r := range rep.Incomplete {
		if r == "stopped before finishing; some changes may already be written; scan again" {
			named = true
		}
	}
	if !named {
		t.Errorf("Incomplete does not carry the exact honest cancel sentence: %v", rep.Incomplete)
	}
	// Never claims exact remaining work: no Incomplete line or Sample on an
	// interrupted apply may count what is left.
	if rep.Sample != nil {
		t.Errorf("interrupted apply carries a Sample: %v", rep.Sample)
	}
}

// TestPreviewCancelledIsInterrupted: the same downgrade for a preview -- v1
// has no Stop button, but ctx ending a preview reports interrupted, never a
// plain "preview" over a half-walked tree.
func TestPreviewCancelledIsInterrupted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	tr := buildTree(treeOpts{dirs: 120, files: 20, onRead: func(n int) {
		if n == 8 {
			cancel()
		}
	}})
	rep, err := Run(ctx, Request{Root: "/root", Spec: mustSpec(t), Mode: ModePreview, Transport: tr, Workers: 1}, nil, fixedClock(t))
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want one wrapping context.Canceled", err)
	}
	if rep.Verdict != VerdictInterrupted {
		t.Errorf("Verdict = %q, want %q", rep.Verdict, VerdictInterrupted)
	}
	if rep.Complete {
		t.Error("Complete = true on a cancelled preview")
	}
}

// TestGuardRefusalsNeverTouchTransport: each guard refuses with its typed
// error and a populated Report, and the transport was never asked for
// anything -- not a read, not a write.
func TestGuardRefusalsNeverTouchTransport(t *testing.T) {
	cases := []struct {
		name    string
		req     Request
		wantErr error
		plain   string
	}{
		{"empty root", Request{Root: "", Export: "/data", Spec: mustSpec(t)}, ErrEmptyRoot, "choose the folder to repair"},
		{"relative root", Request{Root: "data/sub", Export: "/data", Spec: mustSpec(t)}, ErrRootNotAbsolute, ""},
		{"whole server even with checkbox", Request{Root: "/", Export: "/", WholeExport: true, Spec: mustSpec(t)}, ErrWholeServerRoot, ""},
		{"whole server, empty export", Request{Root: "/", Export: "", Spec: mustSpec(t)}, ErrWholeServerRoot, ""},
		{"whole server, empty export, confirmed", Request{Root: "/", Export: "", WholeExport: true, Spec: mustSpec(t)}, ErrWholeServerRoot, ""},
		{"whole export unconfirmed", Request{Root: "/root", Export: "/root", Spec: mustSpec(t)}, ErrWholeExportUnconfirmed, "repairing the whole export needs its own confirmation"},
		{"mode rule", Request{Root: "/root", Spec: mustParseSpec(t, "protocol: posix\ndefault: {}\nrules:\n  - match:\n      type: file\n    mode: \"0644\"\n")}, ErrSpecNotACL, ""},
		{"owner rule", Request{Root: "/root", Spec: mustParseSpec(t, "protocol: posix\ndefault: {}\nrules:\n  - match:\n      type: file\n    owner: \"root\"\n")}, ErrSpecNotACL, ""},
		{"group rule", Request{Root: "/root", Spec: mustParseSpec(t, "protocol: posix\ndefault: {}\nrules:\n  - match:\n      type: file\n    group: \"staff\"\n")}, ErrSpecNotACL, ""},
		{"sacl rule", Request{Root: "/root", Spec: mustParseSpec(t, "protocol: nfsv4\ndefault: {}\nrules:\n  - match:\n      type: file\n    sacl:\n      - \"U:SF:EVERYONE@:rwaD\"\n")}, ErrSpecNotACL, ""},
		{"sacl in default", Request{Root: "/root", Spec: mustParseSpec(t, "protocol: nfsv4\ndefault:\n  sacl:\n    - \"U:SF:EVERYONE@:rwaD\"\nrules:\n")}, ErrSpecNotACL, ""},
	}
	for _, c := range cases {
		tr := buildTree(treeOpts{dirs: 2, files: 3})
		// Inject the recording transport: without it the zero-call assertions
		// below inspect a fake nothing ever saw, and the test passes vacuously.
		req := c.req
		req.Transport = tr
		rep, err := Run(context.Background(), req, nil, fixedClock(t))
		var ge *GuardError
		if !errors.As(err, &ge) {
			t.Errorf("%s: error = %v, want a *GuardError", c.name, err)
			continue
		}
		if !errors.Is(err, c.wantErr) {
			t.Errorf("%s: error %v does not wrap %v", c.name, err, c.wantErr)
		}
		if c.plain != "" && ge.Plain != c.plain {
			t.Errorf("%s: Plain = %q, want exactly %q", c.name, ge.Plain, c.plain)
		}
		if ops := tr.mutating(); len(ops) != 0 {
			t.Errorf("%s: guard refusal touched the transport: %v", c.name, ops)
		}
		if tr.readCount() != 0 {
			t.Errorf("%s: guard refusal read the tree (%d reads), want none", c.name, tr.readCount())
		}
		if rep.Complete {
			t.Errorf("%s: refusal report claims Complete", c.name)
		}
		if rep.Verdict != "" {
			t.Errorf("%s: refusal report carries verdict %q, want the empty verdict", c.name, rep.Verdict)
		}
		if len(rep.Incomplete) == 0 || !strings.Contains(rep.Incomplete[0], "refused before any server contact") {
			t.Errorf("%s: refusal report lacks the refusal sentence: %v", c.name, rep.Incomplete)
		}
		if rep.StartedAt.IsZero() || rep.FinishedAt.Before(rep.StartedAt) {
			t.Errorf("%s: refusal report lost its timestamps", c.name)
		}
	}
}

// TestWholeExportConfirmationLiftsGuard: with WholeExport set, folder ==
// export root passes the guard and the preview runs.
func TestWholeExportConfirmationLiftsGuard(t *testing.T) {
	tr := buildTree(treeOpts{dirs: 2, files: 3})
	rep, err := Run(context.Background(), Request{
		Root: "/root", Export: "/root", WholeExport: true,
		Spec: mustSpec(t), Mode: ModePreview, Transport: tr, Workers: 1,
	}, nil, fixedClock(t))
	if err != nil {
		t.Fatalf("confirmed whole-export preview: %v (reasons=%v)", err, rep.Incomplete)
	}
	if rep.Verdict != VerdictPreview {
		t.Errorf("Verdict = %q, want %q", rep.Verdict, VerdictPreview)
	}
}

// TestBadExcludePassesThroughRun: an invalid exclude pattern is NOT a guard --
// the engine refuses with its own words, and the refusal surfaces in Problems
// and Incomplete like scan's. The run never reached the tree, so the apply
// verdict is the new "refused" state -- never partly-applied, which would
// claim a write progress that was impossible.
func TestBadExcludePassesThroughRun(t *testing.T) {
	rep, err := Run(context.Background(), Request{
		Root: "/root", Spec: mustSpec(t), Mode: ModeApply,
		Transport: buildTree(treeOpts{dirs: 2, files: 3}),
		Exclude:   []string{"/abs/never/*"}, // ValidateExcludePattern refuses
		Workers:   2,
	}, nil, fixedClock(t))
	if err == nil {
		t.Fatal("apply with a refused exclude pattern = nil error, want the run failure")
	}
	if rep.Verdict == VerdictApplied || rep.Verdict == VerdictNothingToChange {
		t.Errorf("green verdict %q behind a refused run", rep.Verdict)
	}
	if rep.Verdict != VerdictRefused {
		t.Errorf("Verdict = %q, want %q", rep.Verdict, VerdictRefused)
	}
	if rep.Counts.Written != 0 {
		t.Errorf("Written = %d on a refused run, want 0", rep.Counts.Written)
	}
	var saidRefused bool
	for _, r := range rep.Incomplete {
		if strings.Contains(r, "refused before the walk") {
			saidRefused = true
		}
	}
	if !saidRefused {
		t.Errorf("Incomplete does not name the pre-walk refusal: %v", rep.Incomplete)
	}
	var inReasons, inProblems bool
	for _, r := range rep.Incomplete {
		if strings.HasPrefix(r, "ERROR:") && strings.Contains(r, "absolute exclude pattern") {
			inReasons = true
		}
	}
	for _, p := range rep.Problems {
		if strings.HasPrefix(p, "ERROR:") && strings.Contains(p, "absolute exclude pattern") {
			inProblems = true
		}
	}
	if !inReasons {
		t.Errorf("Incomplete reasons do not carry the ErrOut refusal line: %v", rep.Incomplete)
	}
	if !inProblems {
		t.Errorf("Problems do not carry the ErrOut refusal line: %v", rep.Problems)
	}

	// The same refusal on a preview: still a preview verdict (there is no
	// greener preview state), but never Complete over an unchecked tree.
	rep2, err := Run(context.Background(), Request{
		Root: "/root", Spec: mustSpec(t), Mode: ModePreview,
		Transport: buildTree(treeOpts{dirs: 2, files: 3}),
		Exclude:   []string{"/abs/never/*"},
		Workers:   2,
	}, nil, fixedClock(t))
	if err == nil || rep2.Complete {
		t.Errorf("preview over a refused run: err=%v complete=%v, want error and an incomplete report", err, rep2.Complete)
	}
}

// TestSpecParseFailureReturnsPopulatedReport: like scan, an unparsable
// SpecYAML returns a Report that says so alongside the error.
func TestSpecParseFailureReturnsPopulatedReport(t *testing.T) {
	tr := buildTree(treeOpts{dirs: 1, files: 1})
	rep, err := Run(context.Background(), Request{
		Root:     "/data/export",
		SpecYAML: []byte("protocol: posix\n\tthis is not valid yaml\n"),
		Server:   "array.example.com",
		Export:   "/data",
	}, nil, fixedClock(t))
	if err == nil {
		t.Fatal("unparsable YAML = nil error, want the parse error")
	}
	if rep.Complete || rep.Verdict != "" {
		t.Errorf("verdict=%q complete=%v, want empty verdict and incomplete", rep.Verdict, rep.Complete)
	}
	if rep.Root != "/data/export" || rep.Server != "array.example.com" || rep.Export != "/data" {
		t.Errorf("report lost the request identity: %+v", rep)
	}
	if len(rep.Incomplete) == 0 || !strings.Contains(rep.Incomplete[0], "parse") {
		t.Errorf("Incomplete does not name the parse error: %v", rep.Incomplete)
	}
	if tr.readCount() != 0 {
		t.Error("the spec was parsed before the transport was touched, and reads happened anyway")
	}
}

// TestProbeWarningsRideEveryVerdict: the probe-leftover lines reach every
// verdict -- the interrupted and partly-applied ones are precisely when a
// lost probe reply happens -- through buildReport and the JSON round trip.
func TestProbeWarningsRideEveryVerdict(t *testing.T) {
	now := time.Now
	warn := "WARNING: probe directory /root/.permissionreset-probe-00000000000000000000000000000000 " +
		"may have been left behind by an interrupted probe; delete it by hand"

	cases := []struct {
		name      string
		req       Request
		res       run.Result
		runErr    error
		cancelled bool
		verdict   string
	}{
		{"apply interrupted (run recorded it)", Request{Mode: ModeApply}, run.Result{Interrupted: true}, nil, false, VerdictInterrupted},
		{"apply cancelled early", Request{Mode: ModeApply}, run.Result{}, context.Canceled, true, VerdictInterrupted},
		{"apply partly (unreadable dirs)", Request{Mode: ModeApply}, run.Result{ReaddirErrors: 1}, nil, false, VerdictPartlyApplied},
		{"apply clean writes (green keeps it)", Request{Mode: ModeApply}, run.Result{Stats: stats.Snapshot{Applied: 4, Enumerated: 4}}, nil, false, VerdictApplied},
		{"preview complete", Request{Mode: ModePreview}, run.Result{}, nil, false, VerdictPreview},
	}
	for _, c := range cases {
		res := c.res
		res.ProbeWarnings = []string{warn}
		r := buildReport(c.req, now(), now(), res, newLineSink(8), newLineSink(8), newLineSink(8), c.runErr, c.cancelled)
		if r.Verdict != c.verdict {
			t.Errorf("%s: verdict = %q, want %q", c.name, r.Verdict, c.verdict)
		}
		var saw bool
		for _, w := range r.Warnings {
			if w == warn {
				saw = true
			}
		}
		if !saw {
			t.Errorf("%s: Warnings = %v, want the probe-leftover line", c.name, r.Warnings)
		}
	}
}

// TestRepairApplyCountsMatchRunDirect: repair's apply report and a direct
// run.Run over an identical tree and flags carry the same numbers -- the
// "GUI and CLI agree because they are the same engine" property, which is why
// repair never counts anything itself.
func TestRepairApplyCountsMatchRunDirect(t *testing.T) {
	opts := treeOpts{dirs: 3, files: 5}
	rep, err := Run(context.Background(), Request{
		Root: "/root", Spec: mustSpec(t), Mode: ModeApply, Transport: buildTree(opts), Workers: 2,
	}, nil, fixedClock(t))
	if err != nil {
		t.Fatalf("repair apply: %v (reasons=%v)", err, rep.Incomplete)
	}
	res, runErr := run.Run(context.Background(), run.Config{
		Root: "/root", Spec: mustSpec(t), TransportInstance: buildTree(opts),
		Apply: true, Compare: true, OneFilesystem: true,
		Workers: 2, BatchSize: defaultBatchSize, Quiet: true, SkipIdentityCheck: true, Transport: "userspace",
	}, io.Discard)
	if runErr != nil {
		t.Fatalf("direct run apply: %v", runErr)
	}
	if rep.Counts.Written != res.Stats.Applied {
		t.Errorf("Written: repair=%d run=%d", rep.Counts.Written, res.Stats.Applied)
	}
	if rep.Counts.AlreadyCorrect != res.Stats.Skipped {
		t.Errorf("AlreadyCorrect: repair=%d run=%d", rep.Counts.AlreadyCorrect, res.Stats.Skipped)
	}
	if rep.Counts.NoRule != res.Stats.NoRule {
		t.Errorf("NoRule: repair=%d run=%d", rep.Counts.NoRule, res.Stats.NoRule)
	}
	if rep.Counts.Errors != res.TotalErrors {
		t.Errorf("Errors: repair=%d run=%d", rep.Counts.Errors, res.TotalErrors)
	}
}

// TestSaveLoadRoundTripCorruptAndMode: the apply report survives the round
// trip, an absent file is not an error, a corrupt file never masquerades as a
// zero report, and the file is written 0600 -- it describes a write.
func TestSaveLoadRoundTripCorruptAndMode(t *testing.T) {
	dir := t.TempDir()

	if _, ok, err := LoadReport(dir); ok || err != nil {
		t.Fatalf("LoadReport of empty dir = (ok=%v, err=%v), want (false, nil)", ok, err)
	}

	want := Report{
		StartedAt:  time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC),
		FinishedAt: time.Date(2026, 5, 6, 7, 8, 40, 0, time.UTC),
		Elapsed:    31 * time.Second,
		Mode:       ModeApply,
		Root:       "/data/team",
		Server:     "array.example.com",
		Export:     "/data",
		Counts:     Counts{Enumerated: 90, Written: 12, AlreadyCorrect: 77, Errors: 1, Failed: 1},
		Complete:   false,
		Incomplete: []string{"failed objects: 1 objects could not be repaired"},
		Verdict:    VerdictPartlyApplied,
		Warnings:   []string{"WARNING: probe directory ..."},
		Problems:   []string{"ERR: setxattr nfs4_acl /data/team/x failed"},
	}
	if err := SaveReport(dir, want); err != nil {
		t.Fatalf("SaveReport: %v", err)
	}

	info, err := os.Stat(filepath.Join(dir, lastApplyFile))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("last-apply.json mode = %o, want 0600", info.Mode().Perm())
	}

	got, ok, err := LoadReport(dir)
	if err != nil || !ok {
		t.Fatalf("LoadReport = (ok=%v, err=%v), want (true, nil)", ok, err)
	}
	if got.Mode != ModeApply || got.Root != want.Root || got.Server != want.Server || got.Export != want.Export {
		t.Errorf("identity/mode fields changed: %+v", got)
	}
	if got.Counts != want.Counts {
		t.Errorf("Counts = %+v, want %+v", got.Counts, want.Counts)
	}
	if got.Verdict != want.Verdict || got.Complete != want.Complete {
		t.Errorf("verdict/complete changed: %q/%v", got.Verdict, got.Complete)
	}
	if !got.StartedAt.Equal(want.StartedAt) || !got.FinishedAt.Equal(want.FinishedAt) || got.Elapsed != want.Elapsed {
		t.Errorf("timestamps changed: %v/%v/%v", got.StartedAt, got.FinishedAt, got.Elapsed)
	}
	if len(got.Problems) != 1 || got.Problems[0] != want.Problems[0] || len(got.Warnings) != 1 || got.Warnings[0] != want.Warnings[0] {
		t.Errorf("problems/warnings changed: %v / %v", got.Problems, got.Warnings)
	}

	// A saved report carries no credentials: the file is the operator's write
	// record, and the Auth identity never entered the Report by construction.
	// Pin it anyway: a future field must not smuggle a uid/password in.
	raw, err := os.ReadFile(filepath.Join(dir, lastApplyFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, needle := range []string{"auth", "Auth", "password", "Password", "credential", "uid", "gid"} {
		if strings.Contains(string(raw), needle) {
			t.Errorf("persisted report mentions %q -- credentials must never reach last-apply.json", needle)
		}
	}

	if err := os.WriteFile(filepath.Join(dir, lastApplyFile), []byte("{ not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r, ok, err := LoadReport(dir); err == nil {
		t.Errorf("LoadReport of corrupt file = (ok=%v, err=nil, report=%+v), want a non-nil error", ok, r)
	} else if ok {
		t.Errorf("LoadReport of corrupt file reported ok=true with err=%v", err)
	}
}

// TestReportCarriesSpecSHA256: Run stamps the report with the SHA-256 of the
// exact spec bytes it ran, so the GUI's apply gate can prove a preview and the
// apply that consumed its id ran the same frozen spec. The digest must be the
// plain hash of SpecYAML (no trim -- the GUI trims before it hands bytes here),
// present for a clean run and preserved across the durable save/load round trip.
func TestReportCarriesSpecSHA256(t *testing.T) {
	sum := sha256.Sum256([]byte(aclSpec))
	want := hex.EncodeToString(sum[:])

	tr := buildTree(treeOpts{dirs: 2, files: 3})
	rep, err := Run(context.Background(), Request{
		Root: "/root", SpecYAML: []byte(aclSpec), Mode: ModePreview, Transport: tr, Workers: 2,
	}, nil, fixedClock(t))
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if rep.SpecSHA256 != want {
		t.Errorf("SpecSHA256 = %q, want %q (sha256 of the exact bytes)", rep.SpecSHA256, want)
	}

	dir := t.TempDir()
	if err := SaveReport(dir, rep); err != nil {
		t.Fatalf("SaveReport: %v", err)
	}
	loaded, ok, err := LoadReport(dir)
	if err != nil || !ok {
		t.Fatalf("LoadReport: ok=%v err=%v", ok, err)
	}
	if loaded.SpecSHA256 != want {
		t.Errorf("reloaded SpecSHA256 = %q, want %q", loaded.SpecSHA256, want)
	}

	// A guard refusal still carries the digest (the bytes were known before the
	// refusal), but a run handed only a *Spec -- no bytes -- leaves it empty.
	refused, _ := Run(context.Background(), Request{
		Root: "", SpecYAML: []byte(aclSpec), Mode: ModePreview, Transport: tr,
	}, nil, fixedClock(t))
	if refused.SpecSHA256 != want {
		t.Errorf("guard-refused report SpecSHA256 = %q, want %q", refused.SpecSHA256, want)
	}
	noBytes, err := Run(context.Background(), Request{
		Root: "/root", Spec: mustSpec(t), Mode: ModePreview, Transport: tr, Workers: 2,
	}, nil, fixedClock(t))
	if err != nil {
		t.Fatalf("preview via *Spec: %v", err)
	}
	if noBytes.SpecSHA256 != "" {
		t.Errorf("a *Spec run (no bytes) reported SpecSHA256 = %q, want empty", noBytes.SpecSHA256)
	}
}

// ---------------------------------------------------------------------------
// Review-regression tests (Apply-backend review items 2, 8, 9, 10, 11, 12,
// 16, 17, 18, 19).
// ---------------------------------------------------------------------------

// TestRunRejectsBothSpecForms (review item 12): Spec AND SpecYAML is an
// ambiguous request; Run refuses it as a guard error before any transport use.
func TestRunRejectsBothSpecForms(t *testing.T) {
	tr := buildTree(treeOpts{dirs: 2, files: 3})
	rep, err := Run(context.Background(), Request{
		Root: "/root", Spec: mustSpec(t), SpecYAML: []byte(aclSpec),
		Mode: ModePreview, Transport: tr,
	}, nil, fixedClock(t))
	var ge *GuardError
	if !errors.As(err, &ge) || !errors.Is(err, ErrBothSpecForms) {
		t.Fatalf("Run with both spec forms = %v, want a *GuardError wrapping ErrBothSpecForms", err)
	}
	if rep.Complete || rep.Verdict != "" {
		t.Errorf("both-forms refusal report: verdict=%q complete=%v, want the empty verdict and incomplete", rep.Verdict, rep.Complete)
	}
	if len(rep.Incomplete) == 0 || !strings.Contains(rep.Incomplete[0], "two specs at once") {
		t.Errorf("Incomplete does not name the two-specs refusal: %v", rep.Incomplete)
	}
	if ops := tr.mutating(); len(ops) != 0 || tr.readCount() != 0 {
		t.Errorf("both-forms refusal touched the transport: ops=%v reads=%d", ops, tr.readCount())
	}
}

// TestCancelledOutranksEveryGreenVerdict (review item 9): a cancel that lands
// after the engine returned a clean result must downgrade the verdict to
// interrupted -- applied, nothing-to-change AND a complete preview alike --
// while keeping the counters the run confirmed.
func TestCancelledOutranksEveryGreenVerdict(t *testing.T) {
	now := time.Now
	const cancelSentence = "stopped before finishing; some changes may already be written; scan again"

	// A clean, written apply whose context went done before finalization.
	res := run.Result{Stats: stats.Snapshot{Enumerated: 6, Applied: 4}}
	rep := buildReport(Request{Mode: ModeApply}, now(), now(), res, newLineSink(8), newLineSink(8), newLineSink(8), nil, true)
	if rep.Verdict != VerdictInterrupted || rep.Complete {
		t.Errorf("clean written apply past a cancel: verdict=%q complete=%v, want %q/false", rep.Verdict, rep.Complete, VerdictInterrupted)
	}
	if rep.Counts.Written != 4 {
		t.Errorf("Written = %d, want the confirmed 4 kept -- only the verdict downgrades", rep.Counts.Written)
	}
	if len(rep.Incomplete) == 0 || rep.Incomplete[0] != cancelSentence {
		t.Errorf("Incomplete must lead with the honest cancel sentence, got %v", rep.Incomplete)
	}

	// A Compare-skipped clean apply is no greener past a cancel.
	rep = buildReport(Request{Mode: ModeApply}, now(), now(), run.Result{Stats: stats.Snapshot{Enumerated: 6, Skipped: 6}}, newLineSink(8), newLineSink(8), newLineSink(8), nil, true)
	if rep.Verdict != VerdictInterrupted {
		t.Errorf("nothing-to-change verdict past a cancel = %q, want %q", rep.Verdict, VerdictInterrupted)
	}

	// A complete preview loses its green too (no id should ever be minted from
	// it -- apply.go re-checks ctx, and the report itself says interrupted).
	rep = buildReport(Request{Mode: ModePreview}, now(), now(), run.Result{Stats: stats.Snapshot{Enumerated: 6, Applied: 4}}, newLineSink(8), newLineSink(8), newLineSink(8), nil, true)
	if rep.Verdict != VerdictInterrupted || rep.Complete {
		t.Errorf("clean preview past a cancel: verdict=%q complete=%v, want %q/false", rep.Verdict, rep.Complete, VerdictInterrupted)
	}
}

// TestApplyDoesNotCountDirectoryFixWhenReaddirStillFails documents the
// KNOWN LIMITATION of the directory fix (the walk change was reverted on
// purpose, commit "Revert walk: count a directory fix whose follow-up
// listing fails"): the pre-pass fixes an unreadable directory by RUNNING the
// real spec apply on it, then retries the readdir; when the retry still
// fails, no entry is emitted, so the write that already landed is NOT in
// Written -- an under-count the report cannot prove up. What must stay
// honest is the failure: Errors > 0, UnreadableDirs > 0, the run fails, and
// the verdict is partly-applied -- never applied, never nothing-to-change.
func TestApplyDoesNotCountDirectoryFixWhenReaddirStillFails(t *testing.T) {
	tr := buildTree(treeOpts{dirs: 1, files: 1, deniedDir: "/root/d0000"})
	rep, err := Run(context.Background(), Request{
		Root: "/root", Spec: mustSpec(t), Mode: ModeApply, Transport: tr, Workers: 1,
	}, nil, fixedClock(t))
	if err == nil {
		t.Fatal("apply with an unreadable directory = nil error, want a run failure")
	}
	// The fix wrote d0000's ACL exactly once (the worker must not rewrite it),
	// and root's apply wrote once more.
	ops := tr.mutating()
	fixed, root := 0, 0
	for _, op := range ops {
		switch op {
		case "SetACL /root/d0000":
			fixed++
		case "SetACL /root":
			root++
		}
	}
	if fixed != 1 {
		t.Errorf("SetACL /root/d0000 called %d times, want exactly 1 (the fix wrote; the worker must not reprocess), ops=%v", fixed, ops)
	}
	if root != 1 {
		t.Errorf("SetACL /root called %d times, want exactly 1, ops=%v", root, ops)
	}
	// The known under-count: d0000's entry never reaches the apply worker
	// (readdir failed after the fix), so only /root rides in Written. If the
	// walk is ever taught to count the landed fix, this assertion is the line
	// to flip -- together with the walk change it mirrors.
	if rep.Counts.Written != 1 {
		t.Errorf("Written = %d, want 1: the successful directory fix is a documented under-count (its readdir failed after the write landed), ops=%v", rep.Counts.Written, ops)
	}
	if rep.Counts.Enumerated != 1 {
		t.Errorf("Enumerated = %d, want 1 (only the root emits)", rep.Counts.Enumerated)
	}
	// Honest about the failure: the subtree was still unreachable.
	if rep.Complete {
		t.Errorf("Complete = true despite the unreadable directory: %v", rep.Incomplete)
	}
	if rep.Counts.Errors < 1 {
		t.Errorf("Errors = %d, want >= 1", rep.Counts.Errors)
	}
	if rep.Counts.UnreadableDirs < 1 {
		t.Errorf("UnreadableDirs = %d, want >= 1", rep.Counts.UnreadableDirs)
	}
	if rep.Verdict != VerdictPartlyApplied {
		t.Errorf("Verdict = %q, want %q -- a landed-but-uncounted fix must never read as applied or nothing-to-change", rep.Verdict, VerdictPartlyApplied)
	}
}

// TestApplyNothingComparedIsItsOwnState (review item 11): an apply that
// reached the tree but compared NOTHING (every spec-covered object had
// vanished / no rule covered anything) must say its own state, not read as
// the already-correct nothing-to-change claim.
func TestApplyNothingComparedIsItsOwnState(t *testing.T) {
	noopSpec := "protocol: nfsv4\ndefault: {}\nrules:\n  - match:\n      type: file\n      pattern: \"nomatch-zqx*\"\n    acl:\n      - \"A::EVERYONE@:rxtncy\"\n"
	tr := buildTree(treeOpts{dirs: 2, files: 3})
	rep, err := Run(context.Background(), Request{
		Root: "/root", SpecYAML: []byte(noopSpec), Mode: ModeApply, Transport: tr, Workers: 2,
	}, nil, fixedClock(t))
	if err != nil {
		t.Fatalf("a zero-comparison apply is not a failure: %v (reasons=%v)", err, rep.Incomplete)
	}
	if rep.Verdict != VerdictNothingCompared {
		t.Errorf("Verdict = %q, want %q (an unproven tree must not read as already correct)", rep.Verdict, VerdictNothingCompared)
	}
	if rep.Counts.Written != 0 || rep.Counts.AlreadyCorrect != 0 {
		t.Errorf("Written/AlreadyCorrect = %d/%d, want 0/0", rep.Counts.Written, rep.Counts.AlreadyCorrect)
	}
	if rep.Counts.Enumerated == 0 {
		t.Error("the tree was walked (Enumerated should count it) even though nothing compared")
	}
	if !rep.Complete {
		t.Errorf("Complete = false on a full walk that just had nothing to check: %v", rep.Incomplete)
	}
}

// nestedMountTree: a child directory on a different filesystem (FSID 9 against
// the root's 7) with content that would count if it were ever descended.
func nestedMountTree() *fake {
	return &fake{
		root: "/root",
		dirs: map[string][]transport.Dirent{
			"/root": {{Name: "mnt", Ref: transport.Ref{Path: "/root/mnt"},
				IsDir: true, AttrsKnown: true, Mode: 0o755, FSID: 9}},
			"/root/mnt": {{Name: "f0", Ref: transport.Ref{Path: "/root/mnt/f0"},
				AttrsKnown: true, Mode: 0o644, FSID: 9}},
		},
		attrs: map[string]transport.Attr{
			"/root": {Mode: 0o755, IsDir: true, Kind: transport.KindDirectory, FSID: 7},
		},
	}
}

// TestPreviewSharesTheAppliesFilesystemScope (review item 8): the preview runs
// with OneFilesystem like Scan and Apply, so a nested mount under the folder is
// out of the dry run's view exactly as it is out of the write's.
func TestPreviewSharesTheAppliesFilesystemScope(t *testing.T) {
	f := nestedMountTree()
	rep, err := Run(context.Background(), Request{
		Root: "/root", Spec: mustSpec(t), Mode: ModePreview, Transport: f, Workers: 1,
	}, nil, fixedClock(t))
	if err != nil {
		t.Fatalf("preview over a one-filesystem tree: %v (reasons=%v)", err, rep.Incomplete)
	}
	if !rep.Complete {
		t.Errorf("Complete = false: %v", rep.Incomplete)
	}
	if rep.Counts.Enumerated != 1 || rep.Counts.Candidates != 1 {
		t.Errorf("Enumerated/Candidates = %d/%d, want 1/1 -- the foreign-FSID child and its files are outside the run's scope", rep.Counts.Enumerated, rep.Counts.Candidates)
	}
	if ops := f.mutating(); len(ops) != 0 {
		t.Errorf("preview mutated: %v", ops)
	}
}

// bigACLSpec: an ACL-only nfsv4 spec whose default ACL carries n ACEs -- past
// the 128-ACE FlashArray advisory line, the engine answers a dry run with one
// WARNING per oversized rule. The first ACE keeps traverse (EVERYONE@ rxtncy)
// so the pre-walk traverse-lockout guard lets the run reach the warning.
func bigACLSpec(n int) string {
	var b strings.Builder
	b.WriteString("protocol: nfsv4\ndefault:\n  acl:\n    - \"A::EVERYONE@:rxtncy\"\n")
	for i := 1; i < n; i++ {
		fmt.Fprintf(&b, "    - \"A::%d:rxtncy\"\n", 20000+i)
	}
	b.WriteString("rules:\n")
	return b.String()
}

func containsLine(hay []string, needle string) bool {
	for _, h := range hay {
		if strings.Contains(h, needle) {
			return true
		}
	}
	return false
}

// TestPrefixSinkSplitsByPrefix (review item 19): the ErrOut router assembles
// lines across Write boundaries and gives ERROR: and WARNING: their OWN bounded
// sinks (a warning flood can no longer evict the refusal lines, and vice
// versa); NOTE/other chatter is dropped.
func TestPrefixSinkSplitsByPrefix(t *testing.T) {
	errS, warnS := newLineSink(8), newLineSink(8)
	s := newPrefixSink(errS, warnS)
	fmt.Fprint(s, "NOTE: audit bypass proven (dropped)\nWARNING: advis") // line split mid-Write
	fmt.Fprint(s, "ory line\nERROR: refusal one\n  ERROR: indented refusal\n")
	errs, warns := s.snapshot()
	if len(errs) != 2 || errs[0] != "ERROR: refusal one" || errs[1] != "ERROR: indented refusal" {
		t.Errorf("error sink = %q, want the two trimmed ERROR lines", errs)
	}
	if len(warns) != 1 || warns[0] != "WARNING: advisory line" {
		t.Errorf("warning sink = %q, want the reassembled split WARNING line", warns)
	}
}

// TestEngineWarningsRideEveryVerdict (review item 19): engine WARNING lines
// reach Report.Warnings on EVERY verdict, not just alongside probe warnings --
// green applies included, which is where they used to vanish.
func TestEngineWarningsRideEveryVerdict(t *testing.T) {
	now := time.Now
	warn := "WARNING: 1 directory fix errors - subtrees under unfixed directories were not walked"
	cases := []struct {
		name    string
		req     Request
		res     run.Result
		runErr  error
		verdict string
	}{
		{"applied (green)", Request{Mode: ModeApply}, run.Result{Stats: stats.Snapshot{Enumerated: 4, Applied: 4}}, nil, VerdictApplied},
		{"preview (green)", Request{Mode: ModePreview}, run.Result{Stats: stats.Snapshot{Enumerated: 4}}, nil, VerdictPreview},
		{"interrupted", Request{Mode: ModeApply}, run.Result{Interrupted: true}, nil, VerdictInterrupted},
		{"partly", Request{Mode: ModeApply}, run.Result{ReaddirErrors: 1}, nil, VerdictPartlyApplied},
		{"refused", Request{Mode: ModeApply}, run.Result{}, errors.New("exclude pattern refused"), VerdictRefused},
	}
	for _, c := range cases {
		warnSink := newLineSink(8)
		fmt.Fprintln(warnSink, warn)
		r := buildReport(c.req, now(), now(), c.res, newLineSink(8), newLineSink(8), warnSink, c.runErr, false)
		if r.Verdict != c.verdict {
			t.Errorf("%s: verdict = %q, want %q", c.name, r.Verdict, c.verdict)
		}
		if !containsLine(r.Warnings, warn) {
			t.Errorf("%s: Warnings = %v, want the engine WARNING line", c.name, r.Warnings)
		}
	}
}

// TestPreviewCarriesEngineOversizeWarning (review item 19, end to end): the
// oversized-ACL advisory the dry-run engine writes to ErrOut lands in
// Report.Warnings of an otherwise clean, complete preview.
func TestPreviewCarriesEngineOversizeWarning(t *testing.T) {
	tr := buildTree(treeOpts{dirs: 1, files: 1})
	rep, err := Run(context.Background(), Request{
		Root: "/root", SpecYAML: []byte(bigACLSpec(129)), Mode: ModePreview, Transport: tr, Workers: 1,
	}, nil, fixedClock(t))
	if err != nil {
		t.Fatalf("preview: %v (reasons=%v)", err, rep.Incomplete)
	}
	if !rep.Complete {
		t.Errorf("Complete = false: %v", rep.Incomplete)
	}
	if !containsLine(rep.Warnings, "more than 128") {
		t.Errorf("Warnings = %v, want the oversized-ACL advisory from the engine", rep.Warnings)
	}
}

// TestMemCaptureStaysBoundedWhileWriting (review item 17): the preview's
// in-memory audit capture keeps the first maxSampleLines WOULD records and
// counts (never stores) the rest, assembling records split across arbitrary
// Write fragments.
func TestMemCaptureStaysBoundedWhileWriting(t *testing.T) {
	m := newMemCapture()
	f, err := m.create("shard0")
	if err != nil {
		t.Fatal(err)
	}
	var payload strings.Builder
	for i := 0; i < 25; i++ {
		fmt.Fprintf(&payload, "WOULD: setxattr nfs4_acl /root/f%03d (would change)\n", i)
	}
	for i := 0; i < 6; i++ {
		fmt.Fprintf(&payload, "EXCLUDE: /root/e%03d\n", i)
	}
	data := []byte(payload.String())
	for off := 0; off < len(data); off += 7 { // fragment the stream hard
		end := off + 7
		if end > len(data) {
			end = len(data)
		}
		if n, werr := f.Write(data[off:end]); werr != nil || n != end-off {
			t.Fatalf("Write(%d bytes) = (%d, %v)", end-off, n, werr)
		}
	}
	lines := m.wouldLines()
	if len(lines) != maxSampleLines {
		t.Fatalf("kept %d sample lines, want the cap %d", len(lines), maxSampleLines)
	}
	if lines[0] != "WOULD: setxattr nfs4_acl /root/f000 (would change)" {
		t.Errorf("first kept line = %q, want the oldest record", lines[0])
	}
	if got := m.droppedCount(); got != 25-maxSampleLines {
		t.Errorf("dropped = %d, want %d -- past-the-cap records must be counted, not silently lost", got, 25-maxSampleLines)
	}
}

// TestPreviewScratchRemovedWhenOpenFails (review item 18): the MkdirTemp
// directory must be cleaned up even when the very NEXT step (evidence.Open)
// fails -- cleanup is registered the moment the directory exists.
func TestPreviewScratchRemovedWhenOpenFails(t *testing.T) {
	orig := mkPreviewTempDir
	scratch := filepath.Join(t.TempDir(), "scratch")
	if err := os.Mkdir(scratch, 0o700); err != nil {
		t.Fatal(err)
	}
	// evidence.Open refuses a non-empty directory: a deterministic failure of
	// the step that runs right after MkdirTemp.
	if err := os.WriteFile(filepath.Join(scratch, "planted"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	mkPreviewTempDir = func(string, string) (string, error) { return scratch, nil }
	t.Cleanup(func() { mkPreviewTempDir = orig })

	tr := buildTree(treeOpts{dirs: 1, files: 1})
	rep, err := Run(context.Background(), Request{
		Root: "/root", Spec: mustSpec(t), Mode: ModePreview, Transport: tr, Workers: 1,
	}, nil, fixedClock(t))
	if err != nil {
		t.Fatalf("a preview without its sample still previews: %v", err)
	}
	if !containsLine(rep.Warnings, "preview sample capture unavailable") {
		t.Errorf("Warnings = %v, want the capture-unavailable sentence", rep.Warnings)
	}
	if _, statErr := os.Stat(scratch); !os.IsNotExist(statErr) {
		t.Errorf("preview scratch %s survived a failed evidence.Open (stat = %v): its removal must be registered when it is created, not only on the success path", scratch, statErr)
	}
}
