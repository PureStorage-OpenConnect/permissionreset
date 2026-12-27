package scan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/run"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/spec"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

const posixSpec = "protocol: posix\ndefault:\n  mode: \"0755\"\nrules:\n" +
	"  - match:\n      type: directory\n    mode: \"0755\"\n" +
	"  - match:\n      type: file\n    mode: \"0644\"\n"

// fake is a portable in-memory transport.Transport (same shape as the one in
// internal/run's progress tests). A subdir path present in `denied` fails its
// ReadDir with permission denied, which is how a Scan test models an unreadable
// subtree offline. onRead, if set, fires under no lock with the read count after
// each ReadDir, so a test can cancel the context mid-walk.
type fake struct {
	root   string
	dirs   map[string][]transport.Dirent
	attrs  map[string]transport.Attr
	denied map[string]error

	mu     sync.Mutex
	reads  int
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

func (f *fake) SetACL(transport.Ref, []byte) error   { return nil }
func (f *fake) GetACL(transport.Ref) ([]byte, error) { return nil, nil }
func (f *fake) GetACLBatch(refs []transport.Ref) ([][]byte, error) {
	return make([][]byte, len(refs)), nil
}
func (f *fake) Chmod(transport.Ref, uint32) error   { return nil }
func (f *fake) Chown(transport.Ref, int, int) error { return nil }
func (f *fake) Close() error                        { return nil }
func (f *fake) ProbeTarget(transport.Ref) (transport.Ref, bool, func() error, error) {
	return transport.Ref{Path: f.root + "/probe"}, true, func() error { return nil }, nil
}

// treeOpts configures a generated tree.
type treeOpts struct {
	dirs       int
	files      int
	deniedDir  string    // directory path whose ReadDir fails (e.g. "/root/d0000")
	mismatchAt string    // file path to give mode 0600 instead of 0644
	onRead     func(int) // fired after each ReadDir with the running count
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

func mustSpec(t *testing.T) *spec.Spec {
	t.Helper()
	s, err := spec.Parse([]byte(posixSpec), "test")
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

// TestScanCountsMatchRunDirect: scan.Scan and a direct run.Run --validate over
// the same tree report the same numbers. This is the "the GUI and the CLI agree
// because they call the same engine" property, and it is why scan never counts
// anything itself.
func TestScanCountsMatchRunDirect(t *testing.T) {
	sp := mustSpec(t)
	mismatch := "/root/d0001/f002" // one file out of spec, so mismatched > 0

	scanReport, err := Scan(context.Background(), Request{
		Root: "/root", Spec: sp, Transport: buildTree(treeOpts{dirs: 4, files: 10, mismatchAt: mismatch}),
		Workers: 2,
	}, nil, fixedClock(t))
	// The tree has one out-of-spec file, so --validate (correctly) reports a run
	// failure; the Report must still describe the mismatch.
	if err == nil {
		t.Fatal("Scan of a tree with a mismatch should return a non-nil error")
	}
	// Direct run.Run over an identical tree is the "CLI scan" stand-in -- with
	// the GUI wrapper's OneFilesystem spelled out (--validate
	// --one-filesystem), the shape scan.Scan now always runs.
	res, runErr := run.Run(context.Background(), run.Config{
		Root: "/root", Spec: sp, TransportInstance: buildTree(treeOpts{dirs: 4, files: 10, mismatchAt: mismatch}),
		Validate: true, OneFilesystem: true, Workers: 2, BatchSize: 4, Quiet: true, ErrOut: io.Discard,
	}, io.Discard)
	if runErr == nil {
		t.Fatal("direct run.Run of a tree with a mismatch should report a non-nil error")
	}

	if scanReport.Counts.Enumerated != res.Stats.Enumerated {
		t.Errorf("Enumerated: scan=%d run=%d", scanReport.Counts.Enumerated, res.Stats.Enumerated)
	}
	if scanReport.Counts.Matched != res.MatchCount {
		t.Errorf("Matched: scan=%d run=%d", scanReport.Counts.Matched, res.MatchCount)
	}
	if scanReport.Counts.Mismatched != res.MismatchCount {
		t.Errorf("Mismatched: scan=%d run=%d", scanReport.Counts.Mismatched, res.MismatchCount)
	}
	if want := int64(res.DirFixErrors + res.ReaddirErrors); scanReport.Counts.UnreadableDirs != want {
		t.Errorf("UnreadableDirs: scan=%d run=%d", scanReport.Counts.UnreadableDirs, want)
	}
	if scanReport.Counts.Errors != res.TotalErrors {
		t.Errorf("Errors: scan=%d run=%d", scanReport.Counts.Errors, res.TotalErrors)
	}
	// The mismatch tree is complete but not clean.
	if !scanReport.Complete {
		t.Errorf("a fully-walked tree with a mismatch should be Complete, reasons=%v", scanReport.Incomplete)
	}
	if scanReport.Counts.Mismatched != 1 {
		t.Errorf("Mismatched = %d, want 1", scanReport.Counts.Mismatched)
	}
	if scanReport.Verdict != VerdictMismatches {
		t.Errorf("Verdict = %q, want %q", scanReport.Verdict, VerdictMismatches)
	}
	if len(scanReport.Problems) == 0 {
		t.Error("a mismatched tree should carry at least one problem line")
	}
}

// TestScanIsReadOnly: a recording transport fails the test if Scan triggers ANY
// mutating transport operation. A Scan is validate-only; this pins that it
// touches nothing on the tree.
func TestScanIsReadOnly(t *testing.T) {
	rec := &recordingTransport{Transport: buildTree(treeOpts{dirs: 5, files: 8})}
	_, err := Scan(context.Background(), Request{
		Root: "/root", Spec: mustSpec(t), Transport: rec, Workers: 2,
	}, nil, fixedClock(t))
	if err != nil {
		t.Fatalf("Scan of a clean tree: %v", err)
	}
	if ops := rec.offending(); len(ops) != 0 {
		t.Errorf("Scan performed mutating transport calls, want none: %v", ops)
	}
	if rec.readCount() == 0 {
		t.Error("recording transport saw no reads, so the run did nothing: the write check proves nothing")
	}
}

// TestScanUnreadableDirectoryIsIncomplete: a subtree whose ReadDir is denied
// makes the scan incomplete, never "all match", and names the cause.
func TestScanUnreadableDirectoryIsIncomplete(t *testing.T) {
	rep, _ := Scan(context.Background(), Request{
		Root: "/root", Spec: mustSpec(t),
		Transport: buildTree(treeOpts{dirs: 4, files: 10, deniedDir: "/root/d0002"}),
		Workers:   2,
	}, nil, fixedClock(t))

	if rep.Complete {
		t.Errorf("Complete = true despite an unreadable directory; reasons=%v", rep.Incomplete)
	}
	if rep.Verdict == VerdictAllMatch {
		t.Errorf("Verdict = %q, must never be %q when a directory could not be read", rep.Verdict, VerdictAllMatch)
	}
	if rep.Verdict != VerdictIncomplete {
		t.Errorf("Verdict = %q, want %q", rep.Verdict, VerdictIncomplete)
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
	// The denied subtree's 10 files were never checked.
	if rep.Counts.Enumerated >= int64(4*10) {
		t.Errorf("Enumerated = %d, want fewer than the full 40 once one subtree is unreadable", rep.Counts.Enumerated)
	}
}

// TestScanCancelled: cancelling mid-walk yields Verdict "cancelled", not complete.
func TestScanCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	tr := buildTree(treeOpts{dirs: 200, files: 40, onRead: func(n int) {
		if n == 12 {
			cancel()
		}
	}})

	rep, err := Scan(ctx, Request{Root: "/root", Spec: mustSpec(t), Transport: tr, Workers: 1}, nil, fixedClock(t))
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Scan error = %v, want one wrapping context.Canceled", err)
	}
	if rep.Verdict != VerdictCancelled {
		t.Errorf("Verdict = %q, want %q", rep.Verdict, VerdictCancelled)
	}
	if rep.Complete {
		t.Errorf("Complete = true on a cancelled scan")
	}
	var named bool
	for _, r := range rep.Incomplete {
		if strings.Contains(r, "cancel") {
			named = true
		}
	}
	if !named {
		t.Errorf("Incomplete reasons do not mention cancellation: %v", rep.Incomplete)
	}
}

// TestSaveLoadRoundTripAndCorrupt: a report survives Save/Load; a missing file is
// (false, nil); a corrupt file is an error, never a zero report.
func TestSaveLoadRoundTripAndCorrupt(t *testing.T) {
	dir := t.TempDir()

	// Absent: not an error.
	if _, ok, err := Load(dir); ok || err != nil {
		t.Fatalf("Load of empty dir = (ok=%v, err=%v), want (false, nil)", ok, err)
	}

	want := Report{
		StartedAt:  time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC),
		FinishedAt: time.Date(2026, 5, 6, 7, 8, 14, 0, time.UTC),
		Elapsed:    5 * time.Second,
		Root:       "/data/export",
		Server:     "array.example.com",
		Export:     "/data",
		Counts:     Counts{Enumerated: 123, Matched: 120, Mismatched: 2, ObjectErrors: 1, Errors: 3},
		Complete:   false,
		Incomplete: []string{"unreadable objects: 1 objects could not be read or compared"},
		Verdict:    VerdictIncomplete,
		Problems:   []string{"MISMATCH: /data/export/x mode=0600 want=0644"},
	}
	if err := Save(dir, want); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, ok, err := Load(dir)
	if err != nil || !ok {
		t.Fatalf("Load = (ok=%v, err=%v), want (true, nil)", ok, err)
	}
	if got.Root != want.Root || got.Server != want.Server || got.Export != want.Export {
		t.Errorf("identity fields changed: %+v", got)
	}
	if got.Counts != want.Counts {
		t.Errorf("Counts = %+v, want %+v", got.Counts, want.Counts)
	}
	if got.Verdict != want.Verdict || got.Complete != want.Complete {
		t.Errorf("verdict/complete changed: %q/%v vs %q/%v", got.Verdict, got.Complete, want.Verdict, want.Complete)
	}
	if !got.StartedAt.Equal(want.StartedAt) || !got.FinishedAt.Equal(want.FinishedAt) {
		t.Errorf("timestamps changed: %v/%v vs %v/%v", got.StartedAt, got.FinishedAt, want.StartedAt, want.FinishedAt)
	}
	if len(got.Problems) != 1 || got.Problems[0] != want.Problems[0] {
		t.Errorf("Problems changed: %v vs %v", got.Problems, want.Problems)
	}

	// Corrupt: present but unparseable -> error, not a zero report.
	if err := os.WriteFile(dir+"/"+lastScanFile, []byte("{ this is not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if r, ok, err := Load(dir); err == nil {
		t.Errorf("Load of corrupt file = (ok=%v, err=nil, report=%+v), want a non-nil error", ok, r)
	} else if ok {
		t.Errorf("Load of corrupt file reported ok=true with err=%v", err)
	}
}

// recordingTransport wraps a transport and counts (and flags) every operation
// that would change the tree. A Scan must never reach any of them.
type recordingTransport struct {
	transport.Transport
	mu     sync.Mutex
	writes int
	reads  int
	ops    []string
}

// The mutating surface of transport.Transport, and of its optional write-capable
// interfaces (there are none: InoLister, DirBatcher and OwnerReader all read).
// SetACL, Chmod, Chown and ProbeTarget (which creates and removes a disposable
// object) change the tree; ReadDirSetACL changes it when an ACL rides along.
// noteWrite records the offending op rather than panicking, so a genuine write
// fails the assertion cleanly instead of crashing the test binary from a worker
// goroutine.
func (r *recordingTransport) noteWrite(op string) {
	r.mu.Lock()
	r.writes++
	r.ops = append(r.ops, op)
	r.mu.Unlock()
}

func (r *recordingTransport) SetACL(ref transport.Ref, acl []byte) error {
	r.noteWrite("SetACL")
	return r.Transport.SetACL(ref, acl)
}
func (r *recordingTransport) Chmod(ref transport.Ref, mode uint32) error {
	r.noteWrite("Chmod")
	return r.Transport.Chmod(ref, mode)
}
func (r *recordingTransport) Chown(ref transport.Ref, uid, gid int) error {
	r.noteWrite("Chown")
	return r.Transport.Chown(ref, uid, gid)
}
func (r *recordingTransport) ProbeTarget(ref transport.Ref) (transport.Ref, bool, func() error, error) {
	r.noteWrite("ProbeTarget")
	return r.Transport.ProbeTarget(ref)
}
func (r *recordingTransport) ReadDirSetACL(ref transport.Ref, acl []byte) ([]transport.Dirent, bool, error) {
	if len(acl) > 0 {
		r.noteWrite("ReadDirSetACL")
	}
	return r.Transport.ReadDirSetACL(ref, acl)
}

// Reads are passed through and counted (for the "did it even run" guard).
func (r *recordingTransport) ReadDir(ref transport.Ref) ([]transport.Dirent, error) {
	r.mu.Lock()
	r.reads++
	r.mu.Unlock()
	return r.Transport.ReadDir(ref)
}

func (r *recordingTransport) writeCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.writes
}
func (r *recordingTransport) offending() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.ops...)
}
func (r *recordingTransport) readCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reads
}

// TestReportRunErrorWithCleanResultIsNotAllMatch pins that a run that failed
// before checking anything (a refused preflight) never reports "all match",
// and that the same zero Result without a run error reads as nothing-compared
// rather than green.
func TestReportRunErrorWithCleanResultIsNotAllMatch(t *testing.T) {
	now := time.Now()
	r := buildReport(Request{Root: "/"}, now, now, run.Result{}, newLineSink(8), newLineSink(8), errors.New("preflight refused"), false)
	if r.Verdict != VerdictIncomplete || r.Complete {
		t.Fatalf("verdict=%q complete=%v, want incomplete/false", r.Verdict, r.Complete)
	}
	if len(r.Incomplete) == 0 {
		t.Fatal("no reason recorded")
	}
	// A zero Result with no run error is the "nothing was ever compared"
	// shape -- an empty tree, or a spec with no constraint anywhere. That is
	// the nothing-compared verdict, never "all match" (see noconstraint_test).
	ok := buildReport(Request{Root: "/"}, now, now, run.Result{}, newLineSink(8), newLineSink(8), nil, false)
	if ok.Verdict != VerdictNothingCompared || !ok.Complete {
		t.Fatalf("clean run over nothing: verdict=%q complete=%v, want %q/true", ok.Verdict, ok.Complete, VerdictNothingCompared)
	}
}

// TestScanRunRefusalSurfacesErrOut: run.Run writes the specific refusal (a bad
// exclude pattern, a sacl refusal, a preflight failure) to cfg.ErrOut and
// returns only errRunFailed. The Report must carry those lines -- up to the
// first five, trimmed, "ERROR:" prefix kept -- as Incomplete reasons and in
// Problems, so a GUI shows why the tree was not checked, not just "run
// failed".
func TestScanRunRefusalSurfacesErrOut(t *testing.T) {
	rep, err := Scan(context.Background(), Request{
		Root: "/root", Spec: mustSpec(t),
		Transport: buildTree(treeOpts{dirs: 2, files: 3}),
		Exclude:   []string{"/abs/never/*"}, // an absolute pattern ValidateExcludePattern refuses
		Workers:   2,
	}, nil, fixedClock(t))
	if err == nil {
		t.Fatal("Scan with an refused exclude pattern = nil error, want the run failure")
	}
	if rep.Verdict != VerdictIncomplete || rep.Complete {
		t.Errorf("verdict=%q complete=%v, want incomplete/false", rep.Verdict, rep.Complete)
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
}

// TestReportErrOutLinesCappedAtFive: the cap is five lines, trimmed, prefix
// kept, and only on an incomplete/errored report -- a clean run surfaces
// nothing. Driven through buildReport so a fake sink can hold more than the
// cap without a server.
func TestReportErrOutLinesCappedAtFive(t *testing.T) {
	now := time.Now()
	errSink := newLineSink(64)
	fmt.Fprintln(errSink, "NOTE: audit bypass proven (not a failure reason)")
	for i := 0; i < 7; i++ {
		fmt.Fprintf(errSink, "  ERROR: refusal line %d  \n", i)
	}
	r := buildReport(Request{Root: "/root"}, now, now, run.Result{}, newLineSink(8), errSink, errors.New("run failed"), false)
	for _, line := range r.Incomplete {
		if strings.HasPrefix(line, "NOTE:") {
			t.Errorf("NOTE line surfaced as an incomplete reason: %q", line)
		}
	}
	if len(r.Incomplete) == 0 {
		t.Fatal("no reasons recorded")
	}
	var errs []string
	for _, line := range r.Incomplete {
		if strings.HasPrefix(line, "ERROR:") {
			errs = append(errs, line)
		}
	}
	if len(errs) != 5 {
		t.Fatalf("ErrOut-derived reasons = %d, want 5: %v", len(errs), r.Incomplete)
	}
	if errs[0] != "ERROR: refusal line 0" {
		t.Errorf("first ErrOut reason = %q, want trimmed with ERROR: prefix kept", errs[0])
	}
	if len(r.Problems) < 5 {
		t.Errorf("Problems = %v, want the ErrOut lines too", r.Problems)
	}

	// A clean run: nothing from ErrOut lands in the report.
	cleanErr := newLineSink(64)
	fmt.Fprintln(cleanErr, "ERROR: stray line that a complete run never produces")
	ok := buildReport(Request{Root: "/root"}, now, now, run.Result{}, newLineSink(8), cleanErr, nil, false)
	if len(ok.Incomplete) != 0 || len(ok.Problems) != 0 {
		t.Errorf("clean run carries ErrOut lines: reasons=%v problems=%v", ok.Incomplete, ok.Problems)
	}
}

// TestScanSpecParseFailureReturnsPopulatedReport pins that an unparsable
// SpecYAML returns a Report that says so (incomplete, with the parse error as
// a reason and the request's identity), alongside the error -- so a GUI can
// save and render it like any other outcome instead of an empty one.
func TestScanSpecParseFailureReturnsPopulatedReport(t *testing.T) {
	rep, err := Scan(context.Background(), Request{
		Root:     "/data/export",
		SpecYAML: []byte("protocol: posix\n\tthis is not valid yaml\n"),
		Server:   "array.example.com",
		Export:   "/data",
	}, nil, fixedClock(t))
	if err == nil {
		t.Fatal("Scan with unparsable YAML = nil error, want the parse error")
	}
	if rep.Verdict != VerdictIncomplete || rep.Complete {
		t.Errorf("verdict=%q complete=%v, want incomplete/false", rep.Verdict, rep.Complete)
	}
	if rep.Root != "/data/export" || rep.Server != "array.example.com" || rep.Export != "/data" {
		t.Errorf("report lost the request identity: root=%q server=%q export=%q", rep.Root, rep.Server, rep.Export)
	}
	if len(rep.Incomplete) == 0 || !strings.Contains(rep.Incomplete[0], "parse") {
		t.Errorf("Incomplete reasons do not name the parse error: %v (err=%v)", rep.Incomplete, err)
	}
	if rep.StartedAt.IsZero() || rep.FinishedAt.Before(rep.StartedAt) {
		t.Errorf("timestamps unset on a parse-failure report: %v/%v", rep.StartedAt, rep.FinishedAt)
	}
}

// TestProbeWarningsRideEveryVerdictAndPersist pins the report half of the
// ambiguous-probe contract: when the userspace transport warns that it left
// a probe directory behind it could not prove was its own, that line must
// appear in Report.Warnings for EVERY verdict -- the cancelled and incomplete
// ones are precisely when a lost probe reply happens, and an operator who
// cancelled or lost a scan still has to be told which path to delete by hand
// -- and the line must survive the save/load round trip through
// last-scan.json so the restart view says it too.
func TestProbeWarningsRideEveryVerdictAndPersist(t *testing.T) {
	now := time.Now()
	warn := "WARNING: probe directory /root/.permissionreset-probe-00000000000000000000000000000000 " +
		"may have been left behind by an interrupted probe; it was not removed because it could not be " +
		"proven to be ours; delete it by hand if it is an empty directory with a probe name"

	cases := []struct {
		name      string
		res       run.Result
		runErr    error
		cancelled bool
		verdict   string
	}{
		{"cancelled (run recorded it)", run.Result{Interrupted: true, ProbeWarnings: []string{warn}}, nil, false, VerdictCancelled},
		{"cancelled (context landed early)", run.Result{ProbeWarnings: []string{warn}}, context.Canceled, true, VerdictCancelled},
		{"incomplete (unreadable dirs)", run.Result{ReaddirErrors: 1, ProbeWarnings: []string{warn}}, nil, false, VerdictIncomplete},
		{"incomplete (refused run)", run.Result{ProbeWarnings: []string{warn}}, errors.New("preflight refused"), false, VerdictIncomplete},
		{"all match", run.Result{MatchCount: 3, ProbeWarnings: []string{warn}}, nil, false, VerdictAllMatch},
		{"nothing-compared", run.Result{ProbeWarnings: []string{warn}}, nil, false, VerdictNothingCompared},
	}
	for _, c := range cases {
		res := c.res
		res.ProbeWarnings = []string{warn}
		r := buildReport(Request{Root: "/root"}, now, now, res, newLineSink(8), newLineSink(8), c.runErr, c.cancelled)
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

	// The nothing-compared sentence still rides alongside, not instead: the
	// two producers share one field without crowding each other out.
	r := buildReport(Request{Root: "/root"}, now, now, run.Result{ProbeWarnings: []string{warn}}, newLineSink(8), newLineSink(8), nil, false)
	if len(r.Warnings) != 2 || r.Warnings[0] != warn || !strings.Contains(r.Warnings[1], "No objects were compared") {
		t.Errorf("Warnings = %v, want the probe line then the nothing-compared sentence", r.Warnings)
	}

	// Save/Load round trip: the persisted report carries the warning so the
	// restart view renders it in warning style too.
	dir := t.TempDir()
	kept := buildReport(Request{Root: "/root"}, now, now, run.Result{Interrupted: true, ProbeWarnings: []string{warn}}, newLineSink(8), newLineSink(8), nil, false)
	if err := Save(dir, kept); err != nil {
		t.Fatalf("Save: %v", err)
	}
	back, ok, err := Load(dir)
	if !ok || err != nil {
		t.Fatalf("Load: ok=%v err=%v", ok, err)
	}
	if len(back.Warnings) != 1 || back.Warnings[0] != warn {
		t.Errorf("saved Warnings = %v, want [%q]", back.Warnings, warn)
	}
	if back.Verdict != VerdictCancelled {
		t.Errorf("saved verdict = %q, want %q", back.Verdict, VerdictCancelled)
	}
}

// TestScanSkipsNestedMounts (GUI review item 8): the GUI scan enforces
// OneFilesystem so its verdict describes exactly the scope Preview and Apply
// can reach -- a child directory on another filesystem is out of the walk,
// like an excluded one, never silently "checked".
func TestScanSkipsNestedMounts(t *testing.T) {
	tr := &fake{
		root: "/root",
		dirs: map[string][]transport.Dirent{
			"/root": {{Name: "mnt", Ref: transport.Ref{Path: "/root/mnt"},
				IsDir: true, AttrsKnown: true, Mode: 0o755, FSID: 9}}, // foreign FSID vs root's 7
			"/root/mnt": {{Name: "f0", Ref: transport.Ref{Path: "/root/mnt/f0"},
				AttrsKnown: true, Mode: 0o600, FSID: 9}}, // out of spec: it must never be seen
		},
		attrs: map[string]transport.Attr{
			"/root": {Mode: 0o755, IsDir: true, Kind: transport.KindDirectory, FSID: 7},
		},
	}
	rep, err := Scan(context.Background(), Request{
		Root: "/root", Spec: mustSpec(t), Transport: tr, Workers: 1,
	}, nil, fixedClock(t))
	if err != nil {
		t.Fatalf("scan honoring OneFilesystem: %v (reasons=%v)", err, rep.Incomplete)
	}
	if !rep.Complete {
		t.Errorf("Complete = false on a clean in-scope tree: %v", rep.Incomplete)
	}
	if rep.Counts.Enumerated != 1 {
		t.Errorf("Enumerated = %d, want 1 (only /root is in scope; the nested mount and its files are not)", rep.Counts.Enumerated)
	}
	if rep.Counts.Mismatched != 0 {
		t.Errorf("Mismatched = %d, want 0 -- the mount's out-of-spec file was never in scope", rep.Counts.Mismatched)
	}
}
