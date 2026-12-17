package run

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// memTransport is a portable in-memory transport.Transport, shaped like the
// fakeTransport in internal/walk's tests. It carries no local filesystem and no
// network, so the progress, cancellation and injected-transport tests below run
// on every GOOS the engine builds for. AttrsKnown is set on every dirent, so the
// validate walk never Stats an object except the root.
//
// A run of this fake with a posix, mode-matched spec calls only Root, ReadDir
// and Stat; the write methods are present to satisfy the interface and record
// that they were (never) touched.
type memTransport struct {
	root  string
	dirs  map[string][]transport.Dirent // dir path -> its children
	attrs map[string]transport.Attr     // path -> attrs (root needs one for identity/mode)

	mu         sync.Mutex
	reads      int
	closes     int
	writes     int
	firstDelay time.Duration // sleep on the very first ReadDir, to let a ticker fire
	onRead     func(n int)   // called under the lock with the post-increment read count
	// failRead makes the next n ReadDir calls for a path fail with permission
	// denied before anything is delivered: the shape of the first listing that
	// earns the prepass a fix-and-retry.
	failRead map[string]int
}

func (m *memTransport) Root() (transport.Ref, error) { return transport.Ref{Path: m.root}, nil }

func (m *memTransport) ReadDir(r transport.Ref) ([]transport.Dirent, error) {
	m.mu.Lock()
	m.reads++
	n := m.reads
	hook := m.onRead
	delay := m.firstDelay
	m.firstDelay = 0 // only the first read pays the delay
	m.mu.Unlock()

	if delay > 0 {
		time.Sleep(delay)
	}
	if hook != nil {
		hook(n)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if n := m.failRead[r.Path]; n > 0 {
		m.failRead[r.Path] = n - 1
		return nil, fmt.Errorf("readdir %s: permission denied", r.Path)
	}
	ents, ok := m.dirs[r.Path]
	if !ok {
		return nil, fmt.Errorf("memTransport: no such directory: %s", r.Path)
	}
	return ents, nil
}

func (m *memTransport) ReadDirSetACL(ref transport.Ref, acl []byte) ([]transport.Dirent, bool, error) {
	if len(acl) > 0 {
		m.recordWrite()
	}
	ents, err := m.ReadDir(ref)
	if err != nil {
		return nil, false, err
	}
	return ents, len(acl) > 0, nil
}

func (m *memTransport) Stat(r transport.Ref) (transport.Attr, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.attrs[r.Path]
	if !ok {
		return transport.Attr{}, fmt.Errorf("memTransport: no attrs for %s", r.Path)
	}
	return a, nil
}

func (m *memTransport) recordWrite() { m.mu.Lock(); m.writes++; m.mu.Unlock() }

func (m *memTransport) SetACL(transport.Ref, []byte) error { m.recordWrite(); return nil }
func (m *memTransport) GetACL(transport.Ref) ([]byte, error) {
	return nil, nil
}
func (m *memTransport) GetACLBatch(refs []transport.Ref) ([][]byte, error) {
	return make([][]byte, len(refs)), nil
}
func (m *memTransport) Chmod(transport.Ref, uint32) error { m.recordWrite(); return nil }
func (m *memTransport) Chown(transport.Ref, int, int) error {
	m.recordWrite()
	return nil
}
func (m *memTransport) ProbeTarget(transport.Ref) (transport.Ref, bool, func() error, error) {
	return transport.Ref{Path: m.root + "/probe"}, true, func() error { return nil }, nil
}

func (m *memTransport) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closes++
	return nil
}

func (m *memTransport) counts() (reads, closes, writes int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reads, m.closes, m.writes
}

// memTree builds a memTransport over a tree of `dirs` subdirectories under the
// root, each holding `files` regular files. Every object matches posixSpec
// (dirs 0755, files 0644), so a --validate run over it is clean. totalFiles is
// the count of file objects, which is what a cancellation test compares against.
func memTree(dirs, files int) *memTransport {
	const root = "/root"
	m := &memTransport{
		root:  root,
		dirs:  map[string][]transport.Dirent{},
		attrs: map[string]transport.Attr{root: {Mode: 0o755, IsDir: true, Kind: transport.KindDirectory, FSID: 7}},
	}
	rootEnts := make([]transport.Dirent, 0, dirs)
	for d := 0; d < dirs; d++ {
		dirPath := fmt.Sprintf("%s/d%04d", root, d)
		rootEnts = append(rootEnts, transport.Dirent{
			Name: fmt.Sprintf("d%04d", d), Ref: transport.Ref{Path: dirPath},
			IsDir: true, AttrsKnown: true, Mode: 0o755, FSID: 7,
		})
		children := make([]transport.Dirent, files)
		for f := 0; f < files; f++ {
			children[f] = transport.Dirent{
				Name: fmt.Sprintf("f%03d", f), Ref: transport.Ref{Path: fmt.Sprintf("%s/f%03d", dirPath, f)},
				AttrsKnown: true, Mode: 0o644, FSID: 7,
			}
		}
		m.dirs[dirPath] = children
		m.attrs[dirPath] = transport.Attr{Mode: 0o755, IsDir: true, Kind: transport.KindDirectory, FSID: 7}
	}
	m.dirs[root] = rootEnts
	return m
}

// TestProgressReportsLiveAndFinal: a --validate run with Config.Progress set
// calls the callback periodically while it walks and once more with the final
// snapshot, and that final snapshot is exactly the Stats the run returns.
func TestProgressReportsLiveAndFinal(t *testing.T) {
	prev := progressInterval
	progressInterval = time.Millisecond
	t.Cleanup(func() { progressInterval = prev })

	tr := memTree(8, 20)
	tr.firstDelay = 15 * time.Millisecond // the first readdir outlasts many 1ms ticks

	specPath, loadedSpec := writeSpec(t, posixSpec)
	var mu sync.Mutex
	var calls []Progress
	progress := func(p Progress) {
		mu.Lock()
		calls = append(calls, p)
		mu.Unlock()
	}

	var out strings.Builder
	res, err := Run(context.Background(), Config{
		Root: "/root", SpecPath: specPath, Spec: loadedSpec,
		TransportInstance: tr, Validate: true,
		Workers: 2, BatchSize: 4, Quiet: true, ErrOut: io.Discard,
		Progress: progress,
	}, &out)
	if err != nil {
		t.Fatalf("Run: %v\n%s", err, out.String())
	}

	mu.Lock()
	defer mu.Unlock()
	if len(calls) < 2 {
		t.Fatalf("Progress called %d times, want a periodic update plus the final one", len(calls))
	}
	// The last update is the final snapshot and must match the Result exactly.
	if got := calls[len(calls)-1].Stats; got != res.Stats {
		t.Errorf("final Progress.Stats = %+v, want Result.Stats %+v", got, res.Stats)
	}
	if calls[len(calls)-1].Elapsed != res.Elapsed {
		t.Errorf("final Progress.Elapsed = %v, want Result.Elapsed %v", calls[len(calls)-1].Elapsed, res.Elapsed)
	}
	if res.Stats.Enumerated == 0 {
		t.Fatalf("no objects were enumerated, so the comparison above proves nothing: %+v", res.Stats)
	}
	// Every non-final update is strictly earlier work: its counts never exceed the
	// final ones.
	for _, p := range calls[:len(calls)-1] {
		if p.Stats.Enumerated > res.Stats.Enumerated {
			t.Errorf("intermediate Progress.Enumerated %d exceeds final %d", p.Stats.Enumerated, res.Stats.Enumerated)
		}
	}
}

// TestProgressNilIsFine: a run with no Progress callback behaves as before -- no
// panic, normal result. Guards the nil-by-default contract.
func TestProgressNilIsFine(t *testing.T) {
	tr := memTree(3, 5)
	specPath, loadedSpec := writeSpec(t, posixSpec)
	var out strings.Builder
	res, err := Run(context.Background(), Config{
		Root: "/root", SpecPath: specPath, Spec: loadedSpec,
		TransportInstance: tr, Validate: true,
		Workers: 1, BatchSize: 4, Quiet: true, ErrOut: io.Discard,
	}, &out)
	if err != nil {
		t.Fatalf("Run: %v\n%s", err, out.String())
	}
	if res.Stats.Enumerated == 0 {
		t.Fatalf("expected a clean validated tree, got %+v", res.Stats)
	}
}

// TestCancelStopsValidateWalk: cancelling the context mid-walk makes Run return
// promptly with Interrupted set and far fewer objects enumerated than the full
// tree -- the walk stops admitting new directories, so a GUI Cancel really stops
// work rather than draining a completed background enumeration.
func TestCancelStopsValidateWalk(t *testing.T) {
	const dirs, files = 200, 40 // 8000 file objects at full enumeration
	tr := memTree(dirs, files)
	specPath, loadedSpec := writeSpec(t, posixSpec)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	// Cancel once the walk has listed a dozen directories: early enough that the
	// overwhelming majority of the tree is never reached, late enough that the walk
	// had demonstrably started.
	tr.onRead = func(n int) {
		if n == 12 {
			cancel()
		}
	}

	start := time.Now()
	var out strings.Builder
	res, err := Run(ctx, Config{
		Root: "/root", SpecPath: specPath, Spec: loadedSpec,
		TransportInstance: tr, Validate: true,
		Workers: 1, BatchSize: 8, Quiet: true, ErrOut: io.Discard,
	}, &out)
	elapsed := time.Since(start)
	reads, _, _ := tr.counts()

	if !res.Interrupted {
		t.Errorf("Result.Interrupted = false, want true; stats=%+v\n%s", res.Stats, out.String())
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Run error = %v, want one wrapping context.Canceled", err)
	}
	if elapsed > 5*time.Second {
		t.Errorf("Run took %v after cancel, want prompt return", elapsed)
	}
	// The decisive proof that the walk stopped admitting new directories: with the
	// whole tree present (200 directories, plus the root) it read only a handful
	// before the cancel took effect, instead of listing all 201 and then returning.
	if reads > dirs/2 {
		t.Errorf("walk listed %d of %d directories after cancel, want it to stop early", reads, dirs+1)
	}
	if reads < 12 {
		t.Errorf("walk listed only %d directories, fewer than the %d it had to read before cancelling; onRead did not fire", reads, 12)
	}
	// And the objects it did reach are far fewer than the full tree's file count.
	if full := int64(dirs * files); res.Stats.Enumerated >= full {
		t.Errorf("Enumerated %d is not fewer than the full tree's %d files", res.Stats.Enumerated, full)
	}
}

// TestInjectedTransportIsUsedAndNotClosed: Config.TransportInstance drives the
// run, the kernel/userspace construction is skipped (the kind string is left
// empty, which the construction path would otherwise reject), and Run never
// closes a transport it did not open.
func TestInjectedTransportIsUsedAndNotClosed(t *testing.T) {
	tr := memTree(4, 6)

	// Both seams the construction path uses are var-replaceable except
	// newKernelTransport, which is a per-platform func. Patching
	// newUserspaceTransport and closeTransport to fail the test if called, and
	// asserting a clean run, together show the whole construction/closing branch
	// was skipped: it is a single else-block around the switch on the kind string,
	// so if the userspace half is unreachable so is the kernel half.
	prevBuild := newUserspaceTransport
	newUserspaceTransport = func(context.Context, nfs41.Config) (transport.Transport, error) {
		t.Errorf("Run built a userspace transport despite Config.TransportInstance")
		return nil, errors.New("must not build")
	}
	t.Cleanup(func() { newUserspaceTransport = prevBuild })
	prevClose := closeTransport
	closeTransport = func(transport.Transport) error {
		t.Errorf("Run closed an injected transport; the caller owns it")
		return nil
	}
	t.Cleanup(func() { closeTransport = prevClose })

	specPath, loadedSpec := writeSpec(t, posixSpec)
	var out strings.Builder
	// Transport kind string is deliberately "" -- the construction branch would
	// return "unknown transport" for it, so a clean run proves it was skipped.
	res, err := Run(context.Background(), Config{
		Root: "/root", SpecPath: specPath, Spec: loadedSpec,
		TransportInstance: tr, Validate: true,
		Workers: 1, BatchSize: 4, Quiet: true, ErrOut: io.Discard,
	}, &out)
	if err != nil {
		t.Fatalf("Run: %v\n%s", err, out.String())
	}
	reads, closes, writes := tr.counts()
	if reads == 0 {
		t.Errorf("injected transport was never read, so Run did not use it")
	}
	if closes != 0 {
		t.Errorf("injected transport closed %d time(s), want 0 (caller owns it)", closes)
	}
	if writes != 0 {
		t.Errorf("injected transport had %d write call(s) during --validate, want 0", writes)
	}
	if res.Stats.Enumerated == 0 {
		t.Errorf("nothing enumerated through the injected transport: %+v", res.Stats)
	}
}
