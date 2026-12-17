package run

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/spec"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// The cancellation contract this file pins, from the scan-cancel review:
//
//   - dispatch checks the context before admitting every batch, and the
//     semaphore wait itself aborts on ctx.Done: a consumer parked on a full
//     worker pool must not start ANOTHER batch after the run was cancelled;
//   - validate workers check the context before every object read;
//   - Run returns only after every goroutine it started — walk producer,
//     workers, progress reporters — has exited, so no transport call starts
//     after Run returns and the goroutine count comes back to its baseline.

// cancelRecordingTransport is an in-memory tree plus the call accounting the
// cancellation tests assert on. Every ReadDir/Stat entry is counted, and the
// ones entered AFTER the test's context was cancelled are counted separately:
// that is the number the review bounds by the worker count (work already in
// flight), as opposed to the tree size (a run that never stopped).
type cancelRecordingTransport struct {
	root     string
	dirs     map[string][]transport.Dirent
	attrMode map[string]uint32

	// onStat gates Stat calls (the test's blocking seam); nil passes through.
	onStat func(path string)
	// onCall fires after every counted call with the running total; a test
	// cancels from inside it, which makes "cancel mid-walk" deterministic
	// rather than a race against how fast the fake serves the whole tree.
	onCall func(total int64)

	mu          sync.Mutex
	total       int64
	afterCancel int64
	afterReturn int64
	cancelled   func() bool // set by the test; non-nil once wired
	returned    atomic.Bool
}

func (r *cancelRecordingTransport) note() {
	r.mu.Lock()
	r.total++
	total := r.total
	if r.cancelled != nil && r.cancelled() {
		r.afterCancel++
	}
	if r.returned.Load() {
		r.afterReturn++
	}
	onCall := r.onCall
	r.mu.Unlock()
	// Outside the lock: the hook calls cancel(), which may synchronously wake
	// (and re-enter code touching) other transport calls.
	if onCall != nil {
		onCall(total)
	}
}

func (r *cancelRecordingTransport) counts() (total, afterCancel, afterReturn int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.total, r.afterCancel, r.afterReturn
}

func (r *cancelRecordingTransport) Root() (transport.Ref, error) {
	return transport.Ref{Path: r.root}, nil
}

func (r *cancelRecordingTransport) ReadDir(ref transport.Ref) ([]transport.Dirent, error) {
	r.note()
	ents, ok := r.dirs[ref.Path]
	if !ok {
		return nil, fmt.Errorf("cancelRecordingTransport: no such directory %s", ref.Path)
	}
	return append([]transport.Dirent(nil), ents...), nil
}

func (r *cancelRecordingTransport) ReadDirSetACL(ref transport.Ref, acl []byte) ([]transport.Dirent, bool, error) {
	ents, err := r.ReadDir(ref)
	return ents, len(acl) > 0, err
}

func (r *cancelRecordingTransport) Stat(ref transport.Ref) (transport.Attr, error) {
	r.note()
	if r.onStat != nil {
		r.onStat(ref.Path)
	}
	mode, ok := r.attrMode[ref.Path]
	if !ok {
		return transport.Attr{}, fmt.Errorf("cancelRecordingTransport: no attrs for %s", ref.Path)
	}
	return transport.Attr{Mode: mode, IsDir: mode&0o170000 == 0o040000 || mode == 0o755, Kind: transport.KindDirectory, FSID: 1}, nil
}

func (r *cancelRecordingTransport) SetACL(transport.Ref, []byte) error {
	return errors.New("cancelRecordingTransport: scan must not write")
}
func (r *cancelRecordingTransport) GetACL(transport.Ref) ([]byte, error) { return nil, nil }
func (r *cancelRecordingTransport) GetACLBatch(refs []transport.Ref) ([][]byte, error) {
	return make([][]byte, len(refs)), nil
}
func (r *cancelRecordingTransport) Chmod(transport.Ref, uint32) error {
	return errors.New("cancelRecordingTransport: scan must not write")
}
func (r *cancelRecordingTransport) Chown(transport.Ref, int, int) error {
	return errors.New("cancelRecordingTransport: scan must not write")
}
func (r *cancelRecordingTransport) Close() error { return nil }
func (r *cancelRecordingTransport) ProbeTarget(transport.Ref) (transport.Ref, bool, func() error, error) {
	return transport.Ref{}, false, nil, errors.New("cancelRecordingTransport: no probe on this path")
}

// buildCancelTree makes /m hold dirs directories of files files each. Modes
// match posixSpec so a clean walk validates: every error the cancelled runs
// report is the cancellation's, not a mismatch.
func buildCancelTree(dirs, files int) *cancelRecordingTransport {
	const root = "/m"
	t := &cancelRecordingTransport{
		root:     root,
		dirs:     map[string][]transport.Dirent{},
		attrMode: map[string]uint32{root: 0o755},
	}
	rootEnts := make([]transport.Dirent, 0, dirs)
	for d := 0; d < dirs; d++ {
		dirPath := fmt.Sprintf("%s/d%04d", root, d)
		rootEnts = append(rootEnts, transport.Dirent{
			Name: fmt.Sprintf("d%04d", d), Ref: transport.Ref{Path: dirPath},
			IsDir: true, AttrsKnown: true, Mode: 0o755, FSID: 1,
		})
		children := make([]transport.Dirent, files)
		for i := 0; i < files; i++ {
			filePath := fmt.Sprintf("%s/f%03d", dirPath, i)
			children[i] = transport.Dirent{
				Name: fmt.Sprintf("f%03d", i), Ref: transport.Ref{Path: filePath},
				AttrsKnown: true, Mode: 0o644, FSID: 1,
			}
			t.attrMode[filePath] = 0o644
		}
		sort.Slice(children, func(i, j int) bool { return children[i].Name < children[j].Name })
		t.dirs[dirPath] = children
		t.attrMode[dirPath] = 0o755
	}
	t.dirs[root] = rootEnts
	return t
}

func writePosixSpec(t *testing.T) (path string, s *spec.Spec) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "spec.yaml")
	if err := os.WriteFile(path, []byte(posixSpec), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := spec.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, loaded
}

// TestValidateCancellationStopsTransportWorkAtReturn cancels a --validate over
// a 300-directory in-memory tree mid-walk and asserts the three halves of the
// contract: the run reports the cancellation, the transport calls that START
// after the cancel are bounded by the concurrency in flight (not the tree
// size), and after Run returns no transport call ever starts again.
func TestValidateCancellationStopsTransportWorkAtReturn(t *testing.T) {
	specPath, loadedSpec := writePosixSpec(t)
	rec := buildCancelTree(300, 8)
	const workers = 4

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rec.cancelled = func() bool { return ctx.Err() != nil }

	done := make(chan struct{})
	var res Result
	var runErr error
	go func() {
		var out bytes.Buffer
		res, runErr = Run(ctx, Config{
			Root: "/m", SpecPath: specPath, Spec: loadedSpec,
			Transport: "userspace", TransportInstance: rec,
			Validate: true, SkipIdentityCheck: true, Quiet: true,
			Workers: workers, BatchSize: 1,
		}, &out)
		rec.returned.Store(true)
		close(done)
	}()

	// Cancel once the walk is genuinely moving: 150 of ~302 directory reads.
	deadline := time.Now().Add(5 * time.Second)
	for {
		total, _, _ := rec.counts()
		if total >= 150 || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	cancel()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancellation")
	}
	if !errors.Is(runErr, context.Canceled) {
		t.Fatalf("Run error = %v, want context.Canceled", runErr)
	}
	if !res.Interrupted {
		t.Error("Interrupted = false on a cancelled validate")
	}
	_, afterCancel, _ := rec.counts()
	// In flight at the cancel: at most one directory read per walk token plus
	// one batch per apply worker. 302 total reads were available to do, so a
	// walk that ignored the cancel blows far past this bound.
	if limit := int64(2*workers + 4); afterCancel > limit {
		t.Errorf("%d transport calls started after cancellation, want <= %d (bounded by workers=%d, not by the tree)", afterCancel, limit, workers)
	}

	// Nothing may start once Run has returned.
	time.Sleep(250 * time.Millisecond)
	if _, _, afterReturn := rec.counts(); afterReturn != 0 {
		t.Errorf("%d transport calls started after Run returned", afterReturn)
	}
}

// TestValidateBlockedSemaphoreAcquireDoesNotDispatchAfterCancel holds the only
// worker inside a Stat, so the consumer parks on the full semaphore, then
// cancels. The parked acquire must drop its batch instead of dispatching it
// when a worker frees up, and Run must still be waiting for the blocked worker
// to drain before it returns.
func TestValidateBlockedSemaphoreAcquireDoesNotDispatchAfterCancel(t *testing.T) {
	specPath, loadedSpec := writePosixSpec(t)
	rec := buildCancelTree(1, 50)
	// posix validate reads each object via Stat when the listing carries no
	// mode; drop AttrsKnown so the per-object read is a transport call.
	for dirPath := range rec.dirs {
		ents := rec.dirs[dirPath]
		for i := range ents {
			ents[i].AttrsKnown = false
			ents[i].Mode = 0
		}
		rec.dirs[dirPath] = ents
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	rec.onStat = func(path string) {
		if !strings.HasPrefix(filepath.Base(path), "f") {
			return // directory Stats (walk emission) pass through
		}
		once.Do(func() { close(entered) })
		<-release
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rec.cancelled = func() bool { return ctx.Err() != nil }

	done := make(chan struct{})
	var res Result
	var runErr error
	go func() {
		var out bytes.Buffer
		res, runErr = Run(ctx, Config{
			Root: "/m", SpecPath: specPath, Spec: loadedSpec,
			Transport: "userspace", TransportInstance: rec,
			Validate: true, SkipIdentityCheck: true, Quiet: true,
			Workers: 1, BatchSize: 1,
		}, &out)
		rec.returned.Store(true)
		close(done)
	}()

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("no file Stat ever reached the transport")
	}
	// The consumer is parked on the full semaphore (workers=1, batch=1). Give
	// it time to reach the select, then cancel while it waits.
	time.Sleep(150 * time.Millisecond)
	cancel()

	select {
	case <-done:
		t.Fatal("Run returned while its dispatched worker was still inside a Stat; Run must drain its goroutines")
	case <-time.After(200 * time.Millisecond):
	}

	close(release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after the blocked worker drained")
	}
	if !errors.Is(runErr, context.Canceled) {
		t.Fatalf("Run error = %v, want context.Canceled", runErr)
	}
	if !res.Interrupted {
		t.Error("Interrupted = false on a cancelled validate")
	}
	if _, afterCancel, _ := rec.counts(); afterCancel != 0 {
		t.Errorf("%d transport calls started after cancellation; the parked dispatch must not run a new batch", afterCancel)
	}
}

// TestRunAfterCancelLeavesNoGoroutines is the goroutine-leak seam: with the
// progress callback armed (the third goroutine Run owns), a cancelled
// --validate must come back down to its baseline count. Run joins its workers,
// the walk producer and both progress reporters before returning, so the only
// goroutines that could still be resident are leaks.
func TestRunAfterCancelLeavesNoGoroutines(t *testing.T) {
	specPath, loadedSpec := writePosixSpec(t)
	// A tree far larger than the cancel threshold: at least 150 transport
	// calls are available, and the cancel fires from inside call #100, so the
	// run can never have finished enumeration when it is interrupted.
	rec := buildCancelTree(300, 6)

	var progressAfterReturn atomic.Bool
	var returned atomic.Bool

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rec.cancelled = func() bool { return ctx.Err() != nil }
	// Deterministic mid-walk cancellation: the transport itself pulls the
	// brake on its 100th call, instead of a wall-clock guess racing the walk.
	var cancelOnce sync.Once
	rec.onCall = func(total int64) {
		if total >= 100 {
			cancelOnce.Do(cancel)
		}
	}

	base := runtime.NumGoroutine()

	var res Result
	var runErr error
	done := make(chan struct{})
	go func() {
		var out bytes.Buffer
		res, runErr = Run(ctx, Config{
			Root: "/m", SpecPath: specPath, Spec: loadedSpec,
			Transport: "userspace", TransportInstance: rec,
			Validate: true, SkipIdentityCheck: true, Quiet: false,
			Workers: 4, BatchSize: 2,
			Progress: func(Progress) {
				if returned.Load() {
					progressAfterReturn.Store(true)
				}
			},
		}, &out)
		returned.Store(true)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after cancellation")
	}
	if !errors.Is(runErr, context.Canceled) {
		t.Fatalf("Run error = %v, want context.Canceled", runErr)
	}
	if res.Stats.Enumerated == 0 {
		t.Fatal("run cancelled before enumerating anything; the leak check proved nothing")
	}

	// Other tests' stragglers may still be exiting; a goroutine Run leaked
	// never does (its loops spin), so polling down to the baseline is the
	// decisive shape: it always eventually passes for transient noise and
	// always times out for a real leak.
	settled := false
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if runtime.NumGoroutine() <= base {
			settled = true
			break
		}
	}
	if !settled {
		buf := make([]byte, 1<<16)
		buf = buf[:runtime.Stack(buf, true)]
		t.Fatalf("goroutines after cancelled Run: %d, baseline %d — Run left goroutines behind\n%s", runtime.NumGoroutine(), base, buf)
	}
	time.Sleep(1100 * time.Millisecond) // one full progress interval
	if progressAfterReturn.Load() {
		t.Error("Progress callback fired after Run returned")
	}
}
