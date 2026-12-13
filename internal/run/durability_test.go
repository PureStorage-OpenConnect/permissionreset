package run

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/checkpoint"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/evidence"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/spec"
)

// syncFailFile is an evidence shard whose fsync always fails.
type syncFailFile struct{}

func (syncFailFile) Write(p []byte) (int, error) { return len(p), nil }
func (syncFailFile) Sync() error                 { return errors.New("injected fsync failure") }
func (syncFailFile) Close() error                { return nil }

// TestFinalBarrierFailureClassifiesAsEvidenceIncomplete drives run.Run with a
// checkpoint, an evidence sink, and a shard whose fsync fails: the final
// flush's barrier is where it first surfaces, at checkpoint Close. The run
// must be classified ErrEvidenceIncomplete — what actually broke is the
// evidence — and NOT ErrCheckpointUnflushed, whose "repair succeeded" claim
// would outrank the sink's own incomplete verdict. The close message is still
// printed.
func TestFinalBarrierFailureClassifiesAsEvidenceIncomplete(t *testing.T) {
	root := t.TempDir()
	for d := range 3 {
		dir := filepath.Join(root, fmt.Sprintf("d%d", d))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for fn := range 5 {
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%d", fn)), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	specPath, loadedSpec := writeSpec(t, posixSpec)
	ev := newEvidence(t, evidence.Options{
		Create: func(string) (evidence.File, error) { return syncFailFile{}, nil },
	})
	ckptPath := filepath.Join(t.TempDir(), "ckpt.bin")

	var out, errOut strings.Builder
	res, err := Run(context.Background(), Config{
		Root: root, SpecPath: specPath, Spec: loadedSpec,
		Transport: "kernel", Workers: 1, BatchSize: 8,
		Apply: true, Quiet: true,
		CheckpointPath: ckptPath, Evidence: ev, ErrOut: &errOut,
	}, &out)
	if !errors.Is(err, ErrEvidenceIncomplete) {
		t.Fatalf("Run error = %v, want it to classify as ErrEvidenceIncomplete", err)
	}
	if errors.Is(err, ErrCheckpointUnflushed) {
		t.Fatalf("a barrier failure must not claim ErrCheckpointUnflushed (\"repair succeeded\") while the evidence is incomplete: %v", err)
	}
	if !strings.Contains(errOut.String(), "close checkpoint") {
		t.Errorf("stderr lost the checkpoint-close message: %s", errOut.String())
	}
	if res.Evidence == nil || res.Evidence.Status != evidence.StatusIncomplete {
		t.Fatalf("manifest = %+v, want incomplete", res.Evidence)
	}
	// The completion records stopped at the failed barrier: the checkpoint
	// file holds its header and nothing else.
	st, err := os.Stat(ckptPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() != 48 {
		t.Fatalf("checkpoint holds %d bytes beyond the 48-byte header although the barrier failed", st.Size()-48)
	}
}

// killableFile is an evidence.File whose bytes become durable only at Sync.
// Write lands in a volatile buffer that a simulated kill destroys, which is
// the model of a real file on a real filesystem: the page cache holds writes
// until fsync. The evidence Sink fsyncs only at shard close, so records it
// has "written" are not durable until then.
type killableFile struct {
	mu       sync.Mutex
	volatile []byte
	durable  []byte
}

func (f *killableFile) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.volatile = append(f.volatile, p...)
	return len(p), nil
}

func (f *killableFile) Sync() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.durable = append(f.durable, f.volatile...)
	f.volatile = f.volatile[:0]
	return nil
}

func (f *killableFile) Close() error { return nil }

// synced returns the bytes that survive a kill. An empty string is also the
// answer for a shard file the writer goroutine has not created yet: nothing
// is durable either way.
func (f *killableFile) synced() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return string(f.durable)
}

// TestCheckpointNeverLeadsDurableEvidence is the durability invariant: a
// checkpoint must never record a directory as done before the evidence
// records for it are durable (written, flushed, fsynced). The same rule the
// SMB tool holds (#104).
//
// It drives the real checkpoint and a real evidence Sink the way run.go's
// apply worker does — writeAudit (Sink.Write) first, then DirApplyDone — and
// then ckpt.Flush, which is what the 5 s flusher timer does. Then the process
// dies: the sink is never closed and its 1 MiB buffer and queue are lost, so
// only the fake file's synced bytes survive. A resumed run reads the
// checkpoint file as it sits on disk and would skip every directory it
// reports complete. If such a directory's evidence record is not in the
// durable bytes, the evidence for a change the tool made is gone forever
// while the resume counts the directory as done: the invariant is broken.
//
// On code where Flush does not push completions through a Sink.Sync barrier
// this fails: the flush fsyncs the checkpoint while every evidence record
// still sits unsynced in the sink.
func TestCheckpointNeverLeadsDurableEvidence(t *testing.T) {
	const n = 64
	tmp := t.TempDir()
	ckptPath := filepath.Join(tmp, "ckpt.bin")
	var specHash [32]byte
	copy(specHash[:], "durability-invariant")

	var mu sync.Mutex
	var file *killableFile
	ev, err := evidence.Open(evidence.Options{
		Dir:        filepath.Join(tmp, "evidence"),
		ShardBytes: -1, // one shard, never rotates, never closes during the test
		Compress:   false,
		Create: func(string) (evidence.File, error) {
			f := &killableFile{}
			mu.Lock()
			file = f
			mu.Unlock()
			return f, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ckpt, err := checkpoint.Open(ckptPath, specHash, false)
	if err != nil {
		t.Fatal(err)
	}
	// What run.go must wire whenever a checkpoint and an evidence sink
	// coexist: before completions are persisted, make everything already
	// enqueued durable.
	ckpt.SetBarrier(ev.Sync)

	root := filepath.Join(tmp, "tree")
	dirs := make([]string, n)
	for i := range dirs {
		dirs[i] = filepath.Join(root, fmt.Sprintf("d%03d", i))
		// The worker's order: the audit record first, then the completion.
		if !ev.Write("OK: chmod 0755 " + dirs[i]) {
			t.Fatalf("evidence refused record %d", i)
		}
		ckpt.RegisterDir(dirs[i], 0)
		ckpt.DirApplyDone(dirs[i])
	}

	// The 5 s timer fires once before the kill.
	if err := ckpt.Flush(); err != nil {
		t.Fatal(err)
	}

	// Simulated kill: nothing more is ever flushed or synced. The sink is
	// never closed, so its buffer is lost; what survives is the checkpoint
	// file as it sits on disk and the sink's synced bytes.
	mu.Lock()
	var durable string
	if file != nil {
		durable = file.synced()
	}
	mu.Unlock()

	resumed, err := checkpoint.Open(ckptPath, specHash, true)
	if err != nil {
		t.Fatal(err)
	}
	var led []string
	completed := 0
	for _, dir := range dirs {
		if !resumed.DirCompleted(dir) {
			continue
		}
		completed++
		if !strings.Contains(durable, "OK: chmod 0755 "+dir+"\n") {
			led = append(led, dir)
		}
	}
	if completed == 0 {
		// The loop above only catches a checkpoint that leads the evidence;
		// with nothing recorded at all it would pass vacuously — and a bug
		// that stopped Flush persisting anything is exactly as bad for
		// --resume.
		t.Fatal("checkpoint records zero completed directories after flushing 64: the test would pass for the wrong reason")
	}
	if len(led) > 0 {
		t.Fatalf("checkpoint leads durable evidence: --resume would skip %d of %d directories whose evidence records were never fsynced (first: %s); durable evidence bytes: %d",
			len(led), n, led[0], len(durable))
	}
}

// countingFile is an evidence shard that separates written from durable like
// a real file (Sync is the fsync) and counts how often it was asked.
type countingFile struct {
	mu    sync.Mutex
	syncs int
}

func (f *countingFile) Write(p []byte) (int, error) { return len(p), nil }

func (f *countingFile) Sync() error {
	f.mu.Lock()
	f.syncs++
	f.mu.Unlock()
	return nil
}

func (f *countingFile) Close() error { return nil }

func (f *countingFile) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.syncs
}

// TestBarrierWiringRunsDuringRun proves the PRODUCTION wiring — run.go's
// ckpt.SetBarrier(cfg.Evidence.Sync) — not a barrier the test installed
// itself. Delete that line and a checkpoint can again lead durable evidence
// in every real run while the unit-level tests stay green: this is the test
// that notices. It drives Run end to end over a tree big enough for the
// 1 ms flusher to fire repeatedly, with an evidence shard that counts its
// fsyncs, and requires more syncs than the one shard close performs: the
// surplus is the durability barriers. It also requires the checkpoint to
// actually list completed directories — a wiring that never persisted
// anything would otherwise satisfy the sync count by accident.
func TestBarrierWiringRunsDuringRun(t *testing.T) {
	restore := checkpoint.SetFlushInterval(time.Millisecond)
	defer restore()

	root := t.TempDir()
	const dirs, filesPerDir = 150, 20
	for d := range dirs {
		dir := filepath.Join(root, fmt.Sprintf("d%03d", d))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for fn := range filesPerDir {
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%02d", fn)), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	specPath, loadedSpec := writeSpec(t, posixSpec)

	var mu sync.Mutex
	var shard *countingFile
	ev := newEvidence(t, evidence.Options{ // ShardBytes -1: exactly one shard
		Create: func(string) (evidence.File, error) {
			f := &countingFile{}
			mu.Lock()
			shard = f
			mu.Unlock()
			return f, nil
		},
	})
	ckptPath := filepath.Join(t.TempDir(), "ckpt.bin")

	res, err := Run(context.Background(), Config{
		Root: root, SpecPath: specPath, Spec: loadedSpec,
		Transport: "kernel", Workers: 4, BatchSize: 64,
		Apply: true, Quiet: true,
		CheckpointPath: ckptPath, Evidence: ev,
	}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if res.Evidence == nil || res.Evidence.Status != evidence.StatusComplete {
		t.Fatalf("evidence manifest = %+v", res.Evidence)
	}

	mu.Lock()
	syncs := shard.count()
	mu.Unlock()
	// One sync is the shard's own close (Close → closeShard → fsync). With
	// SetBarrier wired, every checkpoint flush during the run added one:
	// the run is long enough that the 1 ms timer fired many times.
	if syncs <= 1 {
		t.Fatalf("evidence shard fsynced %d time(s): with no barrier wired, only shard close syncs; a --resume could skip directories whose evidence was still buffered", syncs)
	}

	// The checkpoint on disk lists completed directories: recompute the run
	// binding exactly as run.go does (no handoffs, excludes anchored at the
	// root, empty tool version).
	h, err := checkpoint.RunHash(specPath, root, loadedSpec.Protocol, "", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	resumed, err := checkpoint.Open(ckptPath, h, true)
	if err != nil {
		t.Fatalf("resume-open the checkpoint (run binding mismatch?): %v", err)
	}
	defer resumed.Close()
	if resumed.CompletedCount() == 0 {
		t.Fatal("checkpoint lists no completed directories")
	}
}

// writeSpecB is writeSpec for benchmarks.
func writeSpecB(b *testing.B, body string) (string, *spec.Spec) {
	b.Helper()
	path := filepath.Join(b.TempDir(), "spec.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		b.Fatal(err)
	}
	loaded, err := spec.Load(path)
	if err != nil {
		b.Fatal(err)
	}
	return path, loaded
}

// benchDurabilityTree creates dirs directories of filesPerDir files under
// root, all files 0600 so a 0644 spec has real work to do, and returns the
// object count (files + directories + root).
func benchDurabilityTree(b *testing.B, root string, dirs, filesPerDir int) int64 {
	b.Helper()
	if err := os.MkdirAll(root, 0o755); err != nil {
		b.Fatal(err)
	}
	for d := range dirs {
		dir := filepath.Join(root, fmt.Sprintf("d%03d", d))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			b.Fatal(err)
		}
		for f := range filesPerDir {
			name := filepath.Join(dir, fmt.Sprintf("f%02d", f))
			if err := os.WriteFile(name, nil, 0o600); err != nil {
				b.Fatal(err)
			}
		}
	}
	return int64(dirs*filesPerDir + dirs + 1)
}

// BenchmarkRunEvidenceCheckpoint runs internal/run end to end over a fresh
// tree (200 dirs x 50 files) with the POSIX chmod spec, an on-disk evidence
// sink and a checkpoint: the shape where the checkpoint can lead the
// evidence. It reports objects/s for the Run calls themselves (tree building
// excluded) for the production 5 s flush interval and, in a sub-benchmark, a
// 1 ms one — short enough that the flusher actually fires during a run this
// size, which is the interval the durability barrier is paid at.
func BenchmarkRunEvidenceCheckpoint(b *testing.B) {
	specPath, loadedSpec := writeSpecB(b, posixSpec)
	const dirs, filesPerDir = 200, 50

	bench := func(b *testing.B) {
		base := b.TempDir()
		var objects int64
		var elapsed time.Duration
		for i := range b.N {
			iter := filepath.Join(base, fmt.Sprintf("iter%d", i))
			root := filepath.Join(iter, "tree")
			objects += benchDurabilityTree(b, root, dirs, filesPerDir)

			ev, err := evidence.Open(evidence.Options{Dir: filepath.Join(iter, "evidence")})
			if err != nil {
				b.Fatal(err)
			}
			start := time.Now()
			res, err := Run(context.Background(), Config{
				Root:           root,
				SpecPath:       specPath,
				Spec:           loadedSpec,
				Transport:      "kernel",
				Workers:        4,
				BatchSize:      64,
				Apply:          true,
				Quiet:          true,
				CheckpointPath: filepath.Join(iter, "ckpt.bin"),
				Evidence:       ev,
			}, io.Discard)
			elapsed += time.Since(start)
			if err != nil {
				b.Fatal(err)
			}
			if res.Evidence == nil || res.Evidence.Status != evidence.StatusComplete {
				b.Fatalf("evidence manifest = %+v", res.Evidence)
			}
		}
		if elapsed <= 0 {
			b.Fatal("no time elapsed")
		}
		b.ReportMetric(float64(objects)/elapsed.Seconds(), "objects/s")
	}

	b.Run("Flush5s", bench)
	b.Run("Flush1ms", func(b *testing.B) {
		restore := checkpoint.SetFlushInterval(time.Millisecond)
		defer restore()
		bench(b)
	})
}
