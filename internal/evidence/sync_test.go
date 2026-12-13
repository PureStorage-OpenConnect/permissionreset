package evidence

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncFile is a shard file that separates written from durable: Write lands
// in a volatile buffer and only Sync moves it to the durable set — the model
// of a real file before fsync, and the same one internal/run's durability
// test kills against.
type syncFile struct {
	mu       sync.Mutex
	volatile []byte
	durable  []byte
	syncErr  error
	syncs    int
}

func (f *syncFile) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.volatile = append(f.volatile, p...)
	return len(p), nil
}

func (f *syncFile) Sync() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.syncErr != nil {
		return f.syncErr
	}
	f.syncs++
	f.durable = append(f.durable, f.volatile...)
	f.volatile = f.volatile[:0]
	return nil
}

func (f *syncFile) Close() error { return nil }

func (f *syncFile) synced() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]byte(nil), f.durable...)
}

func (f *syncFile) syncCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.syncs
}

// fileBox holds the shard file the writer goroutine creates, which appears
// asynchronously. get returns nil until the first record reaches the shard.
type fileBox struct {
	mu   sync.Mutex
	file *syncFile
}

func (b *fileBox) newFile() *syncFile {
	f := &syncFile{}
	b.mu.Lock()
	b.file = f
	b.mu.Unlock()
	return f
}

func (b *fileBox) synced() string {
	b.mu.Lock()
	f := b.file
	b.mu.Unlock()
	if f == nil {
		return ""
	}
	return string(f.synced())
}

func (b *fileBox) syncCount() int {
	b.mu.Lock()
	f := b.file
	b.mu.Unlock()
	if f == nil {
		return 0
	}
	return f.syncCount()
}

func openSyncSink(t *testing.T, o Options) (*Sink, *fileBox) {
	t.Helper()
	if o.Dir == "" {
		o.Dir = filepath.Join(t.TempDir(), "evidence")
	}
	if o.ShardBytes == 0 {
		o.ShardBytes = -1
	}
	box := &fileBox{}
	o.Create = func(string) (File, error) { return box.newFile(), nil }
	s, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	return s, box
}

// text is the first n records, in the order they will sit in a shard file
// (rec is shared with evidence_test.go).
func text(n int) string {
	var b strings.Builder
	for i := range n {
		b.WriteString(rec(i))
		b.WriteByte('\n')
	}
	return b.String()
}

// TestSyncMakesPriorRecordsDurable: Sync returns only after every record
// enqueued before it sits in the durable bytes, and a later Sync covers only
// what arrived since — repeated barriers work.
func TestSyncMakesPriorRecordsDurable(t *testing.T) {
	s, box := openSyncSink(t, Options{})
	for i := range 50 {
		if !s.Write(rec(i)) {
			t.Fatal("refused")
		}
	}
	if err := s.Sync(); err != nil {
		t.Fatal(err)
	}
	if got := box.synced(); got != text(50) {
		t.Fatalf("after Sync, durable bytes are not the 50 records (%d bytes)", len(got))
	}
	for i := 50; i < 100; i++ {
		if !s.Write(rec(i)) {
			t.Fatal("refused")
		}
	}
	if err := s.Sync(); err != nil {
		t.Fatal(err)
	}
	if got := box.synced(); got != text(100) {
		t.Fatalf("durable bytes hold %d records, want 100", strings.Count(got, "\n"))
	}
	m, err := s.Close(true)
	if err != nil || m.Status != StatusComplete {
		t.Fatalf("Close: %v %+v", err, m)
	}
}

func TestSyncWithNoRecords(t *testing.T) {
	s, _ := openSyncSink(t, Options{})
	if err := s.Sync(); err != nil {
		t.Fatalf("Sync on an untouched sink = %v, want nil", err)
	}
	if m, err := s.Close(true); err != nil || m.RecordsSubmitted != 0 {
		t.Fatalf("Close: %v %+v", err, m)
	}
}

// A cleanly closed sink made everything durable at shard close, so a later
// Sync — what the checkpoint's final flush hits when run.go order differs,
// as internal/restore's does — returns nil and does not touch the closed
// file again.
func TestSyncAfterCleanClose(t *testing.T) {
	s, box := openSyncSink(t, Options{})
	for i := range 10 {
		s.Write(rec(i))
	}
	if m, err := s.Close(true); err != nil || m.Status != StatusComplete {
		t.Fatalf("Close: %v %+v", err, m)
	}
	before := box.syncCount()
	if err := s.Sync(); err != nil {
		t.Fatalf("Sync after clean Close = %v, want nil", err)
	}
	if got := box.syncCount(); got != before {
		t.Fatalf("Sync after Close fsynced the shard %d more time(s)", got-before)
	}
}

func TestSyncAfterFailure(t *testing.T) {
	f := &syncFile{syncErr: errors.New("fsync failed")}
	s, err := Open(Options{
		Dir:        filepath.Join(t.TempDir(), "evidence"),
		ShardBytes: -1,
		Create:     func(string) (File, error) { return f, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Write("OK: a")
	if err := s.Sync(); err == nil {
		t.Fatal("Sync returned nil although the fsync failed")
	}
	if !s.Failed() {
		t.Fatal("the sink must fail when the barrier's fsync fails")
	}
	// After failure Sync keeps answering with the sink's error, not a hang,
	// whether the sink is then closed or not.
	if err := s.Sync(); err == nil {
		t.Fatal("Sync on a failed sink must keep returning the error")
	}
	if _, err := s.Close(false); err == nil {
		t.Fatal("Close on a failed sink must return the error")
	}
	if err := s.Sync(); err == nil {
		t.Fatal("Sync on a failed and closed sink must still return the error")
	}
}

// Sync must not deadlock with Close racing it: whichever order the two
// reach the writer in, every caller returns.
func TestSyncConcurrentWithClose(t *testing.T) {
	s, _ := openSyncSink(t, Options{})
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := range 20 {
				s.Write(rec(i*100 + j))
				if err := s.Sync(); err != nil && !s.Failed() {
					t.Errorf("Sync error on a live sink: %v", err)
					return
				}
			}
		}(i)
	}
	done := make(chan struct{})
	go func() {
		// The manifest verdict itself is pinned by the single-writer tests;
		// here a Write refused after close(queue) may land its dropped++
		// after Close has read the counter, so only Close's own return is
		// assertable. What must never happen is a hang or a Close error.
		if _, err := s.Close(true); err != nil {
			t.Errorf("Close: %v", err)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("Close deadlocked against concurrent Sync")
	}
	wg.Wait()
	// Everything still enqueued after Close is refused, not kept silently.
	if s.Write("OK: late") {
		t.Fatal("Write accepted after Close")
	}
}

// blockedSyncFile holds its first Sync — the one Close's drain performs at
// shard close — until the test releases it, and can be made to fail then. It
// models the fsync of a shard whose durability is still undetermined while
// Close is draining.
type blockedSyncFile struct {
	entered chan struct{} // closed when the first Sync is inside
	release chan struct{} // the first Sync returns when this closes
	once    sync.Once
	mu      sync.Mutex
	err     error
}

func (f *blockedSyncFile) Write(p []byte) (int, error) { return len(p), nil }

func (f *blockedSyncFile) Sync() error {
	f.once.Do(func() {
		close(f.entered)
		<-f.release
	})
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.err
}

func (f *blockedSyncFile) Close() error { return nil }

// TestSyncDuringCloseWaitsForDrain pins the race between a checkpoint's
// barrier and the evidence close that internal/restore orders first: Close
// marks the queue closed before its writer finishes draining, and Sync
// arriving in that gap must not answer from the pre-drain state. Here the
// drain's shard fsync fails: a Sync that started mid-drain must return that
// failure, never the nil the sink error still holds at close time.
func TestSyncDuringCloseWaitsForDrain(t *testing.T) {
	f := &blockedSyncFile{entered: make(chan struct{}), release: make(chan struct{})}
	s, err := Open(Options{
		Dir:        filepath.Join(t.TempDir(), "evidence"),
		ShardBytes: -1,
		Create:     func(string) (File, error) { return f, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if !s.Write("OK: a") {
		t.Fatal("refused")
	}

	closeDone := make(chan error, 1)
	go func() {
		_, cerr := s.Close(true)
		closeDone <- cerr
	}()
	<-f.entered // Close's drain is inside the shard fsync

	syncDone := make(chan error, 1)
	go func() { syncDone <- s.Sync() }()
	select {
	case err := <-syncDone:
		close(f.release)
		<-closeDone
		t.Fatalf("Sync returned %v while Close's drain was still in flight; it must wait for the drain to finish", err)
	case <-time.After(150 * time.Millisecond):
	}
	// Release the drain with a failure: the records the caller asked about
	// are exactly the ones that fsync was supposed to make durable.
	f.mu.Lock()
	f.err = errors.New("fsync failed")
	f.mu.Unlock()
	close(f.release)

	select {
	case err := <-syncDone:
		if err == nil {
			t.Fatal("Sync returned nil although the drain's fsync failed")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Sync never returned after the drain finished")
	}
	if err := <-closeDone; err == nil {
		t.Fatal("Close must return the shard fsync failure")
	}
}

// With compression on, the durable bytes after Sync — not just after shard
// close — must decode to the records enqueued before the barrier: a kill
// after Sync leaves readable evidence behind.
func TestSyncGzipDurableBytesDecode(t *testing.T) {
	box := &fileBox{}
	s, err := Open(Options{
		Dir:        filepath.Join(t.TempDir(), "evidence"),
		ShardBytes: -1,
		Compress:   true,
		Create:     func(string) (File, error) { return box.newFile(), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 200 {
		if !s.Write(rec(i)) {
			t.Fatal("refused")
		}
	}
	if err := s.Sync(); err != nil {
		t.Fatal(err)
	}
	// The durable bytes are a Sync-flushed stream, not a closed one: no
	// length/CRC trailer yet. A recovery reader therefore gets every record
	// and stops at the truncation where the stream is still open —
	// io.ErrUnexpectedEOF after the last byte, which is the pass condition,
	// while any other error or a short record set means the sync-flush did
	// not make the bytes decodable.
	r, err := gzip.NewReader(bytes.NewReader([]byte(box.synced())))
	if err != nil {
		t.Fatalf("durable gzip bytes unreadable: %v", err)
	}
	var got bytes.Buffer
	buf := make([]byte, 4096)
	for {
		n, rerr := r.Read(buf)
		got.Write(buf[:n])
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			if !errors.Is(rerr, io.ErrUnexpectedEOF) {
				t.Fatalf("decoding durable gzip bytes: %v", rerr)
			}
			break
		}
	}
	if got.String() != text(200) {
		t.Fatalf("durable bytes decode to %d records, want 200", strings.Count(got.String(), "\n"))
	}
	if m, err := s.Close(true); err != nil || m.Status != StatusComplete {
		t.Fatalf("Close: %v %+v", err, m)
	}
}
