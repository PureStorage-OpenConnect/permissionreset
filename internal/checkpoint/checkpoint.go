package checkpoint

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const (
	headerSize = 48
	recordSize = 16
	magic      = "CKPT"
	version    = uint16(1)

	// loadChunkRecords is how many records resume reads per call: 64 KiB, so a
	// resume makes one read per 4,096 directories rather than one per directory.
	loadChunkRecords = 4096
)

// flushInterval is how often the background flusher persists completions.
// Atomic so tests and benchmarks can shorten it (SetFlushInterval) race-free:
// a Checkpoint whose Close is never called — a simulated kill, or a test that
// leaks one — leaves its flusher goroutine reading this between tests, which
// the race detector sees against the next SetFlushInterval.
var flushInterval atomic.Int64 // nanoseconds

func init() { flushInterval.Store(int64(5 * time.Second)) }

// SetFlushInterval overrides the background flusher's interval for Checkpoints
// opened from here on, returning a func that restores the previous value.
// Intended for tests and benchmarks only: it is process-global.
func SetFlushInterval(d time.Duration) (restore func()) {
	prev := flushInterval.Swap(int64(d))
	return func() { flushInterval.Store(prev) }
}

// hash128 produces a 128-bit hash of a path using two independent FNV-64 seeds.
func hash128(path string) [16]byte {
	h1 := fnv.New64a()
	h1.Write([]byte(path))
	h2 := fnv.New64()
	h2.Write([]byte(path))
	var out [16]byte
	binary.LittleEndian.PutUint64(out[0:8], h1.Sum64())
	binary.LittleEndian.PutUint64(out[8:16], h2.Sum64())
	return out
}

// RunHash computes a SHA-256 over the spec file contents and run-binding
// parameters (target path, protocol, tool version, effective exclude patterns,
// --one-filesystem). Changing any of these invalidates a checkpoint on resume,
// preventing accidental cross-run reuse.
//
// The exclude list is part of the binding because it changes what "complete"
// means. A directory recorded complete under one exclude set was walked with
// some of its subtree pruned; resuming with a narrower set would skip that
// directory outright and report the newly in-scope objects as done. The patterns
// are hashed in their effective order, not sorted: reordering them can change
// nothing observable today, but pinning the order costs nothing and keeps the
// binding honest if precedence ever matters.
//
// --one-filesystem is part of the binding for the same reason: it changes what
// a complete directory means, because other-filesystem children count as done
// unwalked when it is set. See RestoreHash.
//
// The hash is prefixed with a fixed "binding-v2" field before the spec bytes.
// The one-filesystem field is written exactly where an old-format first exclude
// pattern sat, so without the prefix an OLD checkpoint made with
// --exclude all-filesystems and the NEW default flags would hash identically
// whenever both builds report the same tool version (dev builds do). The
// version field makes the old and new byte streams disjoint: no old-format
// input can equal a new-format one, so no checkpoint written before the
// one-filesystem field existed can be mistaken for a new-format one. Such an
// OLD checkpoint is matched on resume via LegacyRunHash instead: it is refused
// only when --one-filesystem is set (the old stream cannot say which value the
// run used, so the conservative answer is to refuse), and accepted as before
// when it is not. See OpenResume.
// RunHash is the acl-attribute form of the binding: it produces exactly the
// byte stream this function has always produced, so every checkpoint written
// before --nfs4-acl-attribute existed still resumes. Callers that carry the
// operator's attribute call RunHashMode.
func RunHash(specPath, target, protocol, toolVersion string, excludes []string, oneFilesystem bool) ([32]byte, error) {
	return RunHashMode(specPath, target, protocol, toolVersion, excludes, oneFilesystem, "acl")
}

// RunHashMode is RunHash with the run's NFSv4 ACL attribute in the binding.
// The acl attribute (attribute 12) is the default and is NOT written to the
// stream: a dacl-mode run writes a different attribute through different RPCs,
// so resuming its checkpoint in acl mode (or the reverse) would mix two
// attribute families under one progress record. Adding the field only for dacl
// keeps today's acl-mode bytes identical, which is what keeps every existing
// checkpoint valid.
//
// The mode field is a fixed token in the same region as the one-filesystem
// field -- after toolVersion, before the one-filesystem token and the excludes
// -- so an exclude pattern can never reproduce it: excludes always follow the
// fixed fields, and the first byte that differs between the two modes sits
// inside that fixed region, ahead of anything an exclude could contribute.
// (An exclude string is free text, so a marker appended after the excludes --
// or one shaped like the "\x00"+pattern chunks the loop writes -- could be
// manufactured by a crafted exclude; a token in the fixed region cannot.)
// aclAttribute is "" or "acl" for the default; any other non-empty value is
// written as given.
func RunHashMode(specPath, target, protocol, toolVersion string, excludes []string, oneFilesystem bool, aclAttribute string) ([32]byte, error) {
	data, err := os.ReadFile(specPath)
	if err != nil {
		return [32]byte{}, err
	}
	h := sha256.New()
	h.Write([]byte("binding-v2\x00"))
	h.Write(data)
	h.Write([]byte("\x00"))
	h.Write([]byte(target))
	h.Write([]byte("\x00"))
	h.Write([]byte(protocol))
	h.Write([]byte("\x00"))
	h.Write([]byte(toolVersion))
	h.Write([]byte("\x00"))
	// The mode token, like the one-filesystem token below, sits in the fixed
	// field region ahead of the excludes, so no exclude pattern can make an
	// acl-mode stream reproduce a dacl-mode one.
	if aclAttribute == "dacl" {
		h.Write([]byte("acl-attribute\x00dacl\x00"))
	}
	// Written before the excludes, each field separated by its own "\x00", so an
	// exclude pattern containing "one-filesystem" cannot collide with this field.
	ofs := "all-filesystems"
	if oneFilesystem {
		ofs = "one-filesystem"
	}
	h.Write([]byte(ofs))
	for _, p := range excludes {
		h.Write([]byte("\x00"))
		h.Write([]byte(p))
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// LegacyRunHash is the pre-binding-v2 RunHash: it produces exactly the old
// byte stream, sha256 of the spec bytes, \x00, target, \x00, protocol, \x00,
// toolVersion, then for each exclude "\x00"+pattern -- no "binding-v2" prefix
// and no one-filesystem field. It is never used to WRITE a checkpoint; it
// exists so OpenResume can recognize a checkpoint file written before the
// one-filesystem field joined the binding.
func LegacyRunHash(specPath, target, protocol, toolVersion string, excludes []string) ([32]byte, error) {
	data, err := os.ReadFile(specPath)
	if err != nil {
		return [32]byte{}, err
	}
	h := sha256.New()
	h.Write(data)
	h.Write([]byte("\x00"))
	h.Write([]byte(target))
	h.Write([]byte("\x00"))
	h.Write([]byte(protocol))
	h.Write([]byte("\x00"))
	h.Write([]byte(toolVersion))
	for _, p := range excludes {
		h.Write([]byte("\x00"))
		h.Write([]byte(p))
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// RestoreHash is RunHash for --restore-from, which has no spec file: it binds a
// checkpoint to the mode, both resolved roots, the tool version and the
// effective excludes, and --one-filesystem, which changes what a complete
// directory means (other-filesystem children count as done unwalked). Swapping
// the roots, or restoring from a different reference, invalidates it.
func RestoreHash(reference, target, toolVersion string, excludes []string, oneFilesystem bool) [32]byte {
	h := sha256.New()
	ofs := "all-filesystems"
	if oneFilesystem {
		ofs = "one-filesystem"
	}
	for _, f := range []string{"restore", reference, target, toolVersion, ofs} {
		h.Write([]byte(f))
		h.Write([]byte("\x00"))
	}
	for _, p := range excludes {
		h.Write([]byte(p))
		h.Write([]byte("\x00"))
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// SpecHash is kept for backward compatibility but callers should prefer RunHash.
func SpecHash(specPath string) ([32]byte, error) {
	data, err := os.ReadFile(specPath)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(data), nil
}

// dirState is one registered directory's outstanding work.
//
// The directory's own permission apply is tracked SEPARATELY from its children
// rather than as a +1 on one counter, and that separation is the whole point of
// this type. With a single counter, a duplicate completion report for one child
// is indistinguishable from a different child finishing: it drives the counter to
// zero one decrement early, the directory is recorded complete while a child is
// still outstanding, and on resume walk.go's SkipDir fires before readdir, so the
// unfinished child and the whole subtree below it are skipped and counted as
// fixed. Silent under-application reported as success.
//
// Split, a duplicate cannot do that. Completion now requires children == 0 AND
// selfDone, and the two signals come from different call sites for different
// events, so an extra child report drives children NEGATIVE instead of
// completing the directory early: detected on the spot, and fail-lossy rather
// than fail-dangerous, since a directory that never completes is simply re-done
// on the next run. The same holds for a repeated DirApplyDone, which finds
// selfDone already set.
//
// This does not make every duplicate impossible upstream -- nothing at this
// layer can, because the accounting counts events and not identities. It makes
// every duplicate turn into lost work plus a loud report instead of lost data
// plus a clean exit.
type dirState struct {
	children atomic.Int64
	selfDone atomic.Bool
	// completed guards the transition to complete so that the child arriving
	// last and the self-apply arriving last cannot both fire it.
	completed atomic.Bool
}

// earlyCompletions is what arrived for a directory before RegisterDir: child
// completions (files, symlinks and child directories alike) and its own apply.
type earlyCompletions struct {
	children int64
	self     bool
}

// checkpointFile is the durable half of a checkpoint: the file completions
// are appended to. *os.File in production; a test seam (createFile) can hand
// back a file whose Write or Sync fails, since there is no portable way to
// make a real fsync fail on demand.
type checkpointFile interface {
	Write(p []byte) (int, error)
	Sync() error
	Close() error
}

// createFile opens a new checkpoint file for writing.
var createFile = func(path string) (checkpointFile, error) {
	return os.Create(path)
}

// Checkpoint tracks completed directories for resume support.
type Checkpoint struct {
	file checkpointFile
	bufW *bufio.Writer
	// flushMu serializes Flush calls: a second Flush concurrent with a first
	// still inside its barrier waits for the first to persist, so Flush's
	// promise — everything completed before the call is durable when it
	// returns — holds for both callers. Deliberately NOT mu: workers keep
	// reporting completions while a barrier or fsync is in flight.
	flushMu sync.Mutex
	mu      sync.Mutex
	// ioErr latches the first checkpoint write or fsync failure. The flusher
	// discards errors from its timer ticks, so without the latch a failed
	// flush whose run sees no later completion would let Flush's early return
	// and Close both report success over lost completions. Guarded by mu.
	ioErr error
	// dirty says bytes have reached the file or its buffer since the last
	// successful Sync — the header of a freshly created checkpoint counts.
	// Guarded by mu. Idle flushes (nothing pending, nothing dirty) skip the
	// fsync entirely, which is what makes a short flushInterval cheap.
	dirty     bool
	completed [][16]byte // sorted, read-only after Open
	pending   sync.Map   // path string -> *dirState
	// early banks completions that arrive before their directory's
	// RegisterDir; see lookupOrBank. Guarded by earlyMu, which RegisterDir also
	// holds while it publishes the directory, so a completion is either banked
	// before the drain or finds the directory pending, never neither.
	earlyMu sync.Mutex
	early   map[string]*earlyCompletions
	// duplicates counts completion reports that arrived for work already
	// accounted for. Any non-zero value is an internal error in the layer above,
	// not a condition of the tree, and the run reports it rather than silently
	// writing a checkpoint whose meaning it can no longer vouch for.
	duplicates atomic.Int64
	dupSample  atomic.Value // string: the first offending path, for the report
	// completions accumulates the hashes of directories completed since the
	// last flush's snapshot, guarded by mu. They wait here, rather than
	// going straight to bufW, so Flush can pair exactly this set of records
	// with one evidence barrier: the snapshot is what the barrier must cover,
	// and anything completed after it must wait for a flush whose barrier
	// covers it. See Flush.
	completions [][16]byte
	// barrier, if set, is consulted by Flush before completion records are
	// persisted; see SetBarrier. Guarded by mu.
	barrier   func() error
	stopFlush chan struct{}
	flushDone chan struct{}
}

// ErrLegacyOneFilesystem is returned by OpenResume when a checkpoint was
// written before --one-filesystem was part of the run binding (its header
// carries the LegacyRunHash value) and the resuming run has --one-filesystem
// set. The old header cannot say which value the run used, so the conservative
// answer is to refuse.
var ErrLegacyOneFilesystem = errors.New("checkpoint written before --one-filesystem was part of the run binding")

// OpenResume creates or resumes a checkpoint file. If resume is true, loads
// existing completed directories and validates the header hash against
// specHash; legacyHash (when non-zero) is accepted as the pre-binding-v2
// RunHash value. acceptLegacy decides what happens when the header matches
// legacyHash: true opens the file as before, false returns an error wrapping
// ErrLegacyOneFilesystem. If resume is false, creates a new file (truncating
// any existing one) and the hashes' only role is what goes in the header.
func OpenResume(path string, specHash, legacyHash [32]byte, acceptLegacy, resume bool) (*Checkpoint, error) {
	c := &Checkpoint{
		stopFlush: make(chan struct{}),
		flushDone: make(chan struct{}),
	}

	if resume {
		if err := c.load(path, specHash, legacyHash, acceptLegacy); err != nil {
			return nil, fmt.Errorf("resume checkpoint: %w", err)
		}
	} else {
		f, err := createFile(path)
		if err != nil {
			return nil, err
		}
		c.file = f
		if err := c.writeHeader(specHash); err != nil {
			f.Close()
			return nil, err
		}
		// The header write is not durable yet, and neither is this file's
		// creation: mark the checkpoint dirty so Close syncs once even if no
		// completion ever arrives. Idle timer ticks before that still skip
		// the fsync (Flush's early return).
		c.dirty = true
	}

	c.bufW = bufio.NewWriterSize(c.file, 64*1024)
	go c.flusher()
	return c, nil
}

// Open creates or resumes a checkpoint file, without legacy-header acceptance.
// If resume is true, loads existing completed directories and validates the spec hash.
// If resume is false, creates a new file (truncating any existing one).
func Open(path string, specHash [32]byte, resume bool) (*Checkpoint, error) {
	return OpenResume(path, specHash, [32]byte{}, false, resume)
}

func (c *Checkpoint) writeHeader(specHash [32]byte) error {
	var hdr [headerSize]byte
	copy(hdr[0:4], magic)
	binary.LittleEndian.PutUint16(hdr[4:6], version)
	// hdr[6:8] flags = 0
	copy(hdr[8:40], specHash[:])
	// hdr[40:48] reserved
	_, err := c.file.Write(hdr[:])
	return err
}

func (c *Checkpoint) load(path string, specHash, legacyHash [32]byte, acceptLegacy bool) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}

	// Read and validate header
	var hdr [headerSize]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		f.Close()
		return fmt.Errorf("read header: %w", err)
	}
	if string(hdr[0:4]) != magic {
		f.Close()
		return fmt.Errorf("invalid checkpoint magic")
	}
	ver := binary.LittleEndian.Uint16(hdr[4:6])
	if ver != version {
		f.Close()
		return fmt.Errorf("unsupported checkpoint version %d", ver)
	}
	var savedHash [32]byte
	copy(savedHash[:], hdr[8:40])
	if savedHash != specHash {
		if legacyHash != ([32]byte{}) && savedHash == legacyHash {
			if !acceptLegacy {
				f.Close()
				return fmt.Errorf("%w: it cannot be resumed with --one-filesystem; resume without the flag or delete the checkpoint file to start fresh", ErrLegacyOneFilesystem)
			}
		} else {
			f.Close()
			return fmt.Errorf("run binding changed since checkpoint was created (spec, target, protocol, tool version, exclude list, or --one-filesystem); delete the checkpoint file to start fresh")
		}
	}

	// Read records, truncate partial trailing record
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	dataSize := info.Size() - headerSize
	if dataSize < 0 {
		f.Close()
		return fmt.Errorf("checkpoint file too small")
	}
	completeRecords := dataSize / recordSize
	validSize := headerSize + completeRecords*recordSize
	if info.Size() != validSize {
		if err := f.Truncate(validSize); err != nil {
			f.Close()
			return fmt.Errorf("truncate partial record: %w", err)
		}
	}

	// Load hashes
	if _, err := f.Seek(headerSize, io.SeekStart); err != nil {
		f.Close()
		return err
	}
	c.completed, err = readRecords(f, completeRecords)
	if err != nil {
		f.Close()
		return err
	}

	// Sort for binary search
	slices.SortFunc(c.completed, cmp128)

	// Seek to end for appending new records
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		f.Close()
		return err
	}

	c.file = f
	return nil
}

// readRecords reads n records from r into a slice sized exactly n, through one
// fixed 64 KiB buffer: one read per loadChunkRecords records, and no second copy
// of the records beyond that buffer. Duplicates are kept, as they always were.
func readRecords(r io.Reader, n int64) ([][16]byte, error) {
	out := make([][16]byte, n)
	buf := make([]byte, loadChunkRecords*recordSize)
	for i := int64(0); i < n; {
		k := min(n-i, loadChunkRecords)
		b := buf[:k*recordSize]
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, err
		}
		for j := int64(0); j < k; j++ {
			copy(out[i+j][:], b[j*recordSize:])
		}
		i += k
	}
	return out, nil
}

// cmp128 orders hashes as unsigned big-endian 128-bit integers, which is the
// same order as comparing their bytes left to right.
func cmp128(a, b [16]byte) int {
	if x, y := binary.BigEndian.Uint64(a[0:8]), binary.BigEndian.Uint64(b[0:8]); x != y {
		if x < y {
			return -1
		}
		return 1
	}
	x, y := binary.BigEndian.Uint64(a[8:16]), binary.BigEndian.Uint64(b[8:16])
	switch {
	case x < y:
		return -1
	case x > y:
		return 1
	}
	return 0
}

// DirCompleted returns true if the directory was fully processed in a previous run.
func (c *Checkpoint) DirCompleted(dirPath string) bool {
	if len(c.completed) == 0 {
		return false
	}
	_, found := slices.BinarySearchFunc(c.completed, hash128(dirPath), cmp128)
	return found
}

// SkipCompleted is DirCompleted for the walk's SkipDir hook: when a resume
// skips a directory an earlier run completed, it also reports that directory
// done to its parent. Without that the parent, counting the skipped directory
// among its children, could never complete on the resumed run, and neither
// could any ancestor (PS-11, #80).
func (c *Checkpoint) SkipCompleted(dirPath string) bool {
	if !c.DirCompleted(dirPath) {
		return false
	}
	if parent := parentPath(dirPath); parent != "" && parent != dirPath {
		c.ChildDirDone(parent)
	}
	return true
}

// CompletedCount returns the number of directories loaded from a previous checkpoint.
func (c *Checkpoint) CompletedCount() int {
	return len(c.completed)
}

// RegisterDir records that a directory has entryCount children, plus its own
// permission apply signalled separately by DirApplyDone, to complete before it
// is considered done. Completions that arrived before this call were banked by
// lookupOrBank and are applied here.
func (c *Checkpoint) RegisterDir(dirPath string, entryCount int) {
	st := &dirState{}
	st.children.Store(int64(entryCount))

	c.earlyMu.Lock()
	c.pending.Store(dirPath, st)
	early := c.early[dirPath]
	delete(c.early, dirPath)
	c.earlyMu.Unlock()

	if early == nil {
		return
	}
	if early.self {
		st.selfDone.Store(true)
	}
	c.settle(dirPath, st, st.children.Add(-early.children))
}

// lookupOrBank returns dirPath's state when it is registered. Otherwise it
// banks the completion for RegisterDir to apply and returns nil.
//
// The walk emits a directory's children, and the directory itself, before it
// calls RegisterDir, so on any tree an apply worker can report first. These
// completions used to be dropped (PS-11, #80): the directory then never
// reached zero, stayed in pending for the rest of the run, was never written
// to the checkpoint, and kept its parent and every ancestor from completing
// too, so pending grew with the tree and a resume redid work that was done.
//
// The walk root's own completion notifies its parent, which is outside the walk
// and never registers, so one bank always remains at the end of a run.
//
// The fast path is lock-free: a registered directory never needs the bank. A
// completion for a directory that already completed also lands in the bank,
// since nothing here remembers completed paths; that is a duplicate report from
// the layer above, and it costs one entry rather than a wrong checkpoint.
func (c *Checkpoint) lookupOrBank(dirPath string, self bool) *dirState {
	if v, ok := c.pending.Load(dirPath); ok {
		return v.(*dirState)
	}
	c.earlyMu.Lock()
	defer c.earlyMu.Unlock()
	if v, ok := c.pending.Load(dirPath); ok {
		return v.(*dirState)
	}
	if c.early == nil {
		c.early = make(map[string]*earlyCompletions)
	}
	e := c.early[dirPath]
	if e == nil {
		e = &earlyCompletions{}
		c.early[dirPath] = e
	}
	if self {
		if e.self {
			c.recordDuplicate(dirPath)
		}
		e.self = true
	} else {
		e.children++
	}
	return nil
}

// EntryDone accounts for one successfully processed non-directory entry (file or
// symlink) in dirPath. When every child and the directory's own apply are
// accounted for, the directory is marked complete and its parent is notified.
func (c *Checkpoint) EntryDone(dirPath string) {
	c.childDone(dirPath)
}

// DirApplyDone signals that the directory's own permission apply succeeded. It
// is one of the two conditions completion requires, and it is not a child
// decrement: see dirState for why the two are counted apart.
func (c *Checkpoint) DirApplyDone(dirPath string) {
	st := c.lookupOrBank(dirPath, true)
	if st == nil {
		return
	}
	if st.selfDone.Swap(true) {
		c.recordDuplicate(dirPath)
		return
	}
	c.settle(dirPath, st, st.children.Load())
}

// ChildDirDone is called when a child directory completes.
func (c *Checkpoint) ChildDirDone(parentDir string) {
	c.childDone(parentDir)
}

func (c *Checkpoint) childDone(dirPath string) {
	if st := c.lookupOrBank(dirPath, false); st != nil {
		c.settle(dirPath, st, st.children.Add(-1))
	}
}

// PendingDirs reports how many directories are registered but not complete,
// and how many unregistered directories have banked completions. Both are
// bounded by work in flight, not tree size; tests use them to prove it.
func (c *Checkpoint) PendingDirs() (registered, banked int) {
	c.pending.Range(func(any, any) bool { registered++; return true })
	c.earlyMu.Lock()
	banked = len(c.early)
	c.earlyMu.Unlock()
	return registered, banked
}

// settle decides whether dirPath is now complete, given the child count a caller
// has just observed.
//
// A negative child count is the duplicate detector. It means more child
// completions arrived than RegisterDir was told to expect, which cannot happen
// from a correct caller and is the one accounting error that loses data rather
// than time. The directory is deliberately NOT completed in that case: leaving it
// incomplete makes the next run re-read it, which is the safe direction, and the
// count is reported so the run does not exit zero on a silent skip.
func (c *Checkpoint) settle(dirPath string, st *dirState, children int64) {
	if children < 0 {
		c.recordDuplicate(dirPath)
		return
	}
	if children != 0 || !st.selfDone.Load() {
		return
	}
	// Both conditions can be observed as met by two different goroutines: the
	// last child and the self-apply can land concurrently and each see the other
	// already done. Exactly one of them completes the directory.
	if st.completed.Swap(true) {
		return
	}
	c.pending.Delete(dirPath)
	c.completeDir(dirPath)
}

func (c *Checkpoint) recordDuplicate(dirPath string) {
	c.duplicates.Add(1)
	c.dupSample.CompareAndSwap(nil, dirPath)
}

// DuplicateCompletions reports how many completion signals arrived for work that
// was already accounted for, and one offending directory.
//
// A non-zero count is an internal error in the layer that reports completions,
// never a property of the tree being repaired. It is surfaced rather than logged
// and forgotten because the failure it guards against — a directory recorded
// complete while a child is outstanding — is invisible in the run's own output:
// the resume skips the subtree and counts the skip as fixed.
func (c *Checkpoint) DuplicateCompletions() (int64, string) {
	sample, _ := c.dupSample.Load().(string)
	return c.duplicates.Load(), sample
}

func (c *Checkpoint) completeDir(dirPath string) {
	c.markComplete(dirPath)
	// Notify parent
	parent := parentPath(dirPath)
	if parent != "" && parent != dirPath {
		c.ChildDirDone(parent)
	}
}

func parentPath(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' {
			if i == 0 {
				return "/"
			}
			return p[:i]
		}
	}
	return ""
}

func (c *Checkpoint) markComplete(dirPath string) {
	h := hash128(dirPath)
	c.mu.Lock()
	c.completions = append(c.completions, h)
	c.mu.Unlock()
}

// ErrBarrier wraps the error a Flush returns when the durability barrier
// fails: the completions were not persisted because the evidence they cover
// is not known durable. The caller that paired the checkpoint with an
// evidence sink classifies that as an evidence failure (its own close will
// report the sink error), not as "the checkpoint went stale on an otherwise
// good run" — a barrier failure is the evidence breaking, and conflating the
// two would print "repair succeeded" over incomplete evidence.
var ErrBarrier = errors.New("checkpoint durability barrier failed")

// SetBarrier installs a durability barrier consulted before completion records
// are persisted: the checkpoint must never record a directory as done before
// the barrier says the evidence for it is durable. A caller pairs a checkpoint
// with an evidence Sink by passing Sink.Sync. With no barrier set behaviour is
// unchanged.
func (c *Checkpoint) SetBarrier(f func() error) {
	c.mu.Lock()
	c.barrier = f
	c.mu.Unlock()
}

// Flush makes the completed directories since the last flush durable, in the
// order the durability invariant requires: evidence first, checkpoint second.
//
// It takes a snapshot of the pending completions under c.mu, releases the
// lock, and runs the barrier (if any) before writing. The barrier is the
// evidence sink's Sync; run.go writes each object's audit record before it
// reports the completion that put it in this snapshot, so the barrier — which
// returns once everything enqueued before it is fsynced — covers exactly the
// evidence for these directories. Workers call EntryDone and DirApplyDone
// while holding nothing but their own atomics, and markComplete briefly takes
// c.mu, so Flush must not hold c.mu across the barrier: a slow sink would
// otherwise stall every completion on the tree. Directories completed after
// the snapshot are left in completions for a later flush, whose barrier will
// cover their evidence.
//
// A barrier error means the evidence for the snapshot is not known durable,
// so nothing is persisted: the snapshot goes back onto completions for a retry
// and the error is returned wrapped in ErrBarrier, which identifies it as an
// evidence failure rather than a checkpoint one. A checkpoint write or fsync error is different in
// kind: those records are gone from the queue and possibly from the file, so
// the first one is latched (ioErr) and every later Flush — and Close — keeps
// returning it, because the file can no longer be trusted for --resume. The
// flusher's timer discards tick errors; the latch is what reaches Close.
// With no barrier set the behaviour is the plain one — write what is pending,
// flush the buffered writer, fsync.
//
// An idle tick (nothing pending, nothing dirty, nothing latched) returns
// without touching the file; a freshly created checkpoint is dirty from its
// header, so its first Flush — usually Close's — syncs it once.
//
// Concurrent Flush calls serialize on flushMu for the whole barrier-plus-
// persist: whichever caller returns first, every completion recorded before
// its call is on disk when it does.
func (c *Checkpoint) Flush() error {
	c.flushMu.Lock()
	defer c.flushMu.Unlock()
	c.mu.Lock()
	snap := c.completions
	barrier := c.barrier
	if len(snap) == 0 && !c.dirty {
		// Nothing to persist; report a latched failure rather than hide it.
		err := c.ioErr
		c.mu.Unlock()
		return err
	}
	c.completions = nil
	c.mu.Unlock()

	if len(snap) > 0 && barrier != nil {
		if err := barrier(); err != nil {
			c.mu.Lock()
			c.completions = append(snap, c.completions...)
			c.mu.Unlock()
			return fmt.Errorf("%w: %w", ErrBarrier, err)
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if len(snap) > 0 {
		for i := range snap {
			c.bufW.Write(snap[i][:])
		}
		c.dirty = true
	}
	if err := c.bufW.Flush(); err != nil {
		return c.latchIOErrLocked(err)
	}
	if err := c.file.Sync(); err != nil {
		return c.latchIOErrLocked(err)
	}
	c.dirty = false
	return c.ioErr
}

// latchIOErrLocked records the first I/O failure and returns it; later
// failures keep returning the first, which is the one that lost records.
func (c *Checkpoint) latchIOErrLocked(err error) error {
	if c.ioErr == nil {
		c.ioErr = err
	}
	return c.ioErr
}

// Close stops the background flusher, flushes (through the barrier path if one
// is set), and closes the file.
func (c *Checkpoint) Close() error {
	close(c.stopFlush)
	<-c.flushDone
	if err := c.Flush(); err != nil {
		c.file.Close()
		return err
	}
	return c.file.Close()
}

func (c *Checkpoint) flusher() {
	defer close(c.flushDone)
	ticker := time.NewTicker(time.Duration(flushInterval.Load()))
	defer ticker.Stop()
	for {
		select {
		case <-c.stopFlush:
			return
		case <-ticker.C:
			c.Flush()
		}
	}
}
