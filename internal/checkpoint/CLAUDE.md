# internal/checkpoint

Directory-level checkpoint for resume support. SIGKILL-safe, append-only binary file.

## Files

- `checkpoint.go` — Checkpoint type, binary format, completion tracking
- `checkpoint_test.go` — core tests
- `duplicate_test.go` — duplicate completion detection tests
- `load_test.go` — resume-load equivalence with the pre-PS-10 loader (`legacyLoad`), read batching, `BenchmarkResumeLoad`

## Binary format

- 48-byte header: magic "CKPT", version u16, flags u16, 32-byte spec hash, 8 reserved
- Records: 16-byte FNV-128 hashes of completed directory paths, append-only
- On resume: reads records 4,096 at a time (64 KiB), sorts with `slices.SortFunc`/`cmp128` for binary search, truncates any partial trailing record

## Key types

- `Checkpoint` — file handle, buffered writer, completed set, pending map, duplicate detector
- `dirState` — per-directory: children counter (atomic), selfDone flag (atomic), completed guard

## Key functions

- `Open(path, specHash, resume)` — create new or resume existing checkpoint
- `RunHash(specPath, target, protocol, version, excludes)` — SHA-256 binding; change invalidates checkpoint
- `RunHashMode(..., aclAttribute)` — RunHash plus the NFSv4 ACL attribute: the mode token is
  added to the byte stream ONLY when the run is dacl mode, in the fixed-field region before the
  excludes (an exclude string can never reach it), so every acl-mode checkpoint hashes
  byte-identically to earlier releases (`TestACLModeRunHashUnchanged`). A resume across the
  attribute is therefore refused on the hash alone.
- `RegisterDir(dirPath, entryCount)` — register directory with expected child count
- `EntryDone(dirPath)` — one child (file/symlink) completed
- `DirApplyDone(dirPath)` — directory's own permission apply completed
- `ChildDirDone(parentDir)` — child directory completed, notifies parent
- `DirCompleted(dirPath)` — binary search for path in loaded set (resume skip check)

## Completion model (critical)

Directory complete when: children count == 0 AND selfDone == true. These are tracked SEPARATELY:

- `children` atomic counter decremented by EntryDone/ChildDirDone
- `selfDone` atomic bool set by DirApplyDone
- `completed` atomic bool guards the transition so exactly one goroutine fires it

Split tracking is THE defense against duplicate completion reports. With a single counter, a duplicate child drives it to zero early, directory is marked complete while a child is outstanding, and resume skips the subtree silently.

With split tracking, a duplicate drives children NEGATIVE — detected on the spot, directory stays incomplete (re-done on next run), and the run reports it.

## Early child handling

The walk emits a directory's children and the directory itself before it calls RegisterDir, so any
completion (EntryDone, ChildDirDone, DirApplyDone) can arrive first. `lookupOrBank` banks it in
`early` under `earlyMu`; RegisterDir publishes to `pending` and drains the bank under the same lock,
so a completion is never lost between the two. Before PS-11 (#80) early EntryDone/DirApplyDone were
dropped, leaving the directory and every ancestor pending forever. A run always ends with one bank:
the walk root's parent, notified by the root's completion and never registered. `PendingDirs()`
reports both counts for tests.

`SkipCompleted` is the resume `SkipDir` hook: DirCompleted plus a ChildDirDone to the parent, so a
skipped subtree still lets its parent complete.

## Durability barrier (evidence ordering)

A checkpoint must never record a directory done before the evidence records for it are durable
(same rule as the SMB tool's #104). run.go pairs the two with `SetBarrier(sink.Sync)` whenever a
checkpoint and an evidence sink coexist. Completions accumulate in `completions` (guarded by mu),
NOT straight into `bufW`. `Flush`: snapshots `completions` under mu, RELEASES mu, runs the barrier,
then re-locks and writes exactly the snapshot to `bufW` and fsyncs. The barrier must run without
`mu` held — workers call EntryDone/DirApplyDone, and markComplete takes `mu`, so holding it across
a slow fsync stalls the whole tree. Entries completed during the barrier stay pending for the next
flush (the barrier already ran and cannot cover their evidence). A barrier error persists nothing and
returns the error wrapped in `ErrBarrier` (snapshot goes back onto `completions`); run.go matches it
with `errors.Is` and lets the evidence sink's close classify the run (`ErrEvidenceIncomplete`), not
`ErrCheckpointUnflushed`. A checkpoint write/fsync error is latched
(`ioErr`, first one wins): the snapshot it consumed is gone, the timer discards tick errors, so Flush
and Close must keep reporting it — the file can no longer be trusted for `--resume`. `dirty` marks
un-synced bytes (header of a fresh create counts, and every buffered write): Flush's early return
skips only when nothing is pending, dirty, or latched, so idle ticks never fsync (the short-interval
benchmark stays cheap) while a header-only checkpoint is still synced once at Close. The file handle
is the `checkpointFile` interface with a `createFile` var seam for fault injection. Concurrent `Flush`
calls serialize on `flushMu` (whole barrier+persist) — a Flush started while another is in its barrier
returns only after that one's records are on disk; `flushMu` is NOT `mu`, so completions keep arriving.
No barrier set => plain write+flush+fsync.
`Close` runs the same barrier path; run.go defers checkpoint close BEFORE evidence `Sink.Close` so
the final flush barriers against a live sink. `flushInterval` is a var with `SetFlushInterval` (test-only).

## Gotchas

- `hash128` uses two independent FNV-64 hashes (FNV-64a + FNV-64), not a cryptographic hash. Collision probability is acceptable for checkpoint skip decisions.
- Background flusher runs every `flushInterval` (5s default; `SetFlushInterval` overrides for tests), fsync on flush. Close stops flusher and does final flush.
- `parentPath` is string manipulation (finds last `/`), not `filepath.Dir` — no cleaning.
- `DuplicateCompletions()` returns count + first offending path. Non-zero is always an internal error, never a tree property.
- Run binding includes excludes because they change what "complete" means — a directory completed under one exclude set was walked with pruned subtrees.
- `completed` slice is sorted and read-only after Open — no lock needed for DirCompleted.
