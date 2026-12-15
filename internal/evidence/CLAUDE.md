# internal/evidence

Per-object evidence for one run (PS-09, #78): a bounded queue in front of one writer goroutine,
size-bounded shards (optionally gzipped) with a SHA-256 each, and a manifest that says whether the
evidence is complete. Operator-facing description: `docs/evidence.md`.

## Files

- `evidence.go` — `Sink`, `Options`, `Manifest`, `Shard`, profiles
- `evidence_test.go` — fault injection (ENOSPC, short write, sync, close, second-shard failure), cancellation, rotation and digest round-trip, backpressure

## Contract

- `Write` blocks while the queue is full (backpressure; RAM is the queue plus a 1 MiB buffer and
  gzip state, not tree size). It returns false once the sink failed or closed; the caller must not
  make the change that record describes. `internal/run` stops the whole run on the first false.
- Every write, flush, gzip close, `Sync` and `Close` error is checked. The first one fails the
  sink. The shard it happened in is left out of the manifest and its records count as dropped,
  because a reader cannot trust a file whose write failed partway.
- `RecordsSubmitted == RecordsWritten + RecordsDropped` always. `RecordsInFlight` is the subset of
  dropped records that never reached a shard (queued at failure or submitted after).
- `Close(runComplete, reasons...)` drains, closes the last shard, and writes `manifest.json`
  atomically (temp, fsync, rename). Status is `complete` only with no sink error, `runComplete`
  true and no reasons.
- `Open` refuses a non-empty directory, and shards are created `O_EXCL`, so two runs never share a
  manifest.

## Not promised

No per-record fsync. A crash loses whatever sat in the queue and buffers, and every record in a
shard not yet rotated may be unsynced — unless a caller asked `Sync` for a durability barrier and
that barrier had returned. Durable recovery evidence is PS-17.

## Sync (durability barrier)

`Sync()` sends a barrier through the queue: the writer flushes buffered bytes (gzip sync-flush
when compressed, so durable bytes decode), fsyncs the current shard, and answers. Returns after
every record enqueued before the call is durable. Queue FIFO order is the whole guarantee. A
cleanly closed sink returns nil (Close already synced and closed the shard); a failed sink returns
its error, before or after close, never a hang. A `Sync` arriving after Close claimed the queue but
before the writer finished draining waits for the drain (`<-s.done`) and reports its outcome — answering
with the pre-drain nil would let a checkpoint persist completions whose shard fsync then fails.
`internal/checkpoint.Flush` consults it through
`SetBarrier` so a checkpoint never records a directory done before its evidence is durable
(`internal/run/durability_test.go`).

File fsync does not persist the directory entry that names a new shard, so the writer tracks
`dirDirty` (set at every create, including rotations) and fsyncs the evidence directory (`dirSyncFn`,
once per dirty batch) in `syncCurrent` and in `closeShard` — after the shard's bytes sync and before
the barrier ack or the manifest. A directory fsync failure fails the sink like a shard fsync failure.
`dirSyncFn` is an unexported var seam (it aliases `fsync.SyncDir`, shared with internal/partition);
the directory is real even when `Create` returns a fake file. On Windows the flush goes through
`internal/fsync`, which opens the directory with write access for `FlushFileBuffers` — `os.Open`
on a directory gives a read-only handle there; that path has passed the Windows CI test but has
had no native Windows run yet.

## Test seam

`Options.Create` replaces the shard file opener; `internal/run` tests use it too.
