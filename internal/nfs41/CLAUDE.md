# internal/nfs41

Userspace NFSv4.1 client implementing `transport.Transport`. Talks RPC/XDR
directly to a FlashBlade data VIP over TCP — no kernel mount, no cgo, no
subprocess.

## Client lifecycle

`New(ctx, Config)` → TCP dial → `ExchangeID` → `NewSession` → server gate
(impl_id check + attribute fingerprint) → resolve export/target → open remaining pool
connections. Each pool entry gets its own EXCHANGE_ID (FlashBlade allows one
session per client ID — measured, not spec-derived; see `trunkprobe_live_test.go`).

`Close()` is once-only: destroys each session best-effort, closes each TCP
connection, returns same error to all concurrent callers. Close through a
`WithContext` view whose context is already cancelled (`boundClient.Close`)
bounds the DESTROY_SESSION handshake by `cancelCloseTimeout` (5s) and closes the
connection hard: a cancelled run unwinds inside a caller's drain deadline, and
the server may be the one that stopped answering.

`closeWithin` bounds the pool with ONE absolute deadline (`context.WithDeadline`
on the destroy, not per-session timeouts), so a late session gets only the time
remaining. It also refuses to wait on any session's lifecycle lock past that
deadline: each entry is try-locked until the deadline (`lockEntryUntil`), and an
entry still lock-busy then (an RPC parked on a wedged server holds its lifecycle
lock for reading) gets its destroy handshake skipped and its socket force-closed
at the deadline from `poolEntry.connPublished` — a lock-free mirror of `conn`
paired with `closeForced`, which `rebuildEntry` checks after publishing a
replacement so a rebuild racing the close cannot leave a socket owned by nobody.
One in-flight RPC must not keep every other pool socket open past the budget.

## Key types

- **`Client`** (`client.go`): pool of `poolEntry`, filehandle cache, retry
  policy, server gate. Implements `transport.Transport`.
- **`poolEntry`**: one `Conn` + `Session` + generation counter. `lifecycle`
  RWMutex serializes rebuild against operations. Operations on different entries
  are fully independent.
- **`Session`** (`session.go`): one NFSv4.1 session — session ID, slot table,
  channel attributes. `Do()` and `DoFast()` acquire a slot, prepend SEQUENCE,
  send COMPOUND, validate reply, release slot.
- **`slotTable`** (`session.go`): exclusive-ownership slots with condition-wait
  via channel close. `acquire()` increments seqID; `release()` marks available;
  `reclaim()` rolls back seqID on cancelled calls.
- **`Conn`** (`rpc.go`): one TCP connection with record-mark framing, xid
  tracking, concurrent Call(). Reader goroutine dispatches replies by xid.
- **`RetryPolicy`** / **`disposition`** (`errors.go`): three buckets — retry
  (transient), rebuild (session state), fail (real answer). Every operation is
  idempotent, so retry is always safe.

## COMPOUND building

`ops.go` has helper constructors: `OpPutFH`, `OpGetAttr`, `OpSetAttr`,
`OpSetACL`, `OpReadDir`, `OpSequence`, `OpLookup`, `OpGetFH`, `OpPutRootFH`.

`BuildCompound(tag, ops)` tries `fastencode.go` first, falls back to generated
XDR. `ParseCompound(b)` is generated-only (cold path).

Attribute bitmap: `attributeBitmap(bits)` packs RFC 7530 bitmap words.
`EncodeAttrList` / `DecodeAttrList` handle the ordered-concatenation wire format
with no per-attribute delimiters.

## Fast encode/decode

**Why:** generated XDR decoder allocates per 32-bit field via `xdrReadN` →
`bytes.Buffer`. Profile showed 37% in malloc, 22% in xdrReadN. Binary was GC-bound,
not IO-bound.

**`fastdecode.go`**: hand-written cursor-based decoder. Returns `[]fastResult`
aliasing the reply buffer (zero-copy). Handles SEQUENCE, PUTFH, GETATTR,
SETATTR, READDIR. Declines unknown ops → generated fallback. 30x faster on
READDIR, 19x less allocation.

**`fastencode.go`**: hand-written encoder. Handles PUTFH, PUTROOTFH, LOOKUP,
GETFH, GETATTR, SETATTR, READDIR, SEQUENCE. Declines unknown → generated
fallback. Differential test proves byte-identical output.

Kill switches: `fastDecodeEnabled`, `fastEncodeEnabled` (vars, not consts, so
tests can force the generated path).

## Dual decode path

`Session.DoFast()` returns `(fast []fastResult, gen []xdr.Nfs_resop4)` — exactly
one is non-nil. Callers must handle both. `readDirReply` wraps this; `page()`
hides which decoder ran.

`callRefFastGuarded` is the per-object call path (SetACL, GetACL, Chmod, Stat).
It uses `DoFast` and handles both result shapes.

`sessionDo` uses `Do` (generated only) — used by `resolveComponents` and
`GetACLBatch`.

## Retry and recovery (`retryCall`)

Generic over result type (Go 1.21 type parameter). Three recovery paths:

1. **Stale filehandle** (`NFS4ERR_STALE`, `NFS4ERR_BADHANDLE`): caller-supplied
   `recoverStale` re-resolves the path via LOOKUP. Result cached in `fhCache`.
2. **Session fault** (`BADSESSION`, `DEADSESSION`, `BADSLOT`,
   `SEQ_MISORDERED`): `rebuildEntry` — Rebuild session on same connection; if
   connection dead or clientid stale, replace entire entry.
3. **Transient** (`DELAY`, `GRACE`, `RESOURCE`, `RETRY_UNCACHED_REP`):
   exponential backoff, retry same call.

Generation check prevents two failed callers from rebuilding the same entry
twice. Budget caps total attempts.

Shared-lock acquisition on the cancel-aware path is `tryRLockContext`
(session.go): `Session.Do`/`DoFast` and `retryCall` take the lifecycle locks
through it, so a cancelled caller gets `ctx.Err()` instead of parking behind a
rebuilder that holds the write lock across its RPCs. Un-cancelled callers keep
the same exclusion as a plain `RLock`; only the wait becomes cancellable.

`Conn.Call` reports every pre-write failure wrapped in both `ErrNotSent` and the
cause (nil-context, already-cancelled-context, and the dead-connection
registration refusal — whose error matches `ErrConnClosed` too, so a live caller
still rebuilds while the probe knows nothing was sent), so `session.do` reclaims
the slot's reserved seqid instead of releasing it as consumed; a pre-send cancel
must not cost a rebuild.

`classify` keeps one exception to its transport-means-rebuild rule: an error
that wraps `ErrNotSent` AND `context.DeadlineExceeded` but NOT `ErrConnClosed`
is the per-RPC deadline expiring while the call is parked BEFORE sending (slot
wait, lifecycle lock) with the caller still live. The session and connection are
healthy; that classifies `dispRetry`, because rebuilding would tear down working
state to cure a queue — and spend the one-session-per-client-ID limit doing it.

## ProbeTarget (disposable probes, PS-01/#70)

`ProbeTarget` used to return the real target directory (falling back to the export root when the
path did not resolve) because this client implements no OPEN. It now uses the `Mkdir`/`Remove` it
already has to create a disposable probe directory under the resolved target (or export root) with
a collision-safe name (`probeName`, `crypto/rand`-backed, `.permissionreset-probe-<hex>`), and removes it
via the returned cleanup. Any create failure other than a name collision (`IsExist`) fails the probe
closed with an actionable error — it never substitutes a live, existing object; a restored NFS ACL
cannot reconstruct SMB inheritance metadata lost in translation. The collision-retry/fail-closed
policy itself (`probeTargetWith`) takes injectable `resolveDir`/`mkdir`/`remove`/`newName` funcs so
it is unit-tested (`probetarget_test.go`) without a live or fake RPC server.

Removal is licensed by exactly ONE proof: a CREATE reply the client actually
received, which hands the caller the cleanup func. That cleanup runs on a
fresh context bounded by `probeCleanupTimeout` (5s, var) — never the cancelled
run ctx, never unbounded — and is a VERIFIED REMOVE (`removeProbeVerified`):
LOOKUP + GETATTR first, and the REMOVE is sent only when the name resolves to
`NF4DIR`. The received reply proves what existed when the create was answered
and nothing about what answers to the name now: another client can rename the
probe away and plant a file or a symlink in the freed name, and REMOVE has no
"only if this is still the object I created" form. A name that is gone means
"already gone" — the desired postcondition, so cleanup reports nil; a name that
is not a directory is left alone and reported through the warn channel
(`probePathNotDirectoryWarning`) as well as in the error. The LOOKUP/GETATTR
and the REMOVE are NOT atomic, which is accepted because the name carries 128
random bits no third party can target and REMOVE is never recursive: the check
kills the realistic case (an entry that was already something else) and
narrows, but cannot close, the rest. Dropping this gate in favour of "the
reply already proves it" is the regression `probeverify_test.go` pins.

Everything else is AMBIGUOUS — a cancel landing after hand-off, a lost reply,
a connection closed after send, a reply that failed to decode, a retry
answered `NFS4ERR_EXIST` after an earlier ambiguous attempt — and an ambiguous
outcome removes NOTHING, not even lookup-then-remove: with no reply in hand
the client cannot prove whatever now answers to that name is its own, a LOOKUP
proves occupancy never authorship, and deleting somebody else's directory
outranks abandoning litter. Each may-have-landed ambiguous create emits
`possibleLeftoverProbeWarning` through the warn seam — "may have been left
behind by an interrupted probe; it was not removed because it could not be
proven to be ours; delete it by hand if it is an empty directory with a probe
name" — naming the full path. The name's shape (crypto/rand token or
timestamp fallback) changes nothing here. The warning goes to `Config.Log`
(stderr, like every transport message, #47) AND to `Config.ProbeWarnings`:
`internal/run` collects those into `run.Result.ProbeWarnings`, and
`internal/scan` copies them into `Report.Warnings` for EVERY verdict —
cancelled and incomplete included, which is when a probe reply is most likely
to be lost — so the GUI panel and the persisted `last-scan.json` name the
path (`probecleanup_test.go`, `probenotsent_ambiguous_test.go`).

Indeterminacy is a WHITELIST (`requestMayHaveExecuted`): only `ErrNotSent`,
`ErrGarbageArgs`, or a decoded not-executed NFS status (`provedNotExecuted` —
DELAY/GRACE and the other pre-execution refusals) means "definitely did not
run"; everything else, including a reply that failed to decode or an
unrecognized error, means MAY HAVE EXECUTED. A provably-never-sent create
removes nothing AND warns about nothing — the server can hold nothing of
ours. A definitive refusal (a non-collision not-executed status) likewise
neither removes nor claims a leftover; an ordinary `EXIST` collision moves to
a fresh name silently.

`errEarlierAttemptMayHaveExecuted` is STICKY across retries: `retryCall`
re-attaches it (`annotateAmbiguous`) to every returned error once any attempt
was ambiguous — including an exit whose own failure is a truthful `ErrNotSent`
about a later pre-send attempt — and `requestMayHaveExecuted` checks the marker
BEFORE `ErrNotSent`, so ambiguity wins. That is what makes "CREATE executed
with a dropped reply, rebuild succeeded, then a cancel hit while the retry
waited for a slot" still emit the leftover warning instead of silently
skipping it (`probeverify_test.go`). The marker never licenses a removal.

The compound's STATUS is never the whole answer about a CREATE, in either
direction. `mkdir` requires an `OP_CREATE` result answered `NFS4_OK`
(`createResultProvesSuccess`) before it calls a create proven, so a reply that
is complete, decodes and answers `NFS4_OK` overall while leaving that result
out or answered with an error is reported as unproven — an ambiguous outcome to
the policy, which warns and removes nothing. The mirror case is a FAILED
compound that contains a successful CREATE: the trailing GETFH of a mkdir
refused with `NFS4ERR_RESOURCE` or `NFS4ERR_REP_TOO_BIG` names the compound
status while the directory is already made, and both of those statuses read as
proof of non-execution. `retryCall` therefore consults the per-operation
results (`compoundCreatesLanded`) and sets the sticky marker when a CREATE
inside the failed compound succeeded, so the retry's `EXIST` warns about the
path instead of looking like an ordinary collision
(`probecreateproof_test.go`). A request refused against the negotiated
`ca_maxrequestsize` is decided before the writer is handed anything, so
`Session.do` labels it `ErrNotSent` like every other pre-send exit — without
the label the probe policy calls it ambiguous and warns about a directory that
was never sent (`sessionrequestsize_test.go`).

## GetACLBatch and the 4×GETATTR cap

`maxGetAttrsPerCompound = 4` — FlashBlade hard limit, confirmed on S200 and
S500R1. `GetACLBatch(refs)` resolves all filehandles, then chunks into groups of
4, building `N×(PUTFH+GETATTR(ACL))` COMPOUNDs. Uses `sessionDo` (generated
path, not fast), `retryCallOn` for session recovery but no per-file stale-FH
recovery (batch fails as a unit).

## ReadDir

Cookie-chased enumeration with three inline recoveries: `NFS4ERR_TOOSMALL`
(double rd_maxcount), `NFS4ERR_REP_TOO_BIG` (halve rd_maxcount),
`NFS4ERR_NOT_SAME` (restart from cookie 0). `growLimit` tracks the anti-cycle
bound between TOOSMALL and REP_TOO_BIG. Results sorted by name.

READDIR requests `fattr4Type`, `fattr4Mode`, `fattr4Filehandle`, `fattr4FSID`
per entry — filehandle removes LOOKUP from steady state.

## Filehandle cache

`fhCache` is NOT a whole-tree index. Steady state holds export root + target
root only. Stale-FH recovery adds entries; capped at 4096, dropped wholesale on
overflow (roots preserved). Callers pass `Ref.FH` from READDIR — no cache
needed per object.

## Path resolution

`resolvePath` chains from export root FH via PUTFH+LOOKUP+GETFH. Falls back to
per-component resolution from PUTROOTFH when export root is unknown (init only).
FlashBlade refuses cross-filesystem LOOKUP in one COMPOUND — this is measured
behavior, not spec.

## Server gate

Two checks at construction: `isFlashArrayIdentity` (refuses FA by impl_id name)
then the FlashBlade attribute-fingerprint table. `AllowNonPureServer`
overrides both. Platform recorded as `PlatformFlashBlade` or `PlatformFlashArray`.

## Test patterns

**Offline tests** (run in CI, no network):
- `fakeserver_test.go`: in-process NFSv4.1 server. Implements EXCHANGE_ID,
  CREATE_SESSION, SEQUENCE, READDIR, SETATTR, CREATE (NF4DIR), REMOVE, PUTFH,
  LOOKUP, GETATTR, GETFH. Injects faults (DELAY, BADSESSION, TCP reset,
  TOOSMALL, stale FH; `withDropReplyAfter` executes an op then loses its
  reply — `ConsumedReplyDrops` tells a test when that landed). Answers a
  self-contradictory reply on request: `withOmittedResult` runs an op and
  leaves its result out of an otherwise successful COMPOUND, and
  `withContradictoryCreateResult` reports a failure inside the CREATE result
  while the COMPOUND still ends `NFS4_OK`. `ReplaceChild` swaps an entry for
  another object under the same name, which is how a test models the tree
  changing under a client between its proven create and its cleanup.
- `client_test.go` (37 tests): retry, recovery, ReadDir edge cases, Chmod, pool.
- `fastencode_test.go`, `fastdecode_test.go`: differential tests against
  generated encoder/decoder. Byte-identical required.
- `errors_test.go`: disposition classification table.
- `ops_test.go`: EncodeAttrList/DecodeAttrList round-trip.
- `probeverify_test.go`: the proven-create cleanup as LOOKUP+GETATTR then
  REMOVE (a name that is gone is nil; a name that is no longer a directory is
  left alone, warned about and removed by nothing), the non-execution whitelist,
  and the sticky-ambiguity chain from `retryCall` to `probeTargetWith` -- which
  yields the leftover WARNING and never a removal (seam-level, no scheduler
  races).
- `probecreateproof_test.go`: the create proved from the CREATE result and not
  from the compound status -- a reply missing that result, a reply whose CREATE
  contradicts the overall `NFS4_OK`, and a failed compound that really did
  create the entry before a trailing op was refused.
- `sessionrequestsize_test.go`: a request refused against the negotiated
  `ca_maxrequestsize` carries `ErrNotSent`, so it neither warns nor cleans up.

**Live tests** (`*_live_test.go`, gated by env vars):
- `PERMISSIONRESET_TEST_SERVER`, `PERMISSIONRESET_TEST_EXPORT`, `PERMISSIONRESET_TRAVERSE_DIR`
- Protocol probes: COMPOUND shape limits, slot grants, trunk refusal, gate
  fingerprint, GETATTR cap, READDIR bundling, CREATE w/ ACL, cached-size.
- Results recorded in `RFC-Deviations.md` and `COMPATIBILITY.md`.

## Gotchas and invariants

- Every operation is idempotent (SETATTR, GETATTR, READDIR). No OPEN, LOCK, or
  delegations. SEQUENCE.cachethis = false always.
- Reply buffer aliasing: fast-path results alias the connection read buffer.
  Clone before retaining. `ReadDir` clones via `cloneRef`; `getAttributes`
  copies values out of the map.
- One session per client ID on FlashBlade. Pool entries are independent clients,
  not sessions on a shared registration.
- `"." / ".."` entries from READDIR are skipped before cookie bookkeeping —
  os.ReadDir never returns them, so kernel path is structurally immune.
- `fhCache` must not be seeded by READDIR (was the cause of O(tree) memory).
