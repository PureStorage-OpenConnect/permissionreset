# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> Issue and pull request numbers (`#50`, `PR #67`) written before the public launch refer to the
> project's earlier private repository. They do not match issues or pull requests here.

## [Unreleased]

### Added

- The build-spec desktop app (`gui/buildspec`, qualification pending) now builds the spec on one
  three-pane screen: it proves safe reads in a test folder you choose (a successful proof creates one
  temporary folder there and removes it; cleanup can fail and is then reported), then reads the settled selection under a valid proof and
  checks each ACL read against that proof, the connection session and the object's file system. The
  step bar is clickable (an enterable step is a button that only moves between screens; a locked
  step says why), Disconnect asks a running Scan or Preview to stop first and refuses during an
  Apply, and the app checks its own local session state when its window regains focus so a lost
  session shows as disconnected. Cancel names the operation it stops once the screen has the run's id, so a
  late Cancel cannot stop a newer one, and a Cancel pressed during the folder check before a Scan
  shows "Stopped before it started" and "Nothing was changed." when the check succeeded (a real
  error from the check is still shown as that error; a stopped Preview shows "Preview stopped"). Closing the window is refused only
  while an Apply owns the operation, which includes saving its report. Live lines show the objects seen so far and their average rate; finished
  reports show objects seen per second (objects taken up for processing, including objects no rule
  matches and symbolic-link entries, excluding excluded paths) and, for an Apply report, objects
  written per second, with comma-grouped counts in a fixed
  format that does not depend on the system locale. The screens were exercised in Node tests with
  a fake DOM and a mock backend and through the Go tests (race detector on Linux; vet for Windows
  and macOS); the code of this revision was built and checked in a native Windows WebView2 window (input injected and UI Automation, no blocker found) and the GUI Go tests passed on Windows. Not yet checked: real mouse and keyboard use, IME, macOS and Linux windows, a measured rate from a real run, and real permission errors or dropped connections during the folder check (both were simulated). Array qualification is still pending.
  Known limits: a reply or event that never arrives (Connect, preview retirement, the final event
  of an Apply or Preview) has no recovery inside the session, and a Cancel pressed just before the
  backend registers the folder check is repeated by id once the scan has one, so the scan can
  briefly start before it stops. A missing folder, a path that is not a folder, or a permission error in
  the folder check shows a general message, with the reason under Details. Details are in `docs/build-spec-gui.md`. CI now vets
  `gui/buildspec` for Windows and macOS, pins Node for the frontend tests and allows 15 minutes
  for them.
- The build-spec desktop app (Stage 3b) now runs the guided linear flow from
  `docs/design-gui-linear-flow.md`: Connect (server, export, uid/gid, and the required folder to
  repair with its whole-export opt-in) → Build spec (two exemplar paths with one-level Browse, a
  mandatory safe-read probe, and an audit-ACE (SACL) refusal offering "Choose different examples"
  or "Save spec for CLI") → Scan → Apply (dry-run preview, then a confirm screen carrying the
  recovery-point and canary acknowledgements, the whole-export acknowledgement, and the
  cannot-undo and other-client disclosures; no Stop in this version, and the window stays open
  until the write finishes) → Verify, with drift requiring a fresh preview and confirmation. Every
  screen is one headline, one sentence, one primary button, and a Details disclosure carrying the
  full report and an approximation of the CLI-equivalent command. The single crowded capture screen
  (tree explorer, inspector, footer toggles, SACL plan view, CLI footer) is removed; the markup now
  lives in a pure renderer (`frontend/screens.mjs`) with a thin controller (`frontend/app.js`), and
  the flow, escaping, confirm-gating and CLI-line rules are tested through node in `go test`,
  including a full mock-driven walk of the journey in `frontend_smoke_test.go`. No live
  FlashBlade run has been made from this build yet; qualification is still pending.
- The Go repair engine (`internal/walk`, `internal/apply`, `internal/run`, and the packages they
  are built from) now builds and vets for Windows in CI as a cross-compile, so a GUI can call
  `run.Run` in-process on a Windows client with the userspace NFSv4.1 transport. There is no
  native Windows run or qualification. On Windows these are refused up front, before any transport
  is created or anything is written: the kernel transport, `--pfind` and the local walkers.
  Owner/group validation is no longer on that list: it reads the object's uid/gid through the
  transport (`transport.OwnerReader`), so it works without a kernel mount and on Windows; on the
  userspace transport the server must report numeric ids. Partitioned runs and evidence output are not refused:
  the partition state directory is locked with `LockFileEx` (`internal/partition` maps a held
  lock to the same contention error the Unix `Flock` produces, so two drivers on one state
  directory are refused with the same message), and the directory flush is implemented on
  Windows (`internal/fsync.SyncDir` opens the directory with write access
  so `FlushFileBuffers` succeeds, where `os.Open` on a directory gives a read-only handle and
  `Sync` fails with an access error). Those implementations have passed the Windows CI tests but
  have had no native Windows run yet.
  Exclude patterns are not on that list: spec exclude patterns and `match.path` rules are now
  matched with slash-path semantics on every platform (the `path` package instead of
  `path/filepath` for every server-side path), because the server paths they match are always
  slash-separated, so `logs/*.gz` is a root-anchored path glob on a Windows client exactly as on
  a Unix one (it used to become `logs\*.gz` there and degrade into a base-name glob, which could
  let an excluded directory be repaired). The same holds for every server path the partition
  handoff and manifests carry: run's handoff descendant check and the partition manifest's root,
  partition paths and job roots are `path` operations, so they name the same directories on a
  Windows client as on a Unix one. The default transport selection is unchanged on every
  platform.

### Fixed

- `--validate` now counts directories it could not read. A directory whose listing fails (for
  example, permission denied) used to disappear from the validation entirely, so every readable
  object could match and the run reported success while a whole subtree was never checked.
  Validation now adds those directories to its error total, prints an
  `Unreadable dirs: N (their subtrees were not checked)` line in the summary, and exits 1.

- NFS ACL decode and encode now refuse a malformed or oversize ACL with a clear error instead of
  allocating from it. A count in the ACL header that the bytes cannot hold (each ACE needs at least
  16 bytes) or that exceeds 4096 ACEs, and a `who` field over 1024 bytes, are refused by
  `DecodeACL`, `SplitACL` and `SplitRaw` before anything is allocated. Before, a corrupt
  `system.nfs4_acl` value claiming billions of ACEs tried to allocate for all of them. A spec whose
  `acl:`/`sacl:` list exceeds the same limits now fails at load, naming the rule, rather than per
  object during the run. No NFS server limit is established; these are safety ceilings.

- `--resume` now refuses a checkpoint made with a different `--one-filesystem` setting. Resuming
  without the flag a run that was started with it could skip directories whose other-filesystem
  children were never walked. A checkpoint written before this binding existed cannot say which
  setting it used, so `--resume --one-filesystem` refuses it with a message saying so; resumed
  without the flag it is accepted as before (the tool version must still match, as always). New checkpoints are always bound. `--partitions`
  runs are covered too: the partition state records the setting and `--resume` refuses a state
  whose saved value differs, so completed partitions are never skipped across a change of
  boundary.

- A checkpoint no longer records a directory as done before the evidence records for it are
  durable. Before, the checkpoint was fsynced every 5 seconds while evidence was fsynced only when a
  shard closed, so a kill could leave a directory marked done with its records lost, and `--resume`
  skipped it. Each checkpoint flush now first makes the evidence sink flush and fsync its current
  shard. Applies to `--evidence-dir` with `--checkpoint`, including `--restore-from`
  (partitioned runs are not separately tested). Offline kill-simulation test; not hardware-qualified (`docs/evidence.md`).

- Partitioned runs refuse a second driver that holds the pre-rename lock. A release from before the
  dot-prefixed state files locked `state_dir/lock`; this one locks `.permissionreset-lock`, and the
  two names did not see each other, so one old and one current binary could run against one state
  directory at once. Taking the lock now also try-locks a *regular* `state_dir/lock` file when one
  already exists (never created; a directory of that name is a partition's own directory) and refuses
  like the new lock when it is held. Best effort: a pre-rename binary started after this one is not
  excluded, so do not mix the two against one state directory (documented in `docs/partitions.md`).
  The legacy `state.json` fallback is stated plainly where it is documented -- it resumes only a
  state the same tool version wrote before the rename, and the refusal message for a state from a
  different release now says the run must be restarted under a new `state_dir`.

- The userspace transport's disposable probe reports ambiguous outcomes and never cleans them up
  automatically. Only a CREATE reply the client actually received licenses the cleanup REMOVE; a
  CREATE the RPC layer proved was never sent (cancel or a dead connection before the record left
  the writer) neither removes nor warns. Everything in between -- a cancel landing after hand-off,
  a lost reply, a connection closed after send, a reply that failed to decode, a retry answered
  `NFS4ERR_EXIST` after an earlier ambiguous attempt -- now removes nothing, not even
  lookup-then-remove, because a name this client generated proves nothing about what answers to it
  now. Each such outcome instead prints a WARNING naming the possible leftover path, to be deleted
  by hand if it is an empty directory with a probe name; a GUI scan carries the line in its report
  under every verdict, cancelled and incomplete included, and the saved `last-scan.json` persists
  it. A cancellation landing in the middle of construction also bounds its session cleanup (a few
  seconds, then a hard connection close) instead of waiting the full RPC timeout on a DESTROY
  handshake to a server that stopped answering -- which could outlast the GUI's whole cancel drain.

- A pre-pass fix path keeps "No rule" apart from "Skipped (already correct)". A directory whose
  first listing fails, whose fix is a no-rule skip, and whose retried listing succeeds reached the
  apply worker as a plain skip, so the summary and JSON counted a never-compared object under
  "already correct". The fix now carries its no-rule verdict through to the worker's counting.

- A failed close of the `--log` file lands in the JSON summary too. The close runs before the
  summary is built, so the file's `exit_code` and the process exit agree; before, a failed close
  raised the process exit from 4 to 1 after the summary had already recorded 4. The raise itself is
  unchanged: a close failure turns a 0 or 4 into 1.

### Added

- A normal `--apply` on an `nfsv4` spec now prints one NOTE before its first object write, after
  every guard that can refuse the run: an ACL written over NFS cannot keep the Windows inheritance
  link, so each object the run writes reads back over SMB protected from inheritance, with explicit
  ACEs (issue #137). Until now only `--restore-from --apply` said so. It prints once per invocation,
  including a `--partitions` run (at the first partition that reaches its writes; an all-complete
  `--resume` says nothing), and not for a dry run, `--validate` or a
  `posix` spec. A documented limit, not a refusal (`docs/limitations.md`). `sweep` prints nothing:
  its trials write only the scratch trees the sweep generates, so it sets the suppression below
  unconditionally.

- `--no-inheritance-note` suppresses that apply NOTE (`run.Config.NoInheritanceNote`), for a target
  that is not shared over SMB, where the lost Windows inheritance link has no effect. It covers a
  normal `--apply`, including a `--partitions` run. The `--restore-from` NOTE is separate: a
  restore run accepts the flag and ignores it.

- Oversized-ACL warning and error text for FlashArray's default 128-ACE limit: FlashArray refuses an
  NFSv4.1 ACL write carrying more than 128 ACEs by default (`NFS4ERR_INVAL`; an array setting can raise
  the limit, Pure support can change it, FlashBlade accepts up to 1820). The tool does not refuse a spec
  whose ACL exceeds the limit, because FlashBlade accepts it: a dry run and `--validate` print one
  `WARNING` per rule whose ACL to write exceeds the limit, naming the rule and its ACE count (a
  DACL-keeping rule counts only the ACEs it knows — its own — so the warned count is a lower bound, and
  the warning says "at least"), and an apply the array refuses reports the path, the ACE count and the
  same advice while keeping the original error findable with `errors.Is`/`errors.As`. Exactly 128 ACEs
  warns nothing; other statuses and smaller ACLs keep the error text they always had. In a partitioned
  run the warning prints once per rule, not once per partition job.
- `match.path` on spec rules scopes a rule to a path relative to the run root (`/`-separated
  globs, `**` as a whole segment spanning depths, `Finance/**` covering the folder and its
  subtree), so one spec and one run root carry several subtree exceptions
  (`docs/spec-guide.md` "Path rules", `examples/smb_departments_path_rules.yaml`). `type`,
  `pattern` and `path` AND within a rule; first match in file order still wins, and spec load now
  refuses the one provable ordering mistake (an earlier literal-prefix `L/**` or `**` rule
  shadowing a later one), naming both rules. Matching is case-insensitive only for `protocol: smb`
  (and always in permissionreset-smb, plans being SMB). Under `--partitions`, paths anchor at the
  manifest `root:`. `build-spec --smb-plan` carries `path` in the plan (older permissionreset-smb
  builds refuse such a plan rather than ignoring the rule); `--sacl-plan` refuses a spec using
  `match.path`; spec JSON carries it both ways. Specs without `path` behave and plan exactly as
  before.
- permissionreset-smb-gui G-1.1 (unreleased, qualification pending): the console is Everpure-branded with Pure Sans embedded in the exe (SIL Open Font License 1.1, files and notice in the repository), the "Copy permissions from…" tab reads tree badges lazily (only rows on screen and one screen ahead) and groups own and inherited entries, a spec preview and **Check target** replace Make spec and Use in Run, the Run tab has a header with Pause for `check` and `validate`, a stepper and tabbed details, and a Results tab reads every record, shows the CLI's `dacl_change` and carries the apply bar (`docs/plan-smb-gui.md` section 7.7, `docs/smb-gui-console.md`).
- permissionreset-smb `--records PATH` on `check` and `apply` chooses the run's record file
  (`--records -` puts the per-object records on stdout, the previous behavior).
- `--restore-from REF TARGET` restores each object's raw NFSv4 ACL from a reference tree (usually a
  snapshot) onto the same relative path, byte for byte and only where it differs, with dry run,
  `--validate`, checkpoint and evidence (#56, `docs/design-acl-restore.md`). Linux, kernel
  transport. An object recreated under the same name since the reference is skipped and named in
  `--log` or on stderr. Known limit, noted on every `--apply`: an object the restore writes reads
  back over SMB with its ACEs explicit rather than inherited, which NFS cannot carry. Not yet
  qualified on hardware.

### Changed

- A real `--apply` without `--compare` prints one extra line in its summary, directly under the
  unchanged `Applied: N` line: `(no --compare: every object is rewritten, including ones already
  correct)`. Without the compare every object a rule covers is written whatever it holds, so
  `Applied: N` on an already-correct tree does not mean N changes. The `Applied:` line itself is
  byte-identical (scripts read it), `--compare` runs print nothing extra, and dry runs and
  `--validate` are unaffected.

- `--validate` that compared no object at all exits 4, a code of its own between success and
  failure. Nothing matched and nothing mismatched -- no rule constrained anything checked, or the
  tree held nothing checkable -- means the tree was never tested, and exit 0 let a script read that
  as an all-clear. Any mismatch, error, interruption or checkpoint problem still keeps its existing
  code, and 4 replaces only a would-be 0; dry runs and `--apply` are unaffected. A partitioned
  `--validate` decides 4 from the aggregate totals, so one partition that compared objects keeps
  the run at 0. The `--json-summary` `exit_code` carries 4 (verification reports `unverified`,
  never `verified`), and the GUI scan shows the same outcome as its own "Nothing compared" verdict
  in its own banner colour, with the report text naming the exit 4 equivalent.
- Apply and dry-run summaries count objects no rule covers apart: the summary now prints
  `No rule: N (no rule covered these)` beside `Skipped: N (already correct)` (only when nonzero,
  as `--validate` prints its `No constraint` line). Such an object was never compared, and earlier
  releases counted it as skipped-already-correct. The JSON run summary records it as
  `objects.no_rule`, and a partitioned run's state and aggregate report carry it per attempt and in
  the totals. The `No constraint` line `--validate` already printed is unchanged.
- Partitioned runs: a manifest no longer refuses partition names that collide with the run's own
  state files. The three files a partitioned run keeps in `state_dir` are now dot-prefixed --
  `.permissionreset-lock`, `.permissionreset-state.json` (with its `.tmp` sibling) and
  `.permissionreset-report.json` -- and a partition name must start with a letter or a digit, so a
  partition directory can never equal any of them, on a case-folding volume included. `lock`,
  `state.json`, `report.json` and their case variants are ordinary partition names now; Windows
  device names (`CON`, `NUL`, `COM1`, ...) stay refused. A plain `state.json` is still read when
  the new name is absent, the next save writes the new name, and the old file is left alone --
  but that fallback only resumes a state written by the *same* tool version before the rename:
  a resume refuses a state from a different version, so a run interrupted by a release upgrade
  is refused with that version message and must be restarted under a new `state_dir`.
- `--restore-from` documents and prints, in one clearer NOTE, that an NFS ACL restore cannot keep the
  Windows inheritance link: written objects are protected from inheritance over SMB, so later
  parent changes do not reach them, with the Windows remedy (reset inheritance; it replaces explicit
  ACEs) in `docs/limitations.md`. Tested on FlashBlade only; the SMB-side fix is tracked in #137.
- permissionreset-smb: `apply` now writes a two-part object (its DACL and SACL both differ) in one
  combined `SetKernelObjectSecurity(DACL|SACL)` call by default, instead of PR #103's opt-in
  `--combined-write`. It passed lab qualification on FlashArray over SMB (#103 at `24345f4`,
  #105 at `cadb7d5`; Q-SACL-COMBINED is resolved for default-on); on a plan with a `sacl:` rule a NOTE
  before any write says so. The encode-fallback path and a non-default `--write-order` are not yet exercised on hardware. The new
  `--no-combined-write` selects the old two-call path,
  which `--write-order` then orders as before (an explicit `--write-order` without
  `--no-combined-write` has no effect and a NOTE says so); `--combined-write` is kept as a no-op
  for compatibility, and `check --no-combined-write` prints the same no-effect NOTE as
  `check --combined-write`. The evidence manifest's `write_mode` records which path ran. DACL-only
  and SACL-only objects are written exactly as before.
- permissionreset-smb: `check`'s and `apply`'s per-object JSON records no longer go to stdout; they
  go to the run's record file (with `check --state-dir`, `records.jsonl` in it; with `apply
  --checkpoint FILE`, `FILE.records.jsonl`; otherwise `permissionreset-smb-<check|apply>-records-<UTC
  timestamp>.jsonl` in the current directory). One writer thread batches the records (1 MiB
  batches, one stream write per batch) and flushes durably, and a checkpoint entry is written only
  after the records it covers are durable in the record file — a fix for the hardware finding that
  a hard kill lost queued records for directories the checkpoint already marked done. A `--resume`
  appends to the record file after cutting a torn last line. A non-resume run refuses an existing
  non-empty record file (exit 2).
- The snapshot runbook and the getting-started guide describe putting back one subtree's ACLs
  (or the whole subtree) from the file system's `.snapshot` directory, for targets on a file
  system that holds other data. Before, the only restore they described rolled back the whole
  file system.
- The subtree restore section now matches a FlashBlade check (Purity//FB 4.8.7): how `.snapshot`
  is listed and named, that the ACL loop drops `ACE4_DELETE_CHILD` from file ACEs (invisible over
  NFS, a changed mask over SMB), a raw-attribute comparison, and which copy tools carry the ACL
  (`cp -a` does, `rsync -aX` does not).

## [0.10.0-rc4] - 2026-11-12

Pre-release, qualified for the same single use as 0.10.0-rc1: a DACL reset on FlashBlade over
NFSv4.1, from Linux, on the kernel and userspace transports. The release notes hold the
acceptance record.

### Changed

- `build-spec` checks that `--probe-dir`, and a separate `--verify-write` scratch, exist and are
  directories (not symlinks) before the audit-bypass proof and before either template is read. A
  missing one is refused with `... does not exist` and a hint to create it; build-spec never creates
  it, so a mistyped path cannot put a new directory in live data. Previously a missing probe
  directory failed inside the proof with a bare `no such file or directory`, and a missing
  `--verify-write` scratch failed only after the templates had been read. The GUI's Capture and
  Verify get the same check on their probe folder.
- The userspace transport's server gate no longer prints a per-connection line saying what it
  checked. Accepted or refused, it now says only whether the server is a FlashBlade. Under the
  unsafe server override, the `WARNING:` line carries an opaque `gate code` that support can
  decode, in place of the raw reading, and a malformed gate reply no longer names the attribute
  it was missing.

### Fixed

- On the userspace transport, the transport's own messages (the session slot grant, the
  unsafe-override `WARNING:` lines) go to stderr only. They were also written into `--log` and
  the evidence record, so a clean userspace run's `--log` was not empty and the evidence held
  lines that are not records (#47).

## [0.10.0-rc3] - 2026-11-10

Pre-release, qualified for the same single use as 0.10.0-rc1. Withdrawn: 0.10.0-rc4 supersedes
it.

### Changed

- The audited-object refusal of a DACL reset no longer says the write "makes FlashArray mark"
  the ACL protected, which read as a claim about the target on FlashBlade too. It names
  FlashArray as the reason and gives both ways out: reset FlashArray objects over SMB, or pass
  `--allow-audited-dacl-reset`.
- The unpreservable-audit refusal (`existing audit ACEs name a principal ...`) lists the
  principals in its own `(who: ...)` and no longer appends the DACL check's text, which said the
  DACL named them.

## [0.10.0-rc2] - 2026-11-10

Pre-release, qualified for the same single use as 0.10.0-rc1: a DACL reset on FlashBlade over
NFSv4.1, from Linux, on the kernel and userspace transports. Withdrawn: 0.10.0-rc4 supersedes
it. 0.10.0-rc1 was tagged and qualified but not published.

### Fixed

- An interrupted run's summary was headed `Complete:` (`Validation complete:` for `--validate`),
  although the run exited 1 and printed `INTERRUPTED:` on stderr. It is now headed
  `Incomplete (interrupted):`, or `Incomplete (stopped making changes after an evidence or log
  write failed):`. Found by release acceptance case L8 on `v0.10.0-rc1`.

## [0.10.0-rc1] - 2026-11-09

First public pre-release. It is qualified for one use: a DACL reset (`acl:` rules, no `--sacl`)
on FlashBlade over NFSv4.1, from Linux, on the kernel and userspace transports. Audit (SACL)
modes, FlashArray, SMB, macOS, Windows capture and the GUI ship in the archives but are not
qualified by this pre-release; see COMPATIBILITY.md. The external-reader trial and the
independent review of the live-read safety work are not done yet, so this is not the self-service
release described in `docs/release-acceptance.md`.

### Added

- `permissionreset` and `build-spec` print a NOTE when the audit-bypass proof passes. It names the
  disposable probe and is printed before the first live ACL read. Before this, a passed proof
  printed nothing, so the run output could not show that the proof ran, or that it ran first
  (#31).

### Changed

- Without `--sacl`, a DACL reset now refuses each object that already carries audit ACEs
  (`ErrAuditedObject`) unless `--allow-audited-dacl-reset` is passed. FlashArray marks the SACL and
  DACL protected (`S:AI` → `S:P`, `D:AI` → `D:P`) on any NFS ACL write, so the audit entries were
  kept but their Windows inheritance was not. A refused object is not written, but on FlashArray
  an object that only inherits still takes its parent's new inheritable ACEs when the parent is
  reset.
- An nfsv4 dry run with `--compare` now prints a NOTE that `--compare` has no effect there: a dry
  run reads no ACL, so objects that already match are counted as applied.
- With `--allow-high-ids`, the FlashBlade high-id WARNING is replaced by a one-line NOTE.

- Renamed the project and its main command from `resetperms` to `permissionreset`. The binary is
  now `permissionreset` (was `resetperms-go`), the command lives in `cmd/permissionreset/`, the
  tuning file is `permissionreset-tuning.yaml`, and environment variables use the `PERMISSIONRESET_`
  prefix. The Go module path is `github.com/PureStorage-OpenConnect/permissionreset`. There is no
  compatibility shim for the old names. Entries below keep the names used at the time.

## [0.9.8] - 2026-10-29

> Release tags drop the `-sacl` suffix from this version on.

### Added
- **Partition manifests for billion-object runs (PS-12, #81).** New `--partitions m.yaml` runs a manifest of disjoint subtrees one at a time, each with its own checkpoint, evidence and error log under the manifest's `state_dir`. An implicit `residual` partition walks the root first and hands off each partition root instead of entering it, so every object belongs to exactly one partition; a root the residual never reaches makes the run incomplete. Overlapping, nested or duplicate partitions, unclean, glob or excluded paths, and (on the kernel transport) symlinked or aliased roots are refused. `--resume` skips completed partitions and resumes the rest from their checkpoints, and is refused if the manifest, mode, tool version, transport or a root's device/inode changed; `--partition NAME` runs only the named ones. Totals are the exact sum of every attempt; an attempt killed before it recorded counts is listed in `uncounted_attempts` and the totals are labelled a lower bound. Measured on 1.1M objects on a lab S200: a single run took 41.7 s and four partitions 41.6 s (median of 3); a SIGKILL mid-partition, `--resume` and `--validate` matched 1,135,010/1,135,010 (`docs/partitions.md`, `benchmarks/partitions-ab-20261029/`). Partitions run serially; concurrency is not supported. Single-target runs and their checkpoints are unchanged.

### Changed
- **Directory listings are read in bounded batches, and checkpoint completion no longer leaks (PS-11, #80).** On the kernel transport each directory is listed 1,024 entries at a time instead of all at once, so one very wide directory no longer dominates memory: walking a single 200,000-file directory peaked at 3.6 MiB of heap instead of 67 MiB, and ran in half the time (no sort). A directory still reaches the apply workers only after its whole listing. Listings are now in filesystem order rather than sorted by name. Fixed in the same audit: a checkpoint completion that arrived before its directory was registered was dropped, so that directory and all its ancestors stayed pending for the rest of the run and were never recorded (a resume redid them, and the root was never written); a resume's skip of a completed subtree did not let its parent complete; and a `--one-filesystem` boundary kept its parent from completing. A listing that fails partway through is now counted as an error rather than silently treated as complete. Bounds and what still grows with depth and subdirectory count: `docs/CHECKPOINT_SCALE.md`.

- **Per-object evidence is sharded, checked, and stops the run when it cannot be written (PS-09, #78).** New `--evidence-dir DIR` writes gzipped record shards (rotated at `--evidence-shard-mb`, default 256) and a `manifest.json` with each shard's SHA-256 and a `complete`/`incomplete` verdict. The JSON summary fills `records` with those shards and adds an `evidence` block. Records pass through a bounded queue, so slow storage slows the run rather than growing memory. Every write, flush, sync and close is checked, `--log` included. On the first failure the run makes no further changes (the walk stops, queued objects are counted as not attempted), lets in-flight changes finish, and exits 1 with the manifest marked incomplete. `--evidence-profile detailed` adds each object's NFSv4 ACL before the write, at the cost of one batched ACL read per object. Measured on 1.1M objects on a lab S200: no elapsed difference outside noise, +4% client CPU for compact and +6% for detailed, 6.6 and 7.7 bytes per object on disk (`docs/evidence.md`, `benchmarks/evidence-ab-20261029/`). Evidence is not a crash-safe journal: it is synced per shard, not per object. `--audit-log PATH` is deprecated: it now writes the evidence directory PATH as one uncompressed shard, refuses an existing file there, and can no longer share a file with `--log`.

### Fixed
- **`generate-tree --transport userspace` resolves the target path on the server and gives its root a safety ACE,** so a test tree generated without a writable kernel mount stays traversable by the running user (#97; the kernel path got the same root ACE in 0.9.7, #96).
- A test that cancels a run mid-way no longer races the evidence writer's buffered flush (#101).

## [0.9.7-sacl] - 2026-10-28

### Changed
- **Set-SaclOnly is strict by default (PS-07, #76).** Any owner, group, DACL (ACE, mask, flags, SID, order, control flags) or `S:P` change across a SACL write is an error and stops the run; writes in flight finish and are checked. FlashBlade's `D:P`-only loss, previously logged and allowed, now needs `-Accept dacl-unprotected` with `-Log`. `-Array FlashBlade` refuses a strict run on a `D:P` root before any write, and `-Summary` writes the policy and counts as JSON. An object whose write trips the stop keeps its new SACL and is counted as `set_then_stopped`, not `set`. Docs now say not to verify DACL flags on FlashBlade with `Get-Acl`, `icacls` or Explorer: they compute `P` and `ID` from the parent rather than reading what the array stores.
- **A DACL reset without `--sacl` now keeps each object's existing auditing, on FlashArray and FlashBlade.** An `acl:` rule with no `sacl:` key used to be refused (`ErrWouldDeleteAudit`) only when the *root* carried audit ACEs, or per object under `--compare`. A subtree with SACLs below a clean root was wiped. Now every object's ACL is read, and the spec DACL is written with that object's audit/alarm entries appended, copied byte for byte. `sacl:` entries still replace them and `sacl: []` still clears them (under `--sacl`). No platform test gates it. An object whose ACL can't be read or parsed is not written, and neither is one whose audit ACEs name nobody or an id ≥ 1e9 (`ErrUnpreservableAudit`). The audit-bypass proof still runs before any live read. `--validate` compares only the DACL for such rules. The run prints `Audit kept: N`, and the JSON summary records `objects.audit_kept`: what was written as NFS shows it, not a read-back and not SMB inheritance state. Cost: one ACL read per object (batched on userspace), and these directories no longer take the fused READDIR+SETATTR write. `ErrWouldDeleteAudit` and `apply.CheckNoAuditACEs` are removed (PS-04, #73).

- **Resume loads the checkpoint in batches (PS-10, #79).** A resume reads 4,096 records at a time instead of one per directory, and sorts with a typed comparison: 1M records load in 0.27 s instead of 1.01 s, 10M in 3.1 s instead of 10.7 s, with the same memory. The checkpoint format is unchanged (`docs/CHECKPOINT_SCALE.md`).

### Fixed
- **The preflight now proves audit-bypass privilege on a disposable probe before reading the live root's ACL.** `CheckKeepDACLTarget` and `CheckNoAuditACEs` both used to read root's live ACL directly, ahead of anything that proved this identity could do so safely; an unprivileged read has been observed on at least one array to empty inherited auditing, which made the very check meant to protect the root's SACL a way to destroy it. `apply.ProveAuditBypass` now runs first, entirely against a disposable probe target, and `runPreflight` fails closed (never reading root) if that proof fails, before either live-root check runs (PS-02, #71).
- **The userspace (NFSv4.1) preflight probe no longer falls back to a live object.** `ProbeTarget` used to return the real target directory, or the export root when that path did not resolve, and `ProbePreflight` wrote and restored a real ACL there -- a restore that cannot reconstruct SMB inheritance metadata an NFS write loses. The userspace transport now creates a disposable probe directory (`Mkdir`/`Remove`, a collision-safe name under the target or export root) exactly as the kernel transport already does with a temp file, and fails before any live-object ACL mutation if disposable probing is unsupported or denied -- it never substitutes a real, existing object (PS-01, #70). A failed cleanup (probe object not removed) is now folded into the preflight's returned error instead of being discarded silently.
- **`--compare`/`--validate` no longer report a false mismatch on `GROUP@` because FlashArray clears the ACE4_IDENTIFIER_GROUP flag when it stores that one well-known who (#87, PS-18).** RFC 7530 §6.2.1.5 defines `GROUP@` as the owning group by definition, so the flag carries no information there; `ACEsEqualIdent`/`ACLEqualIdent` (and therefore `ACLEqual`, which calls `ACLEqualIdent` with a nil resolver) now ignore the `g` flag only when both sides' who is `GROUP@`. A named user or group principal still mismatches on a `g`-flag difference, and this also removes a false `--verify-write` failure on FA for a captured spec that used `GROUP@`. The already-merged 65534-nobody-readback warning (#59) and named-identity comparison (#61) covered the rest of the local 2026-10-17 FA parity plan's items 1–2; this closes the one gap that remained.
- **build-spec's ACL identity summary counts distinct principals, DACL and SACL apart.** It used to count ACEs across both exemplars, audit ACEs included. On FlashBlade, a capture of 3 users and 1 group, with one `EVERYONE@` audit ACE per object, read as 5 numeric users, 2 numeric groups and 2 specials, with none of the specials in a DACL. The summary now prints a DACL line and a SACL line of distinct principals, then each principal with the ACLs it appears in. Alarm ACEs are not counted, since the spec drops them. Numeric ids are labelled as the server returned them, not "unresolved": FlashBlade returns mapped accounts as numbers over NFS. The desktop app's cards follow, with the principal list under them. The spec YAML is unchanged.
- The desktop app's browser mock no longer throws on every render once exports are listed: the frontend stored `Exports()`'s `{exports, supported}` as is but read `list`. The real app never listed exports, because the call ran only before any session existed.

### Added
- **The JSON run summary (schema 2) says what a run proved, and refuses to overstate it.** `--json-summary` gains `run_id`, `accounting` (included, excluded, attempted, succeeded, failed, unverified, `enumeration_complete`), `verification` and `records`. `verification` lists every dimension -- `write_accepted`, `nfs_spec_match`, `smb_descriptor_fidelity`, `sacl_retention`, `effective_access`, `audit_event_delivery` -- with a state (`matched`, `mismatched`, `unreadable`, `not_checked`, `sampled`, `incomplete`), coverage counts, and fixed `proves`/`does_not_prove` text, and derives one verdict. Only `--validate` selects a required check, so a repair run is `not_requested` however clean its writes; an unreadable, incomplete, sampled or unrun required check is `unverified`, never `verified`. `--validate` now counts unreadable objects apart from mismatches. The writer refuses an inconsistent summary, and `summary.Decode` migrates a v1 file conservatively (at best `unverified`). Every v1 field is unchanged. A validate run now keeps only the ten mismatches it prints, not every one (PS-05, #74).
- **The build-spec desktop app covers SACL capture and `--sacl-plan`.** An "Also write the DACL" switch is `--with-dacl`, and it reaches capture and verify-by-replay through `internal/session`. When the exemplars carry audit (U) ACEs, the inspector says whether the spec keeps each object's DACL (`sacl:` only) or replaces it too, and counts the audit ACEs. "SACL plan from spec…" opens a resetperms spec and shows, copies or saves the same JSON as `build-spec --sacl-plan`, naming any `acl:`/`dacl:` rule Set-SaclOnly would refuse. It needs no session. The footer's CLI line follows both. The capture NOTE no longer says the desktop app lacks `--with-dacl`.

## [0.9.6-sacl] - 2026-10-21

### Added
- **`build-spec --sacl-plan SPEC.yaml` prints a spec's SACL plan as JSON** for `tools/set-saclonly/Set-SaclOnly.ps1`, which writes SACLs over SMB. The spec is loaded with full validation. The JSON (`schema: 1`) lists each rule's label, match, `sacl_set`/`keep_dacl`/`has_acl`/`has_dacl`, and its `sacl:` lines translated to Windows audit ACEs (header flags remapped, mask unchanged, SID and SDDL for `EVERYONE@`/`OWNER@`/`GROUP@`), plus the exclude list split into base-name and path patterns as resetperms splits them on Linux. It reads only the spec and refuses any other flag or argument.
- **`tools/set-saclonly/Set-SaclOnly.ps1`, the SMB-side SACL pass, with Pester tests.** It writes only the SACL over SMB, so DACLs written over SMB keep their inheritance and SIDs, which an NFS write-back loses (RISKS.md #11). It moves out of `benchmarks/` and gains two things. *Backup semantics:* every read, write and directory listing goes through a handle opened with backup intent and SeBackupPrivilege, so a directory whose DACL denies Administrators is no longer skipped. *`-Spec`/`-Plan`:* it writes the `sacl:` rules of a resetperms spec and selects each object's rule and excludes as `internal/spec` does, reading the spec through `build-spec --sacl-plan`. A spec with any `acl:`/`dacl:` rule is refused. *Root preflight:* the root is read, set and read back before anything else, so an identity without the array's audit bypass stops there with nothing written. *SACL flags kept:* each object's own `S:P`/`S:AI` is written back, so only the audit ACEs change. A `dacl-unprotected:` summary count covers FlashBlade clearing `D:P` on NFS-reset trees (logged, never restored). Verified live on FA and FB with owner/group/DACL unchanged on every object, and ~11,000 objects/s from one 12-vCPU client.
- **The preflight warns when the array reads a spec principal back as nobody (65534).** FlashArray accepts a `name@domain` with no RFC 2307 uidNumber/gidNumber. It stores the SID, so SMB shows the right account, but over NFS the principal reads back as `65534`: `--compare` rewrites every such object on each run, and an NFS read-and-write-back stores nobody (#50, `benchmarks/dacl-reset-fidelity-20261020/RESULTS-fa.md`). The preflight now writes each distinct spec principal to its probe, reads the ACL back, restores it, and prints a WARNING naming the principals that came back as nobody. The run continues, since the reset itself is correct. `--validate` and dry runs skip the check.

### Fixed
- **`--validate` and `--compare` recognize a principal the array returns by name when the spec gives its numeric id, on clients where sssd uses fully qualified names.** On such a client NSS answers `sacl-map2@example.net` for uid 1000003 and does not resolve the bare `sacl-map2`, so the identity check appended the domain a second time (`sacl-map2@example.net@example.net`) and looked up the bare name. FlashBlade returns numeric spec ids as `name@domain`, so `--validate` reported every correct object as a mismatch and exited 1, and `--compare` rewrote every object on each run; FlashArray did the same for `name@domain` specs. Validate mismatch reports now also name the ACE that really differs, not one that is only the other form of the same identity. Found in the release-candidate regression on FB 4.8.0 and FA lab array A (v0.9.5-sacl is affected).

### Changed
- **Docs no longer say an NFS write-back reorders or merges SMB-written ACEs.** That came from `Get-Acl`, which re-sorts a canonical DACL by SID and merges ACEs for the same SID. A raw `GetFileSecurityW` read of every object in the FlashArray and FlashBlade test trees shows each array keeps the order and every ACE that was written. What does change is real: inherited flags are cleared and the DACL is marked `D:P`. FlashBlade also does not mark SACLs protected by default; `S:PAI` appeared only on trees set up with `Set-Acl` (`benchmarks/dacl-reset-fidelity-20261020/raw-recheck-{fa,fb}-20261021.md` on `test/sacl-unmapped-sid`). The 0.9.4-sacl `--accept-dacl-flattening` entry below is corrected to match.
- `--sacl` help text, the customer README and troubleshooting no longer call SACL mode FlashArray-only: `--sacl` with `acl:` + `sacl:` rules is verified from SMB on Purity//FB 4.8.0 (#50 cell 2). The customer README and troubleshooting now cover the 65534 WARNING and FlashBlade's preflight refusal of a principal with no RFC 2307 id.

## [0.9.5-sacl] - 2026-10-20

### Fixed
- **An apply whose spec names an id ≥ 1,000,000,000 is refused unless `--allow-high-ids` is passed.** A plain `acl:` reset on FlashBlade stored uid 2000000003 and gid 1880600173 as nonexistent `1000000000 + RID` SIDs on all 10 objects, and v0.9.4-sacl only warned and exited 0 (#50, `benchmarks/dacl-reset-fidelity-20261020/RESULTS-fb.md`). The check covers `acl:` and `sacl:` entries, numeric ids and named principals NSS resolves to one, and runs before anything is touched (`ErrHighIDPrincipal`). Dry runs and `--validate` still only warn. Pass `--allow-high-ids` for FlashArray, which is not affected, or for ids that are FlashBlade's own `1000000000 + RID` form of a domain SID (RISKS.md #12).

### Changed
- Docs and the `sacl:` refusal message no longer call audit ACEs FlashArray-only or say a run without `--sacl` is unchecked (README, spec guide .md/.html, limitations, known-limitations). Spotted by the second Windows session.

## [0.9.4-sacl] - 2026-10-20

> **Data-integrity fixes for FlashBlade.** A plain DACL reset deleted SMB-set SACLs on FlashBlade, and an NFS ACL write-back rewrites ids ≥ 1e9 to wrong SIDs (#51, #52). Upgrade.

### Fixed
- **A DACL reset without `--sacl` no longer deletes audit ACEs silently.** FlashBlade multiprotocol file systems return the SACL in `system.nfs4_acl`, as FlashArray does, so an `acl:` write deleted it (10/10 objects on Purity//FB 4.8.0, run reported success). Without `--sacl`, an `acl:` spec is now refused (`ErrWouldDeleteAudit`) when the target root carries audit ACEs, and under `--compare` any object carrying them is refused (#51, RISKS.md #10).
- **A DACL-keeping (`sacl:`-only) write refuses principals with ids ≥ 1,000,000,000.** FlashBlade decodes such ids as `1000000000 + RID` on write, so a real uidNumber that high, or `BUILTIN\Administrators`, came back as a different, unresolvable SID (`ErrSyntheticRangePrincipal`). Named principals are resolved through NSS and checked the same way (#52, RISKS.md #12).

### Changed
- An `acl:` spec that names a numeric principal ≥ 1e9 prints a WARNING at start.
- Docs no longer say FlashBlade has no audit ACEs.

## [0.9.3-sacl] - 2026-10-20

This section also covers the v0.9.2-sacl changes, which had no section of their own.

> **Data-integrity fix.** v0.9.1-sacl and v0.9.2-sacl can silently change Windows DACLs on SMB-written FlashArray data with a `sacl:`-only spec (#48, #49). Upgrade.

### Changed
- **An `--sacl` apply with a `sacl:`-only rule needs `--accept-dacl-flattening`.** FlashArray's NFS view carries no inherited marker, so writing a DACL back stores every inherited ACE as explicit and marks the DACL `D:P`. Effective access is kept, Windows inheritance is not. Without the flag the run is refused before anything is touched. Dry runs and `--validate` are unaffected (RISKS.md #11).
- **SACL mode is opt-in with `--sacl`; `--no-sacl` is removed.** v0.9.1-sacl refused every NFSv4 spec with `acl:` and no `sacl:` key, FlashBlade included, unless `--no-sacl` was passed. Now `acl:` specs run without a flag again, a spec that names `sacl:` (`sacl: []` included) is refused without `--sacl`, and under `--sacl` an `acl:` rule with no `sacl:` key is refused, because on FlashArray that write deletes the object's audit ACEs. Passing `--no-sacl` is now a flag error.
- **The audit-bypass preflight covers `sacl: []`.** A spec whose only `sacl:` keys are empty still reads every object, so apply, `--compare` and `--validate` now prove the bypass for it too, with a placeholder audit ACE on the probe.
- **`build-spec --verify-write` checks audit ACEs per exemplar.** A server that keeps the directory probe's audit ACEs but drops the file probe's now fails verification instead of producing `sacl: []` for files.
- **Release archives include `build-spec`**, and the SBOM covers it. build-spec also prints a NOTE for each `sacl: []` rule it writes.

### Fixed
- **A `sacl:`-only rule no longer silently rewrites DACLs that name unmapped principals.** On FlashArray, every SID with no RFC 2307 id reads over NFS as `65534`. Writing that back, which the DACL-keeping apply did, replaced each such SID with the array's local nobody account, while the NFS view and `--compare` showed no change. Such objects are now refused with `ErrUnmappedPrincipal` and left untouched, and a root or preflight probe that shows one refuses the whole run before anything is written (RISKS.md #11).
- **`build-spec --verify-write` names the audit bypass when it is missing.** A probe write carrying the captured audit (`U`) ACEs that is refused (EACCES/EPERM/NFS4ERR_ACCESS) now says the running identity lacks the array's audit bypass and how to get it, instead of calling the ACL unreproducible by an NFSv4.1 repair.
- **A dry run no longer reads objects under a DACL-keeping (`sacl:`-only) rule.** A dry run, the default without `--apply`, has no audit-bypass preflight, and before Purity//FA 6.12.1 an ACL read without the bypass empties inheriting SACLs. Each such object is now reported as WOULD without being read, and a NOTE says so; use `--validate` to check them.
- `build-spec` puts audit (`U`) ACEs in `sacl:`. By default an exemplar with audit ACEs gives DACL-keeping `sacl:`-only rules (`sacl: []` for an exemplar with none); `--with-dacl` adds `acl:`. Without audit ACEs the output is unchanged. Alarm (`L`) ACEs are dropped with a NOTE. `--verify-write` replays the full ACL and refuses if the server drops the `U` entries. In v0.9.1-sacl the `U` entries landed in `acl:`, which the spec loader rejects.

### Added
- SACL documentation: spec guide section (rule kinds, `S`/`F`, `--sacl`, audit bypass, preflight, limits), FlashArray SACL runbook, `examples/nfsv4_sacl_keep_dacl.yaml`.

## [0.9.1-sacl] - 2026-10-15

Pre-release: shipped without SACL docs, and its `build-spec` fails on a FlashArray exemplar with audit ACEs.

### Added
- FlashArray audit ACEs (PR #42): a `sacl:` spec key for `U` ACEs with the `S`/`F` flags; `U`/`L` are refused in `acl:`.
  - DACL-keeping rules (`sacl:` with no `acl:`): read each object's ACL, keep its `A`/`D` entries byte for byte, replace only the audit entries. Reruns write nothing under `--compare`; `--validate` checks only the SACL.
  - Privilege preflight: refuses to start unless the identity has the array's audit bypass and the array retains the audit ACEs.
  - SACL guard: an `acl:` rule with no `sacl:` key is refused unless `--no-sacl` is passed (replaced by `--sacl` in the next release).
  - `GetACL` sizes and retries once on `ERANGE`.
  - Lab: 1,135,009 objects on Purity//FA 6.12.1 at ~20,500 objects/s (kernel, 64 workers), 0 DACLs changed.
- READDIR+SETATTR fold: append SETATTR to first READDIR page COMPOUND, saving one round-trip per directory (PR #20)
  - 8.3% faster on S500 Purity 4.8.0 (200K vs 185K ops/sec), 5.1% on 4.8.4
  - `ReadDirSetACL` added to `transport.Transport` interface; kernel transport falls back to ReadDir + SetACL
  - Fold activates when: NFSv4, not dry-run, not `--compare`, not `--set-owner`
- Userspace transport for `generate-tree` (PR #23)
  - `planSeedEntries()` generates seed structure in memory — no writable mount needed
  - `--manifest` flag for local manifest output (NFS4.1 client has no OP_WRITE)
  - Path-translation fix: uses `/proc/mounts` resolution instead of naive `TrimPrefix`
- Purity//FB 4.8.4 validation (PR #22): six-phase validation on S500 — protocol probes, functional correctness, kernel+userspace perf, tuning re-sweep, generate-tree regression. No regressions found.
- Tuning re-sweep on 4.8.4: winner shifted to c64/w4096/batch10 (183K ops/sec) from c16/w1024/batch10 (211K ops/sec on 4.8.0, different spec)
- `colossal` scale for generate-tree: 500K copies, 2K seed files, max depth 18

### Fixed
- Staticcheck SA4010: dead outlier collection in userspace generate-tree path

## [0.9.0] - 2026-08-28

### Added
- Userspace NFSv4.1 transport (`--transport=userspace`) with connection pooling, fast encode/decode, and server gate (PR #7)
  - 177K ops/sec at c8 on S500R1 — 1.50× over kernel transport
  - Fast XDR encoder/decoder: 30× faster READDIR decode, 19× less allocation
  - FlashBlade identity gate; FlashArray refused by `eir_server_impl_id`
  - Connection pool with N independent clients (workaround for one-session-per-client-ID limitation)
- Tuning sweeper (`sweep` binary, PR #12): coordinate ascent over 5 transport knobs, probe-first tree sizing, JSONL trial recording
- P1 operability (PR #13): `--json-summary`, enriched run summary, operator plan summary, support bundle, exclude patterns
- Fused pre-pass walk (PR #3): barrier-free parallel top-down directory fix, single-pass convergence
- `internal/run` package (PR #10): shared repair invocation for resetperms and sweep trials
- 4× GETATTR COMPOUND batching for `--validate` under userspace (133–140K checks/sec, up from 98K)
- PGO profile (`cmd/resetperms/default.pgo`) blended from userspace+kernel S500R1 benchmarks
- CI pipeline: gofmt, go vet, staticcheck, govulncheck, test with race detector, 60% coverage floor, CLI smoke tests, arm64 cross-compile
- Phase 2 test expansion: CLI orchestration, walk edge cases, pfind, ACL golden data, ownership ordering, example spec loading, checkpoint corner cases
- Phase 1 exit criteria tests: round-trip apply+validate, exhaustive enumeration count, fault injection
- `COMPATIBILITY.md` with client-a/S500R1 and client-b/S200 tested configurations
- `INSTALL.md` with install, upgrade, downgrade, and checkpoint compatibility instructions
- `CONTRIBUTING.md` with build, test, PR, and PGO update instructions
- `docs/rfc8881-one-session-violation.md`: filing-ready write-up for RFC 8881 §2.10.5 violation
- `docs/spec-guide.md`: spec file guide for Windows-ACL-background operators
- NFSv4-to-SMB rendering verification checklist (internal)
- `docs/CHECKPOINT_SCALE.md`: checkpoint size projections at 100M, 1B, and beyond
- `docs/NAMESPACE_SEMANTICS.md`: exclude, nested mount, rename, and deletion semantics
- `RFC-Deviations.md`: 10 measured protocol deviations across FlashBlade and FlashArray
- `THIRD-PARTY-NOTICES` covering gopkg.in/yaml.v3, golang.org/x/sys, vendored goxdr runtime
- `LICENSE` (Apache-2.0), `SECURITY.md`, release workflow (`.github/workflows/release.yml`)

### Changed
- `--validate` under `--transport=userspace` now batches 4 GETATTR per COMPOUND
- Go test tree generator improved: context-aware cancellation, manifest integrity on partial runs (Issue #15)
- SMB backend rescoped out of scope by design — NFSv4 ACLs authoritative for SMB clients
- DESIGN.md rewritten for Go architecture (fused walk, dual transports, direct setxattr)
- README.md and RISKS.md reconciled with implementation

### Fixed
- Issue #15: `FanOutAndStampContext` and `StampACLsContext` now return `ctx.Err()` after cancellation instead of writing a manifest claiming partial tree is complete
- Issue #16: descriptor exhaustion silently truncating kernel walk (pre-existing, documented)
- `TestConcurrentCallsShareOneWrite` race: forced gather instead of scheduling-dependent assertion
- Pre-pass OOM at 1024 workers from dirent retention (PR #18, 7.2 GB peak eliminated)

## [0.1.0] - 2026-08-27

### Added
- NFSv4 ACL repair via direct `setxattr` with RFC 7530 binary encoding (105K+ ops/sec on FlashBlade S500)
- Userspace NFSv4.1 transport with connection pooling (152K ops/sec, 1.29x kernel transport)
- Parallel walk with fused pre-pass for mode-000 directory recovery
- YAML spec engine with first-match rules, strict validation, and replace semantics
- Directory-level checkpoint/resume for multi-day runs (SIGKILL-safe, zero overhead on first run)
- `--validate` mode for read-only permission checking (98K checks/sec)
- `--compare` mode to skip already-correct objects
- Tuning sweeper (`sweep` binary) for automated transport-tunable measurement
- Go test tree generator (`generate-tree` binary) with 15 ACL scenarios
- CI pipeline: gofmt, go vet, staticcheck, govulncheck, test with race detector, coverage floor, CLI smoke tests, arm64 cross-compile
- Structured JSON summary output (`--json-summary`)
- Support bundle collection (`--support-bundle`)
- Exclude patterns (spec `exclude:` and `--exclude` flag)
- Operator plan summary before apply
- Graceful signal handling with drain and second-signal escalation

### Security
- Non-destructive preflight probe with deferred cleanup
- Traverse-lockout prevention (`CheckTraversePreserved`)
- Symlink detection and skip at enumeration (trusted-tree operating model)
- Dangerous target rejection (`/`, symlink roots)
- `--one-filesystem` traversal boundary
- Strict spec validation at load time (unknown keys, bad modes, malformed ACEs)
- `--apply` flag required; dry-run is the default
- Descriptor exhaustion detection with explicit `ulimit -n` guidance
