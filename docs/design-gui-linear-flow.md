> **DRAFT** design for review. No code yet. Not approved.

# Linear-flow GUI design

A guided, five-step flow for the build-spec desktop app: connect, build the spec, scan,
apply, verify. It replaces today's single-screen capture tool with a step-by-step path that
does the whole job — including apply — using the same engine as the command line.

This document is a design proposal only. It changes no code and no other document.

## 1. Problem

A hands-on run of the current app on Windows against a test export found: one crowded view (connection
form, tree, inspector, toggles, CLI line at once; no obvious start or next); wordy toggle
descriptions; a capture-only flow while the runbook says apply, so the user must leave for
the CLI; and a raw multi-line stderr for a missing-privilege error, with no plain sentence
and no next step.

The goal is a flow a field engineer can follow start to finish, in the app, on both Windows
and macOS, without opening the CLI — and that never claims more about a run than the engine
can prove.

## 2. Review history

- An outside concept/safety review (astra) returned 19 findings and 5 decisions. Every code
  claim was re-checked against the tree before applying.
- All 9 blockers are addressed: preview honesty, explicit repair folder, backend-issued
  confirmation, stop contract, no whole-or-nothing claim, checkpoint identity, probe-based
  capture, verdict-driven transitions, recovery gate on confirm. The 10 should-fix findings
  and the nit are applied throughout.

**Known new engine work required before build:**

1. Bounded cancel: stop admitting new directory repairs, not just new file batches.
2. Preview binding: single-use preview ID plus a cross-process writer lock.
3. Root guard shared: the CLI's whole-server refusal available to `run.Run` callers.
4. Probe-based capture: proof of safe reads before exemplars are read (or a proof-only binding).
5. Structured error reasons: typed refusal/warning codes instead of prose parsing.
6. Checkpoint identity binding: server, filesystem, and credential in the resume key.

## 3. Principles

1. **One primary action per screen.** Secondary options are not buttons of the same size.
2. **Short, plain labels.** "Connect", "Scan", "Apply", "Verify". No jargon in a label.
3. **One line, then Details.** Every screen shows a headline and one plain sentence. Everything
   longer lives behind a collapsed "Details" disclosure.
4. **The engine's verdict drives the unlock, not UI state.** Apply opens only after a scan
   report says so — by verdict, not by "the call returned" (section 4).
5. **Confirmation is a backend authorization, not a frontend state.** The checkbox enables a
   button; a backend-issued one-time preview ID authorizes the write (section 7).
6. **Clear Back and Redo.** Back never discards results and never repeats a write. Changing
   something upstream invalidates downstream results.
7. **Same engine as the CLI.** The GUI calls `internal/run` and `internal/scan` in-process.
   What the CLI refuses, the GUI refuses — including the root guard.
8. **Same on Windows and macOS.** One flow, one set of screens. Userspace NFS 4.1 to
   FlashBlade only. No platform-specific screens or wording in the basic flow.
9. **The GUI never needs the CLI for the basic flow.** The CLI is a reference, behind Details.
10. **Say what is known, and only that.** Counts carry their scope ("so far", "compared",
    "candidates"). No denominator the engine does not have; no promise it cannot keep.

## 4. The flow

A fixed step indicator sits at the top of every screen:

```
1 Connect  >  2 Build spec  >  3 Scan  >  4 Apply  >  5 Verify
```

| Step | Enabled when | Primary action | Success result | Back does | Redo does |
|---|---|---|---|---|---|
| 1 Connect | Always | Connect | Live session on the chosen server and export (no folder yet) | n/a | Reconnect; fresh confirmation after it |
| 2 Build spec | Step 1 done | Read examples, then Use this spec | Both example ACLs shown, the resulting rules shown, spec bytes frozen on accept | Return to Connect | Re-run capture with same marks |
| 3 Scan | Step 2 done | Scan | **Folder to repair chosen here**; one of five verdicts (section 6) | Return to Build spec | Re-run scan, same spec |
| 4 Apply | Last scan verdict = **mismatches, complete** | Preview apply | One-time preview ID, then confirm (section 7) | Return to Scan | Re-run the preview (never a write) |
| 5 Verify | An apply finished | Verify | One of five verdicts; drift needs a **new** preview and confirm | Return to Apply result | Re-run the verify scan |

**Transitions are by report verdict, never by "succeeded" or "comparable":**

- Complete with mismatches → Preview opens.
- All compared objects matched → Done. Nothing to apply; the screen says so.
- Nothing compared → Review scope/spec: return to step 2 or fix excludes, then scan again.
- Incomplete or cancelled → Scan again. **Apply is never enabled on an incomplete result.**
  Known mismatches stay visible on an incomplete report, without unlocking Apply.
- After a partial or stopped Apply → a fresh diagnostic scan first. After Verify finds drift
  → a new preview and confirmation. Back or Redo never repeats a write; the original Apply
  report stays as history.

**Folder to repair.** The operator picks the exact server-side folder on the **Scan** step,
after the examples and their ACLs have been seen (revision 3, section 13). Connect asks only
for server, export, and identity. The folder is never inferred from an exemplar and never
blank: a blank field keeps Scan locked. Repairing the whole export is a separate, deliberate
checkbox on the Scan screen that needs an extra confirmation at Apply (section 12, Q1). The
server root under export `/` is refused by the shared CLI root guard — the GUI calls the same
code, not a weaker copy. Every preview and confirm shows server, export, full folder, and
effective exclusions. v1 sets the engine's one-filesystem mode: nested mounts under the folder
are skipped and listed, not repaired. The folder belongs to the scan, not the connection:
changing it clears Scan, Apply, and Verify but never the spec or the session.

**Invalidation rules.** A downstream result is thrown away when its input changes:

- Editing or re-building the spec clears Scan, Apply, and Verify ("Spec changed. Scan again.")
  and invalidates any pending preview ID.
- A pending preview ID also dies when a new scan starts, on any reconnect, on Back from
  confirm, and on expiry. After any new connection, confirmation is fresh — even to the same
  address. Reconnecting to a **different** server, export, or folder clears step 1 onward.
- A completed Apply locks step 2: the applied spec's bytes are frozen for this Verify.
- Back alone never clears a result. A saved or loaded past report never unlocks Apply; it
  reads as historical.

**Session lifecycle during preview and apply.** The idle timeout is held off for a running
preview, apply, or drain — today only scans get that hold. While a writer owns the single
operation slot, reconnect and ordinary window close are blocked. The UI distinguishes idle
timeout, network loss, stopping, and interrupted/unknown after restart; an old run stays
viewable, never authorized to write.

## 5. Wireframes

Each screen: step bar, headline, one line, primary button, Details. Boxes are illustrative
layout only. All paths, ids, and times are illustrative; no field arrives filled.

**Connect**
```
1 Connect  >  2 Build spec  >  3 Scan  >  4 Apply  >  5 Verify

Connect to your FlashBlade
Connect using this identity and pick the export.

  Server   [ server.example          ]
  Export   [ (v) pick, or type the path ]
  uid      [            ]   gid [            ]   both required

  > Details — transport, auxiliary gids, timeouts

  [            Connect            ]   (primary)
```

**Build spec: pick the examples** (superseded by revision 4, section 14.3)
```
1 Connect  >  2 Build spec  >  3 Scan  >  4 Apply  >  5 Verify

Build the spec
Mark one folder and one file whose permissions are right. Permissions are only read here. The read check creates 1 temporary folder in the test folder and then deletes it.

  Folder   [ /export/projects          ]  (Browse)
  File     [ /export/projects/plan.xlsx ]  (Browse)

  > Details — probe folder, DACL switch, full tree browser

  [        Read examples         ]   (primary)
```

**Build spec: the ACLs are shown before anything continues**
```
1 Connect  >  2 Build spec  >  3 Scan  >  4 Apply  >  5 Verify

These are the permissions you marked
Read with a safe-read proof. Nothing was written to either example.

  FOLDER  /export/projects             FILE  /export/projects/plan.xlsx
  Mode 0770 (read from the server)     Mode 0660
  Owner / group: not shown (see below)
  1 Allow  Owner (owner@)              1 Allow  Owner (owner@)
      read, write, delete, change          read, write, delete, change
      permissions, take ownership          permissions, take ownership
      applies to: this folder, files,      applies to: this file only
      subfolders
  2 Allow  Group (group@) ...          2 Allow  Group (group@) ...
  3 Allow  Everyone (everyone@)  ...   3 Allow  Everyone (everyone@) ...
  (inherited entries are marked)

  The spec will apply:
    Every folder under the folder to repair gets the folder permissions (3 entries).
    Every file gets the file permissions (3 entries).

  > Details — the spec text, ACE lines as stored, CLI equivalent

  [       Use this spec        ]   (primary)    Choose different examples
```

**Scan: choose the folder to repair, then scan**
```
1 Connect  >  2 Build spec  >  3 Scan  >  4 Apply  >  5 Verify

Scan
Checks existing permissions against the spec without changing them.

  Folder to repair  [                       ]  (Browse)   required
  [ ] Repair the whole export (needs an extra confirm at Apply)

  > Details — excludes, full tree browser

  [             Scan             ]   (primary)    Back
```

**Scan running**
```
1 Connect  >  2 Build spec  >  3 Scan  >  4 Apply  >  5 Verify

Scanning /export/projects
Checks existing ACLs without changing them. Creates a temporary test folder.

  Found 12,480 so far

  [           Cancel              ]
```

**Scan result — mismatches**
```
1 Connect  >  2 Build spec  >  3 Scan  >  4 Apply  >  5 Verify

Mismatches found
8,120 objects differ from the spec.
[ Mismatched 8,120 ]  [ Matched 4,360 ]  [ Not compared 260 ]

  Server server.example  Export /export
  Folder /export/projects   Excludes .snapshot, tmp
  Differed at last scan: 8,120 at 09:12

  > Details — sample changes, full report, CLI equivalent

  [         Preview apply         ]   (primary)      Back
```

**Scan result — incomplete (Apply stays locked)**
```
1 Connect  >  2 Build spec  >  3 Scan  >  4 Apply  >  5 Verify

Could not check everything
1 directory could not be read, so its contents were not checked.
Known differences are listed but cannot be applied from this result.

  [ Unreadable dirs 1 ]  [ Known mismatches 8,120 ]

  Known path: /export/projects/secret (contents not checked)

  > Details — full report, CLI equivalent

  [          Scan again           ]   (primary)      Back
```

**Apply preview (dry run)**
```
1 Connect  >  2 Build spec  >  3 Scan  >  4 Apply  >  5 Verify

Preview the apply
Candidates seen: 8,120. A dry run reads no current permissions, so this is
the most that could change, not a write set. Already-correct objects are
skipped at apply; new or changed objects since the scan may be written.

  Server server.example  Export /export
  Folder /export/projects   Excludes .snapshot, tmp
  Differed at last scan: 8,120 at 09:12

  Sample paths (bounded, first 20): plan.xlsx ... (18 more)

  > Details — sample report, CLI equivalent

  [        Continue to confirm        ]   (primary)   Back
```

**Apply confirm**
```
1 Connect  >  2 Build spec  >  3 Scan  >  4 Apply  >  5 Verify

Apply to this folder
Server server.example   Export /export
Folder /export/projects   Excludes .snapshot, tmp

This app cannot undo writes. Written objects can lose SMB inheritance.
Another client can still write to this folder while this run goes.

  [ ] I have a verified snapshot or other recovery point for this file system.
  [ ] I ran a canary subtree and checked it from a client.

  [       Apply to this folder       ]  (needs both boxes)   Back
```

**Apply running, then stopping**
```
1 Connect  >  2 Build spec  >  3 Scan  >  4 Apply  >  5 Verify

Applying to /export/projects
Writing ACLs. A completed ACL write is not rolled back by Stop.

  Written 3,210 so far

  [            Stop               ]   (offered only once bounded stop exists — Q2)

  — after Stop —
Stopping — writes may still finish. Already-started writes complete. The run
stays active until workers, the walk, and the checkpoint file have returned.
  Written 4,020 so far
```

**Apply result**
```
1 Connect  >  2 Build spec  >  3 Scan  >  4 Apply  >  5 Verify

Applied
8,120 objects written. 4,360 already matched and were left alone.
[ Changed 8,120 ]  [ Already correct 4,360 ]  [ Errors 0 ]

  Resume file: reliable

  > Details — sample log, checkpoint file, CLI equivalent

  [           Verify              ]   (primary)
```

**Verify result**
```
1 Connect  >  2 Build spec  >  3 Scan  >  4 Apply  >  5 Verify

All compared objects matched
After the apply, every compared object matches the spec.
[ Matched 12,480 ]  [ Not compared 260 ]

  Warnings (1)
   A temporary test folder may remain: inspect the reported path.

  > Details — full report, CLI equivalent

  [          Done                 ]   (primary)      Back
```

**Error state (missing privilege)**
```
1 Connect  >  2 Build spec  >  3 Scan  >  4 Apply  >  5 Verify

Can't write audit permissions
The identity you connected as is not allowed to write audit entries here.
Ask your FlashBlade administrator to grant audit access for
/export/projects, then reconnect and run this step again.

  > Details — full technical message, runbook

  [            Back             ]
```

## 6. Verdicts

Scan and Verify show the **same five verdicts** — Verify is a scan after a write, not a
different claim. Counts sit under the headline; warnings sit in one **Warnings** block. Every
verdict, including the green one, carries the probe-cleanup warning when cleanup is not
confirmed: **"inspect the reported path"**, never an unconditional "delete it".

| Verdict | Headline | Counts shown | CLI equivalent exit |
|---|---|---|---|
| All compared objects matched | All compared objects matched. | Matched N, Not compared N | 0 |
| Mismatches | Some objects differ. | Mismatched N, Matched N | 1 |
| Nothing compared | Nothing was checked against the spec. | Enumerated N, Not compared N | 4 |
| Incomplete | Could not check everything. | Unreadable dirs N, Object errors N | 1 |
| Cancelled | Scan stopped. | Found so far N | 1 |

- **Not compared** counts objects the run saw but did not check: no-rule objects, excluded
  paths, symlinks, unreadable objects. "All compared objects matched" never says "every object
  matched"; a partially constrained spec can land on all-match, and Details explains that
  structural NFS agreement proves neither effective access nor SMB fidelity.
- **Nothing compared** is a warning style, never a green result — the exit-4 case. It also
  covers a tree with nothing checkable.
- **Incomplete** lists unreadable-directory **count and known paths**, never estimated
  descendants. Progress shows **"Found N so far"** — the engine enumerates; it has no total.
- Exit codes are labelled **"CLI equivalent"**: a GUI cancel can downgrade a result the CLI
  would report differently.

**Apply result verdicts** are separate, because apply writes. Repair outcome and checkpoint
trust are **two independent lines** — "Applied; resume file unusable" is not "Partly applied":

| Repair verdict | Headline | Counts | CLI equivalent |
|---|---|---|---|
| Applied | Objects updated. | Changed N, Already correct N | 0 |
| Applied, with errors | Applied, with errors. | Changed N, Errors N | 1 |
| Nothing to change | Already correct. | Already correct N, Not compared N | 0 |
| Stopped partway | Stopped partway — scan again. | Written N (never "Remaining N") | 1 |

Beside it, a **checkpoint trust** line: "Resume file: reliable" or "Resume file not
reliable — do not resume. Scan again." (CLI code 3 means the repair itself succeeded and only
the checkpoint close failed; a failed repair or a cancel outranks it.) The checkpoint flushes
periodically and once at close, not per object, so the GUI never presents the file as an exact
record of the last second; a known flush failure disables resume even on a clean repair.

## 7. Apply in the GUI

Apply is new for the GUI. It uses `internal/run` with `Apply: true` and `Compare: true` — the
same code the CLI runs — so objects that already match are skipped rather than rewritten.

**The preview counts candidates, not a write set.** Before any write the GUI runs the engine
dry (`Apply: false, DryRun: true`). A dry run on this transport reads no ACLs, so the count
is an **upper bound on what may be written**, not a prediction: already-correct objects count
as candidates, and real Apply then skips what already matches because it runs with Compare.
The screen says **"Candidates seen"**, shows **"Differed at last scan (timestamp)"** as its
own line, and states that **new or changed objects under the folder may be written**. The
confirm button names the **folder**, never a count ("Apply to this folder"). Capping writes
at exactly the reviewed objects needs an enforced, reviewed per-object plan — engine work
that does not exist (Q1).

**Preview binding: confirmation is backend-issued.** The write is authorized by a
**single-use preview ID** the backend issues when the dry run completes, bound to the
immutable spec bytes, the target identity (server, export, folder), the effective credential,
the run options, the connection generation, and the scan id. The backend consumes it
atomically; `StartApply` takes the ID and **no** spec, root, or options, so nothing can be
swapped after the operator read them; invalidation rules are in section 4. One operation slot
per machine, under a cross-process writer lock covering overlapping GUI runs. A local lock
cannot exclude another client, so the confirm screen discloses **"another client can still
write to this folder"**; the runbook keeps the quiet-tree requirement (Q3).

**Stop semantics during apply.** Today, cancelling stops new file batches but the walk keeps
repairing directories while it drains — Cancel cannot honestly be offered as a safety control.
v1 offers Stop only after the engine gains a **bounded stop**: stop admitting new directory
repairs as well as file batches (section 2, item 1). Until that lands, Apply runs without a
Stop button (Q2). When Stop is offered: show **"Stopping — writes may still finish"** until
workers, producer, and checkpoint close all return; keep the run active on drain timeout;
never show "Remaining N" — the counter does not prove what changed. The honest guarantee is
narrow: **a completed ACL write is not rolled back by Stop.** One accepted write does not
leave a half-written ACL, but a lost reply is not proof that nothing changed.

**ACL-only v1.** v1 writes DACLs. An imported spec with owner/group rules is refused before
the walk with a plain sentence, and no ownership rule is generated: ownership is not one
action — the tool writes the ACL, then chowns, and a failed chown can leave the ACL changed
while the object reports an error. Audit (SACL) rules are out the same way (Q6). No screen
ever shows an owner/group change.

**Recovery gate.** There is no GUI undo. The field runbook requires a verified snapshot and a
canary before a production apply, and NFS ACL writes can turn inherited SMB entries explicit
and protected even when Verify passes — the restore path is separate, Linux/kernel-only,
restores reference ACLs but not ownership or SMB inheritance links, and is not release-
qualified. So the confirm screen, not Details, carries **"This app cannot undo writes.
Written objects can lose SMB inheritance."** plus acknowledgements for a verified recovery
point and a checked canary. The app never promises a restore reverses every effect.

**Checkpoint and resume.** The engine's resume key hashes the on-disk spec bytes, the target
**path**, protocol, tool version, excludes, and one-filesystem — **not** server, export,
filesystem identity, or credential; the same path on a second array can match. A matching
checkpoint is therefore not proof of a matching tree. v1: before the first write the GUI
saves a **private run record** (server, export, filesystem identity where obtainable, frozen
spec copy, options, run id) beside the checkpoint. On restart it reconnects, verifies server,
filesystem, root, and options against that record, then offers **"Resume interrupted run"**
or **"Start fresh"** — either way with fresh confirmation. A run is never resumed just
because a file exists. If identity or checkpoint trust is unknown, resume is refused and the
tree gets a full fresh scan. Shipping Resume at all is the maintainer's call (Q5): defer it until the
engine binds identity into the checkpoint.

**Guards, structured.** The engine's refusals arrive as typed reasons (new engine work —
section 2, item 5), and the GUI maps each to a sentence. Four classes:

*Pre-walk refusals* (nothing is read or written; scan and apply alike):

| Guard | What it refuses | GUI handling in v1 |
|---|---|---|
| Root guard | Whole-server root (`/` under `/`) | Refuse; same code as the CLI (shared — new work) |
| Invalid exclude | A malformed exclude pattern | Refuse before the session is used; say which pattern |
| Traversal lockout | A repair that would lock the running identity out of its own path | Refuse with the reason |
| `sacl:` without SACL mode | Any spec naming audit rules | Refuse: "Save spec for CLI" or rebuild (Q6) |
| Ownership rules | Any imported spec setting owner/group | Refuse before the walk (ACL-only v1) |
| Product gate | A non-FlashBlade server this transport rejects | Refuse at connect with the reason |
| FlashArray high-id rule | Id at or above 1,000,000,000 | Refuse; never add the override flag (section 8, example 6) |

*Per-object refusals* (that object errors; the run continues unless it is preflight):

| Guard | What it refuses | GUI handling in v1 |
|---|---|---|
| Audited-DACL reset | Replacing the DACL of an object that carries audit ACEs | Refuse **before compare**, per object; counted, listed in the sample |
| Failed ACL read/parse | An object whose ACL cannot be read or understood | Object error; keeps the result Incomplete |
| Unmapped / synthetic-range principal | A name the array cannot resolve on write | Per-object refusal, typed reason |
| Oversized ACL | A replacement the array may reject | Per-object error with the array's message |

*Advisories* (warnings; never silent, never blocking by themselves):

| Advisory | Truthful scope | GUI handling |
|---|---|---|
| Very large ACL (>128 ACEs) | A dry-run/validate **advisory** about one array family's default limit — not proof this array accepts the write | Warnings block |
| Probe cleanup uncertain | The temporary test folder's removal cannot be confirmed | Warnings block on **every** verdict: "inspect the reported path" |
| Unmapped read-back | A principal reads back as nobody after write | Warnings block, with the path |
| SMB inheritance | Writes land as explicit ACEs; see recovery gate | Confirm screen, always |

*Out of scope in v1* (SACL-mode and override guards the GUI never reaches): missing `sacl:`
key, DACL-flattening (`--accept-dacl-flattening`), empty-DACL-keep, unsafe preserved
principals, `--allow-high-ids`, `--allow-audited-dacl-reset`.

The rule for all of them: **the GUI refuses and says why. It never silently adds an `--allow`
or `--accept` flag.** In v1 no override is offered at all; a later one lives behind Details and
needs its own separate confirm. Scan reports keep a bounded sample of problem lines, not a
full log; that is stated, not hidden (section 9).

## 8. Errors

Every error follows one pattern: **one plain sentence + one suggested action + full text
under Details.** Actions match the failing stage — not one button for everything.

**1. Audit-bypass proof, three stages, three sentences** (each with its own action):
- Could not create the probe: "The app could not create its test folder in <path>." →
  "Check write permission there, or point the probe at another folder you own."
- Write refused: "The identity you connected as is not allowed to write audit entries on
  this export." → "Ask your FlashBlade administrator to grant audit access for this folder,
  then reconnect." The identity here is the uid/gid you entered plus the export's server-side
  settings — a **server-side** remedy, not a client permission; the exact grant wording is
  **TO CONFIRM with the engineering owner** before this ships.
- Accepted then dropped: "The array accepted the test audit entry and then did not keep it."
  → "Check the export's audit settings with your administrator." Not a "Back to Scan" case.

**2. Connection lost.** Four honest shapes: idle timeout ("The connection closed after 15
minutes without activity — reconnect; your fields are still filled in."), network loss ("The
server stopped answering mid-run."), stopping (a writer still draining — the run is active),
and interrupted/unknown after restart ("A run was interrupted before this app closed; the
tree is unknown until you scan."). No finished result is lost.

**3. Server unreachable.** "server.example did not answer." → "Check the address and your
network, then try again. If the address is right, the export may be offline." Details: the
transport error, port, retry counts.

**4. Unreadable directory during scan.** "One directory could not be read, so its contents
were not checked." → "Confirm you have read access, or exclude it, then Scan again. The run
is not clean until every directory can be read." Details: path, error, directory count only.

**5. Nothing compared.** "No object matched a rule, so nothing was checked." → "Check that
the spec applies to this folder and file type, or that the folder has objects to check, then
Scan again." Details: rule count, enumerated count, the CLI exit-4 note. Warning style.

**6. High-id principal refused.** "FlashBlade can write this ACL principal as a different
SID. Use a verified mapping below 1,000,000,000." → "Rebuild the spec from an exemplar that
uses a resolvable account, or fix the id mapping on the directory side. The app will not
force this through." Details: the guard's text and the count of offending ids. The GUI never
suggests switching array models — this transport rejects the other product — and never adds
the override flag.

**7. Exemplars carry audit ACEs at Build spec.** "These examples carry audit (SACL) entries,
which this flow cannot scan or apply." → "**Save spec for CLI** or **Choose different
exemplars**." The app never silently strips the audit entries from the generated spec.

## 9. What is removed or hidden from today's UI

Grounded in what `index.html` and `app.js` render today (rail, explorer, inspector, titlebar,
footer, cliline). Each item: **removed**, **behind Details**, or **kept**.

| Today's control | Decision | Where it goes |
|---|---|---|
| Titlebar "SACL plan from spec…" button | Removed in v1 | SACL is out of the linear flow (Q6) |
| Rail transport selector (kernel / userspace) | **Restored (fixed)** | Connect > Details shows "Userspace" as the only choice, with the reason (revision 3) |
| Server, Export, uid, gid fields | Kept | Connect screen |
| **Scan root field** (today inside the scan panel) | **Promoted** | Scan step: "Folder to repair", required before Scan (revision 3: not on Connect) |
| **Load file** (spec chooser) | Kept | Build spec > Load file (imported specs in v1? — Q4) |
| **Use captured** | Kept (implicit) | The captured spec is the default active spec |
| **Extra excludes** | Kept | Scan > Details; shown expanded on preview/confirm |
| Auxiliary gids; Advanced (rpc-timeout, retry-budget, retry-base-delay) | Behind Details | Connect > Details |
| Explorer full directory tree + filter box + breadcrumb | **Restored behind Details** | Details > "Browse the full tree": tree, filter box, breadcrumb; its pick fills the focused path field (revision 3). Default is path fields (Q7) |
| Folder / file mark slots | Kept (simplified) | Build spec, two path fields with Browse |
| Inspector spec block (Copy/Save) | Kept (simplified) | Build spec result; Capture returns YAML, Save is a separate action, and the applied run freezes its own copy |
| Inspector SACL plan view | Removed in v1 | Q6 |
| Inspector scan panel + verdict banner | Kept | Becomes the Scan and Verify result screens (section 6) |
| "Verify by replay" toggle | Kept (renamed) | Build spec's mandatory **probe folder** — the safe-read proof is no longer optional |
| "Also write the DACL" toggle | **Restored, disabled** | Build spec > Details; disabled with the reason "Audit entries are not supported in this version" while SACL is out (revision 3) |
| "Read without proof" toggle | **Removed in v1, Details included** | An unproven exemplar read can empty inheriting audit; no override in the basic flow |
| Footer output-file note ("never overwrites") | Kept (moved inline) | Build spec Save row |
| Footer scratch-path picker | Merged | It becomes the probe-folder field |
| Footer run hint | Removed | Replaced by the step indicator |
| Footer CLI line (cliline) | Behind Details | Every screen > Details (Q8). **New work:** today's formatter builds POSIX-quoted capture/plan strings only; shell-appropriate rendering per platform does not exist yet |
| Inspector "Open runbook" button | Kept | Errors > Details |
| Error "fix" quick actions | Behind Details | Errors > Details |
| Log view (`Logs`) | **Restored** | Every screen > Details > "Logs": the session log, refreshed live (revision 3) |

Where a decision is not yet firm it appears in section 12. Reports and history are keyed by
**run id + spec digest**, not one "last result" file: a report loaded from disk reads as
historical and can never unlock Apply (today's single `last-scan.json` gets a per-run store;
new work). Samples are bounded; a "full log" is promised only once a defined evidence sink,
space policy, and failed-persistence handling exist.

## 10. Cross-platform notes

- **Windows and macOS are identical.** Same screens, order, wording, verdicts. No per-platform
  layout branch.
- **"Connect using this identity."** That phrasing, not "Sign in": this is a credential the
  app sends, not an interactive login.
- **uid and gid are required fields** on both platforms — a **GUI policy**, not a protocol
  requirement. Go validates both as unsigned 32-bit decimal; anything else keeps Connect
  disabled. Wireframe ids are illustrative; no field ships with a default.
- **Auxiliary groups differ by platform; Details says how.** macOS can use the process
  credential, including supplementary groups; Windows has no usable process uid/gid and needs
  the typed pair. The basic flow never silently mixes the two.
- **Export discovery needs a connected session and may be unsupported** on some servers; the
  Export field always accepts a typed path as well.
- **Keyboard.** Tab reaches fields in visual order; Escape closes a Details disclosure or
  dialog. **Enter is not a page-wide shortcut**: it never activates a button, so a repeated
  Enter cannot land on a destructive action. On confirm, focus starts on the heading or Back,
  never on Apply; Apply needs deliberate activation of the focused control, keyboard included.
- **Confirm resets.** The acknowledgement boxes clear on every entry to the confirm screen.
- **Accessibility.** Real labels; visible focus ring; verdict colour paired with icon and
  text; Details is an accessible region; step, disabled reason, and verdict are announced to
  screen readers; text scales with the OS.

## 11. Engineering impact

**New Go bindings needed** (none of the apply set exists today; `app.go`/`scan.go` bind
Connect/Exports/ListDir/Capture/Verify/Save*/SaclPlan/ChooseScratch/ChooseSpec/Disconnect and
StartScan/CancelScan/LastScan, plus Logs/Capabilities already present):

- `PreviewApply(req)` — dry run; returns **candidates** count, a bounded sample, and a
  **single-use preview ID** bound to spec bytes, target, credential, options, connection
  generation, scan id.
- `StartApply(previewID)` — consumes the ID atomically; takes no spec, root, or options; runs
  `internal/run` with `Apply: true, Compare: true`; streams progress; writes the checkpoint
  and the private run record; honors the bounded cancel contract.
- `CancelApply()` — requests the bounded stop; reports "stopping" until producer, workers, and
  the checkpoint close return.
- `LastApply(runID)` / per-run report store — history keyed by run id + spec digest.
- A typed guard/error channel carrying structured refusal and warning reasons.

**New engine work (blocks build):** the six items in section 2 — bounded cancel, preview ID
plus writer lock, shared root guard, probe-based capture (or a proof-only binding; the
existing Verify-with-scratch path is the starting point), structured error reasons,
checkpoint identity binding. `--restore-from` is not wired into the GUI at all in v1.

**Changed, not reused unchanged:** session lifecycle (idle expiry held for preview/apply/drain;
reconnect and window close blocked while the slot is held) — today's protection covers scans
only. `internal/run`, `internal/scan`, and capture are otherwise reused as is.

**Needs a safety review before build:** every apply binding (it writes); the confirm gate (no
fire without a backend-issued, unconsumed, unexpired preview ID plus both acknowledgements);
guard surfacing (no auto `--allow`/`--accept`); resume keying (identity-verified or refused).

**Test plan (offline, no array):** drive the **real `run.Run`** through a recording transport
with real checkpoint I/O — not canned verdicts. Cases: an already-matching ACL (candidate in
preview, skipped at apply); an audited object (refused before compare); an unreadable subtree
(Incomplete, Apply locked); a tree change after the preview (candidates disclosed, compare
skips); the same path on a second server (run record refuses resume); a stale or double
confirm (second fails); cancel during directory repair (bounded stop holds); a checkpoint
close failure alongside a cancel; the restart-resume prompt cycle. Plus mapping tests:
verdict-to-headline, CLI-equivalent codes, confirm-gate refusals, invalidation (spec edit,
reconnect, Back, new scan, expiry), history isolation. **Production must fail visibly without
the Go bindings** — today the frontend silently falls back to a mock engine; that fallback
ships only behind a developer flag.

**Qualification: pending.** No release evidence until the exact Windows and macOS artifacts
run natively against FlashBlade — SMB read-back included wherever inheritance is claimed.

## 12. Open questions / decisions for the maintainer

1. **Scope of consent.** Approve a **live subtree** with advisory counts (what this draft
   assumes: candidates + "differed at last scan" + disclosed drift), or fund an **enforced,
   reviewed per-object plan** capping writes at exactly what was shown? Is whole-export Apply
   allowed? **Recommendation:** live-subtree consent for v1; whole-export behind its own
   extra confirm; the enforced plan is separate future engine work.
2. **Cancel contract.** Require the bounded-stop engine work before shipping any Stop button,
   or ship Apply now with the honest drain behaviour disclosed? **Recommendation: require
   bounded stop**; until then Apply runs without Stop, and the UI says so.
3. **Recovery gate evidence.** Two acknowledgement boxes, or recorded evidence (snapshot
   name/time typed, canary run id picked from history)? **Recommendation:** checkboxes for
   v1; keep the runbook's quiet-tree requirement and the confirm-screen disclosure.
4. **v1 inputs.** Generated DACL-only specs only, or imported specs too? **Recommendation:**
   generated DACL-only in v1; safe probe mandatory; no SACL, no ownership rules, no
   unproven-read override. Imported specs wait until Q6's scope question has an answer.
5. **Resume in v1?** **Recommendation: defer** resume until the checkpoint binds target
   identity; an interrupted run means full re-scan and a fresh apply with Compare, which
   converges without trusting a key that does not include the server.
6. **Are SACL specs in v1?** Today a `sacl:` spec is not scannable and shows as incomplete.
   **Recommendation: out of v1**: refused at Build with "Save spec for CLI" or "Choose
   different exemplars", never silently stripped; SACL stays on the roadmap. Confirm the
   scan-`sacl:` gap with the engineering owner.
7. **Does Build spec stay a full tree browser, or become path fields with optional Browse?**
   **Recommendation: path fields with Browse.** The full tree is a large part of today's
   crowding and is not needed for a two-exemplar capture.
   **Superseded by revision 4 (section 14):** the tree is the center of Build spec, and the
   selected object's ACL and owner/group show beside it.
8. **Keep a CLI-equivalent line behind Details?** **Recommendation: yes,** with two honest
   labels: it is the capture/plan command (POSIX-quoted today), and shell-appropriate
   rendering per platform is new work. Details only.

## 13. Revision 3: order of the flow and what the operator sees (maintainer feedback)

The first run of the linear flow worked end to end. Two flow problems and one omission came
back, and this revision answers them. The flow itself (five steps, verdict-driven transitions,
the apply gate, the recovery gate) is unchanged.

**13.1 Folder to repair moves from Connect to Scan.** Connect asks for server, export, and
identity only. The folder is chosen at the Scan step, after the examples were seen. Effects:
the flow target is `{server, export}` after Connect; `folder` and `wholeExport` live on the
scan input; a changed folder clears Scan, Apply, and Verify, not the spec and not the session.
Because the probe folder can no longer default to the folder to repair, it defaults to the
**folder example's own path**, the same place a human would test; it stays editable under
Details. Safe-read proof rules do not change: the probe is mandatory and there is no override.

**13.2 The examples' ACLs are shown, and so is the resulting spec.** Build spec has two
phases. "Read examples" does the same read-only, probe-proven capture as before. The result
screen shows both examples side by side before the operator can continue, in plain words:
mode as read from the server; each entry in order with type (allow or deny), the principal
(special names as Owner, Group, Everyone; others as stored), the permission bits as plain
words (read, write, append, execute, delete, delete child, read/write attributes, read/write
named attributes, read/change permissions, take ownership, synchronize), and the inheritance
flags (applies to: this object, files, subfolders, only inherited, do not propagate, inherited
from a parent). Below it, "The spec will apply" states the resulting rules in the same words:
which objects get the folder entries and which get the file entries, and how many entries
each. "Use this spec" freezes the bytes and moves to Scan; "Choose different examples" goes
back. Audit entries stay refused exactly as before (section 8, example 7): the refusal
appears here, with Save spec for CLI. Reads only; nothing writes to either example.

What the screen shows for ownership, and what it says when it cannot: the owner and group ids
are read per example through the userspace transport's Owner call, after the safe-read proof and
the ACL reads, and shown per field as a number, as "a name, not a numeric id", or as "not
available". "Not available" is honest about which gap it is: the kernel transport (its id read is
a local Lstat of the client's mapped view, never presented as server ids), an unproven read (no
Owner call runs at all), a changed object (the capture's ACL re-read after the Owner call
disagrees with the first read), or a read failure. The ids cross to the screen as decimal strings,
so a large server id keeps every digit. The SMB "protected" and "auto-inherit" bits are not
carried over NFS; the screen shows each entry's inherited flag and a one-line note that SMB-only
state is not visible here.

**13.3 Restored as optional, behind Details.** Transport (shown fixed to userspace with the reason:
the kernel transport needs a mount, which Windows and macOS do not have); Logs view; the
CLI-equivalent line (already behind Details); the DACL switch (disabled, reason shown). **For Build
spec, revision 4 (section 14) supersedes the old two-phase capture and removes the example path
fields, their one-level Browse dialog, and the separate tree dialog.** The tree and the selected
object's permissions now sit on the one Build spec screen (14.3). **Not restored:** "Read without
proof" (an unproven read can empty inheriting audit; never offered), and the SACL plan view (SACL is
still out, Q6).

## 14. Revision 4: one screen to pick the examples (maintainer feedback)

> Status: built, not qualified. Approved by the maintainer on 2026-12-20, with the 3-pane layout of
> the permissionreset-smb Explore tab (14.3).

### 14.1 Problem

Revision 3 shows the examples' ACLs only after the operator commits to a pair. Phase 1 has two
path fields with a one-level Browse dialog, and the full tree is a modal behind Details. "Read
examples" then runs the probe proof and the capture, and phase 2 shows the ACLs. If the pair is
wrong, the operator goes back and reads again. The operator must choose blind and check after.
The permissionreset-smb Explore tab does the opposite: it shows the permissions while the
operator browses.

### 14.2 Goal

Build spec is one screen. The file tree is on the left. The operator selects any object in
the tree and acts on that selection in the middle pane. After a proof, the middle pane shows its
ACL, mode, and owner/group beside the tree; separate actions mark the test folder, one folder
example, and one file example. The permissions inform the choice; they are not a check after it.

The proof covers reads only on the probe folder's filesystem, not the whole connection. It records
the full NFS fsid4 (major and minor) and a userspace server key that changes on every redial. The
selected object's fsid4 and server key are compared with the proof's before any ACL is read; a
different or unknown domain is refused. Capture applies the same check to both exemplars. A proof
has a hard maximum age of 15 minutes from completion; reads and listings never extend it.

Non-goals: no change to Connect, Scan, Apply, or Verify; no change to the spec that capture
produces; no SACL support (Q6 stays); no unproven read (section 13.3 stays).

Anti-goals: an ACL read before the audit-bypass proof passed; an ACL panel that shows an object
other than the one selected; a spec built from bytes the operator did not see without saying so.

### 14.3 The screen

The step uses the 3-pane layout of the permissionreset-smb Explore tab (`plan-smb-gui.md`, 7.9,
"Fix 5"): the tree on the left, the selected object in the wide middle pane, and numbered
sections with a fixed footer on the right. The step bar stays in the header. The approved
mockups are the Claude Design canvas "Build spec revision 4 mockups" (4 boards: examples set,
no proof yet, changed since viewed, audit entries).

```
build-spec   ✓ 1 Connect | 2 Build spec | 3 Scan | 4 Apply | 5 Verify        uid 1001  server:/export
┌ Tree ─────────────────┬ Selected object ─────────────────────────┬ 1 ✓ Test folder ──────────┐
│ [/export/projects][Open]│ plan.xlsx                     File example│   /export/projects        │
│ [Filter names       ] │ /export/projects/plan.xlsx               │   Safe reads proven.       │
│ ▾ projects  Folder example│ [Use as test folder]                 │ 2 ✓ Examples              │
│   ▸ archive           │ [Use as folder example] [✓ Use as file example]│ Folders copy from  [..] │
│   ▸ contracts audited │ The owner, 1001, can read and change ... │   Files copy from    [..] │
│     plan.xlsx File example│ Owner 1001  Group 2001  Mode 0660    │ 3 Spec                    │
│     notes.txt  read   │ Marked inherited (1) Allow 3005 ...      │   command for these examples│
│     link  not followed│ > Raw ACL (nfs4_getfacl form)            ├───────────────────────────┤
│                       │                                          │ [Use This Spec]  [Back]   │
└───────────────────────┴──────────────────────────────────────────┴───────────────────────────┘
```

- **Tree (left pane).** The tree, filter box, and a "Go to path" field with Open move onto the
  screen from the section 13.3 dialog. It opens at the export root. Symlinks are listed and
  marked "link, not followed"; they cannot be selected for a read. The existing list limit and
  its truncated hint stay. Chosen rows carry visible-text tags: "Test folder", "Folder example",
  and "File example". One row can carry more than one. A row without one of those tags can carry
  "read" or "audited" after a read in this proof; "audited" wins over "read". An unread row has
  no chip, the listing reads no ACL, and there is no batch read. The test-folder tag and check
  compare cleaned POSIX paths, so a trailing slash does not hide a choice; the typed path stays
  unchanged.
- **Typed Open.** A path typed into "Go to path" stays unconfirmed until its directory listing
  succeeds. While it loads, the middle pane says "Opening this path…" and disables "Use as test
  folder"; a failed listing shows its error instead and leaves that action disabled. The
  right-pane typed test-folder flow is unchanged.
- **Selected object (middle pane).** Kind, name, and path; a plain-language summary of who can
  do what; Owner, Group, Mode ("read from the server"), and Audit as a list; the entries in
  groups: "Own entries", "Marked inherited" (the inherited flag; NFS does not record the parent),
  and "Audit entries". The raw ACL is closed under "Raw ACL (nfs4_getfacl form)". It shows the
  most recently selected object only. The entry words come from the section 13.2 formatter.
- **Object actions.** "Use as test folder", "Use as folder example", and "Use as file example"
  sit together in the middle pane after a proof. The first two need a directory; the last needs
  a regular file. A directory chosen by typed Open also needs its successful listing. The example
  actions enable only after that object's completed read. A chosen action shows "✓" and its tree
  row shows the matching tag. Selecting another object never clears a choice.
- **Right pane.** Section 1, Test folder: a typed-path field, "Use as test folder", and the proof
  state. Section 2, Examples: the "Folders copy from" and "Files copy
  from" slots with the path, a short count of entries and the mode, and Clear. Section 3, Spec:
  what "Use This Spec" does, and the equivalent `build-spec` command line. The badge of each
  section shows ✓ when done and the number in orange for the next section to do.
- **Footer.** "Use This Spec" (primary, needs both examples) and Back, with one line of state
  under them ("Permissions are only read here. The read check creates 1 temporary folder in the test folder and then deletes it.", or what is missing). It
  never scrolls away. A launch refused while an example read is pending also places the wait note
  here, keeps the screen-level note, and announces the note through the persistent live region.
  The note disappears when no relevant permission read or arrow-settle timer remains pending.
- **Details.** The DACL switch, spec text, and logs stay in a Details section of the right
  pane; the test folder path moves to section 1.
- **Narrow window.** The right pane moves under the middle pane, then the middle pane under the
  tree. No horizontal scroll. Each pane has one scroll region.
- **Keyboard.** Arrow keys move the selection in the tree. The read for the new selection
  starts when the selection has been still for 250 ms. Enter on a folder expands it. The tree
  has one row Tab stop plus the active row's expand button; then Tab reaches the middle-pane
  actions and the primary action. Focus remains on a clicked action after a redraw, or moves to
  another enabled control in the object pane if that action becomes disabled. Tree hotkeys run
  only from a row name or expand button; Go to path and Filter names keep native caret and Enter
  behavior. Enter stays a non-page-wide key (section 10).
- **Removed from this step:** the two path fields with Browse in the main view, the one-level
  Browse dialog for the examples, and the separate phase 2 screen ("These are the permissions
  you marked").

### 14.4 When the proof runs

No ACL is read before the audit bypass is proven (`docs/live-read-contract.md`). This revision
proves **once per screen session**, then reads one object per selection with no new probe. This
follows the precedent of a `--compare` run, which proves once and then reads many objects.

1. On entry to Build spec, the tree lists names at once (a directory listing reads no ACL).
   The middle pane says: "Choose a test folder to show permissions."
2. The operator chooses the test folder: select a directory on the left and press "Use as test
   folder" in the middle pane, or type its path in right-pane section 1 and press the same words
   there. Before proof, the middle pane shows the selected folder's name, only that one action,
   and "The app creates 1 temporary folder here to check that it can read permissions, then
   deletes it." The example actions do not render. Selecting a file shows "Select a folder first.
   The test folder must be a folder, not a file." and no action. The export root is refused, as
   today (`session.checkPath`). A row selection by itself never starts a proof or any server write.
3. The app runs the proof in that folder: create the probe, write an audit entry, read it
   back, remove the probe. Right-pane section 1 shows "Proving safe reads…", then
   "Safe reads proven", or the section 8 example 1 sentence for the failed stage.
4. After a pass, each selection reads that object: stat, ACL, then owner/group with the ACL
   re-read check (the same order as capture). The winning proof also starts one read for the
   current selection if one exists; a superseded attempt starts none. No probe runs for a read.

My call: once the test folder is chosen in the session it is remembered for this screen, and
the default for a later visit to the step is the last test folder that passed.

**What ends a proof.** The backend holds the proof, never the frontend. It is bound to the
connection generation and the test folder path. It ends on reconnect, on session loss or idle
timeout, on Disconnect, when the test folder changes, and on a failed proof. A read request with no live proof is
refused by the backend, and the panel returns to step 1 of this list. Leaving the Build spec step
does not end the proof; the connection does.

### 14.5 "Use this spec"

"Use this spec" calls `BuildSpec` with the two marked paths and the test folder, unchanged. It
runs its own proof and the capture, so the spec bytes still come from the one capture path
(section 13.2). The extra proof is the cost of keeping that path single.

- If the captured ACE lines, mode, and owner/group equal what the panel last showed for each
  example, the spec is accepted and the flow moves to Scan.
- If either example differs, the screen stays. A status line at the top of the middle pane says
  "These permissions changed since you viewed them." The middle pane shows the captured values
  with the new entries marked, and the slot of each changed example carries a "changed" chip.
  The operator presses "Use This Spec" again to accept the new read. The second press runs no new capture: it accepts the spec bytes
  of the capture now on screen (see 14.10, item 2).
- Audit (SACL) entries: the panel marks them as soon as an object is read, with the line "This
  object carries audit entries, which this version cannot apply." The marks stay allowed, and
  the refusal at "Use this spec" is unchanged (section 8, example 7), with "Save spec for CLI".
- Every invalidation rule in section 4 stays. A changed mark after an accepted spec makes the
  spec stale, as today.

### 14.6 Backend changes

New engine and session code:

- `speccapture.ProveReads(r Reader, probeDir) error`: the exported form of `proveReadSafe` with
  a probe, with the same `CheckWorkDir` checks. No unproven option.
- `speccapture.ReadObject(r Reader, ref) (ObjectView, error)`: stat, ACL read, ACE format
  (DACL and audit lines apart), mode, and owner/group with the re-read check. It refuses a
  symlink. It never writes. The caller must hold a proof; the function is not exported to any
  path that skips it.
- `session.ProveReads(probeDir)` and `session.ReadObject(path)`: under `s.enter()` and
  `checkPath`, like `Capture`.

New Wails bindings in `gui/buildspec`:

- `ProveReads(probeDir) (ProofResult, error)`: runs the proof and stores it in `App`, bound to
  the session and the probe path. It replaces any earlier proof.
- `ReadObject(path) (ObjectResult, error)`: refused with a typed "no proof" error unless the
  stored proof belongs to the current session. Returns kind, mode, DACL lines, audit lines, and
  `OwnerInfo` (decimal strings, as today).
- `BuildSpec` is unchanged.

Frontend: `renderBuild` becomes one phase; the tree renderer moves from `renderTreeDialog` into
the screen; a latest-wins request sequence drops a read result whose selection is no longer
current; `flow.mjs` gains no new step and no new event beyond what the proof state needs.

### 14.7 Safety and documentation

- **Safety review needed** before merge: the proof now covers more than one read in the GUI.
  The review checks the binding (session, test folder), the refusal with no proof, and that no
  path reads an ACL before a proof.
- `docs/live-read-contract.md`, Template capture: add the GUI row "Build spec browse: proves once
  in the test folder, then reads one object per selection; a reconnect or a new test folder
  needs a new proof." Update `docs/build-spec-gui.md` for the new screen.
- Offline tests: no read before proof; refusal after reconnect and after a test-folder change;
  latest-wins drops a stale panel; symlink not readable; the "changed since you viewed them"
  branch; the SACL mark and the unchanged refusal.

### 14.8 Qualification

Pending. Offline tests do not show how the per-selection read behaves on a real array (latency per
click, the owner re-read check under load). Qualification against real arrays is pending: in
particular, the fresh walk from the pseudo-filesystem root, one component per request, has not been
run on a real array. The qualification run must cover a proof, 20 or more selections, a reconnect,
and a capture that matches the panels.

### 14.9 Approaches considered

1. **Prove once per screen session, then read on selection (chosen).** One probe per session,
   fast clicks. Needs a backend-held proof bound to the session and the test folder.
2. **Prove on each selection.** No shared state, but each click creates, writes, reads, and
   removes a probe: slow, and it adds audit events for every click.
3. **Prove at the first selection, in that object's parent.** No test folder field, but it
   writes a probe in a folder the operator did not pick on purpose.

### 14.10 Settled after the builder check

A builder read of this section asked 6 questions. Each answer below is a design call, marked as
such, for the maintainer to check.

1. **Scope of the proof (design call).** The proof covers reads only on the probe folder's
   filesystem, not the whole connection. Its domain is the full NFS fsid4 (major and minor) plus a
   userspace server key that changes on every redial. Before any ACL is read, the selected object's
   fsid4 and server key are compared with the proof's; a different or unknown domain is refused.
   Capture applies the same check to both exemplars. A nested mount under the export is therefore a
   separate, refused domain. Browse reads are userspace transport only: kernel transport browse reads
   are refused and pin no handles. Kernel root `/` containment works.
2. **"Use this spec" on a difference (design call).** The comparison runs in the frontend: it
   compares the captured DACL lines, audit lines, mode, and owner/group of each example with the
   last panel read of that path. On a difference, the frontend keeps that `BuildSpec` result
   (its YAML included) as staged, as the phase 2 screen does today. A second press accepts the
   staged YAML. It runs no third read. Any change of a mark, a reconnect, or a proof end drops
   the staged result.
3. **Marks and the proof (design call).** The example actions enable only after a read,
   so an object can be set as an example only after a read of it under a live
   proof. "Use as test folder" does not set the folder example. When a proof ends, the marks stay, and the panel cache is
   cleared. If "Use this spec" has no panel read to compare with, it treats each example as
   changed, so the operator sees the captured values before the second press.
4. **Concurrency (builder call, with these rules).** Session calls already serialize on the
   session lock (`session.enter`). An operation longer than the idle interval refreshes the idle
   timer when it ends. The proof has an independent hard deadline 15 minutes after completion;
   reads and listings never extend it. The userspace client keeps a connection epoch that advances
   on every session rebuild or redial. An ACL read fenced to a proof epoch is refused before anything
   is sent when the epoch differs, including on the retry after a transparent rebuild. A replaced
   session reports "no proof"; the GUI drops the proof and clears the panel, and the operator must
   prove again. This applies to the browse read and to Build spec capture. `App` holds the proof
   under its own lock, checks it before the read and again before returning, and drops it after a
   failed proof. The ACL fence is client-wide, valid for the serialized single-entry GUI session, not
   per pool entry. No cancellation of an in-flight read is needed.
5. **Selection reads and the test folder.** Browse reads and capture resolve the selected object
   afresh from the server root, with no path-to-filehandle cache. They pin that handle for stat, ACL,
   owner and ACL re-read, then re-resolve at the end. A stale or different handle fails closed with
   "the selected object changed" instead of retrying by name. The audit probe target is pinned too.
   Terminal session loss during the owner read or ACL re-read is reported as a lost session: the app
   detaches and the proof ends, rather than reporting owner "unavailable". The 250 ms settle applies
   to arrow keys only; a click reads at once. `ProveReads` applies `CheckWorkDir` (the folder must
   exist and be a directory, not a symlink). A typed test folder need not be loaded in the tree.
6. **The remembered test folder (design call).** It is kept in memory for the app run only, as
   a default for the field. It needs a new proof every time.
