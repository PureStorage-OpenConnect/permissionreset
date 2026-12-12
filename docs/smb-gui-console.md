# permissionreset-smb run console (thin DACL GUI)

Status: **implementation done; hardware qualification accepted for DACL runs on FlashArray over SMB (see
[Qualification](#qualification)); ships in the release zip from `smb-v0.3.0` on (published 2026-12-03); `smb-v0.4.0` was published 2026-12-10 and `smb-v0.4.1` was published 2026-12-12.** This is the thin first piece of
[plan-smb-gui.md](plan-smb-gui.md) (option C: the run console, in parallel with G0 and the Go work).
The window has three tabs: **Explore** (the copy-permissions flow, section below), **Preview/Run**
(this console) and **Results** (G-1.1: every record of the check, filters, the CLI's `dacl_change`). The apply bar sits under all three tabs once a check has finished.
It is not the full Explore / Target ACL / Results GUI of that plan, and the look is the Everpure brand theme with Pure Sans
embedded (plan-smb-gui.md, section 12). G-1.1 is lab-checked (private lab record): a lab demo run passed, and it found that spec rules matched the base name only, which the path rules (#117) addressed. Until `smb-v0.3.0` is tagged and published, no release
zip contains it yet.

## What it is

A WPF window (`smb/src/PermissionReset.Smb.Gui`, `permissionreset-smb-gui.exe`) that walks an
operator through one DACL reset, and shows the exact command line of every step:

```text
approved spec  ->  build-spec --smb-plan      (plan.json)
               ->  permissionreset-smb plan   (the CLI's own validation and summary)
               ->  permissionreset-smb check  --state-dir ...           (dry run, writes nothing)
               ->  summary + exact commands, type the root's name to confirm
               ->  permissionreset-smb apply  --checkpoint ... --records ...
               ->  permissionreset-smb check --validate --state-dir ... (fresh check)
```

It **spawns the CLI and `build-spec` and nothing else**. It references only the portable Core project (to decode descriptors and describe entries), parses no
YAML, reads descriptors only through `permissionreset-smb inspect`, writes no ACL and decides no outcome: every gate reads the CLI's exit code
or the counts in the `status.json` the CLI wrote. It needs `permissionreset-smb.exe` and `build-spec.exe`
of the same version next to it (the CLI's `version` is compared with the console's, and a mismatch or a
missing tool disables every step). `--tools DIR` points it at another directory.

Out of scope, on purpose: an ACL editor, effective access, identity switching, pause of an apply,
owner or group rules. A `schema 3` plan (any rule sets `sacl:`) runs since G-2, with its own gates
([The audit-entries console](#the-audit-entries-console-g-2)); it is lab-qualified on FlashArray (private lab record). FlashBlade is display-checked only: FlashBlade SMB apply and a written `sacl_change` on FlashBlade are not qualified.

## Gates

| Step | Offered when |
|---|---|
| Build plan | both tools found and same version; spec exists; root is a full path; workers 1 to 256 |
| Check | the plan is valid (`permissionreset-smb plan` exit 0, schema 2) |
| Apply | the last check exited 0, recorded no errors and found something to write, no apply has started, and the operator typed the last part of the root (the share name for `\\server\share`) |
| Validate | automatic after an apply that exits 0; by hand after any other apply end |

The inputs are locked once a plan exists; **New run** starts over with a new run folder. An apply that
the CLI refuses (a failed preflight, guard G1 or G2) is shown as failed with the CLI's own message.
Nothing is retried and no validation starts by itself.

## Stop and resume

**Pause** (a `check` or a `validate`) creates the `STOP` file in the step's state dir; the CLI finishes the
object it is on, flushes its checkpoint and exits 3, and the console shows the step as paused. **Resume**
continues from that checkpoint and repeats nothing. An `apply` has no Pause (plan-smb-gui.md, open
question 8). **Force stop** (under **More**) ends the child's whole process tree
(`Kill(entireProcessTree)`) and is the only stop for an apply, and it says so: the next **Resume**
repeats the work since the CLI's last checkpoint.
Resume is the CLI's own: `check --resume --state-dir` for a check, `apply --resume --checkpoint` for an
apply. The console never offers a fresh apply over a half-done one.

## Runs: open, follow, resume, and leaving one

A run is not tied to its window. The CLI keeps going if the console closes, a force stop or a crash
leaves a half-done run, and a restart kills one. That is the exception, so the list is not part of the
flow: **All runs** (under **More** in the run header) opens it. It shows every folder under
`gui-runs` (newest first, with where it stands), and **Open run** takes one over and closes the list:

- It reads the folder only. A check or validate takes its state from the CLI's own `run.json` (and
  `status.json` for the counts). An apply has no `run.json`, so the console's journal
  (`gui-steps.jsonl`) and the last line of the apply log (`apply: complete` or `apply: incomplete`)
  answer. The root comes from the console's `gui-run.json`, or from the CLI's `run.json` of an older run.
- A `run.json` that still says `running` while its process is gone (same pid and start time, within a
  minute, as the CLI's own resume check) is **interrupted**: the step is shown as stopped and
  **Resume** runs the CLI's own `check --resume --state-dir ...` or `apply --resume --checkpoint ...`
  against that run's files, with a new numbered log (`check-1.resume-2.log`). It never starts a second
  segment over a live one: with the process alive the step is shown as **running** and the console
  **follows** it (live counts, records and log, **Force stop** works), and Resume stays off until it
  ends. When it ends the console reads the folder again and shows how the CLI says it ended; it does
  not trust an exit code it did not get as the parent.
- A folder it cannot open says why and is not opened: no finished plan or a SACL plan, no root
  recorded, or a `plan.json` whose hash differs from the one recorded.
- An apply started by a console that kept no journal, with no closing line in its log, has no pid to
  test. The console asks whether any `permissionreset-smb.exe` runs on this machine. If none does, that
  apply is not still going: it is interrupted and Resume is the CLI's own `apply --resume`. If one
  does, the console cannot tell whether it is this apply, so Resume stays off with that reason; wait for
  it or end it, then open the run again. The CLI is still the judge on resume.

**New run** and **Open run** ask first when the window holds a run that is not finished: a stopped
step, a failed apply or validation, or an apply nobody has validated. The warning names the run folder
and what is left. **Leave this run** goes on; **Stay here** changes nothing. Neither touches the old
run's folder, which stays under All runs and can be opened again. The warning and the list of all runs are
dialogs (G-1.2, 7.9.1); the window never resizes itself and the Run page has no left rail: the inputs are a
form before the plan and one line after it.

The G-1.2 changes of this and the next paragraph (plan-smb-gui.md, 7.9) are built and lab-qualified (private lab record).

In **Explore** the right column has three numbered sections (Sources, Preview, Target), each with a tick and a
one-line summary once done. **Check target** and **Use in run** sit in a footer that does not scroll. The spec
preview opens in the wide middle pane, as a tab beside the selected object, and lists the accounts as a table
(Account, Written as, Checked). In **Results** the filters are a toolbar over the table, and a splitter sets the
width of the record panel; the console remembers that width per user in a small file under the user's local app
data (`ui.json`). The record panel lists what apply would remove, keep and add as rows with a tag each.
Both are disabled while a process is
running or followed: force stop or wait first.

Color means one thing everywhere (tokens in `Theme/Tokens.xaml`, one note template): allow is green, deny and an error are red,
an audit entry is slate blue (information, never red), an information note is light blue with an "i", and a warning note (the user
must act) is amber with a warning sign. The words say it too. A rule with no own access or audit entries shows its sentence and no
table. The note about audit entries says "audit-safe write", the same term as the run header.

Two files in a run folder are the console's own notes, never read by the CLI: `gui-run.json` (root,
workers, the spec's and the plan's hashes) and `gui-steps.jsonl` (the pid and start time of each
process it started, and how it ended). The console still writes no ACL and starts only the CLI and
`build-spec`.

## Logs belong to the child

The console never holds a pipe to a run. Each child starts through `cmd.exe`, which opens the log files
and hands the handles over, so a slow or frozen console cannot block the CLI on a full pipe, and a run
keeps going if the console closes (no job object). The console only tails the files: `status.json` and
`records.jsonl` (check, validate), the apply's records file, and the step's log (stdout and stderr).
Arguments containing `%` or `"` are refused, because `cmd.exe` would expand the first inside quotes.

Every run lives in `%LOCALAPPDATA%\permissionreset-smb\gui-runs\<UTC time>\`: a copy of the spec, the
plan, `apply.checkpoint`, `apply.records.jsonl`, one `check-N` / `validate-N` state dir and log per
start, a log per resumed segment, and the console's two notes (`gui-run.json`, `gui-steps.jsonl`).

The live record list is the last 500 records (default filter: write and error). An apply has no
`status.json`, so its counts are a **live tally from its records** (an object in an incomplete
directory is recorded again after a resume); the CLI's summary in the log is the final number.
Progress shows a percentage only when `status.json` carries `previous_total`.


## The Preview/Run and Results tabs (G-1.1)

**The window header** (above the tabs, so on every page) shows the product name, the console's own version
beside it, and on the right the identity chip. The version reads the assembly's informational version and
shows the release and the short commit, for example `v0.4.0 (77f512f)`; a build with no commit shows `v0.4.0`.
It is a quiet caption (the caption style and color of `Theme/Tokens.xaml`, no state color, since it is not
a status). The window title ends with the same label. `VersionLabelTests` check that it matches the
assembly. A CLI of another version still raises the version banner, which names both numbers.

The Preview/Run tab is a header, a stepper and one details panel:

- **Header.** The run's name, target and sources, a state chip and one primary action for the state
  the run is in. **More** holds Force stop, New run, Open run folder and All runs.
- **Stepper.** Plan, Check, Review and apply, Validate, each with one line of state ("Running · writes
  nothing", "3 would write · 0 errors", "After a clean check").
- **Progress and tiles**, hidden before the first step. The tiles use plain names (Already right, Would
  write, Follows a parent, Kept as is, Skipped, Not followed, Errors) and open Results filtered.
- **Details**: Latest changes (the last 500 records), Log, Commands.

The Results tab reads every record of the latest check. Filters: path contains, one checkbox per
outcome with its count (what needs a decision is checked first), group by folder. The selected row shows
the wanted form, the first difference, and, from the CLI's `dacl_change`, what apply would remove,
keep and add. The console shows that field and computes nothing. **Export CSV** and **Open run
folder** are here.

The **apply bar** is at the bottom of the window, under every tab, from the moment a check has finished:
"Apply N writes to ROOT", the type-the-root-name confirmation (the last part of the root; the share root is
refused) and **Apply…**. The operator confirms where they are and does not have to open Results first. When
the gate is closed the bar says why; with errors it links to them. The gates are the same as before; only
where the confirmation lives changed.

## Copy permissions from… (the Explore tab)

Status: **implementation done; lab-qualified on FlashArray over SMB for the DACL path (private lab record): pick a folder and a file, make the spec, plan, dry run, apply and validate, with the result read back equal to the expected ACEs. Not run: the unresolved-account prompt and exemplars with only built-in accounts. Audit-entry copying is under the G-2 console.** This is plan-smb-gui.md phases G1
(Explore, plain-language descriptors) and G2 (spec from a copied folder and file), cut down to what the DACL
console needs. Out of scope still: Connect modes, Effective access, an ACL editor.

The **Explore** tab comes first and hands its result to **Preview/Run**:

1. **Explore.** Open a share or folder. The tree lists names with `System.IO` (one level per expand;
   reparse points are shown and not followed). Selecting an object reads its descriptor, and its parents'
   in the same call, by spawning `permissionreset-smb inspect PATH...` (about 50 paths per call), and
   `AceDescriber` (Core) says in plain words who can do what, what is audited, and where an inherited
   entry came from, in two groups: own entries, and inherited ones in a dashed box. Tags are colored and
   always say the type. The raw entries are in one closed block, with **Copy SDDL**. Each row of the
   tree has a form badge, read lazily: only the rows on screen and one screen ahead, in one `inspect`
   call, cached by path; a row not read yet says "not read". **Use as source** puts the selection in the
   folder or file slot.
2. **Pick one folder and one file** whose permissions are right (what you copy from).
3. **Preview spec.** One `inspect --no-sacl` call for both (kept as `copy-from.inspect.jsonl`),
   a `sidmap.json`, then `build-spec --from-smb-descriptor FILE --path P --sid-map M --allow-unresolved`
   per folder and file, a schema-1 spec-JSON (`spec.json`: a `directory` rule and a `file` rule, no `sacl` key),
   and `build-spec --from-spec-json` writes `spec.yaml`. All of it lands in
   `%LOCALAPPDATA%\permissionreset-smb\gui-specs\<UTC>\`. The exact commands are shown. The console never
   reads YAML, and the meaning of a descriptor stays in `build-spec`.
   The cards then say in plain words what the spec does to every folder and file under the target, what
   is not in it, and how each account is written.
4. **Target** (a share or subfolder), then **Check target**: a fresh run on that spec and target
   (through the same unfinished-run guard as New run) that builds the plan and runs the check (it writes
   nothing to the tree; on a `schema 3` plan it creates and removes one probe object), or **Use in run**,
   which only opens the run. Apply is always a separate step.

Principals: a spec names an account. For each SID in the explicit entries you copy the console asks
Windows for the account, tries `name@DOMAIN`, `name@machineDnsDomain` and then `DOMAIN\name` (the only form that works for `BUILTIN\Users`, `NT AUTHORITY\SYSTEM` and the like), and accepts a candidate only
if it translates back to the same SID. An SID that does not get a verified name is listed for the operator
to name by hand, and that name is verified the same way. `build-spec` stops on anything it cannot represent
and the problems are shown verbatim; there is no half spec.

What it says plainly, because the spec cannot carry it:

- A rule whose source has no entry of its own (typical for a file that inherits) makes **no change** to
  those objects; both empty is blocked.
- Whether an object blocks inheritance is not in the spec; the screen notes it.
- Audit (SACL) entries are described in Explore and **not carried** unless "Also copy audit entries" is on
  (G-2, below). Off, the spec is DACL-only, each object keeps its own audit entries, and the plan is schema 2.

Boundary: the GUI project references **Core only** (it decodes descriptors and describes entries). It never
references the Windows project, never writes an ACL, and a test scans its sources for the write APIs
(`GuiNeverWritesTests`). Account lookups go through `IAccountLookup` and read names only.

Tests are offline (fake runner, lister and account lookup). `SpecMakerLiveTests` is gated with
`PERMISSIONRESET_GUI_LIVE_TOOLS` and needs only `build-spec.exe` there: it runs the real tool on canned
inspect output.


## The audit-entries console (G-2)

The console runs `schema 3` plans (DACL plus `sacl:`) as well as `schema 2`. It adds no write path: it
passes the CLI's own options and shows what the CLI wrote. Implementation done; lab-qualified on FlashArray (private lab record). FlashBlade is display-checked only: FlashBlade SMB apply and a written `sacl_change` on FlashBlade are not qualified.

- **Privilege chip.** Always shown in the Run header, read from `permissionreset-smb privileges`. A `schema 3`
  plan is refused just before Check and Validate when `SeSecurityPrivilege` is not enabled, with the
  CLI's reading as the reason. A plan with no `sacl:` rule is never refused by it. Build plan is never
  refused. If the console cannot read the answer, it counts as not enabled for a `schema 3` plan.
- **Probe folder** (`--probe-dir`) and **Force the root's audit entries to protected**
  (`--root-sacl-protected`): shown for a `schema 3` plan, editable from plan-ready until the first check.
  `--evidence-dir` is always passed, a new directory per started process.
- **Probe chip.** Not proven yet, Proven by this check, or Failed, read only from the latest check's
  `status.json`. Apply is closed until it is proven. Apply's own probe result stays in the Log and the
  evidence.
- **Target.** The CLI's `target.array` reading is shown with its basis. FlashBlade needs a tick that SACL
  writes there are not qualified. An unknown reading needs the operator to choose FlashArray or
  FlashBlade. A correction of the reading is recorded beside the CLI's reading in the run meta.
- **Order rule.** A tick that every NFS `acl:` run on the tree is finished, and a sentence after Apply.
  The ticks are never restored when a run is reopened.
- **Results.** A Part filter (any, DACL, audit, both), a two-column DACL | Audit detail from `sacl_change`
  in the inspector's words, and the CSV columns `sacl outcome` and `sacl change` on a `schema 3` run.
- **Copy permissions from…** has an opt-in "Also copy audit entries". Off by default. When on, the
  `sacl` key is written only for a source with at least one explicit audit entry, so it never clears
  audit entries by copying none; an unreadable SACL is a problem, not a silent drop.
- Not in this version: owner or group rules (a plan that sets one is refused, with the rule named). The plan
  preview is below.


## The plan preview and path rules

Status: implementation done; **lab-qualified on FlashArray over SMB, DACL only (private lab record).** A plan with 10 path rules and a default passed: first match wins, a spec with an outer rule before an inner one is refused at load, and rule matching equalled an independent first-match classifier on all 68,104 objects. The CLI dry run, apply (error 0) and `--validate` passed, and the read-back found 0 mismatches against the expected entries for each rule. The console's dry-run counts and per-object records equalled the CLI's. Not verified: paths that differ only by case, a GUI apply of a path plan, FlashBlade, `--partitions`, and SACL rules combined with path rules. The plan cards show no per-rule match count.
- **Preview/Run tab: "What this plan does".** Once Build plan has made a valid plan, the tab shows one card per
  rule, in the plan's order, before any check. The cards are built from Core's `Plan` (the console never
  reads the YAML) and say, in plain words, which objects the rule reaches (the type, the name pattern and
  `match.path`, which is root-relative and not case sensitive under this CLI), what access entries it sets
  and that it keeps what an object inherits, and, on a schema 3 plan, an "Audit entries" group. A rule with
  `sacl:` and no `acl:` says it keeps each object's own access entries; a rule with `acl:` and no `sacl:`
  says it keeps each object's own audit entries; an empty `sacl:` says it clears them. The default card
  follows, then what the plan skips (`exclude`), then "Not in this plan". The first rule that matches an
  object wins, and the card list says so. The cards describe the plan; which object a rule reaches is still
  decided by the CLI's own check, and the console does not scan the tree.
- **A reopened run** shows the cards of its own `plan.json`. A plan Core cannot load shows no cards and no
  message of its own; `plan`'s message stands.
- **Copy permissions from…: the preview and the audit opt-in.** With "Also copy audit entries" on, Preview
  spec shows an audit group in each card (the source's own audit entries, or "keeps its own audit entries"
  when it has none), and "Not in this spec" stops saying audit entries are left out. A rule with audit
  entries and no access entries is no longer said to be "left alone". Off, the preview is as before.
- Not done: a rule editor, and a way to build a `match.path` rule from Explore. Explore still makes one
  folder rule and one file rule.

## Claims it makes, and does not make

A passing validation means: the CLI's `check --validate` exited 0, so every object it read has the
DACL form the plan wants. That is structural DACL agreement as the CLI read it (MAINTAINERS.md,
section 4). It is not effective access, identity fidelity or SMB inheritance fidelity, and the console
says so. It is not hardware qualification of the apply path: that stays with the CLI candidate.

## Build, test, publish

```powershell
cd smb
dotnet build PermissionResetSmb.Gui.sln -c Release
dotnet test  PermissionResetSmb.Gui.sln -c Release
dotnet publish src/PermissionReset.Smb.Gui/PermissionReset.Smb.Gui.csproj -c Release -o out-gui
```

The GUI has its own solution so `PermissionResetSmb.sln` keeps building on Linux. The default tests use
a fake CLI and a few real `cmd.exe` / `attrib.exe` / `ping.exe` processes; they need no tools and no
elevation. `LiveToolsTests` is skipped unless `PERMISSIONRESET_GUI_LIVE_TOOLS` names a directory with
the built `permissionreset-smb.exe` and `build-spec.exe`, and the shell is elevated. It then drives the
real tools on a local NTFS temp tree (plan, check, an apply the CLI's preflight refuses on NTFS, and a
force stop and resume of a 20,000-object check, a check killed behind the console's back that a
second view model opens and resumes, and a live check that a second view model follows, force stops
and resumes).

## Qualification

The maintainers accepted the console after a lab qualification on FlashArray over SMB, DACL plans
only (the maintainers' lab; the evidence is in the private lab repo, not here). The accepted scope is DACL
runs driven through the console. The result of each step is still the CLI's, qualified with the CLI
candidate that produced it (MAINTAINERS.md, section 4).

Not qualified, and not claimed:

- **SACL plans on FlashBlade.** The console runs schema 3 plans since G-2. On FlashArray they are lab-qualified (private lab record); FlashBlade is display-checked only, and FlashBlade SMB apply and a written `sacl_change` on FlashBlade are not qualified.
- **FlashBlade over SMB.**
- **Multi-monitor window sizing.** The window grows to the primary monitor's work area; behavior on
  a second monitor, mixed DPI or a changed taskbar was not tested.
- **The release assets themselves.** Each release is qualified on its own assets
  (`docs/release-acceptance.md`); the maintainers' acceptance smoke on the exact zip of each release comes
  after merge and before the tag is published.

## Shipping

From `smb-v0.3.0` the console is in the same zip as the CLI, because it needs both tools of its own
version beside it:

```text
permissionreset-smb_vX.Y.Z_windows_amd64.zip
  permissionreset-smb.exe        the CLI
  permissionreset-smb-gui.exe    this console
  build-spec.exe                 the plan builder, built from the same commit with Go
  smb-gui-console.md  README.md  LICENSE
```

`SHA256SUMS` lists the zip and each of the three exes. `smb/release/pack.ps1` builds all three
(the console on the same pinned SDK and reproducibility switches as the CLI, the version from
`smb/Directory.Build.props`), and its smoke check runs on the extracted zip: `version`, `plan` on
both golden plans, `build-spec --smb-plan` followed by `plan` on its output (the console's own
pipeline), and the console started beside both tools and kept running for 8 seconds, then stopped.
It does not click through a run. The exes are **not Authenticode-signed**; a machine with application
control (WDAC, AppLocker) that blocks unsigned binaries needs the maintainers' own allow rule until
a signing decision is made (`plan-smb-gui.md`, open question 4).

## Single-file size and first start

`PublishSingleFile` is self-contained, win-x64, not trimmed (WPF cannot be), with
`EnableCompressionInSingleFile`. Measured on one Windows Server VM at commit `79e8205` plus this change
(CommunityToolkit.Mvvm 8.4.0, .NET 10.0.15 runtime):

| Variant | Size | Start to the startup version probe, extract cache cleared | Same, warm (5 runs) |
|---|---|---|---|
| compressed (this project) | 64,990,202 bytes | 958 ms | 753 to 786 ms |
| uncompressed | 140,024,042 bytes | 824 ms | 594 to 617 ms |

Measured before the Runs list was added; the exe grew since and the times were not measured again.
The packed exe (`smb/release/pack.ps1`, version 0.3.0 when measured; two local packs gave the same hash) is 65,012,762 bytes, against
64,990,202 in the table (the CLI is 73,895,888 and `build-spec.exe` 5,486,592 in the same zip).

Compression halves the exe and costs about 150 ms per start. The time is from process start to the
console starting its `permissionreset-smb version` probe, which it does right after `Show()`; the
session had no interactive desktop, so a window handle could not be used. Treat it as a proxy for "window
shown", measured the same way for both variants.
