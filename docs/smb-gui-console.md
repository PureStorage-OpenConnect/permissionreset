# permissionreset-smb run console (thin DACL GUI)

Status: **implementation done; hardware qualification pending.** This is the thin first piece of
[plan-smb-gui.md](plan-smb-gui.md) (option C: the run console, in parallel with G0 and the Go work).
It is not the Explore / Target ACL / Results GUI of that plan, and it is not released: no release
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

It **spawns the CLI and nothing else**. It references no other project of this solution, parses no
YAML, reads no descriptor, writes no ACL and decides no outcome: every gate reads the CLI's exit code
or the counts in the `status.json` the CLI wrote. It needs `permissionreset-smb.exe` and `build-spec.exe`
of the same version next to it (the CLI's `version` is compared with the console's, and a mismatch or a
missing tool disables every step). `--tools DIR` points it at another directory.

Out of scope, on purpose: browsing a share, an ACL editor, SACL / audit rules, effective access,
identity switching, pause. A `schema 3` plan (any rule sets `sacl:`) is refused after `build-spec`,
before any run.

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

There is no pause. **Force stop** ends the child's whole process tree (`Kill(entireProcessTree)`). It
is the only stop, and it says so: the next **Resume** repeats the work since the CLI's last checkpoint.
Resume is the CLI's own: `check --resume --state-dir` for a check, `apply --resume --checkpoint` for an
apply. The console never offers a fresh apply over a half-done one.

## Logs belong to the child

The console never holds a pipe to a run. Each child starts through `cmd.exe`, which opens the log files
and hands the handles over, so a slow or frozen console cannot block the CLI on a full pipe, and a run
keeps going if the console closes (no job object). The console only tails the files: `status.json` and
`records.jsonl` (check, validate), the apply's records file, and the step's log (stdout and stderr).
Arguments containing `%` or `"` are refused, because `cmd.exe` would expand the first inside quotes.

Every run lives in `%LOCALAPPDATA%\permissionreset-smb\gui-runs\<UTC time>\`: a copy of the spec, the
plan, `apply.checkpoint`, `apply.records.jsonl`, one `check-N` / `validate-N` state dir and log per
start, and a log per resumed segment.

The live record list is the last 500 records (default filter: write and error). An apply has no
`status.json`, so its counts are a **live tally from its records** (an object in an incomplete
directory is recorded again after a resume); the CLI's summary in the log is the final number.
Progress shows a percentage only when `status.json` carries `previous_total`.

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
force stop and resume of a 20,000-object check).

## Single-file size and first start

`PublishSingleFile` is self-contained, win-x64, not trimmed (WPF cannot be), with
`EnableCompressionInSingleFile`. Measured on one Windows Server VM at commit `79e8205` plus this change
(CommunityToolkit.Mvvm 8.4.0, .NET 10.0.15 runtime):

| Variant | Size | Start to the startup version probe, extract cache cleared | Same, warm (5 runs) |
|---|---|---|---|
| compressed (this project) | 64,990,202 bytes | 958 ms | 753 to 786 ms |
| uncompressed | 140,024,042 bytes | 824 ms | 594 to 617 ms |

Compression halves the exe and costs about 150 ms per start. The time is from process start to the
console starting its `permissionreset-smb version` probe, which it does right after `Show()`; the
session had no interactive desktop, so a window handle could not be used. Treat it as a proxy for "window
shown", measured the same way for both variants.
