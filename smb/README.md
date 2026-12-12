# permissionreset-smb

The SMB-native permission repair tool for FlashArray, and for SMB-written data elsewhere. It talks the
array's own model over SMB: SIDs without id mapping, inherited flags as stored, and SACLs through
`SeSecurityPrivilege`. Why it exists, and what is still open before it can write anything, is in
[the decision record](../docs/decision-flasharray-smb-20261107.md).

**Status: released as `smb-v0.2.0`** (tag on `0dee0bb`; the exact assets passed a lab acceptance smoke
on FlashArray over SMB before publishing). `smb-v0.1.0` is the previous release (tag on `959c505`). It reads and decodes descriptors,
validates plans, checks a tree against a plan (`check`, phase 1 of
[the write-path design](DESIGN-write-path.md)) and resets DACLs (`apply`, phase 2) on FlashArray
over SMB. `smb-v0.1.0` was qualified on FlashArray with a run at `2e0ad61`, then targeted
reruns at `959c505` and on the released exe itself (SHA-256
`211732052b2214846b20a0c8e43c48b91a28f9f3e30b2201700d32995320a139`). The later reruns were
targeted because the change after `2e0ad61` only alters how the plan file is read, before any tree
access. Earlier records: `apply` at `e834ac8`
([record](../benchmarks/qual-smb-apply-e834ac8-20261119/RESULTS.md)), `inspect` and `check`
read-only at `700630b` ([results](../benchmarks/qual-smb-check-700630b-20261116/RESULTS.md)).
Each release is qualified on its own assets. SACL writes (phase 3) are lab-qualified on FlashArray over SMB (private lab record); the combined write has its own runs (#103, #105).
Not qualified: an identity that holds the security privilege, and FlashBlade SMB.
A change to the write path needs its own hardware run before the next `smb-v*` tag.

**`smb-v0.3.0`** is tagged and published (2026-12-03, not marked latest). It adds `permissionreset-smb-gui.exe`,
a thin WPF run console for DACL resets that only drives this CLI and `build-spec.exe`
([the console](../docs/smb-gui-console.md): accepted in a lab qualification on FlashArray over SMB; SACL plans on FlashArray are
lab-qualified (private lab record); not qualified: SACL plans on FlashBlade (FlashBlade SMB apply and a written `sacl_change`) and multi-monitor sizing). The release zip
carries three exes. The CLI changed only by G0, which moved the Win32 layer into its own project with no
intended behavior change (#107); no hardware run is claimed for that move, so the release smoke covers it.

| Platform | Tool |
|---|---|
| FlashBlade, NFS-written data | `permissionreset` (repository root) |
| FlashArray, any data | `permissionreset-smb` (this directory) |
| SMB-written data, SACL only | `tools/set-saclonly/` (`permissionreset-smb`'s SACL writes are built; only the combined write has a hardware run) |

## Commands

```powershell
permissionreset-smb inspect \\array\share\dept \\array\share\dept\a.txt    # raw descriptors, JSON lines
permissionreset-smb inspect --no-sacl \\array\share\dept                  # without SeSecurityPrivilege
permissionreset-smb plan audit-plan.json                                  # validate and summarize a plan
permissionreset-smb check plan.json \\array\share\dept                   # dry run: what a reset would write
permissionreset-smb check --validate plan.json \\array\share\dept        # exit 1 unless every object is right
permissionreset-smb apply --evidence-dir ev plan.json \\array\share\dept  # write what differs, read every write back
permissionreset-smb version
```

`inspect` prints, per path, the owner and group SIDs, the stored control word and its flags
(`DaclAutoInherited`, `DaclProtected`, ...), every DACL and SACL ACE with its flags (`ID` marks an
inherited ACE), and the raw descriptor in base64 so two reads can be compared byte for byte. Nothing
is normalized. It opens each object with backup intent and does not follow reparse points. It needs
an elevated shell with `SeBackupPrivilege`, and `SeSecurityPrivilege` unless `--no-sacl`. On
FlashArray the identity also needs the array's audit bypass, as for Set-SaclOnly.

A path that cannot be read still gets a line, with `error` naming the step and the system's reason
(`"open: Access is denied."`) and `win32_error` its code; it has no `descriptor` and no `sacl_read`.
`inspect` exits 0 when every path was read, 1 when any path failed or a privilege is missing (then
it reads nothing and says which privilege on stderr), and 2 on a usage error.

`plan` reads the JSON that `build-spec --smb-plan` (schema 2, or schema 3 when any rule sets
`sacl:`; both carry the DACL and the SACL shape) or `--sacl-plan` (schema 1) writes. The spec has
one parser, in Go; this tool never reads YAML. A plan with another schema version, another
protocol, an unknown field or an unknown match type is refused rather than guessed at, as is a
schema 2 plan with a `sacl` rule (rebuild it as schema 3) and any schema 3 plan whose audit ACEs
are malformed (no `SA`/`FA`, a creator SID, or a missing or contradictory `sacl` list).

`check` takes a schema 2 plan (a DACL-only `build-spec --smb-plan SPEC.yaml`) and walks the tree
top-down with backup intent, never following a reparse point. For each object it works out the
stored form the reset wants (`inherits`, `explicit_plus_inherits` or `protected`; design section
2.1), reads the
DACL, owner and group, and writes one JSON record per object: `ok`, `write` (the object needs its own write),
`follows` (it differs only because an ancestor will be written, after which the array re-derives
it), `keep` (its rule has no `acl:`), `excluded`, `reparse` or `error`. A summary goes to stderr.
A record whose DACL differs carries `dacl_change`, how the stored DACL becomes the desired one
(`apply`'s `written` record states the change planned before the write, not the after-image):
`{"protected": {"from": bool, "to": bool}, "entries": [{"op": "keep"|"remove"|"add", "index": n,
"ace": "<SDDL ACE string>", "inherited": bool}]}`, where `protected.from` is the stored protected
flag and `protected.to` the desired one, `ace` the SDDL string the ace describer prints,
`inherited` the ACE's ID flag. The entries are the wanted ACEs in wanted order (`keep` or `add`,
`index` the wanted position), then the removed stored ACEs in stored order (`remove`, `index` the
stored position). The matching rule: walk the wanted list in order; a wanted ACE is `keep` when an
equal ACE (same type, flags, mask and SID) exists unused in the stored DACL — take the first unused
match — otherwise `add`; every stored ACE left unused is `remove`. A stored DACL that holds
the wanted ACEs in another order shows every
entry as `keep`: `keep` says the ACE is already there, not that it is in place, and `detail` names
the first position that differs. Only `write` records carry it
(`ok`, `follows`, `keep`, `excluded`, `reparse` and pre-read `error` records have none), and with a
schema 3 plan it describes the DACL part only and appears only when `dacl_outcome` is `write` — a
record whose SACL alone differs has none. On `apply` the matching records are `written`, `stopped`
or an error past the compare, and the records file keeps `dacl_change` while it still strips
`before` and `after`.
The per-object records go to the run's **record file**, never stdout: with `--state-dir`, `records.jsonl`
in it; otherwise `permissionreset-smb-check-records-<UTC timestamp>.jsonl` in the current
directory, or `PATH` with `--records PATH` (`--records` is not valid with `--state-dir`, and
`--records -` keeps the old behavior and puts the records on stdout). `--records -` leaves only
what is not per-object on stdout, as the default does: the `{"probe": ...}` line a `sacl:` plan's
preflight reports when there is no `--evidence-dir`. A non-resume run refuses an existing
non-empty record file (exit 2); a `--state-dir --resume` appends to `records.jsonl` after cutting
a torn last line a hard kill can leave.
It reads no SACL — except with a schema 3 plan (any rule sets `sacl:`), where the compare read
covers the SACL and the record carries the two part verdicts (`dacl_outcome`, `sacl_outcome`).
Then `check` enables `SeSecurityPrivilege` and proves the audit bypass on a disposable probe
(under `--probe-dir`, else ROOT) before any tree SACL is read; without a writable probe location
it exits 1, and `--accept-unproven-read` skips the proof with a NOTE. The probe's events go to
`--evidence-dir` as a preflight shard (`preflight-shard-000001.log`, bound in `apply`'s manifest; it opens with step 1's `PROBE-CREATE` lines for the probe directory, subdirectory and file), else to NOTE lines and a `{"probe": ...}` JSON line on stdout. Every principal the plan names, `sacl:` entries included, is resolved once to a
SID on this host first, the resolved principal-SID table is printed, and the check is refused if
one doesn't resolve. `--workers N` (default 16) sets the parallelism. Exit 0
when every object was checked (with `--validate`: and every one is `ok`), 1 otherwise, 2 on a
usage error, and 3 on a clean stop (below).

`check` also has run control (`docs/plan-smb-run-control.md`). `--state-dir DIR` (new or empty) writes
the run's state to DIR: `run.json` (the manifest: plan hash, root, identity, one segment per
process), `records.jsonl` (the per-object records, one JSON line each, so a reader takes the last
line per path),
`checkpoint.jsonl` (one line per completed subtree, with its counts), `status.json` (progress,
rewritten every `--status-interval` seconds, default 1; `previous_total` names the last completed
run with the same root and plan from a sibling state dir, when there is one) and `segments/NNN.log`
(a copy of the segment's stderr). `run.json` and `status.json` are replaced by a rename, never
rewritten in place; a reader (the GUI, a script) opens them with sharing for read, write and
delete (`FileShare.ReadWrite | FileShare.Delete`), so the rename is not blocked, and retries an
open that fails on Windows during the rename. A `STOP` file in DIR asks for a clean stop, as do Ctrl+C and
closing the console: the object in progress finishes, the state is flushed, and the run exits 3.
`--resume --state-dir DIR` continues a stopped (or failed) run, re-checking only what no completed
subtree covers; it is refused when the plan hash, root or command differ, while the run's last
process is still alive, or after the run completed. A checkpoint entry is written only after the
records it covers are durable in the record file, so a hard kill loses at most a torn tail of
one line, which `--resume` cuts before appending. Without `--state-dir` a stop exits 3 the same
way, with nothing left to resume; stdout and the summary are unaffected by `--state-dir` either way.

`apply` takes the same schema 2 plan and walks the same way, but writes. Each object whose DACL
differs from its desired form gets one `SetKernelObjectSecurity` with only the parts that differ
(`DACL_SECURITY_INFORMATION` plus `PROTECTED_`/`UNPROTECTED_DACL_SECURITY_INFORMATION`; owner or
group when the rule names them), and is read back. A directory is finished before its children are
read, so objects that only inherit are found right once their parent is, and are not written. Before
anything in the tree is written it runs a **preflight**: a disposable probe directory (under ROOT, or
under `--probe-dir DIR`, which must exist and be ROOT, under ROOT, or provably on ROOT's volume) with one subdirectory and one file gets the root's DACL and
an audit ACE; it must read back exactly, keep the audit ACE (SeSecurityPrivilege and, on FlashArray,
the audit bypass) and pass down exactly what the tool computes. The probe is removed; a refused
preflight writes nothing in the tree. During the walk two guards stop the run, with no override:

- **G1**: an object whose stored DACL has the dynamic shape (unprotected, right explicit part, the
  rest inherited) but whose inherited part is not what its parent passes down. Either the inheritance
  function disagrees with the array, or the object holds a frozen copy; writing it would freeze it.
- **G2**: a write whose read-back differs: the DACL or its protection, owner or group, the SACL, or
  either auto-inherited bit, or a read-back that fails.

After a stop no new write or directory starts; the run reports `stopped` and not-processed counts
and exits 1. With a schema 3 plan (any rule sets `sacl:`), `apply` writes SACLs too: the preflight
then proves the audit bypass, the root's desired audit ACEs on the probe's children and the
recorded `S:AI` rule before any tree SACL is read; the probe's events are the
`preflight-shard-000001.log` in the evidence directory. A two-part object (DACL and SACL both
differ) goes in one combined write by default (lab-qualified on FlashArray, #105; a NOTE
says so before any write, and the manifest records `write_mode: combined`);
`--no-combined-write` selects the two-write path: one write per part, in `--write-order`
order — `sacl-first` (default) or `dacl-first`, which prints a NOTE once (new access can go
unaudited if a SACL write fails after its DACL write) and is recorded in the manifest.
`--write-order` has no effect without `--no-combined-write` (an explicit one prints a NOTE saying
so); `--combined-write` is accepted as a no-op for compatibility. `--root-sacl-protected` (on
`check` too) forces the root's SACL **Protected**, independently of `--root-protected`.
`--root-protected` (on `check` too) makes the root **Protected**, for a root whose inherited ACEs may
be a frozen copy. `--checkpoint FILE` records complete directories (a directory and all its files
right on every part the plan names) in a v2 checkpoint; on a plan with a `sacl:` rule it also
records each directory's compare-time SACL before any write in that directory. The per-object
records go to the record file: `FILE.records.jsonl` with `--checkpoint`, otherwise
`permissionreset-smb-apply-records-<UTC timestamp>.jsonl` in the current directory, or `PATH` with
`--records PATH`; `--records -` puts them on stdout, the old behavior. A checkpoint line is
written only after the records it covers are durable in the record file, and a non-resume run
refuses an existing non-empty record file (exit 2); `--resume` cuts its torn last line before
appending. `--resume` skips the
files of complete directories on the next run, schema 3 plans included, and uses the recorded
compare-time SACLs to tell a frozen copy from before the first run (a `Write`) from a child that
should have followed that run's parent write (G1-SACL). It refuses a checkpoint whose plan, root,
`--root-protected`, `--root-sacl-protected`, resolved principal table or `S:AI` rule differ, and it
never resumes a v1 checkpoint from an earlier build: remove it and rerun without `--resume`. Resume
assumes the tree did not change between the runs; run `check --validate` afterwards as the
independent proof (`DESIGN-sacl-write.md` 7.1). `--evidence-dir DIR` (new or empty) writes `shard-000001.log` (one line per object: `OK: set
dacl PATH (form)` with the raw descriptor `before=` and `after=` in base64, `SAME:`, `SKIP:`,
`EXCLUDE:`, `ERR:`) and `manifest.json` (complete or incomplete and why, the shard's SHA-256, the
principal table, privileges, preflight result and counts). `apply` needs SeBackupPrivilege and
SeSecurityPrivilege; SeRestorePrivilege is enabled only when the plan names an owner or group and is
turned off otherwise. Under Windows rules a DACL write then needs `WRITE_DAC` from the object's
DACL or ownership; FlashArray did not require it in qualification. Exit 0
when the preflight passed and every object is right, 1 otherwise, 2 on a usage error.

## Build and test

Needs a .NET 10 SDK. `smb/global.json` pins the release SDK exactly, with `rollForward` off, and
dotnet reads it only when run from `smb/` or below. Run from the repository root, as shown, these
commands use the machine's newest SDK, which is fine for development.

The release exe is reproducible. `pwsh smb/release/pack.ps1`, run from a clean checkout of a
commit, gives an exe with the same SHA-256 as the release workflow's build of that commit, and it
prints that hash. Pass the same `-Version` the tag carries. To get there, the script installs the
pinned SDK into a private directory under the temp directory (with Microsoft's `dotnet-install`
script, downloaded on first use and reused afterwards). It then builds with that copy alone, so
the compiler runs on the SDK's own runtime rather than a newer 10.0 patch installed on the machine,
and it refuses to build if it sees any other 10.0 runtime. The zip also matches when it is packed
under the same PowerShell and .NET major version as the runner, since its compressed bytes come
from that runtime.

```bash
dotnet test smb/PermissionResetSmb.sln
dotnet build smb/PermissionResetSmb.sln -c Release
```

`PermissionReset.Smb.Core` (plan loading, rule selection, descriptor decoding) has no Win32 calls,
so it builds and tests on any OS. The Win32 reads live in `PermissionReset.Smb` and run only on
Windows. Rule selection and glob matching are tested against the same Go-generated vectors as
Set-SaclOnly (`tools/set-saclonly/testdata/glob-vectors.json`) and against build-spec's golden plan
(`cmd/build_spec/testdata/saclplan.golden.json`).

## Versions

Independent of `permissionreset`: tags are `smb-vX.Y.Z`, starting at `smb-v0.1.0` (decision record,
section 6). The first release is `smb-v0.1.0`.

Pushing an `smb-vX.Y.Z` tag runs `.github/workflows/release-smb.yml` on a hosted Windows runner: it
builds and tests the solution, then `smb/release/pack.ps1` publishes self-contained single-file
`permissionreset-smb.exe` and `permissionreset-smb-gui.exe` (no .NET runtime needed on the server),
builds `build-spec.exe` from the same commit with Go, zips the three with this README, the console doc
and the LICENSE as `permissionreset-smb_vX.Y.Z_windows_amd64.zip`, smoke-checks the extracted
archive (the console's own plan pipeline, and the console starting) and writes `SHA256SUMS`,
which lists the zip and each exe. Both go to a **draft** release that does not become the repository's latest;
qualification runs on those exact assets before a maintainer publishes it. The tag's X.Y.Z must
equal `<Version>` in `Directory.Build.props`, so bump that file first. CI runs the same pack script
on every pull request, without publishing.

The release exe carries its own .NET runtime (.NET 10 LTS, supported until 2028-11-14). Windows
Update and Microsoft Update never patch it. A release is rebuilt with the patched SDK for each .NET
security release that applies to the code paths this tool uses, and published as a new patch
version. `permissionreset-smb version` prints the runtime it carries, for example
`permissionreset-smb 0.4.1 (.NET 10.0.15)`, so a binary and a scanner report can be tied to it.

### A root written over NFS (preflight and `check`)

A root that data was migrated onto over NFS stores a protected, mode-synthesized DACL with no
inheritable ACE (everyone plus the owner's and group's Unix-mapped SIDs). Three things follow, and
both are about that stored DACL, not the one the plan will write:

- **The preflight judges the plan's root DACL, not the stored one.** The probe directory is made
  under the root, so it first takes whatever the root stores. FlashArray stores a child made under a
  directory that passes nothing down as protected, and a later DACL write to its parent does not
  clear that. So when the plan's root DACL passes something down (an `acl:` rule with OI or CI
  ACEs, for example `--root-protected` with an `fd` template), the probe directory gets that DACL
  before its subdirectory and file are made, and the preflight tests that they inherit it. A share
  or array that does not pass it down is still refused. Up to `smb-v0.4.0` the children were made first (fixed in 0.4.1)
  and a root written over NFS refused with `probe child …/d is protected; it should inherit`.
- **Limit: a root DACL that passes nothing down cannot be probed here.** If the plan's root DACL
  has no OI or CI ACE (or its rule has no `acl:` and the stored DACL has none), the preflight cannot
  test inheritance and refuses with `the root's planned DACL has no inheritable ACE`. Give the root
  rule inheritable ACEs, or use `--probe-dir` on a directory of the same volume whose own parent has
  inheritable ACEs.
- **`check` no longer reports a false error for a stored CREATOR OWNER.** A root whose stored DACL
  holds an inheritable `CREATOR OWNER` ACE used to make `check` fail every child with `needs the
  creating account's SID`, even when the plan's root DACL drops it. What a child inherits is now
  taken from the root's planned DACL only; the stored one is evidence, not an error. A plan whose
  own root DACL passes `CREATOR OWNER` down still gets that error: a reset cannot know the creating
  account. The same stored-ACE case in an audit (`sacl:`) ACL is unchanged.

### The probe must be on ROOT's volume

The audit bypass is a property of the file server, so a probe elsewhere proves nothing about the target.
`check` (with a `sacl:` plan) and `apply` refuse a `--probe-dir` that is not on ROOT's volume, before
any probe object is created (exit 1, nothing written). A probe that is ROOT or under ROOT is accepted
from the path alone. Otherwise, on a FlashArray the key is (the file server's computer name, the first
component of the share's own path from `NetShareGetInfo` level 2), compared case-insensitively; the
SMB2 NEGOTIATE ServerGuid stands in for the name only when the name cannot be read. On a FlashBlade the
volume serial number is compared, and a failed share-path read there means "unavailable", not an error.
When the volume cannot be proven (a read failed, or the array is not recognized from the volume's
maximum component length and label), the probe is refused. Known limit: two FlashArray file systems with
the same bare name in different pods map to one key. The Win32 reads are checked on hardware only; the
decision is unit-tested with fakes (`ProbeVolumeTests`).

A share that is not a Pure array is never read as one. The array is recognised from the volume's maximum
component length and label (1040 and empty: FlashArray; 255 and a label: FlashBlade) and only when the file
system name is NTFS and the volume reports neither encrypted-file nor USN-journal support, which a real NTFS
volume (for example a Windows administrative share) does and the arrays are not expected to. Anything else is
unrecognised, so a `--probe-dir` off ROOT is refused; ROOT or under it is still accepted.

## What the console reads from a schema 3 run

These are read-only facts the CLI writes; the console computes none of them.

- **`permissionreset-smb privileges`** tries to enable `SeBackupPrivilege` and `SeSecurityPrivilege` on its
  own token and prints one JSON line per privilege, `{"privilege", "held", "enabled"}` (and `error` when it
  failed). It exits 0 only when both are enabled, 1 otherwise, 2 on an argument. `held` is true only when the
  enable worked: a token that lacks the privilege, and any other failure, read as not held and not enabled.
  It reads and writes nothing else.
- **`probe` in `status.json`**: `{"passed", "detail", "location"}` for a plan with a `sacl:` rule, written by
  `check --state-dir` once the preflight probe has run or been refused (including a refused `--probe-dir`).
  `location` is `--probe-dir` or ROOT. With `--accept-unproven-read` the probe is skipped and `passed` is
  false. A DACL-only plan has no `probe`. `apply` has no `status.json`, so its probe result stays in its output.
- **`target` in `status.json`**: `{"array", "basis", "max_component_length", "volume_label",
  "file_system_name"}` where `array` is `flasharray`, `flashblade` or `unknown`. It is a hint from the volume's
  name length, label and file system name, never a proof, and `unknown` (not recognized, or not readable)
  is a real answer. `check` and `apply` also print it as `target: ...` on stderr for a schema 3 plan.
- **`sacl_change`** on a schema 3 record has the shape of `dacl_change`, for the audit entries: on a record
  whose `sacl_outcome` is `write`, `written`, `stopped` or `error` and whose desired SACL differs from the
  stored one. It is omitted otherwise, and a DACL-only run has none.
