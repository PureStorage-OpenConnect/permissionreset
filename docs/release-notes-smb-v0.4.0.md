# permissionreset-smb v0.4.0: release notes

Status: **`smb-v0.4.0` is tagged on `77f512f` (annotated tag, `permissionreset-smb 0.4.0`) and the release was published on 2026-12-10.** The lab acceptance smoke on the exact assets
([release-acceptance.md](release-acceptance.md)) passed on 2026-12-10 before it was published (section 4).

The release record that [MAINTAINERS.md](../MAINTAINERS.md) section 5 asks for is assembled here:
candidate revision, artifacts, qualification, limitations, compatibility. Lab results are cited as
"private lab record"; this file names no host, share, identity or lab PR.

## 1. Candidate

| | |
|---|---|
| Base | `smb-v0.3.0` (tag on `a416089`) |
| Candidate revision | public `main` at `77f512f` (the tag points at it) |
| Version | `0.4.0` (`smb/Directory.Build.props`; `pack.ps1` refuses a tag whose X.Y.Z differs) |
| Release workflow | `.github/workflows/release-smb.yml`, tag `smb-v0.4.0`, draft release only |

## 2. What changes since `smb-v0.3.0`

| PR or work | What | Qualification |
|---|---|---|
| G-1.1 (in `smb-v0.3.0`'s console, checked after it) | The console's second version: Pure Sans, lazy tree badges, grouped entries, spec preview, Pause for `check` and `validate`, the Results view | Lab-checked (private lab record). The check found that spec rules matched the base name only; path rules (#117) address that |
| #117 | **`match.path`**: a rule can match a root-relative path glob (`**` segments); first match wins; an outer rule before an inner one is refused at load. `build-spec --smb-plan` carries it; `--sacl-plan` (schema 1) refuses it. The SMB CLI matches case-insensitively | Offline tests, plus the lab run below |
| #122 | **The plan preview**: the Preview/Run tab shows one card per rule, in plan order, before any check, built from Core's `Plan`; the Explore audit preview; Results shows Read, Modify and Full control with the NFSv4 bits beside each entry | Path rules and the plan preview: **lab-qualified on FlashArray over SMB, DACL only (private lab record)**; see section 4 |
| G-2, CLI (`privileges` command, probe and target in `status.json`, `sacl_change` on written records, same-volume rule for `--probe-dir`, a non-Pure share is never classified as an array) | The CLI side of SACL writes: `permissionreset-smb privileges` enables and reports `SeBackupPrivilege` and `SeSecurityPrivilege`; a schema 3 record carries `sacl_change` | **Lab-qualified on FlashArray over SMB (private lab record)**, with an identity that lacks the security privilege: SACL-only and Both modes passed `--validate` and read-back |
| G-2, console (the SACL console, plan 7.8) | The console runs schema 3 plans: the privilege chip, the refusal before Check, the audit preview, "Also copy audit entries" in Explore, the audit-safe write note | **Lab-qualified on FlashArray (private lab record).** FlashBlade: display-checked only |
| G-1.2 (plan 7.9, #124 and the follow-ups) | Attention and scroll fixes: one Run page, the apply checklist, an inner scroll region that hands the wheel to its parent, plain labels, plan-card names, the accounts table, live apply rate, no empty tables, one color rule for the whole console | **Lab-qualified (private lab record)**: one console run of a schema 3 plan with the apply checklist passed at about 1350x840 and 1100x640 and was accepted by the maintainer |
| #118, #119, #120, #121, #123, #125, #126, #127, #128 and the G-1.2 docs PRs | Plans, status sync and review fixes | Docs, or covered by the rows above |

The CLI's check, apply and run-control behavior for DACL plans is not changed by this release, apart from
`match.path` rule selection, the `--probe-dir` same-volume refusal, and the `sacl_change` and status
fields above.

## 3. The zip

Same three exes as `smb-v0.3.0`: `permissionreset-smb.exe`, `permissionreset-smb-gui.exe` and
`build-spec.exe`, with `smb-gui-console.md`, `README.md` and `LICENSE`. `SHA256SUMS` lists the zip and each
exe by its path inside the unzipped folder, so after unzipping beside the file,
`sha256sum -c --ignore-missing SHA256SUMS` checks all four. File sizes are not recorded here until the
tag workflow has run.

## 4. Qualification state

- **Done (implementation):** everything in section 2 is merged on `main`.
- **Done (lab, FlashArray over SMB, private lab record):**
  - The DACL run console, including Resume.
  - G-1.1 (lab-checked) and G-1.2.
  - SACL writes, CLI and console, with an identity that lacks the security privilege.
  - Path rules, DACL only. A plan with 10 path rules and a default passed. First match wins, and an
    outer-before-inner spec is refused at load. Rule matching equalled an independent first-match
    classifier on all 68,104 objects. The CLI dry run, apply (error 0) and `--validate` passed, and
    read-back found 0 mismatches against the expected entries for each rule. The console's dry-run
    counts and per-object records equalled the CLI's.
- **Done (offline):** the `pack.ps1` smoke on the extracted zip and the CI test suites. This does not
  click through a run.
- **Done (acceptance smoke, 2026-12-10, private lab record):** run on the exact draft zip (SHA-256 `5a24093f…a747a`, section 5), FlashArray over SMB, DACL only. **Passed, no failures.** Scope: one share, one client, structural DACL agreement only.
  - The CLI prints `permissionreset-smb 0.4.0`, and both exes carry product version `0.4.0+77f512f`.
  - The release smoke steps (dry run, perturb, apply, re-plan with 0 changes, `check --validate` with 0 errors) passed, as for `smb-v0.3.0`.
  - Path rules: the release `build-spec` builds a plan byte-identical to the pre-release build. A misordered spec is refused, naming both rules. The CLI dry run had 0 errors and wrote nothing, and its rule labels matched an independent classifier on every object.
  - The console, run from the asset directory, builds the path-rules plan as valid, and its dry-run check matches the CLI counts and records.
- **Not verified in the acceptance smoke:** a visible version label in the console (there is none in 0.4.0; #132 adds it in 0.4.1); the console apply, validate, Pause, Resume and Results tab; a path-plan apply (the smoke ran the dry run only; the pre-release pack applied it and read back clean, see above).
- **Not qualified:**
  - **FlashBlade over SMB.** FlashBlade SMB apply and a written `sacl_change` there were not run; the
    console's SACL display on FlashBlade is display-checked only.
  - **SACL with the security privilege.** An identity that holds `SeSecurityPrivilege` was not run.
  - **Path rules, not verified:** paths that differ only by case, a GUI apply of a path plan,
    FlashBlade, `--partitions`, and SACL rules combined with path rules. The plan cards show no per-rule
    match count.
  - **Multi-monitor window sizing** (the primary monitor's work area is used).
- **Unchanged from `smb-v0.2.0`:** the CLI's unverified paths (torn-line repair, the combined-write
  encode fallback, a non-default `--write-order`, more than one kill point). The run-control plan is
  qualified in part: hard kill and the console's Force stop and Resume pass; the stop file and Ctrl+C
  were not run.

## 5. Artifact checksums

From the draft release the tag workflow made (run 48582464076), downloaded and hashed again by hand; the exe lines match `SHA256SUMS` after unzipping. `SHA256SUMS` itself is `c6e4656c409ee38fd19a8fe3890623b16faa051e01cd1caa2c2effe76e43ade6` (499 bytes).

| File | SHA-256 | Size |
|---|---|---|
| `permissionreset-smb_v0.4.0_windows_amd64.zip` | `5a24093f5031590514b8261c621c08b6d27b323ece11e5fe116ccf66ce1a747a` | 95,194,730 |
| `permissionreset-smb.exe` | `695574ed989b5ce98261fa4304d0bcb3c086929cf389c64dfeba2059a262147d` | 73,955,280 |
| `permissionreset-smb-gui.exe` | `7abfd12e8b063e670e3859a8e50f62547cf6a75a17277aba8f2cf43235fca2ea` | 65,488,822 |
| `build-spec.exe` | `50c941eb1ab1f1a14e9d3f907d6633f047bbb41e651806cac2cc7885df976786` | 4,913,664 |

## 6. Release text (proposed)

> **permissionreset-smb v0.4.0.** The console and the CLI gain SACL (audit entry) writes, path rules in
> the plan, a plan preview, and the G-1.2 attention fixes.
>
> Qualified on FlashArray over SMB (lab qualification): the console for DACL plans, SACL writes (CLI and
> console, with an identity that lacks the security privilege), path rules (DACL only) and the G-1.2
> console. Not qualified: FlashBlade over SMB, an identity that holds the security privilege, path rules
> with `--partitions`, SACL rules or a GUI apply, window sizing across several monitors. The exes are not
> Authenticode-signed.

## 7. Compatibility and upgrade implications

- `version` prints `permissionreset-smb 0.4.0 (.NET 10.0.15)` (the runtime is the one the pinned SDK
  carries; a patch release changes it). The console refuses to run a step when the CLI's version
  differs from its own, so use the three exes from one zip.
- A schema 3 plan (SACL) needs this release's CLI; the console now runs schema 3 plans.
- A spec with `match.path` needs the Go `build-spec` of this release; the SMB CLI matches paths
  case-insensitively. `--sacl-plan` (schema 1) refuses `match.path`.
- `apply` with a `sacl:` rule needs `SeSecurityPrivilege` for the audit-safe write, and a `--probe-dir`
  on ROOT's volume.
- **The console is unsigned.** A host with application control (WDAC, AppLocker) that blocks unsigned
  binaries blocks it. A signing decision is open (`plan-smb-gui.md`, open question 4).
- The zip size and `SHA256SUMS` layout are as in `smb-v0.3.0`.
