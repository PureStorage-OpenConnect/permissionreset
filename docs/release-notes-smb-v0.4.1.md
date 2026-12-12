# permissionreset-smb v0.4.1: release notes

Status: **`smb-v0.4.1` is tagged on `48da762` (annotated tag, `permissionreset-smb 0.4.1`) and was published on 2026-12-12.** The lab acceptance smoke on the exact assets
([release-acceptance.md](release-acceptance.md)) passed before it was published (section 4).

This is a patch release on `smb-v0.4.0`: two field findings (F16, F15), a version label in the console,
and test changes. The release record that [MAINTAINERS.md](../MAINTAINERS.md) section 5 asks for is
assembled here. Lab results are cited as "private lab record"; this file names no host, share, array,
identity or lab PR.

## 1. Candidate

| | |
|---|---|
| Base | `smb-v0.4.0` (tag on `77f512f`) |
| Candidate revision | public `main` at `48da762` (the tag points at it) |
| Version | `0.4.1` (`smb/Directory.Build.props`; `pack.ps1` refuses a tag whose X.Y.Z differs) |
| Release workflow | `.github/workflows/release-smb.yml`, tag `smb-v0.4.1`, draft release only |

## 2. What changes since `smb-v0.4.0`

| PR | What | Qualification |
|---|---|---|
| #136 (F16) | **`apply` on a root written over NFS.** The root of a tree that data was migrated onto over NFS stores a protected, mode-synthesized DACL with no inheritable ACE. The preflight made its probe children under that stored DACL, FlashArray stored them protected, and `apply` refused with `probe child …/d is protected; it should inherit` before writing anything. The preflight now writes the plan's root DACL to the probe directory, protected, before the children are made, and then tests inheritance as before. A share or array that does not pass the DACL down is still refused. When the plan's root DACL itself has no OI or CI ACE, the refusal names that cause and points to `--probe-dir`. The probe record gains one write event (on the probe directory) before its children are created | **Lab-qualified on FlashArray over SMB (private lab record):** the refused root passes the preflight, applies and validates; the refusal for a root DACL with nothing inheritable, and `--probe-dir` on an ancestor with inheritable ACEs, behave as documented. The refusal on an array that does not inherit is covered by unit tests only, not hardware |
| #136 (F15) | **`check` and a stored CREATOR OWNER.** A root whose stored DACL holds an inheritable `CREATOR OWNER` ACE made `check` fail every child with `needs the creating account's SID`, even when the plan's root DACL drops it. What a child inherits now comes from the plan's root DACL only; the stored one is evidence, not an error. A plan whose own root DACL passes `CREATOR OWNER` down still gets that error. The same stored-ACE case in an audit (`sacl:`) ACL is unchanged | **Lab-qualified on FlashArray over SMB (private lab record)** |
| #132 | The console shows its own version in the header and the window title (`v0.4.1 (abc1234)`, or `v0.4.1` for a build with no commit) | Offline tests |
| #134, #135 | Test only: two flaky tests fixed, and `AWorkerFaultStopsTheRunAndIsReported` made stronger (it counts from the stop, and a mutation check shows it fails when the stop is broken) | CI; no product change |
| #133, #138 | Docs only: the FlashBlade access control style prerequisite of `Set-SaclOnly`, and the limit that an NFS ACL restore cannot keep the Windows inheritance link | Docs |

The preflight change is a write-path change (it adds one write to the probe directory). It has its own
hardware run, recorded above, as `smb/CLAUDE.md` requires before a tag. Plans, records, exit codes and
the `check` and `apply` behavior for roots that already passed are not changed.

## 3. The zip

Same three exes as `smb-v0.4.0`: `permissionreset-smb.exe`, `permissionreset-smb-gui.exe` and
`build-spec.exe`, with `smb-gui-console.md`, `README.md` and `LICENSE`. `SHA256SUMS` lists the zip and each
exe by its path inside the unzipped folder.

## 4. Qualification state

- **Done (implementation):** everything in section 2 is merged on `main` (the version bump merges with this file).
- **Done (lab, FlashArray over SMB, private lab record):** F16 and F15 as in section 2, on a root written
  over NFS. Everything `smb-v0.4.0` lists as lab-qualified is not re-run for this patch.
- **Done (offline):** the CI test suites, including the new F16 and F15 tests with synthetic SIDs.
- **Done (acceptance smoke, private lab record):** run on the exact draft zip (SHA-256 `c0094aa9…ef807a`, section 5), FlashArray over SMB, DACL only. **Passed.** The release was then published on 2026-12-12.
  - The console window title showed `v0.4.1`. The console header text was not verified.
- **Not qualified:**
  - **The refusal on an array that does not inherit** (the preflight on a share that ignores the planned
    root DACL): unit tests only, not hardware.
  - **The SACL-side case:** a stored inheritable `CREATOR OWNER` in a `sacl:` ACL is unchanged.
  - **FlashBlade over SMB.** FlashBlade SMB apply and a written `sacl_change` there were not run; the
    console's SACL display on FlashBlade is display-checked only.
  - **SACL with the security privilege.** An identity that holds `SeSecurityPrivilege` was not run.
  - **Path rules, not verified:** paths that differ only by case, a GUI apply of a path plan,
    FlashBlade, `--partitions`, and SACL rules combined with path rules.
  - **Multi-monitor window sizing** (the primary monitor's work area is used).
- **Limit that stays:** a plan whose root DACL passes nothing down cannot be probed on the root; use
  `--probe-dir` on a directory of the same volume whose own parent has inheritable ACEs.
- **Unchanged from `smb-v0.2.0`:** the CLI's unverified paths (torn-line repair, the combined-write
  encode fallback, a non-default `--write-order`, more than one kill point). The run-control plan is
  qualified in part: hard kill and the console's Force stop and Resume pass; the stop file and Ctrl+C
  were not run.

## 5. Artifact checksums

From the draft release the tag workflow made (run 48926815707, attempt 2; attempt 1 failed in a flaky test and nothing was built), downloaded and hashed again by hand; the exe lines match `SHA256SUMS` after unzipping. `SHA256SUMS` itself is `a0234ccfe01e36cb997acd13a7d96c589654cf4c88e8407e21154973d9da42b1` (499 bytes).

| File | SHA-256 | Size |
|---|---|---|
| `permissionreset-smb_v0.4.1_windows_amd64.zip` | `c0094aa92f749403c2355815572267e5ae54834a241de30ab8484d0e58ef807a` | 95,197,377 |
| `permissionreset-smb.exe` | `8399aeb734b737b70c95c3121b2750a2ac1e401d40c921e3e7d7a7ca58cbe440` | 73,959,376 |
| `permissionreset-smb-gui.exe` | `edfffedbd2c2f4ee9ea5d8d7e76ce88056540f4b904fe03494ead9009bc42f62` | 65,489,838 |
| `build-spec.exe` | `62f27a8acfc1b1e27a91ace99bdc7b5c541cad3cc89a77d4bf8856d6fe9d4936` | 4,913,664 |

## 6. Release text (proposed)

> **permissionreset-smb v0.4.1.** Fixes `apply` refusing a root that data was written to over NFS (the
> preflight now probes with the plan's root DACL), and `check` reporting a false CREATOR OWNER error for
> such a root. The console shows its version.
>
> Qualified on FlashArray over SMB (lab qualification): both fixes. Not qualified: the refusal on an
> array that does not inherit (unit tests only), FlashBlade over SMB, an identity that holds the
> security privilege, path rules with `--partitions`, SACL rules or a GUI apply, window sizing across
> several monitors. The exes are not Authenticode-signed.

## 7. Compatibility and upgrade implications

- `version` prints `permissionreset-smb 0.4.1 (.NET 10.0.15)` (the runtime is the one the pinned SDK
  carries). The console refuses to run a step when the CLI's version differs from its own, so use the
  three exes from one zip.
- The preflight record shows one more write event on the probe directory than in `0.4.0`. A tool that
  reads the preflight shard by position should read it by event name.
- Plans, specs and `SHA256SUMS` layout are as in `smb-v0.4.0`.
- **The console is unsigned.** A host with application control (WDAC, AppLocker) that blocks unsigned
  binaries blocks it. A signing decision is open (`plan-smb-gui.md`, open question 4).
