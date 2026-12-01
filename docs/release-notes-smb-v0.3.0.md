# permissionreset-smb v0.3.0: draft release notes

Status: **DRAFT. `smb-v0.3.0` is not tagged and nothing is published.** The maintainers decide the tag
after this change is merged and a lab acceptance smoke has run on the exact assets
([release-acceptance.md](release-acceptance.md)). The checksum cells in section 5 are empty until that
tag's workflow has run.

The release record that [MAINTAINERS.md](../MAINTAINERS.md) section 5 asks for is assembled here:
candidate revision, artifacts, qualification, limitations, compatibility.

## 1. Candidate

| | |
|---|---|
| Base | `smb-v0.2.0` (tag on `0dee0bb`) |
| Candidate revision | public `main` after the merge of this change (fill in the commit when the tag is cut) |
| Version | `0.3.0` (`smb/Directory.Build.props`; `pack.ps1` refuses a tag whose X.Y.Z differs) |
| Release workflow | `.github/workflows/release-smb.yml`, tag `smb-v0.3.0`, draft release only |

## 2. What changes since `smb-v0.2.0`

| PR | What | Qualification |
|---|---|---|
| #110 | **`permissionreset-smb-gui.exe`**, a thin WPF run console for DACL resets (`docs/smb-gui-console.md`). It only spawns `build-spec.exe` and the CLI: build plan, plan, check, summary and exact commands, type the root's name, apply, then a fresh `check --validate`. Force stop (no pause) and resume from the CLI's own checkpoint; list, open, follow and resume earlier runs; ask before leaving an unfinished run. It writes no ACL, parses no YAML and has no Explore, ACL editor or SACL support | Accepted in a lab qualification on FlashArray over SMB, **DACL plans only** (evidence in the private lab repo). Offline: 148 tests on CI, plus 5 live tests against the real tools on local NTFS, run by the developer |
| this change | The console joins the release zip, with `build-spec.exe` (built from the same commit with Go) beside it; `SHA256SUMS` lists the zip and each exe; the smoke check covers the new files; version `0.3.0` | Offline: CI runs the same pack and smoke check. Needs the acceptance smoke on the exact zip |
| #107 | G0: `Win32Security.cs` and `Win32Tree.cs` move, unchanged, into a new project `PermissionReset.Smb.Windows`. The CLI references it | No behavior change intended (git shows 100% renames). **No hardware run is claimed for the move.** The acceptance smoke on the new CLI exe covers it |
| #109 | `build-spec` gains `--from-smb-descriptor` and a spec-JSON contract for the planned GUI | Offline tests. Not used by the console. It is in the zip, so `build-spec.exe` differs from what the Go release builds |
| #108 | Docs: GUI plan for `smb-v0.2.0` | Docs |

The CLI's check, apply and run-control behavior is not changed by this release; its exe still differs
from `smb-v0.2.0` because of the version string and the project move (#107).

## 3. The zip now holds three exes

`permissionreset-smb_v0.3.0_windows_amd64.zip`:

| File | What |
|---|---|
| `permissionreset-smb.exe` | the CLI (self-contained, single file) |
| `permissionreset-smb-gui.exe` | the run console (self-contained, single file, compressed; not trimmed because WPF cannot be) |
| `build-spec.exe` | the plan builder the console runs, `GOOS=windows GOARCH=amd64`, `CGO_ENABLED=0`, `-trimpath`, version `smb-v0.3.0` |
| `smb-gui-console.md`, `README.md`, `LICENSE` | documents |

The console finds the two tools next to itself and refuses to run a step when the CLI's version differs
from its own. `SHA256SUMS` lists the zip and each exe by its path inside the unzipped folder, so after
unzipping beside the file, `sha256sum -c --ignore-missing SHA256SUMS` checks all four.

Sizes from a local pack of this change (not the release assets): zip 93,607,849 B; CLI 73,895,888 B;
console 65,012,762 B; `build-spec.exe` 5,486,592 B. Two local packs of one commit gave identical hashes
for all three exes. The zip grows from 33.2 MB (`smb-v0.2.0`) to about 94 MB. A CLI-only operator
downloads the console too; there is no separate CLI zip.

## 4. Qualification state

- **Done (implementation):** the console, the packing and the smoke check are merged or in this change.
- **Done (lab, FlashArray over SMB):** the console accepted for DACL plans.
- **Done (offline):** `pack.ps1` smoke on the extracted zip: `version`; `plan` on both golden plans;
  `build-spec --version`; `build-spec --smb-plan` on a DACL spec followed by `plan` on its output (schema
  2); the console is an x64 GUI exe, starts beside both tools and is still running 8 seconds later. This
  does not click through a run.
- **Pending (before the tag is published):** the acceptance smoke on the exact `smb-v0.3.0` assets
  against `SHA256SUMS`, including the CLI exe that carries the #107 project move.
- **Not qualified:** SACL plans in the console (it refuses a schema 3 plan); FlashBlade SMB; window
  sizing on more than one monitor (the primary monitor's work area is used).
- **Not measured at this revision:** the console's first-start time after the Runs list was added.
  The earlier measurement (about 750 to 960 ms to the first tool probe on one VM) predates it.
- **Unchanged from `smb-v0.2.0`:** the CLI's unverified paths (torn-line repair, the combined-write
  encode fallback, a non-default `--write-order`, more than one kill point).

## 5. Artifact checksums

Filled in from the tag workflow's draft release after the tag (the maintainers push it).

| File | SHA-256 | Size |
|---|---|---|
| `permissionreset-smb_v0.3.0_windows_amd64.zip` | TBD | TBD |
| `permissionreset-smb.exe` | TBD | TBD |
| `permissionreset-smb-gui.exe` | TBD | TBD |
| `build-spec.exe` | TBD | TBD |

## 6. Release text (proposed)

> **permissionreset-smb v0.3.0.** Adds `permissionreset-smb-gui.exe`, a thin Windows console for DACL
> resets: it builds the plan, runs `check`, shows the summary and the exact commands, then `apply` and a
> fresh `check --validate`, by driving `permissionreset-smb.exe` and `build-spec.exe`. It writes no ACL
> itself. The zip now holds all three exes; `SHA256SUMS` lists the zip and each exe.
>
> Qualified: the console for DACL plans on FlashArray over SMB (lab qualification).
> Not qualified: SACL plans (the console refuses them), FlashBlade over SMB, window sizing across several
> monitors. The exes are not Authenticode-signed.
>
> The CLI's behavior is unchanged from v0.2.0; its Win32 code moved into its own project (no behavior
> change intended).

## 7. Compatibility and upgrade implications

- **The zip is about 94 MB, not 33 MB**, and now holds `permissionreset-smb-gui.exe`, `build-spec.exe`
  and `smb-gui-console.md` beside the CLI. A script that expects a single file in the folder, or the
  zip's old size, needs a change.
- **`SHA256SUMS` has four lines, not one.** `sha256sum -c SHA256SUMS` on the zip alone reports the
  exes as missing; pass `--ignore-missing`, or unzip beside the file first.
- `version` prints `permissionreset-smb 0.3.0 (.NET 10.0.15)` (the runtime is the one the pinned SDK
  carries; a patch release changes it).
- **The console is unsigned.** A host with application control (WDAC, AppLocker) that blocks unsigned
  binaries blocks it. A signing decision is open (`plan-smb-gui.md`, open question 4).
- The console needs the CLI and `build-spec.exe` of its own version beside it, and an elevated shell
  for the same reasons the CLI does (backup privilege; the console says so and offers a restart as
  administrator).
- The release workflow now sets up Go: `build-spec.exe` is built on the runner from the tagged commit.
