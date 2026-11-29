# permissionreset-smb v0.2.0: draft release notes and change list

Status: **DRAFT. No release is cut, no tag exists, nothing is published.** This is release prep
on public `main` @ `f0a888e`. Implementation is done for the items below. **Hardware
qualification of the v0.2.0 candidate is pending** (section 4). Do not tag from this file.

The release record that [MAINTAINERS.md](../MAINTAINERS.md) section 5 asks for is assembled here:
candidate revision, artifact checksums, qualification, limitations, compatibility and upgrade
implications. Fill the `TBD` cells from the qualification of the exact tagged assets.

## 1. Candidate

| | |
|---|---|
| Base | `smb-v0.1.0` (tag on `959c505`) |
| Candidate revision | public `main` @ `f0a888e` plus the version bump (section 5, item 1) |
| Not in the candidate | #101 (PENDING, section 3) |
| Release workflow | `.github/workflows/release-smb.yml`, tag `smb-v0.2.0`, draft release only |

## 2. Change list since `smb-v0.1.0`

Requested items first, then everything else under `smb/` that is on `main` since the tag.

| PR | Merge | What | Qualification |
|---|---|---|---|
| #80 | `b19fe29` | Go's byte-level `path.Match` semantics ported to C# (`GoGlob.cs`) and to `tools/set-saclonly`; `build-spec --smb-plan` refuses a comment-only `acl:` rule | TBD: no hardware run is claimed here |
| #96 | `18b4d74` | An SMB write whose self-relative descriptor is over 65,536 bytes is refused at encode, per part. Before, ACLs of 65,520 to 65,532 bytes passed encode and the array refused the write with error 87 | Write-path change after `959c505`: needs its own hardware run before the tag (`smb/CLAUDE.md`). TBD |
| #99 | `0fe7191` | .NET 8 to .NET 10 LTS (SDK `10.0.115`, runtime 10.0.15); `version` prints the runtime | Plan 4.1 CI green. 4.2 (output identity), 4.3 (requalification) and 4.4 (clean server) reported PASS at `2fa0c9c`, evidence on lab branch `qual/fa-smb-dotnet10-2fa0c9c-20261128` @ `d4ae854` (as relayed by the orchestrator; not re-read for this draft) |
| #100 | `f0a888e` | Run control for `check`: `--state-dir`, `--resume`, `--status-interval`, a STOP file, Ctrl+C and console close, exit code 3, `status.json` | **Hardware qualification of `main` @ `f0a888e` failed scenario 3** (a hard kill tears the last line of `records.jsonl`; see #101 in section 3). Other scenarios: TBD |
| #90, #91, #92, #93, #95 | `c94d959`, `5ecdaae`, `4776b78`, `bda30ed`, `cdec283` | Phase 3, SACL writes over SMB: SACL model and FakeTree, plan schema 3, the SACL walk and write path, the SACL preflight, checkpoint v2 | **Built, not qualified on hardware** (`smb/README.md`). Not in the requested list; it is in the binary, so it is listed |
| #82 | `0767c85` | Phase 3 design, `smb/DESIGN-sacl-write.md` | Docs |
| #86 | `cd4ed1e` | The release exe is reproducible (pinned SDK, private SDK copy, deterministic build) | Offline checks in CI |
| #81 | `e481e53` | README: phase 1 evidence at `700630b`, requalification pending | Docs |

## 3. PENDING: #101, not merged

#101, "resume repairs a torn last line in `records.jsonl`", is open and **not in the candidate**.
It fixes the failure above: after a hard kill, `--resume` appended after a torn line, so the first
resumed record and the torn one were lost as one invalid JSON line. `checkpoint.jsonl` can tear the
same way. #101 waits for the next requalification round. Until it merges and qualifies, **do not
describe `check --resume` after a hard kill as supported.** Its own description also records an open
question: hardware showed resumed segments about 6x slower than an uninterrupted run, which the
offline measurement does not explain.

## 4. Qualification state

Each release is qualified on its own assets (`docs/release-acceptance.md`). Nothing below is
qualified for v0.2.0 until the tagged assets pass.

- **Done (implementation):** every item in section 2 is merged, CI is green on `main` @ `f0a888e`.
- **Pending (qualification):** the exact v0.2.0 draft-release assets, against their `SHA256SUMS`.
  Scenarios still to run on the exact candidate: `inspect`, `check`, `apply` (DACL), run control
  including scenario 3 after #101, and the write-path change in #96.
- **Not claimed:** SACL writes (phase 3), the preflight and checkpoint v2 are not hardware
  qualified. #96 and #100 are unqualified on hardware at this revision.

## 5. Before a tag (decisions for the maintainers)

1. **Version bump.** `smb/Directory.Build.props` is still `<Version>0.1.0</Version>`. `pack.ps1`
   refuses a tag whose X.Y.Z differs, so a bump to `0.2.0` is a commit before the tag. It changes
   the binary, so the checksums in section 6 will change.
2. **Merge #101 or not.** Robert's decision for this prep is that #101 waits. Tagging v0.2.0 without
   it ships a `check --resume` that failed scenario 3.
3. **SACL writes in the same release.** They are in the binary and unqualified. Either qualify them
   in this round or say in the release text that they are built but not supported.

## 6. Artifact checksums (dry-run of the pack)

`smb/release/pack.ps1` is PowerShell and builds a Windows exe, and its smoke check runs that exe.
This host (Linux) has no `pwsh`, and the check cannot run a Windows exe here, so no local pack was
run. The dry-run is the `smb-windows` job of the CI run on the merge commit, which runs `pack.ps1`
on every push to `main` without publishing: run `46175455054`, `main` @ `f0a888e`, artifact
`permissionreset-smb-f0a888ed2ed3a98d360a6665a5b6b2b81146a3eb`. I downloaded it, ran
`sha256sum -c SHA256SUMS` (OK) and hashed the extracted files.

| File | SHA-256 | Size |
|---|---|---|
| `permissionreset-smb_v0.1.0_windows_amd64.zip` | `bcfec1a5cb54d2b110f2eb4f43fc5a86e1056f471ac25a415d7c91995cd4c224` | 33,181,731 B |
| `permissionreset-smb.exe` | `41b6e16fe83fe3849bacc8749441c2a8989e22b86baa40239cb1dca4564c1369` | 73,851,816 B |
| `README.md` | `ad40ccb6f6f87c01af3396708182f08af076768b44da327c73d9baa9efdc152b` | 14,113 B |
| `LICENSE` | `10f04dd5f021fd43bd4c0113a6095bc8b9c256407ea16994cd8ef1cd9c051cee` | 10,769 B |

These are **dry-run values, not release checksums.** The zip is named `v0.1.0` because the version
is not bumped (section 5, item 1). I did not run the exe, and I did not confirm that a local pack
gives the same exe SHA-256 as CI. The release checksums are the `SHA256SUMS` of the draft release
the tag workflow creates, and the qualification must run on those.

## 7. Draft release text

> **permissionreset-smb v0.2.0.** Draft: qualify these exact assets against `SHA256SUMS` before
> publishing (`docs/release-acceptance.md`).
>
> Changes since v0.1.0:
> - .NET 10 LTS (was .NET 8, end of support 2026-11-10). The exe is self-contained and carries its
>   runtime; `version` prints it.
> - Glob matching follows Go's byte-level `path.Match`; a comment-only `acl:` rule is refused in
>   `build-spec --smb-plan`.
> - A write whose descriptor is over 65,536 bytes is refused before it is sent, per part.
> - `check` gains run control: `--state-dir`, `--resume`, `--status-interval`, a STOP file, exit 3.
> - SACL writes (phase 3) are built. **They are not qualified on hardware.**
>
> Known limitations: `check --resume` after a hard kill can lose the torn last record (fix pending,
> not in this release). Qualification: TBD.

## 8. Compatibility and upgrade implications

- `version` output changes from `permissionreset-smb 0.1.0` to `permissionreset-smb 0.1.0 (.NET 10.0.15)`
  form. A script that matches the old line exactly breaks. I found none in the repository.
- The exe is about 8% larger than the .NET 8 build (this section's sizes: zip 33.2 MB against 30.6 MB at `54c96b7`).
- `check` gains options and files in a state directory. `apply` still refuses the run-control options.
- A checkpoint v1 file is refused on `apply --resume` (checkpoint v2, #95); remove it and rerun
  without `--resume`.
- The .NET runtime inside the exe is patched only by a new release (`smb/README.md`, Versions).
