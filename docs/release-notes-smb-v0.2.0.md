# permissionreset-smb v0.2.0: release notes and change list

Status: **`smb-v0.2.0` is published** (tag on `main` @ `0dee0bb`; release
https://github.com/PureStorage-OpenConnect/permissionreset/releases/tag/smb-v0.2.0, published
2026-12-01 by Robert). The tagged assets passed a lab acceptance smoke on FlashArray over SMB
(Both, DACL-only and SACL-only at 4 processes; hard kill plus `--resume` lost 0 records;
`check --validate` exit 0). Lab qualification of #104, #103 and #105 also passed on the candidate
commits (section 4).

The release record that [MAINTAINERS.md](../MAINTAINERS.md) section 5 asks for is assembled here:
candidate revision, artifact checksums, qualification, limitations, compatibility and upgrade
implications. The `TBD` cells in section 2 are rows with no hardware run claimed; they were not filled by the tagged-asset smoke.

## 1. Candidate

| | |
|---|---|
| Base | `smb-v0.1.0` (tag on `959c505`) |
| Candidate revision | public `main` @ `925e927` plus the version bump to `0.2.0` (section 5, item 1; done in #102) |
| Not in the candidate | nothing known: #101 is closed as superseded by #104, which carries its fix (section 3) |
| Release workflow | `.github/workflows/release-smb.yml`, tag `smb-v0.2.0`, draft release only |

## 2. Change list since `smb-v0.1.0`

Requested items first, then everything else under `smb/` that is on `main` since the tag.

| PR | Merge | What | Qualification |
|---|---|---|---|
| #80 | `b19fe29` | Go's byte-level `path.Match` semantics ported to C# (`GoGlob.cs`) and to `tools/set-saclonly`; `build-spec --smb-plan` refuses a comment-only `acl:` rule | TBD: no hardware run is claimed here |
| #96 | `18b4d74` | An SMB write whose self-relative descriptor is over 65,536 bytes is refused at encode, per part. Before, ACLs of 65,520 to 65,532 bytes passed encode and the array refused the write with error 87 | Write-path change after `959c505`: needs its own hardware run before the tag (`smb/CLAUDE.md`). TBD |
| #99 | `0fe7191` | .NET 8 to .NET 10 LTS (SDK `10.0.115`, runtime 10.0.15); `version` prints the runtime | Plan 4.1 CI green. 4.2 (output identity), 4.3 (requalification) and 4.4 (clean server) reported PASS at `2fa0c9c`, evidence on lab branch `qual/fa-smb-dotnet10-2fa0c9c-20261128` @ `d4ae854` (as relayed by the orchestrator; not re-read for this draft) |
| #100 | `f0a888e` | Run control for `check`: `--state-dir`, `--resume`, `--status-interval`, a STOP file, Ctrl+C and console close, exit code 3, `status.json` | **Hardware qualification of `main` @ `f0a888e` failed scenario 3** (a hard kill tears the last line of `records.jsonl`). Fixed in #104, which passed the hard-kill-plus-resume scenario with 0 records lost (below). Other scenarios: TBD |
| #104 | `7052f54` | Per-object records of `check` and `apply` go to a durable record file instead of stdout (`--records PATH`; `--records -` keeps stdout). A checkpoint entry is persisted only after every record before it is flushed to disk, so a checkpoint never leads its records. `--resume` cuts a torn last line before appending (the #101 fix, `815afc3`). A non-resume run refuses an existing non-empty record file (exit 2) | **PASS** in lab qualification, two hardware labs, FlashArray over SMB, at `12e0642`: head-vs-null-stdout throughput 0.95 to 1.07x at 1, 2 and 4 processes (target: within 10%); hard kill plus `--resume` lost 0 records (31,771 checkpointed lines in one lab, 4 lanes in the other), the union is complete, `check --validate` exit 0. **Torn-line repair was not exercised on hardware** (the kill landed on a whole line); it is covered offline only. Offline durability tests also freeze the record stream mid-run |
| #103 | `34156e8` | `apply` can write a two-part object (DACL and SACL both differ) as one `SetKernelObjectSecurity` call with both info bits (`--combined-write`), with one read-back checked per part. A part or descriptor that fails to encode falls back to the two-call path. Manifest records `write_mode` | **PASS** in lab qualification, one hardware lab, FlashArray over SMB, at `24345f4` rebased (the same code path as the #105 default): Both mode 1.48 to 1.52x at 1, 2 and 4 processes; SMB ops per object 22.81 to 13.81; read-back byte-identical to the two-call path on 480 of 480 objects; `--validate` 8 of 8; kill plus resume on Both mode with 4 processes lost 0 records. Offline tests on FakeTree as well |
| #105 | `925e927` | The combined write is `apply`'s default for two-part objects; `--no-combined-write` opts out to the previous two calls in `--write-order` order; `--combined-write` stays a no-op. DACL-only and SACL-only objects are written as before. A NOTE prints before any write on a plan with a `sacl:` rule | Smoke **PASS** in lab qualification, one hardware lab, at `cadb7d5`: default 1.54x, opt-out equals the pre-#103 behavior, read-back identical, `--validate` exit 0. Q-SACL-COMBINED is resolved for default-on by Robert's decision (the design file still lists it; see section 5). Offline tests as well |
| #101 | closed | Superseded by #104, which includes its commit | n/a |
| (stdout batching) | `9410c56`, `815afc3` | Intermediate commits on the path to #104; their stdout-batching design was replaced by the record file | See #104 |
| #90, #91, #92, #93, #95 | `c94d959`, `5ecdaae`, `4776b78`, `bda30ed`, `cdec283` | Phase 3, SACL writes over SMB: SACL model and FakeTree, plan schema 3, the SACL walk and write path, the SACL preflight, checkpoint v2 | **Supported on FlashArray over SMB** (Robert's decision, option A): SACL-only and Both modes passed `--validate` and read-back in two hardware labs (lab qualification; evidence in the private lab repo). Not qualified: see section 4 |
| #82 | `0767c85` | Phase 3 design, `smb/DESIGN-sacl-write.md` | Docs |
| #86 | `cd4ed1e` | The release exe is reproducible (pinned SDK, private SDK copy, deterministic build) | Offline checks in CI |
| #81 | `e481e53` | README: phase 1 evidence at `700630b`, requalification pending | Docs |

### 2.1 Performance, Both mode (lab measurement, public-safe)

From lab qualification on FlashArray over SMB, relayed by the orchestrator; raw evidence stays in
the private lab repo. Same tree, `apply` in Both mode (DACL and SACL), 4 processes (the #103 run
measured 1.48 to 1.52x across 1, 2 and 4 processes):

| | Previous path (two calls, stdout records) | `main` @ `925e927` (combined write, record file) | Change |
|---|---|---|---|
| Throughput | ~4,990 parts/s | ~7,660 parts/s | 1.54x |
| SMB operations per object | 22.81 | 13.81 | -9.00 |

These are lab measurements on the candidate commits, not on the tagged assets. The offline
benchmark in #104 (check, 57,837 objects, 16 workers, simulated write and flush latency) shows the
same direction for stdout: 162 s per-line, 1.6 s batched, 0.7 to 0.8 s record file.

## 3. #101: closed, superseded by #104

#101, "resume repairs a torn last line in `records.jsonl`", is closed. #104 cherry-picked its commit
(`815afc3`, `TruncateTornTail`) and added the ordering guarantee that a checkpoint never leads its
records, which the first stdout-batching attempt (`9410c56`) lacked: it lost records for directories
the checkpoint had marked done. Hardware qualification of `9410c56` failed in both labs. #104 at `12e0642` passed the
hard-kill-plus-resume scenario in both labs with 0 records lost. **The torn-line repair itself was
not hit on hardware** (the kill landed on a whole line); say that if `check --resume` is described
as supported. An earlier note recorded an open question:
hardware showed resumed segments about 6x slower than an uninterrupted run, which the offline
measurement did not explain. It is not answered here.

## 4. Qualification state

Each release is qualified on its own assets (`docs/release-acceptance.md`). The tagged assets
passed a lab acceptance smoke (first bullet below). The other lab results are on the candidate
commits named in section 2.

- **Done (tagged assets):** lab acceptance smoke PASS on the exact published assets (checked against
  `SHA256SUMS`), FlashArray over SMB: Both, DACL-only and SACL-only at 4 processes; hard kill plus
  `--resume` lost 0 records; `check --validate` exit 0. Reported by the orchestrator; evidence is in
  the private lab repo.
- **Done (implementation):** every item in section 2 is merged on `main`; the tag is on `0dee0bb`.
- **Done (lab qualification, FlashArray over SMB, candidate commits):** #104 at `12e0642` PASS in
  two hardware labs; #103 at `24345f4` rebased PASS in one lab; #105 at `cadb7d5` smoke PASS in one
  lab. Details in section 2. Evidence is in the private lab repo.
- **Not named in the acceptance smoke result:** `inspect` and the over-limit refusal from #96.
- **Unverified on hardware, still open:** the torn-line repair (the kill landed on a whole line),
  the combined-write encode-fallback path (a part or descriptor that fails to encode falls back to
  two calls), a non-default `--write-order` (it only orders the `--no-combined-write` path), and
  more than one kill point.
- **Qualified (SACL writes, phase 3):** SACL-only and Both modes on FlashArray over SMB passed
  `--validate` and read-back in two hardware labs. SACL writes are **supported** in v0.2.0 on that
  combination.
- **Not qualified:** SACL writes by an identity that holds `SeSecurityPrivilege` (the lab runs used an
  identity without it), and SACL writes on FlashBlade SMB. Do not describe either as supported.
- **No run at this revision:** #96 and #100, other than the run-control kill scenario that #104
  passed.

## 5. Before a tag (decisions for the maintainers)

1. **Version bump: done in #102.** `smb/Directory.Build.props` is `<Version>0.2.0</Version>`.
   `pack.ps1` refuses a tag whose X.Y.Z differs. The bump changes the binary, so the section 6
   checksums are from the bumped head.
2. **Combined write as the default.** Q-SACL-COMBINED is resolved for default-on by Robert's
   decision, on the lab results in section 2; `smb/DESIGN-sacl-write.md` records it as resolved. The
   release text names `--no-combined-write` as the opt-out and lists the
   unverified paths in section 4.
3. **SACL writes: decided, supported on FlashArray over SMB** (Robert, option A). SACL-only and Both
   modes passed `--validate` and read-back in two hardware labs. The release text says supported on
   FlashArray over SMB and lists as not qualified: an identity holding `SeSecurityPrivilege`, and
   FlashBlade SMB.
4. **Output change.** Per-object records no longer go to stdout (section 8).

## 6. Artifact checksums (the tagged release assets)

Tag `smb-v0.2.0` (annotated, tag object `62834b891db78add15d3111174e1dd7e82a06724`) is on `main` @
`0dee0bbe19a94f6e7ffb099967be3b955d668e70`. The tag workflow (run `46540270179`: build, test,
pack and smoke-check, draft release) passed and created the draft release, which Robert then
published with the assets unchanged (the digests below are the published ones). I downloaded both
assets before publishing, ran `sha256sum -c SHA256SUMS` (OK; it matches the API digests) and hashed the extracted
files. `SHA256SUMS` lists only the zip.

| File | SHA-256 | Size |
|---|---|---|
| `permissionreset-smb_v0.2.0_windows_amd64.zip` | `9e53a08d393482dde211bc18f7909119d88f2eaccb9a3198dc4e25ee6dbb831e` | 33,183,345 B |
| `permissionreset-smb.exe` (in the zip) | `64d51c8b2d109f0a7a9346b163e09bd289969a14986d265328898cd7bf451867` | 73,878,952 B |
| `README.md` (in the zip) | `3432e9114485c2bfb1138a1ab3495e54446e27f31b92adfc41f0abd6bb9d9fb6` | 16,021 B |
| `LICENSE` (in the zip) | `10f04dd5f021fd43bd4c0113a6095bc8b9c256407ea16994cd8ef1cd9c051cee` | 10,769 B |

The pull-request dry run (CI run `46536945441` at `0b9328b`) gave a different exe and zip
(`02db9c6a...35b4`, `90d67e6d...ec48`) of the same exe size; the README and LICENSE matched. The
dry-run values are superseded by the table above. I did not run the exe; the acceptance smoke on
these exact assets was run by the lab (section 4).

## 7. Release text (as published)

> **permissionreset-smb v0.2.0.** These exact assets (checked against `SHA256SUMS`) passed a lab
> acceptance smoke on FlashArray over SMB before publishing.
>
> Changes since v0.1.0:
> - .NET 10 LTS (was .NET 8, end of support 2026-11-10). The exe is self-contained and carries its
>   runtime; `version` prints it.
> - Glob matching follows Go's byte-level `path.Match`; a comment-only `acl:` rule is refused in
>   `build-spec --smb-plan`.
> - A write whose descriptor is over 65,536 bytes is refused before it is sent, per part.
> - `check` gains run control: `--state-dir`, `--resume`, `--status-interval`, a STOP file, exit 3.
> - Per-object records of `check` and `apply` go to a durable record file (`--records`), not stdout;
>   a checkpoint never leads its records.
> - `apply` writes a two-part object's DACL and SACL in one call by default (`--no-combined-write`
>   restores two calls). In a lab Both-mode run this raised throughput from ~4,990 to ~7,660 parts/s
>   (1.54x) and cut SMB operations per object from 22.81 to 13.81 (lab qualification, FlashArray over SMB; read-back
>   identical to the two-call path).
> - SACL writes (phase 3) are supported on FlashArray over SMB: SACL-only and Both modes passed
>   `--validate` and read-back in two hardware labs.
>
> Not qualified: SACL writes by an identity that holds `SeSecurityPrivilege` (the lab runs used an
> identity without it) and SACL writes on FlashBlade SMB.
>
> Known limitations: the torn-line repair, the combined-write encode-fallback path and a non-default
> `--write-order` are not exercised on hardware. Qualification of the tagged assets: lab acceptance smoke PASS (Both, DACL-only, SACL-only at 4
> processes; hard kill + `--resume` lost 0 records; `check --validate` exit 0).

## 8. Compatibility and upgrade implications

- `version` output changes from `permissionreset-smb 0.1.0` to `permissionreset-smb 0.2.0 (.NET 10.0.15)`
  form. A script that matches the old line exactly breaks. I found none in the repository.
- The exe is about 8% larger than the .NET 8 build (this section's sizes: zip 33.2 MB against 30.6 MB at `54c96b7`).
- **Per-object records move off stdout (#104).** A script that reads `check` or `apply` records from
  stdout now gets nothing; read the record file (stderr names it) or pass `--records -`, which is not
  valid with `--state-dir`. A run that is not a resume refuses an existing non-empty record file.
- `apply` writes two-part objects in one call by default (#105). `--no-combined-write` restores the
  previous behavior; `--write-order` only orders that path.
- `check` gains options and files in a state directory. `apply` still refuses the run-control options.
- A checkpoint v1 file is refused on `apply --resume` (checkpoint v2, #95); remove it and rerun
  without `--resume`.
- The .NET runtime inside the exe is patched only by a new release (`smb/README.md`, Versions).
