# docs/

Operator-facing documentation, design documents, and field deployment materials.

## Root-level docs

| File | Audience | Content |
|---|---|---|
| `spec-guide.md` / `spec-guide.html` | Operators | Full spec-file reference: ACE syntax, inheritance, rules engine, worked examples |
| `usage.md` | Operators | Common `permissionreset` invocations; compare, validate, checkpoint and partition behavior |
| `build-spec.md` | Operators | `build-spec` capture: flags, the audit-bypass probe, audit ACE handling, `--sacl-plan`, the differential test |
| `build-spec-spec-json.md` | Developers, maintainers | The spec-JSON (schema 1) and spec-fragment contract of `build-spec --spec-json`, `--from-spec-json` and `--from-smb-descriptor`, for the `permissionreset-smb` GUI (`plan-smb-gui.md` section 15, question 1); input forms, principals, refusals, round-trip guarantee, Windows CI |
| `build-spec-gui.md` | Operators | Building and using the build-spec desktop app |
| `transports.md` | Operators | `--transport kernel` vs `userspace`, userspace tunables, per-transport restrictions, platform availability and flag gating, the AUTH_SYS credential, Kerberos |
| `tuning-sweep.md` | Operators | The `sweep` tool: prerequisites, trial sizing, tree reuse, sidecar format, key precedence |
| `performance.md` | Operators | Measured and extrapolated throughput, resource usage, mount recommendations |
| `limitations.md` | Developers | Technical limitations of the current implementation |
| `CHECKPOINT_SCALE.md` | Developers | Checkpoint file growth analysis and scaling characteristics |
| `evidence.md` | Operators | `--evidence-dir`: record and manifest format, profiles, measured bytes per object and overhead, failure behavior, crash-loss window |
| `partitions.md` | Operators | `--partitions` manifests: validation, the residual partition, boundary ownership, state directory, restart semantics, what path disjointness does not prove |
| `release-acceptance.md` | Maintainers | Per-candidate release gate: offline checks (`tools/release/acceptance-offline.sh`), lab matrix, external-reader trial, evidence record |
| `live-read-contract.md` | Operators, developers | When each tool reads a live ACL and the audit-bypass proof it runs first (PS-02) |
| `NAMESPACE_SEMANTICS.md` | Developers | How path resolution and identity mapping interact across transports |
| `rfc8881-one-session-violation.md` | Developers | Analysis of the one-session-per-client-ID constraint |
| `plan-readdir-bundling.md` | Developers | Design notes on READDIR operation bundling |
| `design-acl-restore.md` | Developers, maintainers | `--restore-from` mode (built in `internal/restore`, FlashBlade NFS lab runs passed scenarios 1 to 3 (except 3a), 5 and 6 (private lab record); the SMB read-back check failed on 1 of 664 objects (inherited flag cleared); scenarios 3a and 4 not run; FlashArray not qualified; not release-qualified): byte-for-byte ACL restore from a snapshot or reference tree (#56); paired walk, guards, qualification, open question, as-built deviations (section 10) |
| `plan-smb-dotnet10.md` | Developers, maintainers | Plan (merged as #99, shipped in `smb-v0.2.0`; 4.2 to 4.4 reported PASS at `2fa0c9c` per the release notes): move the `smb/` solution from .NET 8 (end of support 2026-11-10) to .NET 10; output-identity check, requalification, patch cadence |
| `plan-smb-run-control.md` | Developers, maintainers | Plan (sections 2 to 7 built for `check`, shipped in `smb-v0.2.0`; qualification partially done (hard kill and Resume pass; STOP file and Ctrl+C not run); #104's record file supersedes some lines, marked inside): `--state-dir`, stop file, `--resume`, `status.json` and exit code 3 for `permissionreset-smb check`, later `apply` |
| `plan-smb-gui.md` | Designers, developers | Plan (the run console, the Explore tab (copy permissions from a folder and a file) and G-1.1 are built, see `smb-gui-console.md`): the WPF Windows GUI for `permissionreset-smb`: architecture, ACE description engine, identity modes, every screen, the console's next version G-1.1 (7.7, from the 2026-12-01 UX review), the SACL console G-2 (7.8, built, lab-qualified on FlashArray (private lab record); FlashBlade SMB apply and written `sacl_change` not qualified), the attention and scroll fixes G-1.2 (7.9, from the 2026-12-07 review, built and lab-qualified (private lab record)), design system (Brand rules decided, section 12), phases |
| `smb-gui-console.md` | Operators, developers | The DACL console (G-1.1: Pure Sans, lazy tree badges, spec preview, Pause for check and validate, a Results view; lab-checked (private lab record); run console lab-qualified for DACL runs on FlashArray over SMB; ships in the `smb-v0.3.0` zip (published 2026-12-03); unsigned; the Explore tab: plain language, `build-spec` makes the spec from a folder and a file, hand-off): plan, check, apply, validate through the CLI, force stop and resume, gates, logs the child owns, measured compressed single-file size |
| `release-notes-smb-v0.3.0.md` | Maintainers | Release notes for `permissionreset-smb` v0.3.0 (the run console joins the zip; `smb-v0.3.0` published 2026-12-03 with `SHA256SUMS`): change list, qualification state. The file itself still reads DRAFT and its checksum cells are empty; the published release's `SHA256SUMS` is the record until it is updated |
| `release-notes-smb-v0.4.0.md` | Maintainers | Release notes for `permissionreset-smb` v0.4.0 (G-1.1, path rules, G-2 SACL CLI and console, G-1.2) with the qualification state of each and the not-qualified items; tagged on `77f512f`, published 2026-12-10, checksums filled in |
| `release-notes-smb-v0.4.1.md` | Maintainers | Release notes for `permissionreset-smb` v0.4.1 (F16 preflight on a root written over NFS, F15 `check` and a stored CREATOR OWNER, the console version label, test fixes) with the qualification state and the not-qualified items; tagged on `48da762`, draft release not yet published, checksums filled in |
| `release-notes-smb-v0.2.0.md` | Maintainers | Release notes, change list and the tagged-asset checksums for `permissionreset-smb` v0.2.0 (published; the tagged assets passed a lab acceptance smoke on FlashArray SMB; lab qualification of #104, #103, #105 passed on the candidate commits) |
| `decision-flasharray-smb-20261107.md` | Maintainers, developers | FlashArray work moves to an SMB-native Windows tool (`permissionreset-smb`, proposed) in this repository; naming, layout, tags and CI proposals; open questions |

`transports.md`, `tuning-sweep.md`, `performance.md` and `limitations.md` were split out of the
README in the `docs/readme-restructure` work; `usage.md` and `build-spec.md` followed later. The README keeps the overview and links here; do not
re-inline these sections into it.

## field-preview/

Operator-facing runbooks for field deployment. Written for SEs and support engineers.

| File | Content |
|---|---|
| `getting-started.md` | Beginner journey: route, prerequisites, snapshot, template capture, canary, verification, full run, recovery |
| `runbook.md` | Step-by-step procedure: pre-flight, apply, validate, troubleshoot |
| `snapshot-runbook.md` | FlashBlade snapshot workflow for safe rollback |
| `identity-checklist.md` | Pre-run identity verification, split by transport: idmapd/sssd/nsswitch for `--transport=kernel`, array-side resolution and the AUTH_SYS credential for `--transport=userspace` |
| `sacl-runbook.md` | FlashArray audit ACEs: snapshot, preflight, canary, full run with `--sacl`, scheduled reruns pending confirmation of the 6.12.1 fix boundary |
| `known-limitations.md` | What permissionreset does not do; edge cases operators should know |
| `troubleshooting.md` | Common errors and their fixes |

## Conventions

- Operator docs go in `field-preview/`
- Public-safe design plans and reviews may live here; sensitive investigation and coordination
  material stays outside the public tree. Follow [the maintenance covenant](../MAINTAINERS.md).
- Dated investigation notes use `<topic>-YYYYMMDD.md` naming
- All docs are markdown, no external dependencies
