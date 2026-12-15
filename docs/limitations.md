# Known Limitations (technical)

Operator-facing limitations for field deployment are in [field-preview/known-limitations.md](field-preview/known-limitations.md). This file records the technical/implementation limits of the current tree.

- SMB repair is out of scope by design — NFSv4 ACLs are authoritative for SMB clients on FlashBlade (see [DESIGN.md](../DESIGN.md#goal)). `protocol: smb` rejected at spec load. NFSv4-to-SMB rendering verification from a Windows client is still pending.
- Validation (`--validate`) and structural compare (`--compare`) support both `posix` and `nfsv4` protocols. `smb` is not applicable (see above).
- Directory-fix cost still scales with directory count, but is no longer a separate floor on every run — it is absorbed into the single walk. `--pfind` is the exception and keeps the two-phase cost, since an external enumerator cannot be fused with the fix.
- The filehandle cache is in-memory and is not persisted. `--resume` on the userspace transport re-resolves directory filehandles by `LOOKUP` while descending to the checkpoint frontier. The cost is proportional to depth rather than to tree size, and resume is rare, but it is a real regression against the kernel's dentry cache.
- `--pfind` keeps two-phase walk (external enumerator cannot be fused with the fix).
- `--compare`/`--validate` use structural ACL comparison with case-insensitive identity normalization; raw byte differences from idmapd domain casing no longer cause false mismatches.
- Audit ACEs (SACL) need `--sacl`, on FlashArray and on FlashBlade multiprotocol file systems. A DACL-keeping rule (`sacl:` with no `acl:`) reads each object and writes it back with its own DACL bytes and the spec's SACL. On the kernel transport the read and the write are separate calls, so a DACL change in between is lost; a conditional `VERIFY(change)` write on userspace is designed but not built (and userspace refuses FlashArray today). DACL-keeping directories cannot use the fused `ReadDirSetACL` write, and files are read in batches only on userspace. Without `--sacl`, an `acl:` spec is refused when the target root carries audit ACEs; audit ACEs below a clean root are deleted unless `--compare` is on. Full list: [spec-guide.md](spec-guide.md#limits).
- `--nfs4-acl-attribute=dacl` writes the NFSv4.1 dacl attribute (attribute 58) instead of the acl
  attribute (12), through the userspace transport only; the kernel NFS client cannot write it, and
  FlashArray does not offer the attribute, so a FlashArray userspace connection is refused. There is
  no fallback to the acl attribute: a server that does not offer the dacl attribute is refused with
  zero writes sent. The mode writes only the DACL: `--sacl` and any `sacl:` rule (a `sacl:`-only
  rule included) are refused. A dacl write removes the object's audit ACEs (the SACL and its
  control bits) on FlashBlade, so dacl mode refuses any object that carries audit ACEs: before
  each write it reads the object's acl attribute once (attribute 12, the only read that reports
  audit entries) and a refusal is counted as an error with a reason naming the count. Bit 12's
  presence proves only that the attribute exists, not that the run's identity reads it unfiltered —
  a filtered read can come back without the audit entries — so a real (non-dry-run) dacl apply
  first proves the array's audit bypass on a disposable probe, before any live read or write; a
  dry run runs no proof. The check is
  one read before each write and is not atomic — an audit ACE added between the read and the write
  is still lost. Objects without audit entries are written normally. A run whose server cannot
  report the acl attribute is refused whole, before any write. The folded directory
  write (`ReadDirSetACL`) and the batched acl-attribute read are disabled in this mode; every
  object, directories included, goes through one SETATTR of the dacl attribute. `--validate` is not
  supported with dacl mode in this release. `--restore-from` refuses it (a restore writes raw acl
  attribute bytes). Checkpoints and partition state bind the attribute, so a run cannot resume
  across a change of `--nfs4-acl-attribute`. `--nfs4-acl-attribute` selects the wire attribute only: NFS rules still put their ACEs under `acl:`, and `dacl_flags:` sets the whole ACL control word, not per-ACE flags. dacl mode requires `--one-filesystem`: attribute
  support is reported per filesystem and is checked once, on the target root, so a run that could
  cross onto another filesystem would find a missing attribute out per object. An omitted
  `dacl_flags:` writes back the flags value read just before the write, so a concurrent change to
  the flags word by another client in between is overwritten; this is the same single-writer
  assumption `--compare` makes. dacl mode runs only the audit-bypass proof of the preflight, not its spec-ACL write probe: that probe would write the spec ACL through attribute 12, which is the write dacl mode exists to replace, so a rule the server rejects is reported per object, after earlier objects may have been written. dacl mode checks attribute support once, on the target root, before it changes anything there; if the server does not advertise it, no SETATTR is sent for that run or partition, and the tool never falls back to the acl attribute. A server can advertise the attribute and still reject one write; earlier writes are not rolled back, so the mode is not all-or-nothing across objects or partitions. A rule's `acl:` replaces the object's whole ACE list, inherited entries included; keeping the control flags does not keep inherited entries.
  Whether a later change to a parent folder reaches an object written this way was unverified when
  this mode shipped; one lab test has since addressed it. The flags word is what is written,
  exactly as the rule names it. In that one lab test on FlashBlade, a later change to a parent
  folder's ACL made over SMB reached a child the mode had written with the `auto_inherit` flag,
  while a sibling the mode had written protected did not follow. Read that as one observation of
  the mode keeping the inheritance link when `auto_inherit` is set, not as a guarantee.
- Symlink TOCTOU: trusted-tree model — target namespace assumed stable during run. A regular file can still be swapped for a symlink between the walker's `Lstat` and the apply worker's `Chmod`/`setxattr` (see [RISKS.md](../RISKS.md) item 4). Recommend a FlashBlade snapshot (instantaneous, free) before any run where concurrent filesystem modification is expected.
- ACL size: FlashArray refuses an NFSv4.1 ACL write carrying more than 128 ACEs by default, with `NFS4ERR_INVAL`. An array setting can raise that limit, and Pure support can change it; FlashBlade accepts more (up to 1820). The tool does not refuse a spec whose ACL exceeds the limit, because FlashBlade accepts it. A dry run and `--validate` print one `WARNING` per rule whose ACL to write carries more than 128 ACEs, naming the rule and its ACE count and saying Pure support can raise the array limit; exactly 128 does not warn. On a real apply the array's refusal is reported as a clear error naming the path, the ACE count and the same advice, with the original error preserved underneath. A rule that keeps each object's DACL (`sacl:` with no `acl:`) writes the object's own DACL too, which cannot be counted at spec time: the warned count covers only the rule's own ACEs, so it is a lower bound — a dry run does not read the objects to count what the write will also carry — and the apply-time error mapping is what reports it if the combined ACL is refused. `--restore-from` warns nothing on a dry run (it reads a snapshot, not the spec's targets), but a real restore write the array refuses for size is mapped the same way. In a partitioned run the warning prints once per rule, not once per partition job.
- `--max-ops-per-compound` on the userspace transport is accepted and validated but only partially enforced — apply uses fixed two/three-operation COMPOUNDs, validate batches 4×(PUTFH+GETATTR). The flag does not yet cap the validate batch size.
- A tuning entry is keyed by client, server, export and transport only. Mount options are outside the identity, so two differently-mounted views of one export share an entry and the last sweep wins.
- Sweeping requires a kernel NFS mount even when tuning the userspace transport, because tree generation goes through the POSIX backend.
- `make release` produces local cross-compiled binaries but there is no goreleaser or published/signed release artifact.
- `generate-tree --transport=userspace` does not validate principals. The kernel path probes every principal in the roster before fanning out — it stamps a throwaway local file with each one and refuses to start if any fails to resolve (`treegen.ValidatePrincipals`). The userspace path skips this entirely: the probe writes a local file, which a mount-free run cannot do, and there is no over-the-wire equivalent yet. A typo in `--principals` is therefore found at fan-out time rather than at startup, after the tree has begun to appear. Verify the roster against the array before a large userspace generation run.
- A mount-free `generate-tree` derives its safety ACE principal from the local account name (`--safety-principal` overrides). On a machine not bound to the NFSv4 domain that name is one the array cannot resolve, and because principals are not validated on this path (above) it is not caught at startup.
- `generate-tree --acls-only` and `--no-acls` are refused with `--transport=userspace`. Both reach only the kernel code paths whatever the transport says — a local `setxattr` of `system.nfs4_acl`, and a fan-out that copies through a mount — so on a host that has to use the userspace transport they would build the tree in the wrong place or die at the first xattr. `cmdflags.Gate` cannot express this: each flag is portable on its own, and it is the combination with a transport that is not. Re-stamping an existing tree over the userspace transport has no implementation yet.
- `--restore-from` cannot keep the Windows inheritance link. An NFS ACL restore writes the
  reference's NFS ACL bytes, and those never carry the inherited flag, so a written object comes back
  over SMB with its ACEs explicit and its DACL protected from inheritance. Effective access matches
  the snapshot (same masks, SIDs and order), but later changes to a parent folder's inheritable ACEs
  do not reach the restored object. Neither the restore nor `--validate` can see it, since both read
  only the NFS view, and `--apply` prints a NOTE and refuses nothing. Objects already byte-identical
  are not written and keep their link. A normal `permissionreset --apply` on an `nfsv4` spec has the
  same limit -- an ACL built from the spec is written over NFS the same way and lands just as
  explicit and protected -- and such an apply prints its own NOTE (`run`'s `applyInheritanceNote`)
  once, after its refusal guards pass and before the first object write. `--no-inheritance-note`
  suppresses that apply NOTE when the target is not shared over SMB, where the lost link has no
  effect; the restore's own NOTE is separate -- a `--restore-from` run accepts the flag and ignores
  it. Unlike the restore, an
  apply without `--compare` can rewrite an object whose ACL already matches. In the one FlashBlade lab check (`cebd265`, Purity//FB 4.8.7;
  `benchmarks/restore-fb-20261117/`) 1 of 664 objects had an inherited ACE at baseline. A later
  private lab record, FlashBlade with access control style `shared`, one array and one client,
  showed that an NFS ACL write also sets the protected flag, and that two NFS-written children did
  not follow a later inheritable change on their parent while an untouched child did. **Tested on
  FlashBlade only; FlashArray is not tested** (RISKS.md #11 records the same flattening there for
  NFS writes). The maintainer accepted it as a known limit, not a release blocker. For SMB-written data that must
  keep its inheritance, use an SMB-side tool (`permissionreset-smb` on FlashArray), not
  `--restore-from`. Removing the limit is tracked in
  [#137](https://github.com/PureStorage-OpenConnect/permissionreset/issues/137).
  **Remedy, on Windows:** reset inheritance on the affected objects, for example `icacls <path> /reset /T`
  (add `/C` to continue past errors) or the Explorer option "Replace all child object permissions with
  inheritable permissions from this object". **This replaces the objects' explicit ACEs** with what
  the parent passes down, so use it only on objects that should hold nothing but inherited ACEs.
  Objects with explicit ACEs that must stay need those ACEs re-applied afterwards, for example with
  `permissionreset-smb`.

## Identity forms in ACE principals

A spec may name a principal numerically (`A::10001:...`) or as `name@domain`
(`A::jdoe@example.com:...`). The two are reconciled for comparison, so `--validate`
and `--compare` accept either form regardless of which one the server stores. The
reconciliation needs the principal to be resolvable on the client -- through `os/user`
or `getent`, whichever answers -- plus an NFSv4 domain in `/etc/idmapd.conf`. When
either is missing the comparison falls back to matching the `who` string literally,
which is correct but stricter: a numeric spec against an idmapped export will then
report mismatches on objects whose ACLs are in fact correct. `--apply` is unaffected
either way; only the comparisons are.
