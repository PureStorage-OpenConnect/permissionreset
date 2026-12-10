# Plan: permissionreset-smb Windows GUI

Status: **plan. Built so far: the DACL run console (lab-accepted for DACL runs, shipping in `smb-v0.3.0`), Explore with plain-language ACL descriptions and the "Copy permissions from…" spec flow (#110, #112), and the next console version G-1.1 of section 7.7 (Pure Sans, lazy tree badges, grouped entries, spec preview, Pause for `check` and `validate`, the Results view). G-1.1 is lab-checked (private lab record): a lab demo run passed, and it found that spec rules matched the base name only, which the path rules (#117) addressed. G-1.2 (7.9, the attention and scroll fixes) is built and lab-qualified (private lab record). See [smb-gui-console.md](smb-gui-console.md), option C. Nothing else here is implemented.** Written against `main` at `626f76a`, updated
for `main` at `79e8205`. `smb-v0.2.0` is published; its tag is on `0dee0bb`.

State of the CLI at `smb-v0.2.0`:

- .NET 10 LTS (SDK `10.0.115`, roll-forward disabled); `version` prints the runtime version.
- Run control — `--state-dir`, `--resume`, `--status-interval`, the STOP file, `status.json`, exit
  3 — is built for `check` only, and qualified in part. `apply` has none of it.
- `check` and `apply` write per-object records to a durable record file (`--records`; never stdout
  unless `--records -`).
- `apply`, with DACL and SACL writes, is built and supported on FlashArray SMB; FlashBlade SMB and
  SACL writes by an identity holding `SeSecurityPrivilege` are not qualified
  ([release-notes-smb-v0.2.0.md](release-notes-smb-v0.2.0.md), section 4).
- The combined DACL|SACL write is `apply`'s default for two-part objects; `--no-combined-write`
  opts out to the two-call path.

This is the design brief for designers and developers. It defines what the GUI does, how it is
built, every screen, and the design system. Code planning (classes, tickets, order of work inside a
phase) is for the team that builds it.

Related plans:

- [plan-smb-dotnet10.md](plan-smb-dotnet10.md): the solution moves to .NET 10. The GUI starts on
  .NET 10.
- [plan-smb-run-control.md](plan-smb-run-control.md): state dir, stop, resume and status files in
  the CLI. The Run monitor (section 9) depends on it.
- [DESIGN-write-path.md](../smb/DESIGN-write-path.md): the write path. Apply is built; what blocks
  its GUI unlock is the capability report (open question 3 in section 15).

## Decisions (2026-12-01)

Decided by Robert on 2026-12-01 (option C):

1. **Work runs in parallel:** G0, the thin DACL run console (G-1), and the open-question-1 Go work
   (`build-spec --from-smb-descriptor` and the spec JSON).
2. **A thin, DACL-only WPF run console ships first**, as a new phase G-1 ahead of G0–G4 (section
   7.6, and the first row of section 16). It does no in-process reads, so it does not need G0.
3. **The WPF exe is published single-file with compression** (`EnableCompressionInSingleFile=true`,
   self-contained; section 13). A smaller download at the cost of a slower first start while the
   exe decompresses; runtime throughput is unaffected, because the CLI is a separate exe. The exe
   size is measured, and the reproducible-build contract re-verified (two clean builds, same
   SHA-256), per `smb/release/pack.ps1`.

## 1. Purpose

An SMB share explorer for Windows administrators that:

1. Shows each file and directory of a share with a plain-language description of its DACL and SACL,
   updated as the selection changes.
2. Shows inherited entries on an object that only inherits, copied from the ancestor that defines
   them, and labeled as inherited.
3. Lets the operator craft a target ACL, or copy one from an existing object, as a permissionreset
   spec.
4. Drives the `permissionreset-smb` CLI with that spec: dry run (`check`), and apply when the write
   path allows it.
5. Tracks a run's progress, pauses and resumes it, and shows its results.
6. Runs as the Windows session user, or connects as a different user for admin rights, and can show
   what a target user can do.

Users: storage administrators and field engineers on Windows Server, with FlashArray SMB shares.
They are careful and they distrust tools that hide what they do. Every screen shows the exact CLI
command it drives.

Non-goals:

- It does not write ACLs itself. All writes go through the CLI, so the write path has one
  implementation, one set of guards and one qualification.
- It does not parse or interpret the spec YAML. Spec meaning lives in Go (`smb/CLAUDE.md`).
- It is not a general file manager: no copy, move, rename or delete of files.
- It does not replace the build-spec GUI (`gui/buildspec/`, Wails). That tool stays the NFS-first,
  multi-platform tool. This one is Windows-only and SMB-only.

## 2. Decisions and constraints

| Item | Decision |
|---|---|
| OS | Windows Server 2022 with Desktop Experience and later; Windows 10 22H2 and Windows 11 for admin workstations. Server Core is not supported (no desktop shell) |
| Architecture | `win-x64` only |
| Framework | WPF on .NET 10 LTS |
| Theme | the built-in WPF Fluent theme of .NET 10, with the token overrides in section 12 |
| Packaging | self-contained, single file, published with the CLI in the same release zip. The customer installs no runtime |
| Elevation | the app manifest uses `asInvoker`. The app offers "Restart as administrator" when a feature needs privileges (section 6.4) |
| DPI | per-monitor V2 |
| Development | on a Windows Server 2022 VM next to the arrays. No other OS is a target |

Rejected options, and why (recorded so they are not reopened without a new reason):

- **WinUI 3:** needs the Windows App SDK runtime, some Fluent effects do not show on Server, and the
  tooling is less mature than WPF's.
- **WinForms:** the ACE cards, chips and outcome tags are hard to style.
- **Avalonia:** its main benefit is other operating systems, which are not a target.
- **Wails, Tauri, Blazor Hybrid:** each needs WebView2, which Windows Server 2022 does not include.
  The Fixed Version runtime would add about 150 MB to every release.
- **.NET Framework 4.8.1:** already on every Server 2022 box and patched by Windows Update, but it
  forces `PermissionReset.Smb.Core` down to `netstandard2.0`. Reopen this only if customer security
  reviews reject a bundled runtime.
- **Framework-dependent .NET 10:** the customer must install the .NET 10 Desktop Runtime.

Security patching: the runtime inside the exe is never patched by Windows Update. Each applicable
.NET security release means a rebuild and a new release ([plan-smb-dotnet10.md](plan-smb-dotnet10.md),
section 5). The About box and `--version` print the runtime version.

## 3. Architecture

### 3.1 Processes

```text
+---------------------------- permissionreset-smb-gui.exe (WPF) ----------------------------+
|                                                                                            |
|  Explorer reads (in process)            Runs (child processes)         Spec conversion      |
|  - list directories                     - permissionreset-smb check    (child process)      |
|  - read descriptors (backup intent)     - permissionreset-smb apply    - build-spec.exe     |
|  - describe ACEs (Core)                                                  --smb-plan ...     |
|  - effective access (Authz)             reads: run.json, status.json,                       |
|                                         records.jsonl                                      |
|  uses PermissionReset.Smb.Core          writes: STOP                                       |
|       PermissionReset.Smb.Windows                                                          |
+--------------------------------------------------------------------------------------------+
```

Two rules decide where code runs:

1. **Display reads run in process.** Listing a directory and reading a descriptor for the inspector
   must be fast (under 200 ms for a directory of 1,000 entries over a LAN is the target; measure it).
   They use the same Win32 code as the CLI, moved into a shared library (3.2).
2. **Anything that writes, or that produces a result an operator relies on, runs in the CLI.**
   `check` and `apply` results come from the CLI binary, so the evidence names the qualified binary
   and its checksum. The GUI never computes a check outcome itself.

### 3.2 Projects

```text
smb/
  src/
    PermissionReset.Smb.Core/       portable: plan, rules, descriptor decode, inheritance,
                                    checker, and NEW: AceDescriber, RunState readers
    PermissionReset.Smb.Windows/    NEW: Win32Security, Win32Tree, principal lookup, moved out of
                                    the CLI; plus Authz effective access, LogonUser helpers
    PermissionReset.Smb/            the CLI; references Core and Windows
    PermissionReset.Smb.Gui/        NEW: WPF app; references Core and Windows
  tests/
    PermissionReset.Smb.Tests/      existing; gains AceDescriber and RunState tests (run on Linux)
    PermissionReset.Smb.Gui.Tests/  NEW: view-model tests; Windows CI only
```

Moving `Win32Security` and `Win32Tree` into `PermissionReset.Smb.Windows` is a refactor of the CLI.
Do it in its own PR before the GUI, with no behavior change, and check it the same way as the .NET 10
move: byte-identical `inspect` and `check` output before and after
([plan-smb-dotnet10.md](plan-smb-dotnet10.md), section 4.2).

### 3.3 Patterns

- MVVM with `CommunityToolkit.Mvvm` (source generators, no runtime reflection). It is the only
  third-party UI dependency the plan allows without review.
- One `ShellViewModel` owns navigation between the 5 sections (Explore, Target ACL, Runs, Results,
  Connections).
- All network I/O is async and cancellable. A slow array must never freeze the UI thread.
- Long lists (directory entries, results) use `VirtualizingStackPanel` with recycling. A results
  set has millions of rows.
- Settings (recent connections, window layout, column widths) go to
  `%APPDATA%\permissionreset-smb\gui.json`. Run state goes to the CLI's state dirs (section 9).
  Never write a password to either.

## 4. Data model (view side)

| Type | Fields | Source |
|---|---|---|
| `Connection` | server, share, UNC root, identity mode, display identity, privilege state, SMB dialect, signing | section 6 |
| `ObjectNode` | relative path, name, is directory, is reparse point, size, modified time, load state | directory listing |
| `DescriptorView` | owner SID and name, group SID and name, control flags, DACL form, SACL state, raw base64 | `Descriptor` (Core) |
| `AceView` | list (DACL or SACL), index, type, principal SID and name, mask, rights text, flags, applies-to text, is inherited, inherited-from path, raw SDDL fragment, description sentence | `AceDescriber` (5) |
| `SpecDocument` | file path, spec text, last plan JSON, validation result, dirty flag | section 8 |
| `RunInfo` | state dir, `run.json`, latest `status.json`, process handle if this GUI started it | section 9 |
| `ResultRow` | path, is directory, rule, form, outcome, detail | `records.jsonl` |

DACL form uses the 3 cases of `DESIGN-write-path.md`, section 2.1, with these display labels:

| Case | Label | Meaning shown to the user |
|---|---|---|
| `inherits` | inherits | only inherited entries |
| `explicit_plus_inherits` | explicit + inherited | its own entries and inherited entries |
| `protected` | protected | inheritance from the parent is blocked |

## 5. ACL description engine (`AceDescriber`, in Core)

The engine turns a decoded descriptor into the text the inspector shows. It is display only. The
raw descriptor is never normalized, sorted or SDDL-round-tripped (`smb/CLAUDE.md`); the raw form is
always shown beside the description.

### 5.1 Rights

Match the whole mask first; list individual rights only when no named set matches.

| Mask | Text |
|---|---|
| `0x001F01FF` (FA) | Full control |
| `0x001301BF` | Modify (read, write, delete) |
| `0x001200A9` | Read and execute |
| `0x00120089` | Read |
| `0x00100116` | Write |
| `0x10000000` (GA) | Full control (generic) |
| `0x80000000` (GR) / `0x40000000` (GW) / `0x20000000` (GX) | Read / Write / Execute (generic) |
| anything else | "Special: " plus the list of set bits by name, in this order: list folder / read data, create files / write data, create folders / append data, read extended attributes, write extended attributes, traverse / execute, delete subfolders and files, read attributes, write attributes, delete, read permissions, change permissions, take ownership, synchronize |

For a file, use "read data" and "write data"; for a directory, use "list folder" and "create files".

### 5.2 Applies to

From the inheritance flags. These are the strings Windows Explorer uses, so administrators already
know them.

| Flags | On a directory |
|---|---|
| (none) | This folder only |
| `CI` | This folder and subfolders |
| `OI` | This folder and files |
| `OI CI` | This folder, subfolders and files |
| `CI IO` | Subfolders only |
| `OI IO` | Files only |
| `OI CI IO` | Subfolders and files only |
| any of the above plus `NP` | the same text plus ", one level only" |

On a file, inheritance flags have no effect; show "This file".

### 5.3 Sentence

One sentence per ACE, built from parts:

```text
<Allow: "Can" | Deny: "Cannot" | Audit success: "Log successful" | Audit failure: "Log failed">
<rights text, lower case> on <applies-to text, lower case>.
```

Examples:

- "Can modify (read, write, delete) on this folder, subfolders and files."
- "Cannot read, write or list this folder or anything below it. A deny entry wins over any allow
  entry." (A deny ACE gets the second sentence once per DACL.)
- "Log failed delete and change permissions on this folder, subfolders and files."

Well-known SIDs get their Windows names (`CREATOR OWNER`, `Everyone`, `BUILTIN\Administrators`). A
SID that does not resolve shows the SID and the tag "unresolved"; never hide it.

### 5.4 Inherited entries

An ACE with the `ID` flag is inherited. For each one, the engine finds where it came from:

1. Walk up from the object's parent toward the share root, using descriptors already read (cache
   them; read missing ancestors on demand).
2. The source is the nearest ancestor that holds an ACE with the same type, SID and mask, with
   inheritable flags that reach this object, either explicit or itself inherited from further up.
   Follow inherited ones up to the first explicit one.
3. If none is found below the share root, the source is "above the share root".
4. If the array's stored entry does not match what `Inheritance.Inherit` predicts from the source,
   show the tag "differs from parent" on the ACE. This is information, not an error.

**Inherits-only objects.** When the object has no explicit entries (form `inherits`), the inspector
shows every inherited entry as a full card, copied from its source, with:

- the tag **Inherited**, and
- the line "Copied from `<source path>`. Not stored as its own entry here."

The SACL follows the same rules.

### 5.5 Unknown and special cases

- An ACE type the engine does not model (callback, object ACEs, mandatory label): show the type
  name, the raw SDDL fragment, and "This entry type is shown raw only." Never guess.
- No SACL read (the identity lacks `SeSecurityPrivilege`): the SACL section says "Not read. This
  identity lacks SeSecurityPrivilege." with a "Restart as administrator" link when that would help.
- A null DACL: "No DACL. Everyone has full access." in the error color.
- An empty DACL: "Empty DACL. Nobody has access, except the owner, who can change permissions."
- Non-canonical order: tag "non-canonical order" on the DACL heading.

### 5.6 Tests

Table tests in `PermissionReset.Smb.Tests`, on Linux, one row per mask set, per flag combination
in 5.2, and per case in 5.5. Inherited-source tests use a fake ancestor chain.

## 6. Identity and connection

### 6.1 Modes

| Mode | What it does | Windows mechanism | Use it for |
|---|---|---|---|
| **This Windows session** (default) | the GUI and its child processes use the user's own token | none | the normal case |
| **Another account** | network access to the array uses another account's credentials; the local token stays the user's own | in process: `LogonUserW(LOGON32_LOGON_NEW_CREDENTIALS, LOGON32_PROVIDER_WINNT50)` and `ImpersonateLoggedOnUser` on the threads that do display reads. For runs: `CreateProcessWithLogonW(LOGON_NETCREDENTIALS_ONLY)`, the same as `runas /netonly` | an admin or backup-operator account, or an account with the FlashArray audit bypass |
| **View as a target user** (read-only) | computes what a user or group can do on the selected object | `AuthzInitializeContextFromSid` (S4U, needs a domain controller) and `AuthzAccessCheck` against the descriptor the GUI read | answering "can this user get in here, and why" |

Notes for the implementers:

- Backup intent over SMB is decided on the server, for the **network** identity, not for the local
  token. That is why "Another account" changes the network identity only. The plan must not promise
  that a local token change alone gives backup rights on the array.
- A new-credentials logon creates a new logon session, so Windows opens a new SMB session to the
  server. The user's own mapped drives to the same server are not affected.
- "View as" computes effective access from the descriptor only. It does not include share-level
  permissions or array-specific behavior. The result must be labeled "Computed from the ACL, not
  tested against the array." Effective access is a separate claim from structural ACL agreement
  (MAINTAINERS.md, section 4).

### 6.2 Credentials

- Prompt with `CredUIPromptForWindowsCredentialsW`, so the password field is the Windows one.
- Optional: save to Windows Credential Manager (`CredWriteW`, type `CRED_TYPE_DOMAIN_PASSWORD`,
  target `permissionreset-smb:<server>`). Off by default.
- Hold the password only as long as `LogonUserW` or `CreateProcessWithLogonW` needs it; clear the
  buffer after. Never put it on a command line, in an environment variable, in a log, or in a file.
- `run.json` records `network_identity` (the account name), never the secret.

### 6.3 Preflight

Run on Connect, and again before each run, and show each line in the Connect dialog and in the
title-bar identity chip:

1. SMB session established; show dialect and signing.
2. The share root descriptor reads.
3. `SeBackupPrivilege` enabled on the token (local) — needed for backup-intent opens.
4. `SeSecurityPrivilege` enabled — needed for SACL reads.
5. All principals in the current spec resolve to SIDs (only when a spec is open).
6. Audit bypass: "not proven yet". The CLI proves it with its own probe before any write
   (`DESIGN-write-path.md`, section 4). The GUI never claims it is proven unless a CLI run proved
   it, and then names that run.

### 6.4 Elevation

The GUI starts with `asInvoker`. When it is not elevated, privileges 3 and 4 are not on the token.
The identity chip says "not elevated" and the inspector shows the limits (no SACL, objects the user
cannot read show "access denied"). "Restart as administrator" relaunches with the `runas` verb and
reopens the same connection and path.

## 7. Screens

There are 5 screens, plus the shell around them. A clickable mockup of all 5 was made in a design session
outside this repository. The wireframes below are the authority for layout; the look is in
section 12.

### 7.0 Shell

```text
+--------------------------------------------------------------------------------------------+
| [shield] permissionreset-smb  Explore | Target ACL | Runs | Results     (AL) EXAMPLE\alice  |
|                                                                     Windows session·elevated|
|                                                      [SeBackup ✓] [SeSecurity ✓] [Audit ?]  |
+--------------------------------------------------------------------------------------------+
|  section content                                                                            |
+--------------------------------------------------------------------------------------------+
| Equivalent: permissionreset-smb inspect \\array01.example.com\eng\dept\projects             |
+--------------------------------------------------------------------------------------------+
```

- The title bar uses the Fluent window chrome. The identity chip opens the Connect dialog.
- Privilege chips: green with a check when held, gray with a dash when not, orange with "?" for the
  audit bypass until a CLI run proves it.
- The bottom CLI line always shows the command that gives the same result in a shell. A copy button
  sits at its right end.
- Window minimum size 1100 × 640. Below 1360 px wide the inspector becomes a resizable bottom pane.

### 7.1 Explore

Purpose: browse the share and read each object's ACLs in plain language.

```text
+----------------+--------------------------------------------------+-----------------------+
| CONNECTIONS  + | \\array01.example.com\eng\dept    [filter...] [⟳]| SELECTED              |
|                | 5 items · read with backup intent · reparse      | projects              |
| [srv] array01  |   points not followed                            | \\...\dept\projects   |
|   ▸ finance    +--------------------------------------------------+ [DACL: inherits]      |
|   ▾ eng        | NAME          DACL           SACL      OWNER  MOD| [Owner: EXAMPLE\bob]  |
|     ▾ dept     | [dir] dept    protected      1 expl.   BUILTIN\..| [SE_DACL_AUTO_INH...] |
|       ▸ proj.. | [dir] proj..  inherits       inherited EXAMPLE\..|                       |
|       ▸ hr     | [dir] hr      protected      1 expl.   EXAMPLE\..| This folder has no    |
|   ▸ home$      | [doc] q4.xlsx explicit+inh.  inherited EXAMPLE\..| entries of its own... |
| [srv] array02  | [doc] README  inherits       none      BUILTIN\..|                       |
|   as EXAMPLE\  |                                                  | DACL · WHO CAN DO WHAT|
|   svc-audit    |                                                  | [ALLOW] Domain Admins |
|                |                                                  |  Full control on ...  |
| LEGEND         |                                                  |  [Inherited]          |
| [inherits]     |                                                  |  Copied from dept...  |
| [explicit+inh] |                                                  |  A;OICIID;FA;;;DA     |
| [protected]    |                                                  | ...                   |
|                |                                                  | SACL · WHAT IS AUDITED|
|                |                                                  | ...                   |
|                |                                                  | [Copy as target ACL]  |
|                |                                                  | [Copy SDDL] [Effective|
|                |                                                  |  access...]           |
+----------------+--------------------------------------------------+-----------------------+
```

Regions and widths (resizable splitters, widths saved per user):

| Region | Default width | Content |
|---|---|---|
| Rail | 280 px (min 220) | connections, each with its share tree; a legend at the bottom |
| List | fills | address bar (editable UNC path), filter box, refresh; a table of entries |
| Inspector | 440 px (min 380) | the selected object's description |

List columns: Name (icon + name), DACL (form chip), SACL (none / N explicit / inherited / not
read), Owner, Modified. Sort by any column. The filter matches name and any principal in the
object's ACL (the principal filter needs the descriptors, so it filters only loaded rows and says
so).

Loading: list the directory first and show rows at once; then read descriptors in the background,
16 at a time, rows filling in as they arrive. A row whose read fails shows an "access denied" chip
in the DACL column with the Win32 error in its tooltip.

Inspector content, top to bottom:

1. "Selected" label, object name (19 px semibold), full UNC path (monospace).
2. Chips: DACL form, owner, control flags (monospace).
3. A summary box: 1 or 2 sentences on what the DACL means overall, for example "Inheritance from the
   share root is blocked. This folder defines its own entries, and every child below it inherits
   them."
4. DACL section: one ACE card per entry, in stored order. Card: type tag (ALLOW / DENY), principal
   (semibold), the Inherited tag when inherited, the sentence (5.3), the "Copied from" line when
   inherited, the raw SDDL fragment (monospace, small).
5. SACL section: the same card with an AUDIT tag (AUDIT SUCCESS / AUDIT FAIL), or the empty and
   not-read texts (5.5).
6. Actions: **Copy as target ACL** (primary, opens Target ACL with this object as the source),
   **Copy SDDL**, **Effective access…** (opens the View-as panel, 6.1).

Keyboard: arrow keys move the selection and the inspector follows; Enter opens a directory;
Backspace goes up; Ctrl+L focuses the address bar; Ctrl+F the filter; F5 refreshes; Ctrl+Shift+C
runs Copy as target ACL.

### 7.2 Connect (dialog)

```text
+------------------------------ Connect to a share ---------------------------------- [x] -+
| Share path  [ \\array01.example.com\eng\dept                                          ]   |
|                                                                                          |
| Connect as                                                                               |
| (•) This Windows session — EXAMPLE\alice                                                 |
|     Uses your sign-in token. The app runs elevated, so SeBackupPrivilege and             |
|     SeSecurityPrivilege are enabled.                                                     |
| ( ) Another account (admin or service identity)                                          |
|     [ EXAMPLE\svc-audit        ] [ ••••••••      ]                                       |
|     [x] Use Windows Credential Manager   [ ] Remember for this server                    |
| ( ) View as a target user (read-only)                                                    |
|     [ EXAMPLE\bob              ]                                                         |
|                                                                                          |
| PREFLIGHT FOR EXAMPLE\alice ON array01                                                   |
|  ✓ SMB 3.1.1 session, signing on       ✓ SeBackupPrivilege enabled                       |
|  ✓ SeSecurityPrivilege enabled         ✓ Share root descriptor read                      |
|  ✓ All spec principals resolve         ! Audit bypass: not proven yet                    |
|                                                                                          |
| A second account to the same server gets its own logon session, so your mapped drives    |
| are not affected.                                                                        |
|                                                          [ Cancel ]  [ Connect ]          |
+------------------------------------------------------------------------------------------+
```

- Width 760 px, modal. Radio cards: the selected one has the accent border and a light accent fill.
- Preflight runs as soon as the path and mode are valid, and reruns on change. Each line has a
  pass, fail or pending icon. Connect is enabled when lines 1 and 2 pass.
- A failed line has a short fix under it, for example "Restart as administrator to enable
  SeSecurityPrivilege."

### 7.3 Target ACL

Purpose: craft a spec, or copy one from an object, then validate it and start a dry run.

```text
+----------------+--------------------------------------------------+-----------------------+
| RULES · FIRST  | Rule 1 · directories under audit*      Match     | SPEC (YAML)           |
| MATCH WINS     | Copied from \\...\dept on 2026-11-27 10:42.      | protocol: nfsv4       |
|                |                                    [type ▾][glob]| exclude:              |
| [1 default   ] | Stored form after the reset                      |   - .snapshot         |
| [2 audit*    ] | ( ) inherits ( ) explicit + inherits (•) protect.| default:              |
| [3 dirs      ] |                                                  |   acl:                |
| [4 *.db      ] | DACL ENTRIES   order: deny first, explicit first  |     - "A:fd:EVERY..." |
| [5 files     ] | TYPE  PRINCIPAL      RIGHTS   APPLIES TO  SOURCE | rules:                |
| [Excludes    ] | ALLOW Domain Admins  Full     folder,sub..copied |   - match: ...        |
| [+ Add rule  ] | ALLOW eng-rw         Modify   folder,sub..copied |                       |
|                | [+ Add entry] [Paste from object...]             | PIPELINE              |
|                |                                                  | 1 build-spec          |
|                | (i) Inherited entries: copying from an object    |   --smb-plan spec.yaml|
|                | that only inherits copies its effective entries, | 2 permissionreset-smb |
|                | marked "inherited from dept". Choose inherits to |   plan plan.json      |
|                | keep them inherited, or protected to store them  | 3 permissionreset-smb |
|                | as explicit entries.                             |   check plan.json ROOT|
|                |                                                  |                       |
|                | SACL ENTRIES   [x] write SACL                    | ✓ Plan valid · 5 rules|
|                | AUDIT FAIL Everyone  delete, change perms  ...   | [Check (dry run)]     |
|                |                                                  | [Apply...] (locked)   |
+----------------+--------------------------------------------------+-----------------------+
```

How the spec is made, and why the GUI does not own spec meaning:

The spec format is permissionreset's YAML with NFSv4 ACE strings (for example
`"A:fd:EVERYONE@:rxtncy"`) and principals as `name@domain`
(`cmd/build_spec/testdata/smbplan.yaml` is a complete example). Translating a Windows ACE (SID,
mask, `OI`/`CI`/`IO` flags) into that string is spec meaning, so it must live in Go, next to the
code that translates the other way. The plan therefore needs 2 additions to `build-spec`, made and
tested in Go before the GUI uses them:

1. **`build-spec --from-smb-descriptor FILE`**: reads `inspect` JSON lines (raw base64
   descriptors) and writes a spec fragment (one rule's `acl:` and `sacl:` lists) as JSON on stdout.
   A round-trip test proves: descriptor → fragment → `--smb-plan` → the plan's desired DACL equals
   the explicit part of the descriptor.
2. **`build-spec --spec-json` / `--from-spec-json`**: converts a spec between YAML and a JSON form
   that Go defines and versions. The GUI edits the JSON form and asks Go for the YAML. This lets the
   GUI open an existing spec without parsing YAML.

Until both exist, the Target ACL screen can only start from "Copy as target ACL" output and save
YAML that Go produced; it cannot open an arbitrary spec file. That limit must show in the UI.

The rule editor shows the spec's own concepts: `match` (type and pattern), `acl`, `sacl`, `owner`,
`exclude`, `default`. The DACL table shows each entry translated back into Windows terms by the
same `AceDescriber` (5) applied to the plan JSON, so the operator reads Windows rights, not NFSv4
letters. The YAML pane shows the real text and is read-only.

Validation runs `build-spec --smb-plan` then `permissionreset-smb plan` on every change (debounced
500 ms). Errors from either tool show under the YAML pane verbatim, with the tool's name.

The "Stored form" radio maps to the 3 cases of section 4; the hint text under it explains each one.

Check (dry run) saves the spec and plan into a new run envelope (9.1) and opens the Run monitor.
Apply is shown locked until the CLI reports write support through a per-command capability report
(open question 3 in section 15, refined by open item 12) and the operator types the share name to
confirm.

Write-path spec notes, from the CLI at v0.2.0:

- The combined DACL|SACL write is `apply`'s default for two-part objects. `--no-combined-write`
  selects the two-call path; `--write-order` applies only to that path.
- The CLI's pre-write NOTEs — which write path is in effect, what a dacl-first order risks — are
  shown verbatim, like errors (10).
- A plan with a `sacl:` rule runs the CLI's audit-bypass probe before any write, on a disposable
  object the CLI creates under `--probe-dir`, or under ROOT when `--probe-dir` is not given. The
  GUI always passes `--evidence-dir` with a path inside the run envelope; without one, the probe's
  events go to stderr NOTE lines and one `probe` JSON line on stdout, and the GUI would have to
  parse both. The run whose probe succeeds is the one the audit chip of 6.3 names.

### 7.4 Runs (Run monitor)

Purpose: watch a run, pause it, resume it, stop it.

```text
+----------------+--------------------------------------------------+-----------------------+
| RUNS           | check · eng-dept-reset   [Mode: dry run]         | PROCESS               |
| [check · eng.. | \\...\dept · plan 9f3c…a1e2 · 16 workers         | PID 8412              |
|  ● Running 62%]|                         [⏸ Pause] [Stop]         | Identity EXAMPLE\alice|
| [check · fin.. | 1,284,550 objects   4,920 obj/s · 4m 21s elapsed  | Binary 0.2.0 (.NET 10)|
|  ⏸ Paused    ] | [████████████████████░░░░░░░░░░░] 62% of the     | Checkpoint 10:55:12   |
| [inspect · hr  |   previous run's 2,071,388                        | State dir %LOCALAPP...|
|  ✓ Done      ] | Now in dept\projects\2026\q3                      |                       |
|                |                                                  | PAUSE AND RESUME      |
|                | [ok 1,201,377][write 412][follows 80,915]        | Pause stops at the... |
|                | [keep 1,630][excluded 204][reparse 3][error 9]   |                       |
|                |                                                  | APPLY IS LOCKED       |
|                | LIVE RECORDS          [x] only write and error   | waits on cap report...|
|                | write    dept\...\vendor-sow.pdf  explicit ACE...|                       |
|                | error    dept\...\locked.vhdx  open: The proc... | COMMAND               |
|                | ...                                              | permissionreset-smb   |
|                |                                                  |  check --workers 16 ..|
|                |                                                  | [Open partial results]|
+----------------+--------------------------------------------------+-----------------------+
```

- Progress shows objects seen and rate always. A percentage, a bar and a time left show only when
  `status.json` has `previous_total`, labeled "of the previous run's N". Without it, the bar is an
  indeterminate bar and there is no time left. Never invent a total.
- Outcome tiles: one per outcome, in the order of the CLI's `Outcome` enum, each with its color
  (12.2) and a short note. Clicking a tile opens Results filtered to it.
- Live records: tail of `records.jsonl`, last 500 lines, filter "only write and error" on by
  default. Pause the tail when the user scrolls up; a "Jump to latest" button resumes it.
- Buttons by state:

| Run state | Buttons |
|---|---|
| running | Pause, Stop |
| stopping | (disabled) "Stopping at the next safe point…" |
| stopped | Resume, Discard |
| completed | Open results, Run again |
| failed | Open results, Show log, Resume (if the CLI says resumable) |

- Pause and Stop both create `STOP` (plan-smb-run-control.md, 5.1). The difference is the label
  only: a paused run is listed as paused and offers Resume; a stopped run is listed as stopped and
  offers Resume and Discard. Discard asks for confirmation and deletes the state dir.
- The GUI never kills a CLI process, except through a "Force stop" item in the run's context menu
  that asks for confirmation and says that the next resume repeats work since the last checkpoint.

### 7.5 Results

Purpose: understand a run's outcome and act on it.

```text
+----------------------------------------------------------------+---------------------------+
| check · eng-dept-reset · finished                              | SELECTED RECORD           |
| 2,071,388 objects in 7m 02s · exit 0 · 2026-11-27 10:58         | dept\projects\2026\q3\bud |
|            [Export JSON lines] [Export CSV] [Re-run errors only]| [WRITE]                   |
| [█████████████████████████████████████████████▓▓░] share bar    | NOW          AFTER RESET  |
| [write 871] [error 14] [follows 68,402] [ok 1,998,212] [keep..] | protected    inherits     |
|                                                                | ALLOW fin-rw  ALLOW DA    |
| OUTCOME  PATH                               WANT      REASON   | ...          (inherited)  |
| WRITE    dept\projects\2026\q3\budget       inherits  DACL pro.|                           |
| WRITE    dept\projects\2026\q3\vendor-sow   inherits  explicit.| The plan wants this folder|
| ERROR    dept\projects\2026\q3\locked.vhdx  —         open: ...| to inherit. It is ...     |
| ...                                                            | RAW RECORD                |
|                                                                | {"path":...}              |
|                                                                | [Show in explorer]        |
|                                                                | [Add exclude]             |
+----------------------------------------------------------------+---------------------------+
```

- The share bar shows outcome proportions, with a text equivalent for screen readers.
- Filter chips by outcome, multi-select; write and error are on by default.
- The table is virtualized and backed by the results store (9.2). Columns: outcome, path, want
  (form), reason (the CLI's `detail`), rule.
- The detail pane shows "Now" (read live from the array when the row is selected, with a "read at"
  time) and "After reset" (the plan's desired form, through `AceDescriber`), a 1-sentence
  explanation, and the raw record line.
- "Re-run errors only" starts a new `check` limited to the error paths. That needs a CLI option for
  a path list; record it as an open question (15) rather than building a GUI-side workaround.
- Export writes exactly what the CLI wrote (JSON lines), or a CSV of the visible columns.

### 7.6 The thin run console (G-1)

G-1 is a thin, DACL-only WPF run console that ships ahead of G0–G4 (Decisions 2026-12-01, item 2;
first row of 16). It drives `build-spec` and the CLI as child processes, each with child-owned
stdout and stderr files (9.3). It does no in-process reads — no directory listing, no descriptor
reads — so it does not need G0. It shows the record file and the stderr tails, and nothing else.
Its flow, every step named by the CLI command it runs:

1. An approved `spec.yaml` and a root are chosen. G-1 refuses a plan with a `sacl:` rule, and any
   owner or group change — it is a DACL tool only.
2. `build-spec --smb-plan spec.yaml`, then `permissionreset-smb plan plan.json`. Errors of either
   tool show verbatim.
3. `permissionreset-smb check` into an empty `check-state\` inside a run envelope (9.1), then its
   records and stderr tail.
4. An explicit confirmation of root and spec, then `permissionreset-smb apply --checkpoint FILE
   --records PATH --evidence-dir DIR`, all inside the same envelope. Its records and stderr tail
   show.
5. After apply, a fresh, non-resumed `check --validate` (9.4). Success means exit 0 of that
   validate, not the exit of the apply run.

Rules:

- No Pause for apply. A force-stop only, confirmed, and labelled as an interruption: it kills the
  process. Resume happens with `--resume` on the checkpoint, and only after the old process is
  confirmed gone.
- No Explore, no Authz effective access, no ACL editor, no SQLite index.

Acceptance: CLI-only versus GUI-driven throughput, measured with matched initial ACL states, the
identical CLI exe hash, the same worker count and the same output options. The tolerance is agreed
before the measurement.

### 7.7 The next console version (G-1.1)

Status: **built, lab-checked (private lab record): a lab demo run passed, and it found that spec rules matched the base name only, which the path rules (#117) addressed** (the design below is what shipped, with the deviations in the list that follows it). A UX review of the built console (`main` at `626f76a`, PRs #110 and #112)
on 2026-12-01 found 12 gaps against this plan. The 4 "Next" sections below close them; their wireframes
came from a design session outside this repository, and the text here is the whole spec. The scope stays as built: DACL only, the Windows session
identity, no Connect, no ACL editor, no in-process descriptor reads.

Gaps found, with the section below that closes each:

| # | Gap in the built console | Where it is | Section |
|---|---|---|---|
| 1 | After **Make spec** the operator sees only the spec path and the commands, not what the spec does | `ExploreView.xaml`, right column | Next 2 |
| 2 | No results view. Apply is approved from a text summary and the last 500 records, with 2 filters | `MainWindow.xaml`, `LIVE RECORDS (last 500)` | Next 4 |
| 3 | The tree shows names only: no folder or file icon, no form badge | `ExploreViewModel.cs`, `Display => Name` | Next 1 |
| 4 | Every ACE tag uses `Muted.Back`, so a DENY looks like an ALLOW; inherited and explicit entries differ only by a caption | `ExploreView.xaml`, `AceTemplate` | Next 1 |
| 5 | The raw SDDL is under every sentence | `AceTemplate` | Next 1 |
| 6 | Copy-from needs a selection in the left column and a button in the right column | `UseAsFolder`, `UseAsFile` | Next 1 |
| 7 | The left rail holds the inputs, 4 step cards, 5 run-control buttons, the leave warning and the run list | `MainWindow.xaml`, left rail | Next 3 |
| 8 | Every stop is a kill, also for `check`, which supports a clean stop through the STOP file | `ToolRunner.cs`, `Kill(entireProcessTree)` | Next 3 |
| 9 | "0 objects 0 per second" before a run; fixed-height grids inside a scrolling column (2 levels of scroll) | `MainWindow.xaml`, right column | Next 3 |
| 10 | Text explains the mechanism ("build-spec --smb-plan turns the spec into a plan…") and points at screen positions ("bottom right") | step captions, notes | all sections |
| 11 | `ThemeMode="Light"` is forced; colors are fixed, so high contrast is not followed | `App.xaml` | none (a note only) |
| 12 | "Restart as administrator" is at the bottom of the rail; the "not elevated" banner has no action | `MainWindow.xaml` | Next 3 |

#### Next 1 — Copy permissions from

- **Tree.** Each row has a folder, file or link icon and a form badge: `protected`, `own + inherited`,
  `inherits`, plus `audited` when the SACL has entries. A toggle "Hide objects that only inherit"
  leaves the objects that differ from their parent, and a collapsed folder says how many it hides.
  The badges come from the same batched `inspect` call (about 50 paths) that the console uses for the
  selection, run once per expanded level (open question 13).
- **Inspector.** A one-paragraph summary, then entries in 2 groups: "Own entries (N)" and
  "Inherited from *source* (N) · copied here for reading, not stored on *object*", the second in a
  dashed box on a lighter surface. Tags are colored by type and always say the type in text:
  ALLOW `Ace.Allow`, DENY `Form.Protected`, AUDIT `Ace.Audit`. A DENY sentence adds "A deny wins
  over an allow."
- **One raw block.** "Raw descriptor (SDDL)", closed by default, under the entries.
- **Copy actions next to the description.** "Use as Source" (a folder fills the folder slot, a file
  the file slot) and "Copy SDDL". The right column shows the 2 slots — "Folders get the permissions
  of" and "Files get the permissions of" — each with the object, its own and inherited counts, and
  **Clear**. A source with no own entry says so in the slot: "Files will keep only what they
  inherit."
- The selection's `inspect` command is shown at the bottom of the right column.

#### Next 2 — Spec preview

Shown after **Preview Spec**, before any run:

- One card per rule, in plain words: "Every folder under the target gets this own entry, and keeps
  what it inherits from its parent", with the entries as in Explore; the same for files. Each card
  says what is removed ("Other own entries on a folder are removed").
- "Not in this spec": whether an object blocks inheritance, audit entries, owner and group.
- "Accounts in the spec": each account, how it is written (`name@DOMAIN`), and "same SID both ways"
  when the round-trip translation matched.
- The target field and **Check Target**. "Apply is a separate step, after you review the results."
- The commands that made the spec, in a closed block.
- A warning that names an object (for example "budget-locked.xlsx blocks inheritance and has 2 own
  entries") is possible only for objects already read in Explore. For the rest, the check is the
  source; do not imply a full scan.

#### Next 3 — Run

- **Run header:** the run's name and target, the spec's sources, the start time and the workers;
  a state chip; one primary action for the current state. During `check` and `validate` the
  primary action is **Pause**: create the STOP file and wait for exit 3. **More › Force stop** keeps
  the kill, and says that the next resume repeats work since the last checkpoint. `apply` keeps
  Force stop only (7.6) until open question 8 is decided. **All runs** opens the earlier-runs list.
- **Stepper:** Plan, Check, Review and apply, Validate, side by side, each with a one-line state
  ("Valid · 2 rules", "Running · writes nothing", "After a clean check", "Starts after apply").
- **Progress:** count, rate, elapsed time; a percent and time left only with `previous_total`,
  labelled "from the previous check of this plan on this target"; "Now in …".
- **Outcome tiles** with plain names (Would write, Errors, Already right, Follows a parent, Kept as
  is, Skipped). Would write and Errors open Results, filtered.
- **One details panel with tabs** — Latest changes, Log, Commands — in place of 3 stacked panes in
  a scrolling column. Before the first step the panel and the tiles are not shown.
- **Banner with its action:** when not elevated, the banner carries **Run as Admin**.

#### Next 4 — Results

- Reads every record of the run's records file, not a tail.
- Filters: path contains, one checkbox per outcome with its count, group by folder.
- Table sortable by result and path; the selected row opens a detail panel: what apply would remove
  and keep, the wanted and current form, a link back to Explore, and the raw record (closed).
  The remove/keep list needs data the records may not carry (open question 14).
- **Export CSV** and **Open run folder**.
- **Apply bar** at the bottom of the window, under every tab (Explore, Run and Results) from the moment a
  check has finished, so the operator confirms where they are and never has to open Results to type the
  confirmation: "Apply N writes to *root*", the type-to-confirm field (the last part of the root; the
  share root is refused) and **Apply…**. When the gate (7.6) is closed, the bar says why, with a link
  ("Blocked: the check has 9 errors. Show the 9 errors"). Results stays for the detail.

#### Copy rules for G-1.1

- Name the task, not the tool: "Writes nothing" beats "build-spec --smb-plan turns the spec into a
  plan". Commands stay visible in the Commands tab and in closed blocks.
- Do not tell the operator that the console writes nothing itself or that only the CLI writes. It is
  plainly a front end for the CLI. At most one short statement of it, in About or the first-run help
  (none is built yet); no banners, tooltips, panel text or dialogs. A step's own line ("Writes nothing"
  on Check, "Reading only" on Validate) is about that step and stays.
- Never point at a screen position. Name the control or the tab.
- Sentence-case labels; title-case buttons of 15 characters or fewer; no all caps.

#### As built, and where it differs from the design

- **Tree.** Icons are plain geometry. The badge is the stored form plus "audited" when the SACL was read
  and has entries. "Hide objects that only inherit" hides files, never folders, and only those already
  read; the count a folder shows is of the files hidden under it.
- **Inspector.** The raw block lists each entry as the SDDL fragment the CLI printed, one per line with
  `D` or `S` in front, not one whole-descriptor SDDL string (the CLI does not print one). **Copy SDDL**
  copies those lines. A slot shows own and inherited counts only for an object opened in the inspector
  during the session; a path typed by hand shows none.
- **Spec preview.** "Preview spec" is the old Make spec button. The cards are built from the own
  entries of the folder and file copied from, described by Core's `AceDescriber`, and from the accounts
  `build-spec` was given; the console never reads the YAML. It names an object only for the two it read.
  **Check target** hands the spec and target to the Run tab, which builds the plan and runs the check by
  itself; it never applies.
- **Run.** One primary action for the state (Build plan, Run check, Pause, Force stop, Resume, Review
  results, Validate, New run). **Pause** creates `STOP` in the state dir of a `check` or `validate` and
  the exit 3 is a paused step that **Resume** continues; an exit 3 nobody asked for is a failure.
  `apply` has no Pause. **Force stop** is under **More**. Outcome tiles open Results filtered to that
  outcome. The not-elevated banner carries **Run as Admin**. Percent and time left appear only with
  `previous_total`, and say where the number comes from. A step's note shows only for a step that
  failed, paused or is running.
- **Results.** Reads every record of the latest check (an earlier run opened later too), not a tail.
  The table sorts by result or path from the header; "Group by folder" keeps each folder's records
  together. The detail shows the CLI's `dacl_change` as given. The record carries the wanted form and
  the first difference but not the current form, so those are what the panel shows. **Export CSV**
  writes the rows as filtered and sorted, with a leading apostrophe on any cell a spreadsheet would
  read as a formula. The apply bar is the old confirmation and Apply, now under every tab once a check
  has finished (not only Results); it says why it is closed and links to the errors.
- **Not done.** The forced `ThemeMode="Light"` (gap 11) stays: there is still no dark token set. "Re-run
  errors only" needs open question 2. Results shows check records; an apply's records stay in the
  Latest changes tab. Nothing here was measured on a share.

### 7.8 The SACL console (G-2)

Status: **built on branch `smb/g2-gui` (implementation done; lab-qualified on FlashArray (private lab record). FlashBlade is display-checked only: FlashBlade SMB apply and a written `sacl_change` on FlashBlade are not qualified; see `smb-gui-console.md`, "The audit-entries console").** Robert approved this scope on 2026-12-03, and answered the open
questions the same day (16 to 23 below, rebased on `main` at `e13b618`, which has #117). It is the next
console version after G-1.1 (7.7); "G-2" here is a console version like G-1 and G-1.1, not the phase `G2`
of section 16 (open question 16: the hyphenated names stay).

**Scope**

1. The Run tab accepts `sacl:` rules (a schema 3 plan) on FlashArray over SMB. Owner and group changes
   stay refused.
2. The console always shows whether `SeSecurityPrivilege` is held (a chip), and refuses a schema 3 plan
   just before **Check** with a clear message if it is not enabled (open question 19, reading B).
3. The CLI's audit-bypass probe result is shown before the Apply confirmation, in the run header.
4. Preview and check show the SACL before and after, beside the DACL.
5. A FlashBlade target gets a warning: FlashBlade SACL writes are not qualified.
6. The order rule is stated and acknowledged: the SACL pass comes after every NFS `acl:` run on the tree.

**Out of scope (unchanged from G-1.1):** an ACL or audit editor, owner and group changes, identity
switching, Pause for `apply`, in-process reads or writes. The console still spawns the CLI and
`build-spec` and decides nothing: every fact below is one the CLI wrote, and where the CLI does not write
it yet, this section names the CLI field it needs (CLI-owned, as `dacl_change` was in open question 14).
The write path is not touched, so nothing here needs a hardware run before a tag on its own account; G-2
itself needs one qualification run (below).

#### What the CLI already gives (v0.3.0)

- A schema 3 plan from `build-spec --smb-plan` when any rule sets `sacl:` (`smb/README.md`; Core's `Plan`
  reads it strictly). Per-object `check` records on such a plan carry `dacl_outcome` and `sacl_outcome`.
- `check` and `apply` with a `sacl:` plan enable `SeSecurityPrivilege`, then prove the audit bypass on a
  disposable probe created and removed under `--probe-dir`, or under ROOT; without a writable probe
  location they exit 1 before any tree read. The proof is the `preflight-shard-000001.log` under
  `--evidence-dir`, else NOTE lines and one `{"probe": {"passed", "detail", "events"}}` line on stdout.
- `apply` defaults to the combined DACL|SACL write for a two-part object, SACL first. `--write-order
  dacl-first` and `--no-combined-write` exist; `--root-sacl-protected` forces the root's SACL protected.
- Checkpoint v2 records each directory's compare-time SACL; `--resume` works on schema 3 plans. A v1
  checkpoint is never resumed.
- Guards G1 and G2 stay on every write; there is no override.

#### Run flow with a SACL plan

| Step | G-1.1 (schema 2) | G-2, schema 3 |
|---|---|---|
| Before Build plan | tools found, version equal | the same, plus the privilege chip of (2); Build plan is not blocked by it |
| Build plan | `build-spec --smb-plan`, `plan` | the same; schema 2 and 3 are accepted. A plan whose rules set `owner` or `group` is refused |
| Check | "Writes nothing" | the privilege refusal of (2) first; then "Writes only a temporary probe in <folder>": the CLI creates and removes one object under the Probe folder (empty = ROOT). The step line names the folder |
| Review | DACL change | DACL and SACL side by side (4); the probe result in the run header (3) |
| Apply | confirmation, Apply… | the same gate, plus: probe passed, target chosen (5), order acknowledged (6) |
| Validate | fresh `check --validate` | the same; it reads the SACL too, so it needs the privilege and runs its own probe |

#### (1) `sacl:` rules, and the refusals that stay

- `PlanInfo.Refusal` accepts schema 2 and 3. Any other schema, or a missing one, is refused as before.
- Owner and group: the console loads the plan with Core's `Plan` (the console already references Core
  only) and refuses a plan whose rules set `owner` or `group`, with one sentence naming the rule. This is
  a gate on the plan's own fields, like the schema check; it computes no outcome. The CLI refuses the same
  case itself, so the console's refusal is only earlier and clearer. If the plan cannot be loaded, the
  console shows `plan`'s own message.
- The console never passes `--write-order dacl-first`, `--no-combined-write` or `--root-sacl-protected`
  (`--root-sacl-protected` is a control, below). The CLI's pre-write NOTEs show verbatim, like errors (10).
- **Force root SACL protected.** For a schema 3 plan the Run tab has an unticked checkbox, "Force the root's
  audit entries to protected", that passes `--root-sacl-protected` to `check` and `apply` (open question 17).
  The default is off, so the plan's own `S:AI` rule decides; the choice is recorded in the run's metadata,
  and the confirmation card repeats it when it is on.
- `check` and `apply` always get `--evidence-dir` inside the run envelope when the plan is schema 3, so the
  probe's events are kept as the shard the manifest binds (`DESIGN-sacl-write.md` 7.2).
- **Explore carries audit entries (open question 18).** "Copy permissions from…" may copy the source's
  audit entries: it reads the source with SACLs (not `--no-sacl`), which needs the privilege and the CLI's
  audit-bypass probe like any schema 3 read, and passes them to `build-spec`, which writes `sacl:`-only
  rules for an exemplar that has audit entries and no `sacl:` key for one that has none (`CLAUDE.md`,
  build-spec). The tab offers it as a choice, "Also copy audit entries", off by default, and shows the
  probe chip when it is on. The spec still goes through the Run tab's plan, check and apply; the Explore
  tab itself writes nothing to the tree. The Explore preview shows the audit group when the choice is on
  (built after G-2; `smb-gui-console.md`, "The plan preview and path rules").
- **PR #117 (`match.path`), merged at `e13b618`.** A rule's `match.path` travels inside the same schema 2
  and 3 plans, and Core's `Plan`, `RuleSelector` and `PathGlob` own it. The console never reads `match`,
  so nothing in G-2 depends on it. The preview cards (4) name a rule by the plan's own `label`, which
  already shows its scope. Under the SMB CLI `match.path` matches case-insensitively. `--sacl-plan`
  (schema 1) refuses a spec that uses it, and the console never runs that mode. G-2 code starts from a
  `main` that has it, so the Core `Plan` the console links is the one that knows `match.path`.

#### (2) The privilege chip, and the refusal before Check

`SeSecurityPrivilege` and `SeBackupPrivilege` are held by an elevated administrator token but start
**disabled**; the CLI enables them on its own token. So "enabled" cannot be read from the console's token,
and "held" is the useful fact: the token has the privilege and the CLI can enable it. Where the console
learns it matters, because the console references Core only and does no Win32 reads (7.6):

- **Decided: the CLI answers (open question 20).** A small `permissionreset-smb privileges` command (CLI-owned) enables
  `SeBackupPrivilege` and `SeSecurityPrivilege` on its own token and prints one JSON line per privilege,
  `{"privilege", "held", "enabled"}`, exiting 0 only when both are enabled. The console runs it at start,
  after **Run as Admin**, and before each run, and shows the result in the privilege chip of 6.3. The
  console reads two booleans and computes nothing. It needs a CLI change and its tests, not a hardware run.
- Fallback if Robert does not want a new CLI command: the console reads its own token with a read-only
  P/Invoke. That breaks the rule that the console references Core only, so it is not recommended.

The privilege is only needed when the plan has a `sacl:` rule, and the console cannot tell that before
Build plan, because the spec is YAML that it never reads. **Decided (open question 19, reading B):** the
chip always shows the privilege state; **Build plan** is allowed (it touches nothing); the plan's schema is
known right after it, and a schema 3 plan with the privilege not enabled is refused just before **Check**,
with the message below. Nothing is read or written in between. A DACL-only plan is never blocked by it.

Message: "This plan sets audit (SACL) entries, which needs SeSecurityPrivilege. This
console's token does not hold it. Use Run as Admin, or an account with the Manage auditing and security
log right, and build the plan again." The CLI's own refusal still stands behind it.

#### (3) The probe result in the run header

Before the confirmation the operator should see that the audit bypass was proven on this target. The run
header gets a second chip beside the state chip:

- **Not proven yet:** no check of a schema 3 plan has finished.
- **Proven by this check:** the CLI's `probe.passed` was true; the tooltip carries the CLI's `detail` and
  names the probe location.
- **Failed:** `probe.passed` was false, or the CLI exited 1 before the tree read; the chip shows the CLI's
  `detail` verbatim and the apply bar stays closed.

The console never claims "proven" except from a probe record the CLI wrote for the latest check of this
plan and root, and it names that run (6.3 already says this). Apply's own preflight proves it again; the
apply step shows that result too. **Decided (open question 21):** the CLI adds
`probe: {passed, detail, location}` to `status.json`, next to the counts the console already reads, so no
stdout line is parsed.

**Probe folder.** For a schema 3 plan the Run tab has a "Probe folder" field, empty by default, which
passes `--probe-dir`. Empty means ROOT. The folder must exist (the CLI refuses a missing one) and, per the
CLI change below, must be on the same volume as ROOT. The Check step line reads "Writes only a temporary
probe in <folder>", with the folder being the field or the root. The folder is recorded in the run's
metadata and shown in the probe chip's tooltip.

**CLI change: refuse a probe on another volume.** Today `--probe-dir` is only checked to exist; `check`
(`Program.cs`, `CheckSaclPreflight`, where the probe tree is built from `probeDir`) and `apply` (the probe
tree built from `probeDir`) take any directory. A probe on another volume proves nothing about the target,
because the audit bypass is a property of the volume's server, not of the process. The CLI must refuse a
`--probe-dir` that is not on the same volume as ROOT, in `check` and `apply` alike, before any probe object
is created, with a message naming both; the check is the CLI's, the console only shows its refusal. It
needs a CLI change and its tests (a fake pair of volumes), not a hardware run. It is on the CLI-asks list
below.

How the CLI decides "same volume" depends on the array (lab research; raw numbers stay in the private lab
repository, open questions 20 and 24):

- **FlashArray: the first path component of `NetShareGetInfo` level 2, with the array identity.** The CLI
  asks the server for level 2 of ROOT's share and of the probe folder's share, takes the **share path**
  (not the share name) and its first component, and compares the **key** (array identity, first component)
  of the two, with the component compared **case-insensitively**. The identity is in the key because file
  system names repeat across arrays. In the lab the key separated all three cases: the same share
  (including through a second VIP and a DNS name), two shares on the same file system (same first
  component), and a different file system. Level 2 returns the path even when the share root cannot be
  opened. The share-root file index is not a substitute and is not used. A non-admin domain user, on a
  fresh logon, could read levels 0, 1, 2 and 502 and `NetShareEnum`, and level 2 returned the share path,
  so the method does not need an administrator.
- **What the first component is:** the file system name, without any pod prefix. Verified on one FlashArray
  (14 of 14 shares); not verified on FlashBlade, where the key is not used (the volume serial is).
- **The FlashArray array identity (decided, for now):** the **file server's computer name**, read with
  `NetServerGetInfo` level 101. The SMB2 NEGOTIATE **ServerGuid** is the fallback when the computer name
  cannot be read. Both are facts the server reports, not something the operator types.
- **Known limit:** two file systems with the same bare name in different pods map to the same
  (identity, first component) key, because the path cannot tell them apart. The CLI then reads them as one
  volume and would accept a probe folder on the other. The doc records this and does not claim to close it;
  a later method (a per-pod fact) would have to.
- **FlashBlade: the volume serial number**, which differs per share. The first-component method is not used
  there: for the same non-admin user, levels 0 and 1 worked but levels 2 and 502 failed with error 1783 and
  `NetShareEnum` level 2 was denied. A failed share-path read on FlashBlade is therefore reported as "path
  unavailable", not as an error, and the check rests on the serial. The serial must not be used on
  FlashArray, where every share reports the same one.

**CLI-asks list for G-2** (CLI-owned; the console only reads what these write):

1. `permissionreset-smb privileges` (2).
2. `probe: {passed, detail, location}` in `status.json` (3).
3. `sacl_change`, shaped like `dacl_change` (4).
4. `check` and `apply` refuse a `--probe-dir` not on the same volume as ROOT (this section).
5. The target reading: maximum component length and volume label, reported by the CLI (5).
6. The same-volume method: FlashArray, (array identity, first component of the share path from `NetShareGetInfo` level 2), the identity being the file server computer name from `NetServerGetInfo` level 101, else the NEGOTIATE ServerGuid; FlashBlade, the volume serial, a failed path read being "unavailable" (above).

The apply bar's gate gains one rule, read from the same record: closed with "The audit bypass was not
proven on this target. Fix the cause and run the check again." Everything else in 7.7's gate stays; the
confirmation is still the last part of the root, and the share root is still refused.

#### (4) SACL before and after, beside the DACL

- **Record.** A schema 3 record carries `dacl_outcome` and `sacl_outcome`. The detail panel needs the
  entries as `dacl_change` gives them. **Proposed (CLI-owned):** `sacl_change` with the same shape as
  `dacl_change`, `{"protected": {"from", "to"}, "entries": [{"op": "keep"|"remove"|"add", "index",
  "ace", "inherited"}]}`, on records whose `sacl_outcome` is `write`, `written`, `stopped` or an `error`
  after the descriptor was read. Without the field the panel shows the two outcomes and the first
  difference only, as G-1.1 did for the DACL.
- **Results.** The detail panel has two columns, **DACL** and **Audit (SACL)**, each with "Apply would
  remove / keep / add" as in 7.7 and the protected flag change (`D:P`, `S:P`). A DACL-only plan shows one
  column, as today. The outcome filters apply to the record as a whole; a second filter, "Part: DACL,
  audit, both", shows records by which part would change. Audit entries are described with the wording of
  5.3 ("Log successful", "Log failed"), never as a bare SDDL; the raw fragment stays in the closed block.
- **Preview.** The Explore tab's **Preview spec** stays DACL-only (above). For a plan from the Run tab, the
  spec preview of 7.7 gets one card per rule from Core's `Plan` (never from the YAML), with an "Audit
  entries" group under the DACL entries and "Not in this spec" listing owner and group. A rule with
  `sacl:` and no `acl:` says "keeps each object's own access entries"; a rule with `acl:` and no
  `sacl:` says "keeps each object's own audit entries".
- **Export CSV** gains `sacl outcome` and `sacl change` columns on a schema 3 run.
- **Cost.** A schema 3 check reads each SACL as well. The console shows the rate as it does now and makes
  no new throughput claim.

#### (5) The FlashBlade warning

The console cannot see what array a UNC path is on, so the CLI reports it and the console shows it.
**Research (lab; raw numbers stay in the private lab repository):** one FlashArray and one
FlashBlade, three shares each. These differ, all readable from the path the CLI already has open:

| Signal | FlashArray | FlashBlade |
|---|---|---|
| Maximum path component length | 1040 | 255 |
| Volume label | empty | the share's name |
| Volume flags and sector size | differ | differ |

SMB2 negotiate also differs: the FlashBlade settled on dialect 2.1 when 3.0.x was offered, its maximum
transfer size was 64 KiB against 1 MiB, and its server time read 0. No difference: the `Get-SmbConnection`
fields, the file system name (NTFS on both) and the reported server version (6.1).

**Decided (open question 22):** the CLI's automatic signal is **maximum component length plus volume
label**: a component length of 1040 with an empty label reads as FlashArray, 255 with a non-empty label as
FlashBlade, anything else as unknown. The sample is small (two arrays, three shares each), so the doc
treats it as a strong hint, not a proof: the console shows the result with its basis ("FlashBlade: maximum
name length 255, volume label set") and never states it as certain. The operator choice stays as the
fallback.

- **Target card.** For a schema 3 plan the Run tab shows the CLI's reading. A FlashArray reading shows
  nothing more. A FlashBlade reading shows the warning card ("SACL writes on FlashBlade SMB are not
  qualified. Do not run this on data you cannot restore.") and Apply stays closed until the operator ticks
  "I accept that this is not qualified". The reading is recorded in the run's metadata with its basis.
- **Unknown or unreadable.** The console falls back to a required choice, "This target is a: FlashArray /
  FlashBlade"; the same card and tick follow from it. The operator may also correct a reading they know is
  wrong, and the correction is recorded as the operator's, next to the CLI's reading.
- The CLI reports the reading as a field the console reads (CLI-asks item 5); it is no longer optional,
  because the choice is automatic by default. It is read-only (a query on the open path) and needs a CLI
  change and its tests, not a hardware run beyond the lab's own check.

It is a warning, not a refusal, as decided. The wording above is a draft.

#### (6) The order rule

A DACL reset over NFS (`permissionreset` with an `acl:` rule) rewrites `system.nfs4_acl`, and the audit
entries live in that attribute, so on FlashArray and FlashBlade it deletes them and ends dynamic SACL
inheritance on that object (`RISKS.md` 10 and 11; the lab register states the operational rule). A SACL
pass done over SMB is therefore undone by any NFS `acl:` run that comes after it. The rule: **the SACL pass
comes after every NFS `acl:` run on the tree.**

- The console cannot see NFS runs, so it cannot enforce this. For a schema 3 plan it shows a required tick
  before the confirmation, "Every NFS acl: run on this tree is finished", recorded in the run's metadata
  with the plan hash and the time.
- On a finished apply the Done state says one sentence: "A later NFS acl: run on this tree removes these
  audit entries; run this pass again afterwards."
- Within the SMB pass the order is the CLI's: SACL first for a two-part object, combined by default. The
  console does not expose `dacl-first`, whose risk (new access unaudited if the SACL write then fails) the
  CLI already prints as a NOTE.

#### Tests

- Plan gate: schema 2 and 3 accepted; schema 1, a missing schema and an unreadable plan refused; a rule
  that sets `owner` or `group` refused with the rule named.
- Privilege: the chip and the refusal read a fake CLI's JSON lines; a test of where
  Build plan and Check refuse (Build plan never; Check on a schema 3 plan only); a DACL-only plan is never blocked by it. Probe folder: empty passes no `--probe-dir`, a value passes it, the step line names it; `--root-sacl-protected` is passed only when ticked.
- Probe: a fake `status.json` gives each of the three chip states; a failed probe closes the apply bar; the
  chip never says "proven" without a record from the latest check of the same plan and root.
- Results: `sacl_change` present and absent; the Part filter; the CSV columns; a DACL-only run is unchanged.
- Gate and copy: the target choice and both ticks close and open the apply bar; the confirmation phrase and
  the share-root refusal are unchanged; the copy tests of 7.7 still pass.
- `GuiNeverWritesTests` and the Core-only reference check stay as they are; nothing here adds a write API.

#### Qualification

G-2 is a console change over a write path that has its own runs (`smb/README.md`: only the combined write
has a hardware run). It needs one lab run of its own, driven from the console, before a release names it:
a schema 3 plan on FlashArray over SMB; the probe chip; the apply; the fresh validate; the Results before and
after against an independent SMB read. The lab defined the matrix. G-2 was reported "implementation done,
qualification pending" until it passed; it is now lab-qualified on FlashArray (private lab record). FlashBlade SMB apply and a
written `sacl_change` on FlashBlade stay not qualified.

### 7.9 Attention and scroll fixes (G-1.2)

Status: **built** (7.9.1, 7.9.2 and the plan card in #124; the accounts table, the target reading, 7.9.4 and 7.9.5 in the follow-up); **lab-qualified (private lab record)**. A review of the built console (`main` at `0609ea9`, after #121 and #122) on
2026-12-07 found that the operator's attention goes to the wrong places. Some text is terse and technical,
other text describes in sentences what a table or a list shows better, the Preview/Run tab has 3 nested
scroll regions, and an apply gate (the NFS order tick) is easy to miss. Five fixes, 7.9.1 to 7.9.5 below,
close the findings. Their wireframes came from a design session outside this repository; the text here is
the whole spec, and nothing in it depends on those wireframes. The scope does not change: the same steps, the
same gates, the same CLI calls, no new write. File and line references are to `main` at `0609ea9`.

Findings, with the fix (subsection of this section) that closes each:

| # | Finding | Where it is | Fix |
|---|---|---|---|
| 1 | The Preview/Run right column has 3 scroll regions: `RunTopScroll` (capped at the pane height minus 300 px), the plan cards (up to 360 px, open by default) inside it, and the details grid below it. At about 1350×840 the top region is about 290 px, which the header and the stepper fill | `MainWindow.xaml` (`RunTopScroll`, the plan cards, the details grid); `MainWindow.xaml.cs` (`RunRight_SizeChanged`) | 7.9.1 |
| 2 | A WPF `ScrollViewer` handles every mouse-wheel event, also at its end, and does not pass it to its parent. With the pointer over the plan cards, the wheel moves the cards and not the page. Results has the same problem with its grid and the Raw record box | WPF default | 7.9.1 |
| 3 | The audit gate card with the NFS order tick is about 700 px down, after the plan cards and the tiles, inside the capped region | `MainWindow.xaml:369`, `:390` | 7.9.2 |
| 4 | The apply bar shows 1 blocked reason at a time, and the reason can name a control on another tab or out of view | `MainViewModel.cs:210` | 7.9.2 |
| 5 | The run state is in 7 places (header chip, privilege chip, probe chip, stepper chips and notes, tiles, the Validation card, the apply bar). The next action is split between the header button ("Review results"), the step "Review and apply" and the apply bar | `MainWindow.xaml`, `MainViewModel.RunView.cs` | 7.9.1 |
| 6 | The leave warning appears in the left rail, but New run is now in **More** in the header; the window grows itself to show the run list or the warning | `MainWindow.xaml:123`, `MainWindow.xaml.cs:90` (`FitRail`) | 7.9.1 |
| 7 | Terse or technical labels: "Wanted form", "Audit bypass: not proven yet", "Valid" and "Differs", "Every NFS acl: run…", "Force the root's audit entries to protected"; the Latest changes grid is all in the mono font | step lines, chips, `MainViewModel.Sacl.cs` | 7.9.3 |
| 8 | Sentences where a table or a list fits: one sentence per plan entry, "X is written as Y", the target reading ("This is a hint, not proof."), the gate as 1 sentence at a time, 2 or 3 caption lines under a field | `PlanPreview`, `ExploreView.xaml`, `MainViewModel.Sacl.cs` | 7.9.3 |
| 9 | In Explore each result pushes the next action down: after Preview spec, the cards push **Check target** out of view; the spec preview is in the 390 px column and not in the wide pane | `ExploreView.xaml:166`, `:280` | 7.9.4 |
| 10 | At the 1100 px minimum width the Results table gets about 300 px (fixed 260 px filters, 540 px detail), with no splitter | `MainWindow.xaml:458` | 7.9.5 |

The pixel figures are estimates from the XAML at the default window size, not measured on a running console. Window sizes in this section are approximate.

#### 7.9.1 Preview/Run: one scroll region and one next action

- No left rail. The inputs are fixed after the plan, so they are one line in the run header (root, spec,
  workers, probe folder). Before the plan they are a form in the same place.
- The header holds the run name, at most 3 chips together (state, audit privilege, audit-safe write) and
  **More**. It has one main button while a step can start or stop. After a clean check it has none: the
  apply bar is the next action.
- The stepper shows progress. Step 3 is **Review**; the apply is in the apply bar.
- The progress, the counts and the tiles are a fixed band, not in a scroll region. The plan is one line
  ("3 rules, a default, 2 excludes · access and audit entries") with a link to a **Plan** tab. The plan
  cards of 7.8 move to that tab, beside Latest changes, Log and Commands.
- The details panel takes all the height that is left. Only its table or text scrolls.
- An inner list or text box passes the mouse wheel to its parent at its end (an attached behavior on the
  `ScrollViewer`s, the `DataGrid`s and the code panes).
- **All runs** and the leave warning are dialogs. The window never resizes itself; `FitRail` and
  `WindowFit` go.

#### 7.9.2 The apply checklist

- The apply bar opens upward into "Before apply · N of M done" (M is 7 for a schema 3 plan and 4 for a
  schema 2 plan; see the gates below). It pushes the tab content up and does not cover it, so it works from
  every tab.
- Every gate is checked, all at once: the check finished with exit 0, the errors, the writes found, the
  audit-safe write, the target type, the NFS order, the root name. The apply is **not** a row: it is the
  button. Once the apply has started, the checklist is gone and the next action is the validation.
- A done gate does not take a line of its own. The checklist shows one summary line for all of them ("6 done:
  check, errors, writes, audit-safe, target type, root name") and a full row only for each open gate. An open
  row holds its own control: the target type choice, the FlashBlade tick, the NFS order tick, the root-name
  field. With nothing open the checklist is the summary line alone.
- The checklist closes by itself while a check, an apply or a validation runs, and after the apply. It opens
  again only when a gate needs the user's action. The operator can still open and close it by hand.
- The target-type explanation (what the CLI read, and that it is a hint) is one line or a tooltip, never 2
  lines.
- The button says how many are left ("Apply (2 left)"). The closed bar says the same in one line.
- The audit gate card leaves the Run tab.
- `ApplyBlockedReason` stays the one source of truth for `CanApply`; the checklist reads the same tests one
  by one, so the order of the tests does not hide a later one.

#### 7.9.3 Plain labels; tables and lists over sentences

- A label is 1 to 4 plain words. Detail goes in one caption line or an ⓘ tooltip, never 3 lines.
- A plan rule is a heading ("Rule 1 · Folders", the `match.path`), one line ("Own entries: replaced ·
  Inherited: kept") and a table: Who, Type, Access, Applies to. Read, Modify and Full control as in #122.
- The accounts are a table: Account, Written as, Checked. The target reading is key and value pairs.
- Renames: "Wanted form" → "Expected state"; "Audit bypass: not proven yet" → "Audit-safe write: not
  proven"; "Valid" → "3 rules · valid"; "Differs" → "N objects differ"; "Every NFS acl: run on this tree is
  finished" → "No NFS permission reset runs on this tree after this"; "Force the root's audit entries to
  protected" → "Root: block inherited audit entries"; the privilege chip → "Audit privilege: on".
- The mono font is for paths and commands only.

#### 7.9.4 Explore in 3 sections with a fixed footer

- The right column has 3 numbered sections: Sources, Preview, Target. A finished section shows ✓ and a
  one-line summary ("2 rules · 3 accounts · 0 problems").
- **Check target** and **Use in run** are in a footer that does not scroll.
- The spec preview opens in the wide middle pane, as a tab beside "Selected object".

#### 7.9.5 Results

- The filters are a toolbar above the table: path contains, outcome toggles with counts, Part, Group by
  folder, Export CSV, Open folder.
- A `GridSplitter` sits between the table and the detail panel; the detail width is kept per user.
- The detail panel shows remove, keep and add as rows with a tag each.

#### Tests for G-1.2

- The gate tests of 7.7 and 7.8 pass unchanged; a new test checks that the checklist rows and
  `ApplyBlockedReason` agree for each gate state.
- The wheel behavior: a test raises a wheel event on an inner list at its end and checks that the parent
  scrolls.
- No view model test reads a removed string; the copy tests of 7.7 change with the renames.

#### Qualification

G-1.2 changes no CLI call and no gate. It is lab-qualified (private lab record): one console run of a schema 3 plan with
the apply checklist passed at about 1350×840 and at 1100×640, and Robert accepted it.

## 8. Spec files and the pipeline

```text
Explore --Copy as target ACL--> build-spec --from-smb-descriptor --> spec JSON (Go-defined)
                                                                        |
Target ACL editor (edits spec JSON) --build-spec --from-spec-json--> spec.yaml
                                                                        |
                                  build-spec --smb-plan spec.yaml --> plan.json (schema 2, or 3 when
                                  any rule sets sacl:)
                                                                        |
                                  permissionreset-smb plan plan.json --> valid / errors
                                                                        |
                         permissionreset-smb check --state-dir D plan.json ROOT --> run
```

- `build-spec.exe` ships in the same release zip. Its Windows build exists
  (`cmd/build_spec/kernel_windows.go`); confirm that `--smb-plan` works on Windows and add a CI
  check for it.
- The GUI copies `spec.yaml` and `plan.json` into the run's envelope (9.1) before it starts the
  CLI, so a run always keeps the exact inputs it used. They never go into the CLI's state dir:
  `check` refuses a non-empty state dir on a fresh run.

## 9. Run management

### 9.1 Run envelopes and state dirs

Each run lives in a **run envelope**, a GUI-owned directory
`%LOCALAPPDATA%\permissionreset-smb\runs\<id>\` (the id is the GUI's; the CLI's `run_id` lives in
`check-state\run.json`). The envelope holds:

- The immutable inputs: `spec.yaml`, `plan.json`, their SHA-256 hashes, and the SHA-256 hash of the
  CLI exe that ran them. Copied at run start and never written again.
- GUI metadata (`run-meta.json`): display name, root, the root protection flags and the resolved
  principals the run used (9.4), `--workers` and other control options, launch and end times.
- `check-state\`, passed to `check` as `--state-dir`. `check` refuses a non-empty state dir on a
  fresh run, so `check-state\` does not exist, or is empty, when `check` starts. Nothing else is
  put inside it: `run.json`, `records.jsonl`, `checkpoint.jsonl`, `status.json` and `segments/` are
  the CLI's files and belong only there.
- `apply\`, for apply's checkpoint, record file and evidence (`--checkpoint`, `--records`,
  `--evidence-dir` paths inside it). Apply's own files never go inside `check-state\` either.
- `logs\`, one child-owned stdout and one stderr file per launched CLI process (9.3).
- `results.sqlite`, the results index (9.2) — in the envelope, never in `check-state\`.

- The Runs list is the set of envelopes under that root, read at start and watched with a
  `FileSystemWatcher`. Runs started from a shell with a state dir elsewhere can be added with
  "Open run folder…"; the GUI makes an envelope around that state dir.
- The GUI reads `run.json` and `status.json` from the run's `check-state\` every second for the
  selected run, and every 5 seconds for the others.

### 9.2 Results store

The record file can hold millions of lines. The GUI builds a SQLite index for it in the envelope —
never in `check-state\` — with `Microsoft.Data.Sqlite` (bundled native library; needs approval,
open item 9 in section 15):

- One row per path, last line wins (plan-smb-run-control.md, 4.3).
- Indexes on outcome and on path.
- Built incrementally while the run goes, from the last read offset.
- The index is a cache. Deleting it is safe; the GUI rebuilds it from the record file. The JSON
  lines stay the record of truth.

The record file rules at v0.2.0, from the CLI's usage text:

- `check` without `--state-dir`: `permissionreset-smb-check-records-<UTC>.jsonl` in the current
  directory, or PATH with `--records`, or stdout with `--records -`.
- `check` with `--state-dir`: always `DIR\records.jsonl`; `--records` (including `-`) is refused.
- `apply`: `FILE.records.jsonl` with `--checkpoint FILE`, else
  `permissionreset-smb-apply-records-<UTC>.jsonl` in the current directory, or PATH with
  `--records` (`-` for stdout).
- A non-resume run refuses an existing non-empty record file, with exit 2.

### 9.3 Process lifetime

- The GUI starts the CLI as a normal child process with no job object that kills it on GUI exit.
  A run continues when the GUI closes. The GUI reattaches from the envelope's `check-state\` when
  it opens again, and first repeats the CLI's own liveness check (9.4).
- On GUI close with a running run, ask: "Keep running in the background" (default) or "Pause and
  close".
- The child process gets no console window (`CreateNoWindow`).
- **stdout and stderr are child-owned files, never pipes.** Every CLI child's stdout and stderr are
  redirected to files in the run envelope (`logs\<command>.out.log`, `logs\<command>.err.log`), not
  to pipes the GUI must drain. The GUI tails those files; "Show log" opens them. A pipe that closes
  or stops being read can block or fail the child: `check` tees its diagnostics to stderr before
  its segment log, and `apply` writes its diagnostics and summary straight to stderr. Startup
  failures — usage errors, a refused run, a privilege failure — happen before the CLI's own logger
  exists and land in these files too, so they are never lost. A child must never be redirected into
  `check-state\segments\NNN.log`: that file is the CLI's own segment log.
- For "Another account" runs, start with `CreateProcessWithLogonW(LOGON_NETCREDENTIALS_ONLY)`.

### 9.4 Resume binding and validation

`check`'s `run.json` binds the plan hash and the root; a resume checks those, the command, the
run's state and liveness — but **not** `--root-protected`, `--root-sacl-protected` or the resolved
principals (they are not in `run.json`). A resumed check with different flags would mix two
policies' conclusions in one run's records. The GUI records these inputs in the envelope metadata
(9.1) and refuses to resume a check whose root protection flags, principals or CLI exe hash differ;
it offers a new run instead. The CLI-side binding fix is open item 11 (section 15). `apply`'s
checkpoint already binds both root flags and the resolved principal table (the "checkpoint v2"
first line), so the CLI refuses such a resume there itself.

The reattach of 9.3 repeats the CLI's liveness check before offering Resume: the last segment's
`pid` and `process_start` in `run.json` must not name a live process. Offering Resume against a
live segment refuses with exit 2; the buttons must tell one from the other first.

After `apply`, success means a fresh, non-resumed `check --validate` returns exit 0. A resumed
validate can never stand in for it: resume skips completed subtrees, so it cannot re-prove them.

## 10. Errors and empty states

| Situation | What the screen shows |
|---|---|
| no connection yet | Explore shows a centered card: "Connect to a share to start." with the Connect button |
| server unreachable | a banner over the list with the Win32 error text and code, and Retry |
| access denied on a directory | the list shows "You cannot list this folder as `<identity>`." with "Connect as another account…" |
| access denied on one object | the row's DACL chip says "access denied"; the inspector shows the error and the identity |
| privilege missing | the chip in the title bar is gray; the affected section says which privilege and offers "Restart as administrator" |
| CLI not found or wrong version | Runs shows "permissionreset-smb.exe was not found next to the GUI" or "needs version ≥ X"; Check is disabled |
| spec invalid | the YAML pane shows the tool's error verbatim; Check is disabled |
| run failed | the run's tile is red; Show log opens the run's logs; Results opens what was recorded |

Never shorten an error message from Windows or from the CLI. Show it whole, with its code. The
same rule holds for the CLI's NOTE lines — the write path in effect, an option with no effect, an
unproven audit bypass: they are shown verbatim, in the same way and never rephrased.

## 11. Accessibility and input

- Every control is a real WPF control with an `AutomationProperties.Name`; icon-only buttons get
  one too.
- Full keyboard use: Tab order follows the visual order; every action in a context menu also has a
  keyboard path.
- Colors meet WCAG 2.1 AA (12.1 lists the measured ratios). Outcome and form chips carry a text
  label, never color alone.
- Windows High Contrast themes: use system brushes when `SystemParameters.HighContrast` is true;
  test with "Night sky" and "Desert".
- Text scales with the Windows text-size setting.
- Minimum target size 32 × 32 px for mouse; primary buttons 40 px high.

## 12. Design system

**Brand (decided 2026-12-02, open question 15).** The console follows the Everpure brand rules for an
internal tool: the theme palette (Cloud White page, Ash Gray text, Pure Orange family), **Pure Sans**
embedded in the exe, sentence case with no all-caps labels, no text under 14 px, and no Segoe UI where
brand colors are used. Brand colors yes, brand iconography no: the icons are plain 16 px line shapes.
Pure Sans is committed to this repository (`smb/src/PermissionReset.Smb.Gui/Fonts/`, four faces:
Regular, Medium, SemiBold, Bold) under its SIL Open Font License 1.1, with the license beside the files
and in `THIRD-PARTY-NOTICES`; the faces are the supplied WOFF2 files converted to TrueType and nothing
else. Space Mono is not bundled: code stays in Cascadia Mono, then Consolas. `BrandTests` check the
embedding, the colors' contrast, no Segoe, no all caps and no text under 14 px.

The look follows the brand theme palette below, with the build-spec GUI's layout (rail, list,
inspector, CLI line), on top of native Windows controls.

### 12.1 Color tokens

| Token | Hex | Use |
|---|---|---|
| `Surface.App` | `#FFF5E3` | window background (Cloud White) |
| `Surface.Panel` | `#F4E8D3` | rail, inspector, title bar, CLI line |
| `Surface.Content` | `#FFFFFF` | list, editor, cards |
| `Surface.Selected` | `#FFE8D1` | selected row, selected radio card |
| `Surface.Muted` | `#EFE6D6` | table header, neutral chip |
| `Border.Default` | `#D0C8BA` | panel and card borders (Stone Gray) |
| `Border.Strong` | `#8A8275` | input borders |
| `Text.Primary` | `#2D2A27` | body text |
| `Text.Secondary` | `#4A524A` | secondary text |
| `Text.Label` | `#71584C` | section labels (sentence case) |
| `Accent.Fill` | `#AA4B17` | primary button fill, selected border, progress bar |
| `Accent.Brand` | `#FF7023` | decorative only (logo mark); never behind text |
| `Link` | `#A8461A` | links |
| `Code.Background` | `#2D2A27` | YAML, log and raw-record panes |
| `Code.Text` | `#F4E8D3` | text in those panes |

Status pairs (background / text):

| Token | Background | Text | Use |
|---|---|---|---|
| `Form.Inherits` | `#C5E4CC` | `#24402C` | inherits chip, Inherited tag, privilege held |
| `Form.Mixed` | `#EFEDE8` | `#4A3A32` | explicit + inherited chip |
| `Form.Protected` | `#F2CDC4` | `#6B2F22` | protected chip, DENY tag, locked notice |
| `Ace.Allow` | `#DCEBDF` | `#24402C` | ALLOW tag |
| `Ace.Audit` | `#FDE3CF` | `#7D3412` | AUDIT tag, WRITE outcome tag |
| `Outcome.Error` | `#F8D3CF` | `#7A1F17` | ERROR outcome tag |
| `Warn.Text` | `#F7ECD8` | `#8A3A22` | warning text on panels ("not proven yet") |

Measured contrast (WCAG 2.1):

| Pair | Ratio |
|---|---|
| `Text.Primary` on `Surface.Content` | 14.27 |
| `Text.Primary` on `Surface.App` | 13.19 |
| `Text.Primary` on `Surface.Panel` | 11.77 |
| `Text.Secondary` on `Surface.Content` | 8.09 |
| `Text.Secondary` on `Surface.App` | 7.48 |
| `Text.Secondary` on `Surface.Panel` | 6.67 |
| `Text.Label` on `Surface.Panel` | 5.41 |
| `Border.Strong` on `Surface.Content` | 3.80 |
| white on `Accent.Fill` | 5.63 |
| `Link` on `Surface.Content` | 5.91 |
| `Form.Inherits` pair | 8.32 |
| `Form.Mixed` pair | 9.24 |
| `Form.Protected` pair | 6.96 |
| `Ace.Allow` pair | 9.21 |
| `Ace.Audit` pair | 7.19 |
| `Outcome.Error` pair | 7.47 |
| `Warn.Text` pair | 6.62 |
| `Code.Text` on `Code.Background` | 11.77 |

`#FF7023` with white text is 2.77:1 and fails AA; that is why `Accent.Fill` is the darker
`#AA4B17`, a Pure Orange shade of the brand's product-UI scale.

Outcome swatch colors (small squares next to labels, never behind text): ok `#5A8F69`, write
`#B9471A`, follows `#8FA596`, keep `#95685D`, excluded `#C9BFAE`, reparse `#71584C`, error
`#C0392B`.

Dark theme: not in the first release. The Fluent theme's dark mode must be turned off
(`ThemeMode="Light"`) until a dark token set is designed and measured.

### 12.2 Type

| Style | Font | Size / weight | Use |
|---|---|---|---|
| Title | Pure Sans SemiBold | 20 px | screen titles |
| Subtitle | Pure Sans SemiBold | 16–18 px | inspector object name, run name |
| Body | Pure Sans Regular | 14 px | default |
| Body strong | Pure Sans SemiBold | 14 px | principals, row names |
| Caption | Pure Sans Regular | 14 px | secondary lines |
| Label | Pure Sans Bold | 14 px, sentence case | section labels |
| Mono | Cascadia Mono, then Consolas | 14 px | paths, SIDs, SDDL, CLI lines, YAML |

WPF treats Pure Sans Medium and SemiBold as families of their own, because their name tables say so:
the SemiBold style is `Font.Semibold` (family "Pure Sans SemiBold"), not `FontWeight`. The fallback
if the embedded font cannot load is Arial (the brand's Arial-metrics fallback), never Segoe UI.
Cascadia Mono is not on Server 2022 by default; the fallback is Consolas.

### 12.3 Spacing, shape, icons

- Spacing scale: 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24 px. Panel padding 18–22 px. Card padding
  10 × 12 px. Gap between cards 8 px.
- Radius: chips and primary buttons 999 px (pill); cards and inputs 8 px; tags 4 px; dialogs 10 px.
- Borders: 1 px default; 1.5 px for inputs and the selected-card border.
- Icons: plain line shapes drawn as WPF geometry (folder, file, link), 16 px, 1.5 px stroke. No
  emoji, no brand iconography, no icon font.

### 12.4 Components

| Component | Spec |
|---|---|
| Form chip | pill, 3 × 9 px padding, 11 px semibold, `Form.*` pair |
| ACE type tag | 4 px radius, 2 × 7 px padding, 10.5 px bold uppercase, `Ace.*` or `Form.Protected` pair |
| ACE card | `Surface.Content`, `Border.Default`, 8 px radius; rows: tag + principal + Inherited tag, sentence, "Copied from" line, raw SDDL |
| Identity chip | pill, white, avatar circle with initials on `#5A6359`, name and mode on 2 lines |
| Privilege chip | pill, `Form.Inherits` pair when held, `Surface.Muted` when not, `Ace.Audit` for unproven |
| Primary button | pill, 40 px high, `Accent.Fill`, white semibold text |
| Secondary button | pill, 40 px high, white, 1.5 px `Border.Default` |
| Radio card | 8 px radius, 1.5 px border; selected: `Accent.Fill` border, `Surface.Selected` fill |
| Outcome tile | 8 px radius, swatch + label, 20 px tabular number, caption |
| Code pane | `Code.Background`, `Code.Text`, Mono 11.5 px, 1.55 line height, 8 px radius |
| CLI line | `Surface.Panel`, top border, Mono 11.5 px, "Equivalent:" in `Text.Label`, copy button |

## 13. Packaging and release

- Output: `permissionreset-smb-gui.exe`, self-contained, single file,
  `IncludeNativeLibrariesForSelfExtract=true`. No trimming: WPF does not support trimming.
  The exe is published with compression (`EnableCompressionInSingleFile=true`, Decisions
  2026-12-01, item 3): a smaller download, at the cost of a slower first start while the exe
  decompresses. Runtime throughput is unaffected, because the CLI is a separate exe. Measure the
  exe size and record it in the release notes, and re-verify the reproducible-build contract — two
  clean builds, same SHA-256 — per `smb/release/pack.ps1`.
- The release zip (`smb/release/pack.ps1`) holds `permissionreset-smb.exe`,
  `permissionreset-smb-gui.exe`, `build-spec.exe`, the README and the LICENSE, with all 3 checksums
  in `SHA256SUMS`. The GUI finds the other 2 exes next to itself and refuses to run checks if their
  versions do not match its own.
- Authenticode-sign all 3 exes. Conservative customers' application control (WDAC, AppLocker)
  commonly blocks unsigned binaries. Signing needs a certificate and a decision by the maintainers;
  record it as an open question (15) until then.
- The security scans the maintainers add to the release workflow must cover all 3 exes.
- Version: the GUI shares the `smb-vX.Y.Z` tag and version with the CLI.

## 14. Tests

| Level | What | Where |
|---|---|---|
| Unit | `AceDescriber`, inherited-source search, `RunState` readers, status and records parsing | `PermissionReset.Smb.Tests`, Linux and Windows CI |
| View model | screen state machines (run states, preflight, loading), with fake readers and a fake CLI runner | `PermissionReset.Smb.Gui.Tests`, Windows CI |
| UI smoke | start the app, open a fake connection, select a row, open each screen | FlaUI on the `windows-2022` runner; optional in phase G1, required by G3 |
| Process lifetime | with a run live, close the GUI with "Keep running" and, separately, kill the GUI process (simulating a crash): the CLI child must keep writing its records, state and child-owned logs (9.3), and a reopened GUI must reattach to the same run, tailing the same files | fake CLI runner in `PermissionReset.Smb.Gui.Tests`, then a real share |
| Lab | real shares on FlashArray: listing speed, descriptor reads, each identity mode, a check run with pause and resume | Windows Server 2022 VM; arranged by the maintainers |

Lab checks of the GUI are usability and display checks. The qualification of a check or apply result
stays with the CLI candidate that produced it (MAINTAINERS.md, section 4).

## 15. Open questions

1. `build-spec --from-smb-descriptor` and `--spec-json` / `--from-spec-json` (7.3): **built** on the
   Go side, with the schema, input forms and round-trip tests in
   [build-spec-spec-json.md](build-spec-spec-json.md). Not yet used by any GUI code; the
   Target ACL screen (G2) can now depend on them. A GUI must make the SID-to-name map itself
   (`LookupAccountSid`) and pass it as `--sid-map`.
2. A CLI option to check a list of paths, for "Re-run errors only" (7.5).
3. A CLI capability report (`permissionreset-smb version --json` with a `capabilities` list), so the
   GUI can unlock Apply without parsing version numbers.
4. Code-signing certificate and process (13).
5. Fonts on Server 2022: bundle Segoe Fluent Icons and Cascadia Mono, or fall back (12.2, 12.3).
   Check the license terms of Segoe Fluent Icons before bundling it.
6. "View as a target user" needs a domain controller for S4U. Decide the behavior for local accounts
   and for a forest the client cannot reach.
7. Target listing speed: is in-process reading with 16 parallel descriptor reads fast enough on a
   directory of 100,000 entries? Measure in phase G1.
8. Apply run control: `--state-dir`, STOP and `status.json` for `apply`, or an explicit decision
   that apply stays checkpoint-only. Blocks the Run monitor for apply (7.4) and so G3-for-apply and
   G4.
9. SQLite dependency approval: `Microsoft.Data.Sqlite` for the results index (9.2) exceeds this
   plan's one-third-party-UI-dependency rule (3.3) and needs approval.
10. Exe size: measure the compressed, self-contained, single-file WPF exe (13), and decide the
    release zip's composition with `build-spec.exe` and its version locking.
11. `check` resume does not bind `--root-protected`, `--root-sacl-protected` or the resolved
    principals (9.4). A CLI-side fix, with tests; until it lands the GUI refuses such resumes
    itself.
12. A capability report per command, with qualification metadata kept separate: `check` has run
    control, `apply` has checkpoint-only resume, and one generic flag must not make them look the
    same. Refines open question 3.
13. Tree badges (7.7, Next 1): batched `inspect` of each expanded level. Measure the cost on a
    directory of 10,000 entries, and decide whether badges load lazily for visible rows only.
    **Answered 2026-12-01 at `c3832f1`: load lazily, visible rows only**
    ([evidence](../benchmarks/smb-gui-inspect-cost-20261201/RESULTS.md), local synthetic folder,
    macOS, no share). For 10,000 entries the parts that run on any OS cost: listing 5-7 ms, CLI
    decode and JSON 123-166 ms, GUI parse, decode and badge 153-275 ms. The cost is the process
    starts: 200 calls of 50 paths took 9.8-12.1 s (about 50 ms each) before any read. The Win32 read
    adds 10,000 serial SMB reads on top; not measured (no share). So an eager level costs at least
    10 s of spawns plus the reads. A visible window of about 40 rows is 1 call, about 50 ms plus
    40 reads.
    - Badge the rows in view (plus one screen ahead), in one `inspect` call per scroll stop; cache by
      path for the session; cancel the calls for rows that scroll away.
    - A row with no badge yet shows a neutral "not read" state, never a guessed form.
    **Built (G-1.1):** `BadgeLoader` reads the rows on screen and one screen ahead (at most 50 paths, so
    one `inspect` call) when scrolling or expanding settles for 200 ms, caches by path (ignoring case)
    for the session, and cancels the older call when a newer one starts; the rows of a cancelled call
    go back to "not read". A row the CLI could not read says "unreadable" with the CLI's message as its
    tooltip. "Hide objects that only inherit" hides files already read as inheriting and never a folder;
    a folder says how many it hides. Not measured on a share: the cost of the 40 reads behind one call
    is still the open number.
    - Each line is 1.5 KB (the JSON has the decoded descriptor as well as `raw`, and the GUI reads
      only `raw`). A `--raw-only` output option would cut that, but it is not needed at 50 paths a call.
14. Results detail (7.7, Next 4): do the `check` records carry the current and the wanted DACL, or
    only the outcome and the form? If only the form, the remove/keep list needs a CLI record field
    (owned by the CLI, not computed in the GUI), or the panel shows the form only.
    **Answered 2026-12-01 at `c3832f1`: only the outcome, the form and one difference.** A record
    (`CheckRecord`, `smb/src/PermissionReset.Smb.Core/Checker.cs`) has `path`, `is_dir`, `rule`,
    `form`, `outcome` and `detail`, plus `parts`, `before`, `after` and the SACL fields. For a
    `write`, `detail` is the first difference only (`Desired.Matches`: "ACE 2 is ..., want ..." or
    "stored ACL has 4 ACE(s), want 6"). `before` and `after` are set only on a `written` apply
    record, and the apply records file removes them (`Program.cs`, `Before = null, After = null`);
    they stay in the evidence log only. So no record has the whole current or wanted DACL.
    Proposed CLI field (CLI-owned; the GUI shows it and computes nothing):
    - `dacl_change`, on records whose outcome is `write`, `written`, `stopped` or an `error` after
      the descriptor was read; left out on `ok`, `follows`, `keep`, `excluded` and `reparse`.
    - Content: `{"protected": {"from": bool, "to": bool}, "entries": [{"op": "keep"|"remove"|"add",
      "index": n, "ace": "<SDDL ACE string>", "inherited": bool}, ...]}`, in the wanted order, with the
      removed entries in their stored order. Core makes it from `stored.Dacl` and `Desired.Aces`,
      next to `Matches`, and it is tested with the `Checker` table tests.
    - The record size grows only for objects that differ; `ok` records stay as they are. The GUI
      panel shows the form only until the field lands.
      **Built: the CLI writes `dacl_change`; see [smb/README.md](../smb/README.md) (`check`).**
      **The console shows it and computes nothing (G-1.1):** the Results detail lists the entries the
      CLI marked `remove`, `keep` and `add` as the CLI wrote them (the SDDL string and its inherited
      flag) and the protected flag change; a record without the field shows the wanted form and the
      first difference only. No code in the console compares two DACLs.
15. Brand (12): may Pure Sans be embedded in the exe and committed to a public repository; is
    Segoe UI acceptable for a native Windows app; do the brand UI rules apply to internal and field
    engineering tools. Asked 2026-12-01. **Decided 2026-12-02 by the maintainers:**
    - Pure Sans is embedded in the exe, and the font files are committed to the public repository
      (the four faces in use, with their SIL Open Font License 1.1 text and a `THIRD-PARTY-NOTICES`
      entry).
    - No Segoe UI where brand colors are used. The console has no Segoe UI left; the fallback is Arial.
    - The brand UI rules apply to this internal tool, with the theme palette: brand colors yes, brand
      iconography no.
16. Naming (7.8): "G-2" is the SACL console, but section 16 already has a phase `G2`. **Answered
    2026-12-03:** keep the hyphenated console names (G-1, G-1.1, G-2); section 16 says they are console
    versions.
17. `--root-sacl-protected` (7.8, 1). **Answered:** yes, support it: an unticked checkbox on a schema 3 run
    that passes the flag to `check` and `apply`.
18. Explore and SACL (7.8, 1). **Answered:** yes, "Copy permissions from…" may copy the source's audit
    entries, as an opt-in choice (7.8, 1).
19. "Before Build plan" (7.8, 2). **Answered:** reading B. Always show the privilege chip; refuse a schema 3
    plan just before Check if `SeSecurityPrivilege` is not enabled.
20. The privilege fact (7.8, 2). **Answered:** the CLI `privileges` command, as proposed.
21. The probe record (7.8, 3), and Q20 follow-up. **Answered:** `probe` in `status.json`, as proposed, plus a "Probe folder"
    field on the Run tab (empty = ROOT), a Check step line "Writes only a temporary probe in <folder>", and
    a CLI change: `check` and `apply` refuse a `--probe-dir` that is not on the same volume as ROOT (today
    they only require it to exist; a probe elsewhere proves nothing about the target).
22. The FlashBlade target (7.8, 5). **Answered:** the CLI's automatic signal is maximum component length
    plus volume label, shown with its basis; the operator choice is the fallback. The sample is two arrays
    with three shares each, so it is a hint, not a proof (lab research).
23. #117 (`match.path`). **Closed:** merged at `e13b618`; G-2 code starts from a `main` that has it.
24. The same-volume method (7.8, 3). **Resolved.** FlashArray compares the key (array identity, first
    component of the share path from `NetShareGetInfo` level 2), case-insensitively; a non-admin user can
    read it. The array identity is the file server computer name (`NetServerGetInfo` level 101) for now, and
    the NEGOTIATE ServerGuid when the name cannot be read. FlashBlade compares the volume serial (per
    share); a failed path read there is "path unavailable", not an error. Known limit: two file systems
    with the same bare name in different pods share one key, and the path cannot tell them apart.

## 16. Phases

| Phase | Content | Depends on |
|---|---|---|
| G-1 | the thin DACL-only run console (7.6): check and apply as child processes over a run envelope, no in-process reads | nothing; runs in parallel with G0 and open question 1 |
| G-1.1 | the next console version (7.7): tree badges, grouped and colored entries, spec preview, run header with Pause for `check`, tabbed details, full Results with the apply bar. **Built; lab-checked (private lab record)** | G-1; open questions 13, 14 and 15, all decided |
| G-2 | the SACL console (7.8): `sacl:` rules (schema 3) on FlashArray over SMB, privilege chip and refusal before Check, audit-bypass probe in the run header, Probe folder, SACL before and after, FlashBlade warning, order rule. **Built; lab-qualified on FlashArray (private lab record); FlashBlade SMB apply and written `sacl_change` on FlashBlade not qualified** (questions 16 to 24 resolved) | G-1.1; the CLI fields of 7.8 (`privileges`, `probe` in `status.json`, `sacl_change`, the same-volume `--probe-dir` refusal) |
| G-1.2 | attention and scroll fixes (7.9): one scroll region per pane, the apply checklist, one next action, plain labels and tables, Explore sections with a fixed footer, Results toolbar and splitter. **Built and lab-qualified (private lab record)** | G-2 |
| G0 | move Win32 code into `PermissionReset.Smb.Windows` (no behavior change); .NET 10 | plan-smb-dotnet10.md |
| G1 | shell, Connect (all 3 modes), Explore with the description engine, Copy SDDL, Effective access | G0. **Partly built in the thin console** ([smb-gui-console.md](smb-gui-console.md)): Explore with the description engine, through `inspect`; Connect, Copy SDDL and Effective access are not |
| G2 | Target ACL from "Copy as target ACL", spec pipeline, validation, Check (dry run) without pause; Results | G1, open question 1. **Partly built in the thin console**: the copy-permissions spec pipeline (`inspect`, `--from-smb-descriptor`, `--from-spec-json`), DACL only; implementation done, lab-qualified on FlashArray (private lab record) |
| G3 | Run monitor with pause, resume, reattach; results store | run control, built for `check` only and qualified in part ([release-notes-smb-v0.2.0.md](release-notes-smb-v0.2.0.md), section 4); `apply` has no `--state-dir`, STOP or `status.json` |
| G4 | Apply | the write path, built and smoke-accepted on the tagged v0.2.0 assets ([release-notes-smb-v0.2.0.md](release-notes-smb-v0.2.0.md), section 4); open question 3 (refined by open item 12) and open item 8 (apply run control) |

The hyphenated names (G-1, G-1.1, G-1.2, G-2) are versions of the run console; G0 to G4 are the GUI phases (open question 16).

Each phase is its own PR or PR series. Report each one as "implementation done" and, where it
touches the CLI, "qualification pending" until the maintainers' run passes.
