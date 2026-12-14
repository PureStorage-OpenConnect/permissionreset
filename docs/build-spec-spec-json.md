# build-spec: the spec-JSON and spec-fragment contract

Status: implementation in this PR, for `docs/plan-smb-gui.md` section 15 question 1 (blocks phase
G2). Nothing here is qualified on hardware: it reads and writes files and never touches a share.

The WPF `permissionreset-smb` GUI must not own what a spec means. Three `build-spec` modes give it
one Go-defined interface:

| Mode | Reads | Writes (stdout) |
|---|---|---|
| `build-spec --spec-json SPEC.yaml` | a permissionreset spec | the spec as **spec-JSON** |
| `build-spec --from-spec-json SPEC.json` | spec-JSON | the spec as YAML |
| `build-spec --from-smb-descriptor FILE` | `inspect` JSON lines, a descriptor (base64) or SDDL | a **spec fragment** (JSON) |

Like `--smb-plan`, each is a mode of its own: no other flag unless listed below, no positional
argument. Exit 0 on success, 1 on any refusal (message on stderr, nothing on stdout), 2 on a usage
error.

## 1. Spec-JSON (schema 1)

The same data as the YAML spec (`internal/spec`), in a shape a GUI can edit without parsing YAML.

```json
{
  "schema": 1,
  "protocol": "nfsv4",
  "exclude": [".snapshot"],
  "default": {"mode": "", "acl": [], "dacl": [], "owner": "", "group": "", "sacl": null, "dacl_flags": null},
  "rules": [
    {"match": {"type": "directory", "pattern": "audit*"},
     "mode": "", "acl": [], "dacl": [], "owner": "", "group": "", "sacl": ["U:fdSF:EVERYONE@:rwadDxtTcCoy"], "dacl_flags": ["protected"]}
  ]
}
```

- **Emitted** by `--spec-json` with every field present, in the order above (stable, so a golden
  file diffs cleanly). `exclude` is `[]` when empty. An `smb` object (`server`, `share`,
  `credentials`) appears only when the spec sets one.
- **Read** by `--from-spec-json` with `schema` required and equal to 1 (any other value is refused
  and the message names the version this build reads), unknown fields refused, and absent fields
  taken as empty. Strings are verbatim: ACE lines are the NFSv4 text form (`"A:fd:EVERYONE@:rxtncy"`).
- **`sacl` is three-valued**, as in YAML: `null` or absent means no `sacl:` key (a DACL reset keeps
  each object's audit ACEs), `[]` means `sacl: []` (clear them), a list sets them. `acl` and `dacl`
  have no such distinction: `[]` and absent are the same.
- **`dacl_flags` is three-valued** the same way, and only carries meaning with
  `--nfs4-acl-attribute=dacl`: `null` or absent means no `dacl_flags:` key (the flags value read
  just before the write is written back), `[]` means `dacl_flags: []` (clear the flags word), a
  list sets the word (`"auto_inherit"`, `"protected"`, `"defaulted"`).
- **Validation is the loader's.** `--spec-json` loads the spec with `spec.Load`, so a spec the tools
  would refuse produces no JSON. `--from-spec-json` builds the YAML and validates it with
  `spec.Parse` before printing, so the YAML it prints always loads.
- **Round trip.** YAML to JSON to YAML keeps every value, and the plan `--smb-plan` builds from the
  result equals the plan built from the original. It does **not** keep YAML comments, key order,
  anchors or quoting: the YAML printed is canonical (fixed key order, empty fields left out, ACE
  lines and patterns double-quoted).

Bump `schema` on any change a consumer would have to know about, and keep reading the old version
until the GUI no longer ships against it.

## 2. Spec fragment (schema 1): `--from-smb-descriptor`

Translates one object's Windows security descriptor into the rule fields a spec would need to
give another object the same ACL: the "Copy as target ACL" step.

```text
build-spec --from-smb-descriptor FILE [--path P] [--sid-map MAP.json] [--allow-unresolved]
build-spec --from-smb-descriptor -  ...            # FILE - reads stdin
```

### 2.1 Input (auto-detected, first match)

1. **`inspect` JSON lines** (`permissionreset-smb inspect`): one JSON object per line. With one
   readable line it is used; with several, `--path P` (exact match on the line's `path`) picks one.
   A line with `error` and no `descriptor` is refused with that error. The ACEs come from
   `descriptor.dacl.aces` and `descriptor.sacl.aces` (`type_code`, `flags`, `mask`, `sid`),
   `descriptor.control` gives the control word, `descriptor.owner` and `group` the SIDs.
2. **A self-relative descriptor** (MS-DTYP 2.4.6) as base64, the `raw` field of an inspect line or
   `GetKernelObjectSecurity` output, alone in the file. Malformed bytes are refused, nothing guessed.
3. **SDDL** (for example `O:BAG:SYD:PAI(A;OICI;FA;;;BA)(A;;0x1200a9;;;WD)S:(AU;SAFA;WD;;;WD)`),
   starting with `O:`, `G:`, `D:` or `S:`. Supports numbers (hex or decimal) and the rights tokens
   `FA FR FW FX GA GR GW GX SD RC WD WO`, the SID aliases
   (`WD BA BU BG SY LS NS AU CO CG AN IU`) and `S-1-...` strings, ACE types `A D AU AL`, and the
   ACL flags `P AI AR`. Anything else (object, conditional and label ACEs, domain-relative aliases such
   as `DA`, other rights tokens) is refused. A generic right (`GA`...) parses but is then unrepresentable.

### 2.2 Output

```json
{
  "schema": 1,
  "kind": "spec_fragment",
  "input": "inspect",
  "path": "\\\\array\\share\\dept",
  "complete": true,
  "owner": {"sid": "S-1-5-32-544", "principal": "BUILTIN\\Administrators@..."},
  "group": {"sid": "S-1-5-32-544", "principal": null},
  "dacl_form": "protected",
  "control": {"dacl_protected": true, "dacl_auto_inherited": false, "sacl_protected": false, "sacl_auto_inherited": false},
  "perms": {"acl": ["A:fd:EVERYONE@:rxtncy"], "sacl": ["U:fdSF:EVERYONE@:rwadDxtTcCoy"]},
  "entries": {"dacl": [], "sacl": []},
  "inherited_entries": {"dacl": [], "sacl": []},
  "unresolved": [],
  "unrepresentable": [],
  "notes": []
}
```

- **`perms`** is the fragment proper: the `acl` and `sacl` lists of one rule, in descriptor order,
  ready for `spec-JSON`. `acl` holds the object's **explicit** DACL ACEs (no `ID` flag); `sacl`
  holds its explicit audit ACEs, or is `null` when the descriptor has no SACL (the input did not
  read one). `perms` is `null` when `complete` is false.
- **`dacl_form`** is the stored form the GUI offers (`docs/plan-smb-gui.md` section 4): `protected`
  when the control word has `DaclProtected`, else `inherits` when every DACL ACE is inherited,
  else `explicit_plus_inherits`. It is information: the spec has no field for it.
- **`entries`** lists each explicit ACE with its parts, for the GUI to describe:
  `{"index", "line", "type", "flags", "mask", "sid", "principal"}` where `flags` and `mask` are the
  Windows values and `line` is the spec line (null when the ACE has none).
  **`inherited_entries`** lists the `ID` ACEs the same way. They are never in `perms.acl`: a spec
  cannot carry the `I` flag in an SMB plan, and `permissionreset-smb` computes inheritance itself.
- **Principals.** A spec names an account (`name@domain`) that the SMB tool resolves on Windows,
  and Go cannot resolve a SID. `EVERYONE@` (`S-1-1-0`) is built in. Every other SID needs a name from
  `--sid-map` (a JSON object `{"S-1-5-21-...-512": "Domain Admins@corp.example"}`; the GUI makes it
  with `LookupAccountSid`). A principal comes out exactly as the map gives it.
- **No guessing, no partial specs.** An explicit ACE whose SID is not in the map goes to
  `unresolved` (the SID list). An ACE the spec cannot express goes to `unrepresentable` with the
  reason: a type other than allow, deny or audit; a creator SID (`S-1-3-0` to `S-1-3-3`) in a DACL
  or SACL; an audit ACE with neither `SA` nor `FA`; a mask with bits NFSv4 cannot carry (generic or
  `ACCESS_SYSTEM_SECURITY`); object and callback ACEs. By default any `unresolved` or
  `unrepresentable` explicit entry makes the command exit 1 and print nothing on stdout, because a
  spec built from half an ACL would lock people out. With `--allow-unresolved` the fragment is
  printed with `"complete": false`, both lists filled and `perms` null, so the GUI can show the
  entries and ask for names.
- **Flags and masks** translate by the same table `--smb-plan` uses in the other direction
  (`internal/saclplan`): `OI CI NP IO` to `f d n i`, `SA FA` to `S F`, the access mask bit for bit.
  An ACE type 0 is `A`, 1 is `D`, 2 is `U`. The `g` flag is never produced (a SID names no group
  type); a spec that needs it adds it by hand.
- **Owner and group** are reported (`sid`, `principal` from the map or null). They are not in
  `perms`: an SMB plan sets owner and group only by name on purpose, and the GUI decides.

### 2.3 The round-trip guarantee

For a descriptor whose explicit ACEs are all representable and resolved:

descriptor, `--from-smb-descriptor`, a spec with `perms.acl` as one rule's `acl:`, `--smb-plan`:
the plan's `dacl` entries equal the descriptor's explicit DACL ACEs in order, with the same
Windows type, flags and mask, and the principal that the map gives for that ACE's SID. The same
holds for `sacl`. Tests prove it (`cmd/build_spec`, `internal/smbdescriptor`).

Not guaranteed: DACL inheritance and protection. The plan says what to write; the SMB tool
works out the inherited part from the parent, so a protected object and an inheriting one with the
same explicit ACEs give the same spec.

## 3. Windows

`build-spec` builds and runs on Windows (`cmd/build_spec/kernel_windows.go`). `--smb-plan`,
`--spec-json`, `--from-spec-json` and `--from-smb-descriptor` read only their input file, so they
need no transport. The `build-spec-windows` CI job builds `build-spec.exe` on a Windows runner and
checks each mode's output byte for byte against the golden files in `cmd/build_spec/testdata/`.

## 4. Where it lives

- `internal/specjson`: the schema-1 types, `FromSpec`, `ToSpec`, the canonical YAML writer.
- `internal/smbdescriptor`: descriptor and SDDL parsers, the Windows-to-NFSv4 ACE translation, the
  fragment builder.
- `cmd/build_spec`: the flags, in `specjson.go`.
- Golden files and test inputs: `cmd/build_spec/testdata/specjson/` and `.../descriptor/`.
