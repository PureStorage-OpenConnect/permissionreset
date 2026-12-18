// cli.mjs — the CLI-equivalent line every screen shows behind Details
// (docs/design-gui-linear-flow.md section 9, Q8: "keep it, Details only, with
// honest labels"). Pure: view-model in, plain object out; node tests it
// directly (see frontend_screens_test.go).
//
// Honesty rules this module keeps:
//   - The flags are the REAL ones from cmd/permissionreset and
//     cmd/build_spec (docs/usage.md, registerFlags in cmd/permissionreset/
//     main.go and internal/cmdflags/cmdflags.go RegisterAuth): `--spec`,
//     `--transport`, `--server`, `--export`, `--auth-uid`, `--auth-gid`,
//     `--auth-gids`, `--exclude` (repeatable), `--one-filesystem` (the GUI
//     forces one-filesystem scope on Scan, Preview AND Apply — the line
//     without it would describe a wider run), `--validate` for the scan,
//     `--apply --compare` for the write. The build line uses the real
//     build-spec flags: `--output` and `--probe-dir`, and the two EXEMPLAR
//     paths (the marked folder and file), never the repair target.
//   - The command is labelled an APPROXIMATION: the app runs the same engine
//     in-process with its own defaults; renderNote says so and screens.mjs
//     renders that note beside every line.
//   - Quoting (review item 24): each line is LABELLED with its shell, and
//     there are exactly two — POSIX sh and PowerShell. There is no cmd.exe
//     form: cmd quoting rules are a footgun an operator would have to
//     verify, and an unlabelled line invites that mistake. POSIX wraps every
//     value in single quotes with embedded quotes escaped as '\'': a
//     backslash inside single quotes is a literal byte, which keeps the one
//     quoting style safe for the legal-backslash NFS names the guard allows.
//     PowerShell uses single-quoted literal strings with doubled single
//     quotes. Nothing is ever omitted; a value nothing was given for renders
//     as an explicit <PLACEHOLDER>.
//   - The spec file name is a placeholder (`spec.yaml`), because the GUI's
//     spec lives in memory until it is saved.

export function quotePosix(arg) {
  return "'" + String(arg).split("'").join("'\\''") + "'";
}

export function quotePowerShell(arg) {
  return "'" + String(arg).split("'").join("''") + "'";
}

export const APPROXIMATION_NOTE =
  'Approximate. The app runs the same engine in-process with its own defaults; compare with --help.';

// cliParts builds the unquoted argv for one kind. kind: 'scan' | 'apply' |
// 'build'. vm: {server, export, folder, excludes[], uid, gid, gids, file,
// dir, probeDir}.
function cliParts(kind, vm) {
  const v = vm || {};
  const ph = (value, placeholder) =>
    value === undefined || value === null || value === '' ? placeholder : String(value);
  const out = ['permissionreset', '--spec', 'spec.yaml'];
  if (kind === 'build') {
    out[0] = 'build-spec';
  }
  out.push('--transport=userspace');
  out.push('--server', ph(v.server, '<SERVER>'));
  out.push('--export', ph(v.export, '<EXPORT>'));
  out.push('--auth-uid', ph(v.uid, '<UID>'), '--auth-gid', ph(v.gid, '<GID>'));
  if (v.gids !== undefined && v.gids !== null && String(v.gids) !== '') {
    out.push('--auth-gids', String(v.gids));
  }
  if (kind === 'build') {
    // The probe is mandatory for the app's Build step, so the equivalent CLI
    // line must carry it; and the two positional arguments are the EXEMPLARS
    // (folder, file), not the folder being repaired (review item 23).
    out.push('--output', 'spec.yaml', '--probe-dir', ph(v.probeDir, '<PROBE_DIR>'));
    out.push(ph(v.dir, '<EXAMPLE_FOLDER>'), ph(v.file, '<EXAMPLE_FILE>'));
    return out;
  }
  for (const pat of v.excludes || []) {
    const p = String(pat || '');
    if (p.trim() !== '') out.push('--exclude', p);
  }
  // The GUI engine sets OneFilesystem on every run (internal/repair), so the
  // honest equivalent always carries the flag.
  out.push('--one-filesystem');
  if (kind === 'apply') {
    out.push('--apply', '--compare');
  } else {
    out.push('--validate');
  }
  out.push(ph(v.folder, '<TARGET_FOLDER>'));
  return out;
}

function renderShell(kind, vm, quote) {
  return cliParts(kind, vm).map(quote).join(' ');
}

// cliLine renders ONE shell's line. shell: 'posix' | 'powershell'.
export function cliLine(kind, vm, shell) {
  if (kind !== 'scan' && kind !== 'apply' && kind !== 'build') {
    throw new Error('cliLine: unknown kind ' + String(kind));
  }
  if (shell === 'powershell') return renderShell(kind, vm, quotePowerShell);
  return renderShell(kind, vm, quotePosix);
}

// cliBlock is what screens.mjs renders: both labelled shells, never a
// cmd.exe form (review item 24).
export function cliBlock(kind, vm) {
  return {
    posix: cliLine(kind, vm, 'posix'),
    powershell: cliLine(kind, vm, 'powershell'),
    note: APPROXIMATION_NOTE,
  };
}
