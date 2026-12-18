// cli.mjs — the CLI-equivalent line every screen shows behind Details
// (docs/design-gui-linear-flow.md section 9, Q8: "keep it, Details only, with
// honest labels"). Pure: view-model in, string out; node tests it directly
// (see frontend_screens_test.go).
//
// Honesty rules this module keeps:
//   - The flags are the REAL ones from cmd/permissionreset
//     (docs/usage.md, registerFlags in cmd/permissionreset/main.go and
//     internal/cmdflags/cmdflags.go RegisterAuth): `--spec`, `--transport`,
//     `--server`, `--export`, `--auth-uid`, `--auth-gid`, `--exclude`
//     (repeatable), `--validate` for the scan, `--apply --compare` for the
//     write. The capture line uses the real build-spec flags.
//   - The command is labelled an APPROXIMATION: the app runs the same engine
//     in-process with its own defaults; `renderNote` says so and screens.mjs
//     renders that note beside every line.
//   - Quoting follows the operator's shell: POSIX single quotes on
//     mac/Linux, Windows double quotes when navigator.platform says Windows.
//     A missing navigator (node, tests) reads as non-Windows.
//   - The spec file name is a placeholder (`spec.yaml`), because the GUI's
//     spec lives in memory until it is saved.

// QUOTE_SAFE needs no quoting on either shell: plain words, paths and values.
const QUOTE_SAFE = /^[A-Za-z0-9_@%+=:,.\/\\-]+$/;

export function quotePosix(arg) {
  const s = String(arg);
  if (QUOTE_SAFE.test(s)) return s;
  // Single quotes; an embedded ' becomes '\''.
  return "'" + s.split("'").join("'\\''") + "'";
}

export function quoteWindows(arg) {
  const s = String(arg);
  if (QUOTE_SAFE.test(s)) return s;
  // Double quotes; escape embedded " for cmd.exe.
  return '"' + s.replace(/"/g, '\\"') + '"';
}

// isWindowsShell picks the quoting dialect. Tests and non-browser hosts get
// the explicit override or false.
export function isWindowsShell(override) {
  if (typeof override === 'boolean') return override;
  if (typeof navigator !== 'undefined' && navigator && typeof navigator.platform === 'string') {
    return /win/i.test(navigator.platform);
  }
  return false;
}

export const APPROXIMATION_NOTE =
  'Approximate. The app runs the same engine in-process; the exact flags come from permissionreset --help.';

function quoters(windows) {
  return windows ? quoteWindows : quotePosix;
}

function identityArgs(vm, quote) {
  const out = ['--transport=userspace'];
  out.push('--server', quote(vm.server || '<SERVER>'));
  out.push('--export', quote(vm.export || '<EXPORT>'));
  const uid = vm.uid === undefined || vm.uid === null || vm.uid === '' ? '<UID>' : vm.uid;
  const gid = vm.gid === undefined || vm.gid === null || vm.gid === '' ? '<GID>' : vm.gid;
  out.push('--auth-uid', quote(String(uid)), '--auth-gid', quote(String(gid)));
  if (vm.gids) out.push('--auth-gids', quote(String(vm.gids)));
  return out;
}

function targetArg(vm, quote) {
  return quote(vm.folder || '<TARGET_FOLDER>');
}

function excludeArgs(vm, quote) {
  const out = [];
  for (const pat of vm.excludes || []) {
    const p = String(pat || '').trim();
    if (p) out.push('--exclude', quote(p));
  }
  return out;
}

// cliLine builds one command string.
// kind: 'scan' | 'apply' | 'build'
// vm:   {server, export, folder, excludes[], uid, gid, gids, file, windows}
export function cliLine(kind, vm) {
  const v = vm || {};
  const quote = quoters(isWindowsShell(v.windows));
  let parts;
  if (kind === 'scan') {
    parts = ['permissionreset', '--spec', quote('spec.yaml')];
    parts = parts.concat(identityArgs(v, quote), excludeArgs(v, quote), ['--validate', targetArg(v, quote)]);
  } else if (kind === 'apply') {
    parts = ['permissionreset', '--spec', quote('spec.yaml')];
    parts = parts.concat(identityArgs(v, quote), excludeArgs(v, quote), ['--apply', '--compare', targetArg(v, quote)]);
  } else if (kind === 'build') {
    parts = ['build-spec'];
    parts = parts.concat(identityArgs(v, quote), ['--output', quote('spec.yaml')]);
    parts.push(quote(v.folder || '<EXAMPLE_FOLDER>'), quote(v.file || '<EXAMPLE_FILE>'));
  } else {
    throw new Error('cliLine: unknown kind ' + String(kind));
  }
  return parts.join(' ');
}

// cliBlock is what screens.mjs renders: {command, note}. Pass each screen's
// stage kind so the line matches the step it sits on.
export function cliBlock(kind, vm) {
  return { command: cliLine(kind, vm), note: APPROXIMATION_NOTE };
}
