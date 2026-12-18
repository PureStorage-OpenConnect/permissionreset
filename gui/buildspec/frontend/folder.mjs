// folder.mjs — instant UI checks on the "folder to repair" field, mirroring
// the Go guards so the operator sees the refusal before connecting. Pure:
// strings in, plain object out (see frontend_flow_test.go).
//
// THE BACKEND STAYS AUTHORITATIVE. scan.go's checkScanRoot (via the shared
// cmdflags.TargetForUserspace guard) is what actually refuses a walk; this
// module exists only so the field underlines red while the operator types.
// It mirrors: non-empty, absolute with '/', path.Clean canonicalization,
// inside the export (nfs41's containment rule), export-root equals target =>
// the deliberate wholeExport confirmation, and the '/' under export '/'
// whole-server refusal. Anything this module calls ok the backend may still
// refuse (it also checks what exists on the server); anything it refuses, the
// backend refuses too.

// cleanPosix is Go's path.Clean for absolute slash-separated paths: collapse
// //, drop ., resolve .., drop the trailing slash, and never rise above '/'.
// A backslash is a legal byte in an NFS file name and passes through (the Go
// guard says so explicitly; do not "fix" it here).
export function cleanPosix(p) {
  const parts = String(p).split('/');
  const out = [];
  for (const part of parts) {
    if (part === '' || part === '.') continue;
    if (part === '..') {
      out.pop();
      continue;
    }
    out.push(part);
  }
  const joined = '/' + out.join('/');
  return joined;
}

// validateFolder checks one candidate folder. Returns
//   {ok, code, message, clean, cleaned}
// code is a stable machine word ('empty', 'padded-path', 'not-absolute',
// 'server-root', 'outside-export', 'whole-export') or null when ok; message is
// the operator
// sentence (empty when ok, mirroring the Go texts); clean is the canonicalized
// path; cleaned reports whether clean differs from what was typed (the Go
// guard accepts an unclean absolute path and walks the clean form — the UI may
// say so, but it is not a refusal).
export function validateFolder(folder, exportPath, wholeExport) {
  const given = folder === undefined || folder === null ? '' : String(folder);
  const refuse = (code, message, clean) => ({ ok: false, code, message, clean: clean === undefined ? '' : clean, cleaned: false });

  if (given.trim() === '') {
    // scan.go: "choose the folder to repair" — never defaulted to the session
    // root, never blank.
    return refuse('empty', 'choose the folder to repair');
  }
  if (/^\s|\s$/.test(given)) {
    // Paths are sent EXACTLY as typed (review item 17): a server-side name
    // may legitimately contain a leading or trailing space, and quietly
    // trimming would make the app walk — and could repair — a different
    // object than the operator wrote. So a padded field is refused in plain
    // words instead of being silently rewritten.
    return refuse('padded-path', 'the folder has leading or trailing whitespace; the app sends paths exactly as typed, so remove it (a path that truly starts or ends with a space is not supported here)');
  }
  if (!given.startsWith('/')) {
    // cmdflags ErrTargetNotAbsolute via scan.go: a host path (\x, C:\x) never
    // starts with "/", so this one rule refuses those too.
    return refuse('not-absolute', 'the folder must be an absolute server-side path');
  }
  const clean = cleanPosix(given);
  const exp = exportPath === undefined || exportPath === null ? '' : String(exportPath).trim();
  const cleanExp = exp === '' ? '' : cleanPosix(exp);

  if (clean === '/' && cleanExp === '/') {
    // The whole-server case cmdflags.ErrServerRootExport refuses for the CLI
    // and the GUI alike — wholeExport checked or not.
    return refuse('server-root', 'this would repair the server itself, not a folder in an export; choose a folder under an export', clean);
  }
  if (cleanExp !== '') {
    // nfs41 containment: the target must be the export or under it. Export "/"
    // contains every absolute path (the server-root case above already
    // refused the bare "/"); with any other export, bare "/" or a sibling path
    // falls into this refusal.
    const inside = cleanExp === '/' || clean === cleanExp || clean.startsWith(cleanExp + '/');
    if (!inside) {
      return refuse('outside-export', 'the folder must be inside the chosen export', clean);
    }
    if (clean === cleanExp && !wholeExport) {
      // scan.go: repairing the export root is allowed only with its own
      // deliberate confirmation (design section 12, Q1).
      return refuse('whole-export', 'repairing the whole export needs its own confirmation', clean);
    }
  }
  return { ok: true, code: null, message: '', clean, cleaned: clean !== given };
}
