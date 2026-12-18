// app.js — the thin controller of the linear-flow app. ALL markup lives in
// screens.mjs (pure, node-testable); this file owns:
//   - state (flow.mjs machine + form fields + per-operation tracking),
//   - the api.js calls and the event listeners, with the id guards from
//     scanid.mjs deciding which event may move the screen,
//   - one delegated click/change/submit path on the main container,
//   - focus: after each render the screen heading (tabindex="-1") gets focus;
//     checkbox changes restore focus to the clicked control,
//   - errors through errors.plainError: sentence + one action + raw under
//     Details (rendered by screens.renderError).
//
// Two revision clocks keep the screens honest about what they describe:
//   - the flow machine (flow.mjs) invalidates downstream RESULTS when the
//     scope or spec moves under them, and
//   - S.inputRev counts scope/spec edits; every scan/preview launch stamps
//     the counter, and a done handler for a STALE stamp is discarded (second
//     review pass, item 3) — the operator must never be shown a result from
//     a tree they have already changed.
//
// Keyboard contract (design section 10): there is no <form>, so Enter never
// submits a page; the confirm screen focuses the heading, never Apply. Escape
// closes the browse dialog or an open Details disclosure.
//
// The old single-screen UI (tree explorer, inspector, footer toggles, SACL
// plan view, mark slots, cliline) is deleted with this file's rewrite; the
// removed controls and their new homes are listed in
// docs/design-gui-linear-flow.md section 9.

import {
  api,
  isMock,
  backendMissing,
  onBusy,
  onScanProgress,
  onScanDone,
  onApplyPreviewProgress,
  onApplyPreviewDone,
  onApplyProgress,
  onApplyDone,
  onSessionLost,
  onCloseBlocked,
} from './api.js';
import { initialFlow, reduce, canPreview } from './flow.mjs';
import {
  scanEventIsCurrent,
  cancelReplyIsCurrent,
  launchReplyIsCurrent,
  opEventIsCurrent,
  opReplyIsCurrent,
} from './scanid.mjs';
import { plainError } from './errors.mjs';
import { validateFolder, cleanPosix } from './folder.mjs';
import { scanHeadline, applyHeadline } from './verdicts.mjs';
import { acksFor, ackKey } from './apply-gate-ui.mjs';
import * as screens from './screens.mjs';
import { cliBlock } from './cli.mjs';

const S = {
  flow: initialFlow(),
  form: {
    server: '', export: '', uid: '', gid: '', gids: '',
    folder: '', wholeExport: false,
    rpcTimeoutMs: '', retryBudget: '', retryBaseMs: '',
  },
  exports: [],
  build: { dir: '', file: '', probe: '', probeTouched: false, busy: false, refusal: null, refusalYaml: '', savedPath: '' },
  scan: { running: false, asVerify: false, id: null, latestSeq: 0, rev: 0, progress: null, cancelling: false, errorText: '', saveError: '' },
  preview: { running: false, id: null, latestSeq: 0, rev: 0, progress: null, cancelling: false, errorText: '', expiresAt: 0 },
  applyOp: { running: false, id: null, latestSeq: 0, progress: null, errorText: '', saveError: '', shownResult: false },
  acksStored: null,
  applySub: 'summary', // 'summary' | 'confirm' (apply step sub-screen)
  err: null, // {error, stage, action:{id,label}}
  banner: '',
  closeBlocked: '',
  browse: null, // {field, kind, path, entries, truncated, loading, error, reqSeq}
  finished: false,
  announce: '',
  focusId: null,
  busyPhase: '',
  // inputRev counts spec/folder/export/whole/excludes edits. Launches stamp
  // it; done handlers drop on a mismatch (item 3's revision rule).
  inputRev: 0,
  // sessionGen is the generation the newest successful Connect reported;
  // session:lost events tagged with an older generation are stale teardowns
  // of a superseded session and must not move this screen (item 13).
  sessionGen: null,
  // connectRes is the last Connect's result: {root, warnings, gen, identity}.
  connectRes: null,
  // applyLast freezes the scope the running/finished apply walked, so the
  // apply screens keep naming the tree it wrote even after flow.preview is
  // consumed (items 1/2).
  applyLast: null,
  // fatal is non-empty when the app started without its backend bridge or
  // event runtime (and not in ?mock=1 mode): every screen becomes the one
  // blocking message (item 18).
  fatal: backendMissing || '',
};

const main = document.getElementById('main');
const dialogHost = document.getElementById('dialog-host');
const live = document.getElementById('live');

// ---------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------

function id32(s) {
  const t = String(s === undefined || s === null ? '' : s).trim();
  if (!/^\d+$/.test(t)) return false;
  return Number(t) <= 4294967295;
}

function folderCheck() {
  return validateFolder(S.form.folder, S.form.export, S.form.wholeExport);
}

function excludesList() {
  return String(S.form.excludesText || '')
    .split(/[\n,]/)
    .map((x) => x.trim())
    .filter(Boolean);
}

// committedTarget is the target as CONNECTED (the values sent in the Connect
// request), not the live draft form (review item 2): every screen past
// Connect names that tree. Draft edits stay on the Connect screen until the
// next Connect, and they invalidate downstream results on the way (item 1).
function committedTarget() {
  const t = S.flow.target || {};
  return {
    server: t.server || '',
    export: t.export || '',
    folder: t.folder || '',
    wholeExport: !!t.wholeExport,
    excludes: excludesList(),
  };
}

function isCommittedExportRoot() {
  const t = S.flow.target || {};
  return !!(t.export && t.folder && cleanPosix(t.folder) === cleanPosix(t.export));
}

// frozenTarget builds the Confirm/Preview screens' scope block from the
// BACKEND's preview record: the report carries the root/server/export the
// dry run actually walked, and the excludes list is the one frozen at the
// scan. The editable form never feeds these screens (review item 1).
function frozenTarget(preview) {
  const p = preview || {};
  const rep = p.report || {};
  const committed = S.flow.target || {};
  const folder = rep.root || committed.folder || '';
  const exportP = rep.export || committed.export || '';
  const server = rep.server || committed.server || '';
  return {
    server,
    export: exportP,
    folder,
    wholeExport: !!(exportP && folder && cleanPosix(folder) === cleanPosix(exportP)),
    excludes: Array.isArray(p.excludes) ? p.excludes : [],
  };
}

function applyTarget() {
  if (S.flow.preview) return frozenTarget(S.flow.preview);
  if (S.applyLast) return S.applyLast;
  return committedTarget();
}

// scopeChanged is the one answer to "the scope moved under a finished
// result": bump the revision (stamps in-flight launches stale), void the
// flow's downstream state, and drop any outstanding backend preview id.
function scopeChanged() {
  S.inputRev++;
  S.flow = reduce(S.flow, { type: 'scopeChanged' });
  if (S.flow.preview || S.preview.running) {
    api.invalidatePreview().catch(() => {});
  }
}

function cliVm(kindExtra) {
  const t = committedTarget();
  const uid = S.form.uid, gid = S.form.gid, gids = S.form.gids;
  return Object.assign({ server: t.server, export: t.export, folder: t.folder, excludes: t.excludes, uid, gid, gids }, kindExtra || {});
}

function joinPath(p, name) {
  return p === '/' ? '/' + name : p.replace(/\/+$/, '') + '/' + name;
}

function parentPath(p) {
  const clean = cleanPosix(p);
  if (clean === '/') return '/';
  const i = clean.lastIndexOf('/');
  return i <= 0 ? '/' : clean.slice(0, i);
}

function showError(stage, raw) {
  const err = plainError(raw, { server: S.form.server.trim() });
  const labels = {
    connect: 'Back to Connect',
    build: 'Back to Build spec',
    scan: 'Back to Scan',
    apply: 'Back to Apply',
    verify: 'Back to Verify',
  };
  S.err = { error: err, stage, action: { id: 'dismiss-error', label: labels[stage] || 'Back' } };
}

// ---------------------------------------------------------------------
// render
// ---------------------------------------------------------------------

function applyPhase() {
  if (S.applyOp.running) return 'running';
  if (S.preview.running) return 'preview-running';
  if (S.applyOp.shownResult && S.flow.apply) return 'result';
  if (S.applySub === 'confirm' && S.flow.preview) return 'confirm';
  return 'preview';
}

function buildVm() {
  const t = committedTarget();
  return {
    dir: S.build.dir,
    file: S.build.file,
    probeDir: S.build.probe,
    busy: S.build.busy,
    // A whole-export target can never default its probe (the capture
    // refuses the export root): the field must be chosen (review item 15).
    probeBlocked: !!(t.export && t.folder && cleanPosix(t.folder) === cleanPosix(t.export)),
    canBuild: !S.build.busy && !!(S.build.dir && S.build.file && S.build.probe),
    refusal: S.build.refusal,
    // Item 3: rebuilding invalidates downstream at its START — while one
    // runs, the old spec's Continue/Scan affordances are off.
    specReady: !!S.flow.spec && !S.build.refusal && !S.build.busy,
    specText: S.flow.spec ? S.flow.spec.specYaml : '',
    savedPath: S.build.savedPath,
    cli: cliBlock('build', cliVm({ dir: S.build.dir, file: S.build.file, probeDir: S.build.probe })),
  };
}

function scanVm() {
  const t = committedTarget();
  if (S.scan.running && !S.scan.asVerify) {
    return { phase: 'running', target: t, progress: S.scan.progress, cancelling: S.scan.cancelling };
  }
  if (S.flow.scan && S.flow.scan.report) {
    return {
      phase: 'result',
      target: t,
      report: S.flow.scan.report,
      historical: !!S.flow.scan.historical,
      errorText: S.scan.errorText,
      saveError: S.scan.saveError,
      excludesText: S.form.excludesText,
      cli: cliBlock('scan', cliVm()),
    };
  }
  return {
    phase: 'ready',
    target: t,
    excludesText: S.form.excludesText,
    cli: cliBlock('scan', cliVm()),
    canRun: !!S.flow.spec && !S.build.busy,
    busy: S.build.busy,
    hasResult: false,
  };
}

function applyVm() {
  const t = applyTarget();
  const phase = applyPhase();
  const vm = {
    phase,
    target: t,
    progress: phase === 'running' ? S.applyOp.progress : S.preview.progress,
    cancelling: S.preview.cancelling,
    errorText: S.preview.errorText,
    cli: cliBlock('apply', cliVm()),
  };
  if (phase === 'preview') {
    vm.report = S.flow.preview ? S.flow.preview.report : S.flow.previewReport;
    vm.differedAtLastScan = S.flow.preview ? S.flow.preview.differedAtLastScan : null;
    vm.canConfirm = !!S.flow.preview;
  } else if (phase === 'confirm' && S.flow.preview) {
    vm.previewId = S.flow.preview.previewId;
    vm.previewExpired = previewExpired();
    vm.acks = acksFor(S.acksStored, S.flow.preview.previewId);
    // Review item 27: the Confirm screen carries the preview's warnings and
    // incomplete lines forward (same block, the frozen report behind it).
    vm.warningsReport = S.flow.preview.report;
  } else if (phase === 'result' && S.flow.apply) {
    vm.report = S.flow.apply.report;
    vm.historical = !!S.flow.apply.historical;
    vm.errorText = S.applyOp.errorText;
    vm.saveError = S.applyOp.saveError;
  }
  return vm;
}

function verifyVm() {
  const t = committedTarget();
  if (S.scan.running && S.scan.asVerify) {
    return { phase: 'running', target: t, progress: S.scan.progress, cancelling: S.scan.cancelling };
  }
  if (S.flow.verify && S.flow.verify.report) {
    return {
      phase: 'result',
      target: t,
      report: S.flow.verify.report,
      historical: !!S.flow.verify.historical,
      errorText: S.scan.errorText,
      saveError: S.scan.saveError,
      finished: S.finished,
      cli: cliBlock('scan', cliVm()),
    };
  }
  return { phase: 'ready', target: t, cli: cliBlock('scan', cliVm()), busy: false };
}

function screenFor() {
  if (S.fatal) {
    return { html: screens.renderFatalBackend({ detail: S.fatal }), announce: 'The app could not load its backend' };
  }
  if (S.err) {
    return { html: screens.renderError(S.err), announce: S.err.error.sentence };
  }
  switch (S.flow.current) {
    case 'connect':
      return { html: screens.renderConnect(connectVm()), announce: 'Connect to your FlashBlade' };
    case 'build':
      return { html: screens.renderBuild(buildVm()), announce: 'Build the spec' };
    case 'scan': {
      const vm = scanVm();
      const head = vm.phase === 'result' ? scanHeadline(vm.report) : null;
      return { html: screens.renderScan(vm), announce: head ? head.headline : 'Scan' };
    }
    case 'apply': {
      const vm = applyVm();
      const head = vm.phase === 'result' && vm.report ? applyHeadline(vm.report) : null;
      return { html: screens.renderApply(vm), announce: head ? head.headline : 'Apply' };
    }
    case 'verify': {
      const vm = verifyVm();
      const head = vm.phase === 'result' ? scanHeadline(vm.report) : null;
      return { html: screens.renderVerify(vm), announce: head ? head.headline : 'Verify' };
    }
    default:
      return { html: screens.renderConnect(connectVm()), announce: 'Connect' };
  }
}

function connectVm() {
  const c = folderCheck();
  const committed = S.flow.target || {};
  const wholeAvailable = !!(
    c.ok && c.clean && S.form.export.trim() && cleanPosix(c.clean) === cleanPosix(S.form.export.trim())
  );
  return {
    server: S.form.server,
    export: S.form.export,
    exports: S.exports,
    uid: S.form.uid,
    gid: S.form.gid,
    gids: S.form.gids,
    folder: S.form.folder,
    wholeExport: !!S.form.wholeExport,
    wholeExportAvailable: wholeAvailable,
    rpcTimeoutMs: S.form.rpcTimeoutMs,
    retryBudget: S.form.retryBudget,
    retryBaseMs: S.form.retryBaseMs,
    folderCheck: c,
    busy: !!S.connecting,
    connected: !!S.flow.connected && !!S.connectRes,
    committedServer: committed.server || '',
    committedExport: committed.export || '',
    identity: S.connectRes ? S.connectRes.identity : '',
    warnings: S.connectRes ? S.connectRes.warnings : [],
    canConnect: !!(
      S.form.server.trim() &&
      S.form.export.trim() &&
      id32(S.form.uid) &&
      id32(S.form.gid) &&
      c.ok
    ),
  };
}

function render() {
  if (S.fatal) {
    const scr = screenFor();
    main.innerHTML = scr.html;
    S.announce = scr.announce;
    if (live) live.textContent = scr.announce;
    dialogHost.innerHTML = '';
    return;
  }
  const notices = [];
  if (S.banner) notices.push({ text: S.banner, kind: 'warn' });
  if (S.closeBlocked) notices.push({ text: S.closeBlocked, kind: 'bad' });

  const scr = screenFor();
  main.innerHTML = screens.renderStepBar(S.flow) + screens.renderNotice({ items: notices }) + scr.html;
  S.announce = scr.announce;
  if (live) live.textContent = scr.announce;

  dialogHost.innerHTML = S.browse ? screens.renderBrowseDialog(S.browse) : '';
  // Review item 20: while the browse dialog is up the app behind it is
  // inert — clicks and tab focus belong to the dialog until it closes.
  if (S.browse) {
    main.setAttribute('inert', '');
    main.setAttribute('aria-hidden', 'true');
  } else {
    main.removeAttribute('inert');
    main.removeAttribute('aria-hidden');
  }

  if (S.focusId) {
    const n = document.getElementById(S.focusId);
    if (n) n.focus();
    S.focusId = null;
  } else {
    const target = dialogHost.querySelector('[tabindex="-1"]') || document.getElementById('screen-heading');
    if (target) target.focus();
  }
}

// ---------------------------------------------------------------------
// operations
// ---------------------------------------------------------------------

async function loadExports() {
  try {
    const res = await api.exports();
    S.exports = (res && res.exports) || [];
    if (S.flow.current === 'connect' && !S.err) render();
  } catch (e) {
    /* export discovery is optional; the field always accepts a typed path */
  }
}

async function doConnect() {
  if (S.connecting) return;
  const c = folderCheck();
  if (!c.ok) return;
  S.connecting = true;
  S.err = null;
  render();
  try {
    // Any reconnect must start the backend handshake fresh; the call is safe
    // to make with no session (InvalidatePreview never waits).
    await api.invalidatePreview().catch(() => {});
    const req = {
      transport: 'userspace',
      server: S.form.server.trim(),
      export: S.form.export.trim(),
      authUid: Number(S.form.uid),
      authGid: Number(S.form.gid),
    };
    if (S.form.gids.trim()) req.authGids = S.form.gids.trim();
    const to = Number(S.form.rpcTimeoutMs);
    if (S.form.rpcTimeoutMs.trim() && isFinite(to) && to > 0) req.rpcTimeoutMs = to;
    const rb = Number(S.form.retryBudget);
    if (S.form.retryBudget.trim() && isFinite(rb) && rb > 0) req.retryBudget = rb;
    const rd = Number(S.form.retryBaseMs);
    if (S.form.retryBaseMs.trim() && isFinite(rd) && rd > 0) req.retryBaseMs = rd;
    const res = await api.connect(req);
    S.connecting = false;
    S.banner = '';
    S.closeBlocked = '';
    // Item 13: remember the generation this session installed under; later
    // session:lost events for an OLDER generation are stale teardowns.
    S.sessionGen = res && typeof res.gen === 'number' ? res.gen : null;
    S.connectRes = res || { warnings: [] };
    S.form.folder = c.clean || S.form.folder;
    // Item 15: the probe default is the folder to repair ONLY when that is
    // not the export root — the real capture refuses a root-level probe, so
    // for a whole-export target the field stays empty and Build waits for a
    // chosen folder instead of setting up a guaranteed refusal.
    if (!S.build.probeTouched) {
      const isRoot = cleanPosix(S.form.folder) === cleanPosix(req.export);
      S.build.probe = isRoot ? '' : S.form.folder;
    }
    S.flow = reduce(S.flow, {
      type: 'connected',
      server: req.server,
      export: req.export,
      folder: S.form.folder,
      wholeExport: S.form.wholeExport,
    });
    loadExports();
    render();
  } catch (e) {
    S.connecting = false;
    showError('connect', (e && e.message) || String(e));
    render();
  }
}

async function doBuild() {
  if (S.build.busy) return;
  // Item 17: paths are sent EXACTLY as typed. A padded value is refused in
  // plain words here (folder.mjs does the same for the repair folder) rather
  // than trimmed into capturing a different object.
  const padded = ['dir', 'file', 'probe']
    .map((k) => String(S.build[k] || ''))
    .find((v) => v !== '' && /^\s|\s$/.test(v));
  if (padded !== undefined) {
    showError('build', 'paths are sent exactly as typed — remove the leading or trailing whitespace from "' + padded + '" (or re-choose it with Browse).');
    render();
    return;
  }
  // Item 15: with a whole-export target the probe has no safe default; say
  // so instead of dialing a call the capture will refuse.
  if (!S.build.probe.trim() && isCommittedExportRoot()) {
    showError('build', 'choose a probe folder: the export root itself cannot hold the safe-read proof. Pick a folder inside the export in Details, then Build spec.');
    render();
    return;
  }
  S.build.busy = true;
  S.build.refusal = null;
  S.build.savedPath = '';
  // Item 3: a rebuild STARTS by invalidating everything downstream — the
  // old scan/preview describe bytes that may be about to change — and it
  // stamps a new input revision so a still-running scan/preview result is
  // dropped when it lands.
  S.flow = reduce(S.flow, { type: 'specChanged' });
  S.inputRev++;
  render();
  try {
    const res = await api.buildSpec({
      folder: S.build.dir,
      file: S.build.file,
      probeDir: S.build.probe,
    });
    S.build.busy = false;
    if (res && res.refusal) {
      S.build.refusal = plainError(res.refusal);
      // The refused spec still comes back: "Save spec for CLI" must be able
      // to save exactly these bytes (never a silently stripped spec).
      S.build.refusalYaml = (res && res.yaml) || '';
      render();
      return;
    }
    S.build.refusalYaml = '';
    S.flow = reduce(S.flow, { type: 'specBuilt', specYaml: (res && res.yaml) || '' });
    render();
  } catch (e) {
    S.build.busy = false;
    showError('build', (e && e.message) || String(e));
    render();
  }
}

async function doSaveSpec() {
  // Item 16: after a refusal, the bytes on screen are the refused result —
  // saving must write THOSE, not the previous DACL-only spec that may still
  // sit in the flow.
  let yaml = '';
  if (S.build.refusal) yaml = S.build.refusalYaml || '';
  if (!yaml && S.flow.spec && S.flow.spec.specYaml) yaml = S.flow.spec.specYaml;
  if (!yaml) return;
  try {
    const res = await api.saveSpec(yaml, 'permissionreset-spec.yaml');
    if (res && res.path) {
      S.build.savedPath = res.path;
      render();
    }
  } catch (e) {
    showError('build', (e && e.message) || String(e));
    render();
  }
}

function startScanCommon(asVerify) {
  if (S.scan.running) return;
  if (S.preview.running || S.applyOp.running) return;
  const spec = S.flow.spec && S.flow.spec.specYaml;
  if (!spec || S.build.busy) {
    showError('scan', 'scan needs a spec: capture one in this window or load a spec file');
    render();
    return;
  }
  // Item 2: the scan walks the COMMITTED target, never the draft field;
  // scope edits that never went through Connect cannot redirect a scan.
  const t = S.flow.target;
  if (!t || !t.folder) {
    showError(asVerify ? 'verify' : 'scan', 'choose the folder to repair');
    render();
    return;
  }
  S.flow = reduce(S.flow, { type: 'scanStarted' });
  S.scan.running = true;
  S.scan.asVerify = !!asVerify;
  S.scan.id = null;
  S.scan.progress = null;
  S.scan.cancelling = false;
  S.scan.errorText = '';
  S.scan.saveError = '';
  const seq = ++S.scan.latestSeq;
  S.scan.rev = S.inputRev; // item 3: only this revision's result is accepted
  // Item 14: whole-export is canonical (folder == export after cleaning),
  // and the committed target is what the connection was made for.
  const whole = !!(t.export && cleanPosix(t.folder) === cleanPosix(t.export));
  const req = {
    specYaml: spec,
    root: t.folder,
    excludes: excludesList(),
    wholeExport: whole,
  };
  if (isMock) req.total = 315; // mock-only knob: a short walk to watch
  const p = api.startScan(req);
  p.then((res) => {
    if (!launchReplyIsCurrent(seq, S.scan.latestSeq)) return;
    S.scan.id = res && res.id;
    render();
  }).catch((e) => {
    if (S.scan.latestSeq !== seq) return;
    S.scan.running = false;
    S.scan.asVerify = false;
    showError(asVerify ? 'verify' : 'scan', (e && e.message) || String(e));
    render();
  });
  render();
}

async function doCancel() {
  if (S.scan.cancelling) return;
  const idAtClick = S.scan.running ? S.scan.id : S.preview.running ? S.preview.id : null;
  const previewWasRunning = S.preview.running;
  if (!S.scan.running && !previewWasRunning) return;
  S.scan.cancelling = true;
  S.preview.cancelling = true;
  render();
  try {
    await api.cancelScan();
  } catch (e) {
    // scan "already finishing" or a race with the done event: the done event
    // (which the backend emits before CancelScan returns) owns the verdict.
  }
  // The reply must not flip a NEWER operation's Cancel button back on:
  if (!cancelReplyIsCurrent(idAtClick, S.scan.running ? S.scan.id : S.preview.running ? S.preview.id : null)) {
    if (S.scan.running || S.preview.running) return; // a newer op owns the UI now
  }
  S.scan.cancelling = false;
  S.preview.cancelling = false;
  render();
}

function launchPreview() {
  if (S.preview.running || S.applyOp.running || S.scan.running) return;
  if (!canPreview(S.flow)) {
    showError('apply', 'scan first: only a complete scan that finds differences can be previewed');
    render();
    return;
  }
  S.flow = reduce(S.flow, { type: 'previewStarted' });
  S.applySub = 'summary';
  S.applyOp.shownResult = false;
  S.preview.running = true;
  S.preview.id = null;
  S.preview.progress = null;
  S.preview.cancelling = false;
  S.preview.errorText = '';
  S.preview.expiresAt = 0;
  const seq = ++S.preview.latestSeq;
  S.preview.rev = S.inputRev;
  const t = S.flow.target || {};
  const whole = !!(t.export && t.folder && cleanPosix(t.folder) === cleanPosix(t.export));
  api.previewApply({ wholeExport: whole })
    .then((res) => {
      if (!opReplyIsCurrent(seq, S.preview.latestSeq)) return;
      S.preview.id = res && res.id;
      render();
    })
    .catch((e) => {
      if (S.preview.latestSeq !== seq) return;
      S.preview.running = false;
      showError('apply', (e && e.message) || String(e));
      render();
    });
  render();
}

function previewExpired() {
  return !!(S.flow.preview && S.preview.expiresAt > 0 && Date.now() > S.preview.expiresAt);
}

// handlePreviewExpired routes an expired preview back to Preview with the
// backend's own refusal sentence (review item 9): the dead id is dropped at
// the backend too, so nothing can accidentally consume it later.
function handlePreviewExpired() {
  S.flow = reduce(S.flow, { type: 'previewInvalidated' });
  S.applySub = 'summary';
  S.preview.expiresAt = 0;
  S.preview.errorText = 'This preview expired. Run the preview again.';
  api.invalidatePreview().catch(() => {});
  render();
}

function doApplyNow() {
  const p = S.flow.preview;
  if (!p) return;
  // Item 9: the Apply button re-checks the BACKEND's deadline at click time,
  // not only on the slow refresh timer. An expired id goes back to Preview
  // with a plain sentence; it is never sent.
  if (S.preview.expiresAt > 0 && Date.now() > S.preview.expiresAt) {
    handlePreviewExpired();
    return;
  }
  const acks = acksFor(S.acksStored, p.previewId);
  S.applyLast = frozenTarget(p);
  S.flow = reduce(S.flow, { type: 'applyStarted' });
  S.applyOp.running = true;
  S.applyOp.shownResult = false;
  S.applyOp.id = null;
  S.applyOp.progress = null;
  S.applyOp.errorText = '';
  S.applyOp.saveError = '';
  const seq = ++S.applyOp.latestSeq;
  api.startApply({
    previewId: p.previewId,
    ackRecovery: !!acks.ackRecovery,
    ackCanary: !!acks.ackCanary,
    ackWholeExport: !!acks.ackWholeExport,
  })
    .then((res) => {
      if (!opReplyIsCurrent(seq, S.applyOp.latestSeq)) return;
      S.applyOp.id = res && res.id;
      render();
    })
    .catch((e) => {
      if (S.applyOp.latestSeq !== seq) return;
      // Item 10: a REFUSED launch (lock contention, expiry, stale id) ends
      // the run before it began: clear the running flags (flow too — the
      // step bar must not keep claiming an apply is in flight), route back
      // to Preview with the plain error, and drop the id at the backend so
      // the operator starts from a clean handshake.
      S.applyOp.running = false;
      S.flow = reduce(S.flow, { type: 'applyFailed' });
      S.applySub = 'summary';
      S.preview.errorText = plainError((e && e.message) || String(e)).sentence;
      api.invalidatePreview().catch(() => {});
      render();
    });
  render();
}

function enterApplyFresh() {
  S.flow = reduce(S.flow, { type: 'enter', step: 'apply' });
  S.applySub = 'summary';
  if (canPreview(S.flow)) launchPreview();
  else S.applyOp.shownResult = !!S.flow.apply;
  render();
}

function doBack(to) {
  const dropId = S.flow.current === 'apply' && S.flow.preview && to !== 'apply';
  S.flow = reduce(S.flow, { type: 'back', to });
  if (dropId) api.invalidatePreview().catch(() => {});
  if (to !== 'apply') S.applySub = 'summary';
  render();
}

function doRedo() {
  const step = S.flow.current;
  const next = reduce(S.flow, { type: 'redo' });
  S.flow = next;
  S.err = null;
  if (step === 'scan') startScanCommon(false);
  else if (step === 'verify') startScanCommon(true);
  else if (step === 'apply' && canPreview(next)) launchPreview();
  else render();
}

// ---------------------------------------------------------------------
// events from api.js — every one passes an id guard first
// ---------------------------------------------------------------------

onScanProgress((p) => {
  if (!scanEventIsCurrent(S.scan.id, p && p.id)) return;
  if (S.scan.rev !== S.inputRev) return; // stale scope
  S.scan.progress = p;
  render();
});

onScanDone((d) => {
  if (!scanEventIsCurrent(S.scan.id, d && d.id)) return;
  const asVerify = S.scan.asVerify;
  // Item 3: accept a completion only for the input revision it launched
  // under. The operator changed scope while it ran — the tree this scan
  // walked is no longer the one on screen, so its verdict is dropped (the
  // backend's revision guards make the same cut server-side).
  const stale = S.scan.rev !== S.inputRev;
  S.scan.running = false;
  S.scan.asVerify = false;
  S.scan.id = null;
  S.scan.cancelling = false;
  if (stale) {
    S.scan.errorText = 'The scope changed while the scan was running; its result does not describe the current target.';
    render();
    return;
  }
  S.scan.errorText = (d && d.error) || '';
  S.scan.saveError = (d && d.saveError) || '';
  S.finished = false;
  S.flow = reduce(S.flow, { type: asVerify ? 'verifyDone' : 'scanDone', report: d ? d.report : null });
  render();
});

onApplyPreviewProgress((p) => {
  if (!opEventIsCurrent(S.preview.id, p && p.id)) return;
  if (S.preview.rev !== S.inputRev) return;
  S.preview.progress = p;
  render();
});

onApplyPreviewDone((d) => {
  if (!opEventIsCurrent(S.preview.id, d && d.id)) return;
  const stale = S.preview.rev !== S.inputRev;
  S.preview.running = false;
  S.preview.id = null;
  S.preview.cancelling = false;
  if (stale) {
    S.preview.errorText = 'The scope changed while the preview was running; it authorized nothing.';
    S.preview.expiresAt = 0;
    render();
    return;
  }
  S.preview.errorText = (d && d.error) || '';
  // Item 9: the countdown starts from the BACKEND's instant, not a local
  // guess at the TTL.
  const expMs = d && d.previewId && d.expiresAt ? new Date(d.expiresAt).getTime() : 0;
  S.preview.expiresAt = isFinite(expMs) ? expMs : 0;
  S.acksStored = null; // acknowledgements are fresh per preview id
  S.applySub = 'summary';
  S.flow = reduce(S.flow, {
    type: 'previewDone',
    previewId: (d && d.previewId) || '',
    report: d ? d.report : null,
    differedAtLastScan: d ? d.differedAtLastScan : null,
    excludes: d ? d.excludes : null,
    expiresAt: d ? d.expiresAt : '',
  });
  render();
});

onApplyProgress((p) => {
  if (!opEventIsCurrent(S.applyOp.id, p && p.id)) return;
  S.applyOp.progress = p;
  render();
});

onApplyDone((d) => {
  if (!opEventIsCurrent(S.applyOp.id, d && d.id)) return;
  S.applyOp.running = false;
  S.applyOp.id = null;
  S.applyOp.errorText = (d && d.error) || '';
  S.applyOp.saveError = (d && d.saveError) || '';
  S.applyOp.shownResult = true;
  S.closeBlocked = '';
  S.flow = reduce(S.flow, { type: 'applyDone', report: d ? d.report : null });
  render();
});

onSessionLost((payload) => {
  // session:lost carries {reason, gen} (Go SessionLostEvent). An event whose
  // generation is OLDER than the live session's belongs to a session a newer
  // Connect already replaced: its teardown must not clear THIS session's
  // screen (review item 13). Untagged events (older backend) still pass.
  const pl = payload && typeof payload === 'object' ? payload : { reason: String(payload || '') };
  if (typeof pl.gen === 'number' && typeof S.sessionGen === 'number' && pl.gen < S.sessionGen) return;
  const err = plainError(pl.reason || 'connection closed');
  S.banner = err.sentence + ' Your fields are still filled in; reconnect on the Connect screen.';
  S.err = null;
  S.scan.running = false;
  S.scan.asVerify = false;
  S.scan.id = null;
  S.preview.running = false;
  S.preview.id = null;
  S.browse = null; // item 20: a dialog browsing a dead session has nothing left to list
  S.flow = reduce(S.flow, { type: 'sessionLost' });
  render();
});

onCloseBlocked((reason) => {
  const pl = plainError(reason || 'an apply is running');
  S.closeBlocked = pl.sentence + ' The window stays open until it finishes.';
  render();
});

onBusy((phase) => {
  S.busyPhase = phase || '';
});

// ---------------------------------------------------------------------
// delegated DOM events
// ---------------------------------------------------------------------

const FIELD_MAP = {
  'f-server': ['form', 'server'],
  'f-export': ['form', 'export'],
  'f-uid': ['form', 'uid'],
  'f-gid': ['form', 'gid'],
  'f-gids': ['form', 'gids'],
  'f-folder': ['form', 'folder'],
  'f-timeout': ['form', 'rpcTimeoutMs'],
  'f-retries': ['form', 'retryBudget'],
  'f-retrydelay': ['form', 'retryBaseMs'],
  'f-dir': ['build', 'dir'],
  'f-file': ['build', 'file'],
  'f-probe': ['build', 'probe'],
  'excludes-text': ['form', 'excludesText'],
};

function liveConnectGate() {
  // Item 7: every dependent keystroke recomputes the Connect gate, not just
  // the folder field's (a full re-render would drop the caret, so only the
  // feedback line and the button change here).
  const fb = document.getElementById('folder-feedback');
  if (fb) {
    const c = folderCheck();
    fb.textContent = c.ok ? 'Folder looks well formed; the server confirms it exists.' : c.message;
    fb.className = 'field__msg ' + (c.ok ? 'is-ok' : 'is-bad');
  }
  const btn = main.querySelector('[data-action="connect"]');
  if (btn) btn.disabled = !connectVm().canConnect || !!S.connecting;
}

function liveBuildGate() {
  // Item 7: typing BOTH exemplar paths enables Build; deleting either
  // disables it again — recomputed on every dependent keystroke.
  const btn = main.querySelector('[data-action="build"]');
  if (btn) btn.disabled = !buildVm().canBuild;
}

// scopeField ids invalidate downstream results as the operator types
// (review item 1): a finished scan/preview describes the OLD scope.
const SCOPE_FIELDS = new Set(['f-folder', 'f-export', 'excludes-text']);

main.addEventListener('input', (ev) => {
  const t = ev.target;
  if (!t || !t.dataset) return;
  const map = FIELD_MAP[t.id];
  if (map) {
    S[map[0]][map[1]] = t.value;
    if (t.id === 'f-probe') S.build.probeTouched = true;
    if (t.id === 'f-folder' || t.id === 'f-export' || t.id === 'f-uid' || t.id === 'f-gid' || t.id === 'f-server') liveConnectGate();
    if (t.id === 'f-dir' || t.id === 'f-file' || t.id === 'f-probe') liveBuildGate();
    if (SCOPE_FIELDS.has(t.id)) scopeChanged();
    return;
  }
});

main.addEventListener('change', (ev) => {
  const t = ev.target;
  if (!t || !t.dataset) return;
  if (t.id === 'f-whole') {
    S.form.wholeExport = !!t.checked;
    S.focusId = 'f-whole';
    scopeChanged();
    render();
    return;
  }
  if (t.id === 'ack-recovery' || t.id === 'ack-canary' || t.id === 'ack-whole') {
    const p = S.flow.preview;
    if (!p) return;
    const cur = acksFor(S.acksStored, p.previewId);
    const next = {
      key: ackKey(p.previewId),
      ackRecovery: t.id === 'ack-recovery' ? !!t.checked : cur.ackRecovery,
      ackCanary: t.id === 'ack-canary' ? !!t.checked : cur.ackCanary,
      ackWholeExport: t.id === 'ack-whole' ? !!t.checked : cur.ackWholeExport,
    };
    S.acksStored = next;
    S.focusId = t.id;
    render();
  }
});

main.addEventListener('click', (ev) => {
  const btn = ev.target && ev.target.closest ? ev.target.closest('[data-action]') : null;
  if (!btn || btn.disabled) return;
  const action = btn.dataset.action;
  const step = btn.dataset.step;
  switch (action) {
    case 'connect': doConnect(); break;
    case 'build': doBuild(); break;
    case 'save-spec': doSaveSpec(); break;
    case 'reset-examples':
      S.build.dir = '';
      S.build.file = '';
      S.build.refusal = null;
      render();
      break;
    case 'continue-scan':
      if (S.build.busy) break; // item 3: no downstream action mid-rebuild
      S.flow = reduce(S.flow, { type: 'enter', step: 'scan' });
      S.err = null;
      render();
      break;
    case 'start-scan': startScanCommon(false); break;
    case 'start-verify': startScanCommon(true); break;
    case 'cancel-scan': doCancel(); break;
    case 'preview': launchPreview(); break;
    case 'preview-again': enterApplyFresh(); break;
    case 'to-step':
      if (S.build.busy && (step === 'scan' || step === 'verify' || step === 'apply')) break; // item 3
      if (step === 'apply') enterApplyFresh();
      else if (step === 'scan') { S.flow = reduce(S.flow, { type: 'enter', step: 'scan' }); startScanCommon(false); }
      else if (step === 'build') { S.flow = reduce(S.flow, { type: 'enter', step: 'build' }); render(); }
      else if (step === 'verify') { S.flow = reduce(S.flow, { type: 'enter', step: 'verify' }); render(); }
      break;
    case 'enter-confirm':
      // Item 9: entering Confirm re-reads the deadline at the transition —
      // an id that aged out between screens never shows its confirm form.
      if (previewExpired()) { handlePreviewExpired(); break; }
      S.applySub = 'confirm';
      render();
      break;
    case 'apply-now': doApplyNow(); break;
    case 'back': if (step) doBack(step); break;
    case 'redo': doRedo(); break;
    case 'finish': S.finished = true; render(); break;
    case 'dismiss-error': S.err = null; render(); break;
    case 'open-runbook': api.openRunbook(); break;
    case 'browse': openBrowse(btn.dataset.fieldTarget); break;
    default: break;
  }
});

// ---------------------------------------------------------------------
// browse dialog (one-level list via listDir — not a tree)
// ---------------------------------------------------------------------

async function refreshBrowse() {
  const my = S.browse;
  if (!my) return;
  my.loading = true;
  my.error = '';
  const req = ++my.reqSeq; // item 19: only the newest navigation may land
  render(); // item 19: the loading state shows IMMEDIATELY on navigation
  try {
    const res = await api.listDir(my.path, 500);
    if (S.browse !== my || my.reqSeq !== req) return; // closed, re-pointed, or superseded
    my.entries = ((res && res.entries) || []).map((e) => ({
      name: e.name,
      isDir: !!e.isDir,
      isSymlink: !!e.isSymlink,
      path: joinPath(my.path, e.name),
    }));
    my.truncated = !!(res && res.truncated);
    my.loading = false;
  } catch (e) {
    if (S.browse !== my || my.reqSeq !== req) return;
    my.loading = false;
    my.error = ((e && e.message) || 'could not list this folder');
  }
  render();
}

function openBrowse(fieldId) {
  const kind = fieldId === 'f-file' ? 'file' : 'folder';
  const val = fieldId === 'f-file' ? S.build.file : fieldId === 'f-dir' ? S.build.dir : S.build.probe;
  const start = val ? parentPath(String(val)) : (cleanPosix(S.form.export || '/'));
  S.browse = { field: fieldId, kind, path: start, entries: [], truncated: false, loading: true, error: '', reqSeq: 0 };
  render();
  refreshBrowse();
}

dialogHost.addEventListener('click', (ev) => {
  const btn = ev.target && ev.target.closest ? ev.target.closest('[data-action]') : null;
  if (!btn || btn.disabled) return;
  const my = S.browse;
  if (!my) return;
  const action = btn.dataset.action;
  const actionPath = btn.dataset.path;
  if (action === 'browse-enter' && actionPath) {
    my.path = actionPath;
    refreshBrowse();
    return;
  }
  if (action === 'browse-up') {
    my.path = parentPath(my.path);
    refreshBrowse();
    return;
  }
  if (action === 'browse-pick' && actionPath) {
    if (my.loading || my.error) return; // item 19
    applyBrowseValue(actionPath);
    return;
  }
  if (action === 'browse-choose') {
    if (my.loading || my.error) return; // item 19: Choose is dead until a listing succeeded
    applyBrowseValue(my.path);
    return;
  }
  if (action === 'browse-close') {
    closeBrowse();
  }
});

function closeBrowse() {
  const my = S.browse;
  if (!my) return;
  S.browse = null;
  S.focusId = 'browse-' + my.field; // item 20: focus returns to the opener
  render();
}

function applyBrowseValue(path) {
  const my = S.browse;
  if (!my) return;
  // Item 17: the chosen value is the listing's EXACT characters — Browse
  // writes back precisely what was pointed at.
  if (my.field === 'f-file') S.build.file = path;
  else if (my.field === 'f-dir') S.build.dir = path;
  else {
    S.build.probe = path;
    S.build.probeTouched = true;
  }
  S.browse = null;
  S.focusId = 'browse-' + my.field;
  render();
}

document.addEventListener('keydown', (ev) => {
  if (S.browse && ev.key === 'Tab') {
    // Item 20's focus trap: while the dialog is up, Tab cycles inside it.
    const focusables = dialogHost.querySelectorAll('button:not([disabled]), [tabindex="-1"]');
    if (focusables && focusables.length) {
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      const active = document.activeElement;
      if (!dialogHost.contains(active)) {
        ev.preventDefault();
        first.focus();
      } else if (ev.shiftKey && active === first) {
        ev.preventDefault();
        last.focus();
      } else if (!ev.shiftKey && active === last) {
        ev.preventDefault();
        first.focus();
      }
    }
    return;
  }
  if (ev.key !== 'Escape') return;
  if (S.browse) {
    closeBrowse(); // item 20: Escape closes the dialog and restores the opener
    return;
  }
  const open = main.querySelectorAll('details[open]');
  if (open.length) {
    open[open.length - 1].removeAttribute('open');
  }
});

// A live preview id expires at the BACKEND's deadline (review item 9): this
// slow tick only keeps the confirm screen's disabled state honest between
// renders; every decision point (enter-confirm, apply-now) re-checks at its
// own instant.
setInterval(() => {
  if (S.flow.preview && S.preview.expiresAt > 0 && applyPhase() === 'confirm' && Date.now() > S.preview.expiresAt) {
    render();
  }
}, 30000);

// ---------------------------------------------------------------------
// boot: restore the persisted reports as HISTORY only (never an unlock)
// ---------------------------------------------------------------------

async function boot() {
  if (S.fatal) return;
  const seqAtBoot = S.scan.latestSeq;
  try {
    const res = await api.lastScan();
    if (res && res.found && S.scan.latestSeq === seqAtBoot && !S.flow.scan) {
      S.flow = reduce(S.flow, { type: 'scanDone', report: res.report, historical: true });
    }
  } catch (e) { /* no persisted scan is the normal first-run state */ }
  try {
    const resA = await api.lastApply();
    if (resA && resA.found && !S.flow.apply) {
      S.flow = reduce(S.flow, { type: 'applyDone', report: resA.report, historical: true });
      S.applyOp.shownResult = true;
    }
  } catch (e) { /* same */ }
  render();
}

render();
if (!S.fatal) {
  loadExports();
  boot();
}
