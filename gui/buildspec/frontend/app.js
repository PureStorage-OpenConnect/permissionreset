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

// previewTTL mirrors the backend's (apply.go) so the UI can say "expired"
// before asking; the backend refuses regardless.
const PREVIEW_TTL_MS = 15 * 60 * 1000;

const S = {
  flow: initialFlow(),
  form: {
    server: '', export: '', uid: '', gid: '', gids: '',
    folder: '', wholeExport: false,
    rpcTimeoutMs: '', retryBudget: '', retryBaseMs: '',
  },
  exports: [],
  build: { dir: '', file: '', probe: '', probeTouched: false, busy: false, refusal: null, refusalYaml: '', savedPath: '' },
  scan: { running: false, asVerify: false, id: null, latestSeq: 0, progress: null, cancelling: false, errorText: '', saveError: '' },
  preview: { running: false, id: null, latestSeq: 0, progress: null, cancelling: false, errorText: '', expiresAt: 0 },
  applyOp: { running: false, id: null, latestSeq: 0, progress: null, errorText: '', saveError: '', shownResult: false },
  acksStored: null,
  applySub: 'summary', // 'summary' | 'confirm' (apply step sub-screen)
  err: null, // {error, stage, action:{id,label}}
  banner: '',
  closeBlocked: '',
  browse: null, // {field, kind, path, entries, truncated, loading, error}
  finished: false,
  announce: '',
  focusId: null,
  busyPhase: '',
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

function targetVm() {
  const c = folderCheck();
  return {
    server: S.form.server.trim(),
    export: S.form.export.trim(),
    folder: c.ok && c.clean ? c.clean : S.form.folder.trim(),
    wholeExport: !!S.form.wholeExport,
    excludes: excludesList(),
  };
}

function cliVm(kindExtra) {
  const t = targetVm();
  return Object.assign({ server: t.server, export: t.export, folder: t.folder, excludes: t.excludes, uid: S.form.uid, gid: S.form.gid, gids: S.form.gids }, kindExtra || {});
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
  return {
    dir: S.build.dir,
    file: S.build.file,
    probeDir: S.build.probe,
    busy: S.build.busy,
    canBuild: !!(S.build.dir.trim() && S.build.file.trim() && S.build.probe.trim()),
    refusal: S.build.refusal,
    specReady: !!S.flow.spec && !S.build.refusal,
    specText: S.flow.spec ? S.flow.spec.specYaml : '',
    savedPath: S.build.savedPath,
    cli: cliBlock('build', cliVm({ file: S.build.file })),
  };
}

function scanVm() {
  const t = targetVm();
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
    canRun: !!S.flow.spec,
    busy: false,
    hasResult: false,
  };
}

function applyVm() {
  const t = targetVm();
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
    vm.previewExpired = S.preview.expiresAt > 0 && Date.now() > S.preview.expiresAt;
    vm.acks = acksFor(S.acksStored, S.flow.preview.previewId);
  } else if (phase === 'result' && S.flow.apply) {
    vm.report = S.flow.apply.report;
    vm.historical = !!S.flow.apply.historical;
    vm.errorText = S.applyOp.errorText;
    vm.saveError = S.applyOp.saveError;
  }
  return vm;
}

function verifyVm() {
  const t = targetVm();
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
  return {
    server: S.form.server,
    export: S.form.export,
    exports: S.exports,
    uid: S.form.uid,
    gid: S.form.gid,
    gids: S.form.gids,
    folder: S.form.folder,
    wholeExport: S.form.wholeExport,
    rpcTimeoutMs: S.form.rpcTimeoutMs,
    retryBudget: S.form.retryBudget,
    retryBaseMs: S.form.retryBaseMs,
    folderCheck: c,
    busy: S.connecting,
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
  const notices = [];
  if (S.banner) notices.push({ text: S.banner, kind: 'warn' });
  if (S.closeBlocked) notices.push({ text: S.closeBlocked, kind: 'bad' });

  const scr = screenFor();
  main.innerHTML = screens.renderStepBar(S.flow) + screens.renderNotice({ items: notices }) + scr.html;
  S.announce = scr.announce;
  if (live) live.textContent = scr.announce;

  dialogHost.innerHTML = S.browse ? screens.renderBrowseDialog(S.browse) : '';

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
    await api.connect(req);
    S.connecting = false;
    S.banner = '';
    S.closeBlocked = '';
    S.form.folder = c.clean || S.form.folder.trim();
    if (!S.build.probeTouched) S.build.probe = S.form.folder;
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
  S.build.busy = true;
  S.build.refusal = null;
  S.build.savedPath = '';
  if (!S.build.probe.trim()) S.build.probe = S.form.folder;
  render();
  try {
    const res = await api.buildSpec({
      folder: S.build.dir.trim(),
      file: S.build.file.trim(),
      probeDir: S.build.probe.trim(),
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
    S.flow = reduce(S.flow, { type: 'specBuilt', specYaml: (res && res.yaml) || '' });
    render();
  } catch (e) {
    S.build.busy = false;
    showError('build', (e && e.message) || String(e));
    render();
  }
}

async function doSaveSpec() {
  const spec = S.flow.spec && S.flow.spec.specYaml ? S.flow.spec.specYaml : '';
  const yaml = spec || S.build.refusalYaml || '';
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
  if (!spec) {
    showError('scan', 'scan needs a spec: capture one in this window or load a spec file');
    render();
    return;
  }
  const c = folderCheck();
  if (!c.ok) {
    showError(asVerify ? 'verify' : 'scan', c.message || 'choose the folder to repair');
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
  const req = {
    specYaml: spec,
    root: c.clean || S.form.folder.trim(),
    excludes: excludesList(),
    wholeExport: !!S.form.wholeExport,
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
  api.previewApply({ wholeExport: !!S.form.wholeExport })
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

function doApplyNow() {
  const p = S.flow.preview;
  if (!p) return;
  const acks = acksFor(S.acksStored, p.previewId);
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
      S.applyOp.running = false;
      showError('apply', (e && e.message) || String(e));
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
  S.scan.progress = p;
  render();
});

onScanDone((d) => {
  if (!scanEventIsCurrent(S.scan.id, d && d.id)) return;
  const asVerify = S.scan.asVerify;
  S.scan.running = false;
  S.scan.asVerify = false;
  S.scan.id = null;
  S.scan.cancelling = false;
  S.scan.errorText = (d && d.error) || '';
  S.scan.saveError = (d && d.saveError) || '';
  S.finished = false;
  S.flow = reduce(S.flow, { type: asVerify ? 'verifyDone' : 'scanDone', report: d ? d.report : null });
  render();
});

onApplyPreviewProgress((p) => {
  if (!opEventIsCurrent(S.preview.id, p && p.id)) return;
  S.preview.progress = p;
  render();
});

onApplyPreviewDone((d) => {
  if (!opEventIsCurrent(S.preview.id, d && d.id)) return;
  S.preview.running = false;
  S.preview.id = null;
  S.preview.cancelling = false;
  S.preview.errorText = (d && d.error) || '';
  S.preview.expiresAt = d && d.previewId ? Date.now() + PREVIEW_TTL_MS : 0;
  S.acksStored = null; // acknowledgements are fresh per preview id
  S.applySub = 'summary';
  S.flow = reduce(S.flow, {
    type: 'previewDone',
    previewId: (d && d.previewId) || '',
    report: d ? d.report : null,
    differedAtLastScan: d ? d.differedAtLastScan : null,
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

onSessionLost((reason) => {
  const pl = plainError(reason || 'connection closed');
  S.banner = pl.sentence + ' Your fields are still filled in; reconnect on the Connect screen.';
  S.err = null;
  S.scan.running = false;
  S.scan.asVerify = false;
  S.scan.id = null;
  S.preview.running = false;
  S.preview.id = null;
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
  // Re-check the folder field and the button while the operator types,
  // without a full re-render (that would drop the caret).
  const fb = document.getElementById('folder-feedback');
  if (fb) {
    const c = folderCheck();
    fb.textContent = c.ok ? 'Folder looks well formed; the server confirms it exists.' : c.message;
    fb.className = 'field__msg ' + (c.ok ? 'is-ok' : 'is-bad');
  }
  const btn = document.querySelector('[data-action="connect"]');
  if (btn) btn.disabled = !connectVm().canConnect;
}

main.addEventListener('input', (ev) => {
  const t = ev.target;
  if (!t || !t.dataset) return;
  const map = FIELD_MAP[t.id];
  if (map) {
    S[map[0]][map[1]] = t.value;
    if (t.id === 'f-probe') S.build.probeTouched = true;
    if (t.id === 'f-folder' || t.id === 'f-export' || t.id === 'f-uid' || t.id === 'f-gid') liveConnectGate();
    return;
  }
  if (t.id === 'f-whole') S.form.wholeExport = !!t.checked;
});

main.addEventListener('change', (ev) => {
  const t = ev.target;
  if (!t || !t.dataset) return;
  if (t.id === 'f-whole') {
    S.form.wholeExport = !!t.checked;
    S.focusId = 'f-whole';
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
      if (step === 'apply') enterApplyFresh();
      else if (step === 'scan') { S.flow = reduce(S.flow, { type: 'enter', step: 'scan' }); startScanCommon(false); }
      else if (step === 'build') { S.flow = reduce(S.flow, { type: 'enter', step: 'build' }); render(); }
      else if (step === 'verify') { S.flow = reduce(S.flow, { type: 'enter', step: 'verify' }); render(); }
      break;
    case 'enter-confirm': S.applySub = 'confirm'; render(); break;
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
  try {
    const res = await api.listDir(my.path, 500);
    if (S.browse !== my) return; // closed or re-pointed while loading
    my.entries = ((res && res.entries) || []).map((e) => ({
      name: e.name,
      isDir: !!e.isDir,
      isSymlink: !!e.isSymlink,
      path: joinPath(my.path, e.name),
    }));
    my.truncated = !!(res && res.truncated);
    my.loading = false;
  } catch (e) {
    if (S.browse !== my) return;
    my.loading = false;
    my.error = ((e && e.message) || 'could not list this folder');
  }
  render();
}

function openBrowse(fieldId) {
  const kind = fieldId === 'f-file' ? 'file' : 'folder';
  const val = fieldId === 'f-file' ? S.build.file : fieldId === 'f-dir' ? S.build.dir : S.build.probe;
  const start = val && String(val).trim() ? parentPath(String(val).trim()) : (cleanPosix(S.form.export || '/'));
  S.browse = { field: fieldId, kind, path: start, entries: [], truncated: false, loading: true, error: '' };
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
    applyBrowseValue(actionPath);
    return;
  }
  if (action === 'browse-choose') {
    applyBrowseValue(my.path);
    return;
  }
  if (action === 'browse-close') {
    S.browse = null;
    render();
  }
});

function applyBrowseValue(path) {
  const my = S.browse;
  if (!my) return;
  if (my.field === 'f-file') S.build.file = path;
  else if (my.field === 'f-dir') S.build.dir = path;
  else {
    S.build.probe = path;
    S.build.probeTouched = true;
  }
  S.browse = null;
  render();
}

document.addEventListener('keydown', (ev) => {
  if (ev.key !== 'Escape') return;
  if (S.browse) {
    S.browse = null;
    render();
    return;
  }
  const open = main.querySelectorAll('details[open]');
  if (open.length) {
    open[open.length - 1].removeAttribute('open');
  }
});

// A live preview id expires client-side too: re-check the confirm gate on a
// slow timer so the button says "expired" without waiting for a refusal.
setInterval(() => {
  if (S.flow.preview && S.preview.expiresAt > 0 && applyPhase() === 'confirm' && Date.now() > S.preview.expiresAt) {
    render();
  }
}, 30000);

// ---------------------------------------------------------------------
// boot: restore the persisted reports as HISTORY only (never an unlock)
// ---------------------------------------------------------------------

async function boot() {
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
loadExports();
boot();
