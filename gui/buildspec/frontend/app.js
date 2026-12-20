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
import { validateFolder, cleanPosix, hasPaddedSegment, PADDED_PATH_MESSAGE } from './folder.mjs';
import { scanHeadline, applyHeadline } from './verdicts.mjs';
import { acksFor, ackKey } from './apply-gate-ui.mjs';
import * as screens from './screens.mjs';
import { cliBlock } from './cli.mjs';

const S = {
  flow: initialFlow(),
  form: {
    server: '', export: '', uid: '', gid: '', gids: '',
    // folder/wholeExport are the SCAN input (design section 13.1): the Scan
    // screen's field, not part of the connection.
    folder: '', wholeExport: false,
    rpcTimeoutMs: '', retryBudget: '', retryBaseMs: '',
  },
  exports: [],
  // Build spec (design 13.2) keeps the last READ RESULT here, not in the
  // flow: showing both examples' ACLs is phase 2 of the screen, and only
  // "Use this spec" commits the bytes (reduce specBuilt) and advances.
  // read: {dir, file, dirAces, fileAces, dirMode, fileMode, dirOwner,
  // fileOwner, yaml, daclOnly}.
  // probeOverride is ONLY what the operator typed/chose for the probe folder;
  // the probe actually used and displayed is probeOverride || dir, derived at
  // every render and at capture (typing the folder char by char therefore
  // never stores a partial probe, and changing the example moves the default
  // unless an override stands).
  // seq/reqGen/reqRev freeze a read in flight: the reply is accepted only for
  // the newest launch, the same connection generation, and the same input
  // revision it started under; a Back or a session loss during the read bumps
  // seq so the late reply can never land a result "Use this spec" could take.
  // frozen: the exemplar+probe paths as they stood at launch — the request is
  // built from the freeze, never from the live fields.
  build: { dir: '', file: '', probeOverride: '', busy: false, refusal: null, refusalYaml: '', savedPath: '', read: null, seq: 0, reqGen: null, reqRev: null, frozen: null },
  // scanEdit: the "Edit folder" view (design section 5). True shows the
  // pre-scan folder inputs INSTEAD of a finished result, without launching
  // anything; a scan launch, a Back or any step change clears it.
  scanEdit: false,
  scan: { running: false, asVerify: false, id: null, latestSeq: 0, rev: 0, progress: null, cancelling: false, errorText: '', saveError: '' },
  preview: { running: false, id: null, latestSeq: 0, rev: 0, progress: null, cancelling: false, errorText: '', expiresAt: 0 },
  applyOp: { running: false, id: null, latestSeq: 0, progress: null, errorText: '', saveError: '', shownResult: false },
  acksStored: null,
  applySub: 'summary', // 'summary' | 'confirm' (apply step sub-screen)
  err: null, // {error, stage, action:{id,label}}
  banner: '',
  closeBlocked: '',
  browse: null, // {field, kind, path, entries, truncated, loading, error, reqSeq}
  // browse in tree mode (design 13.3) adds: {tree, root, path, pathIsDir,
  // filter, nodes: {path: {entries, expanded, loading, error, truncated, seq}}}.
  // Session log behind every Details block (13.3): fetched on open and on
  // Refresh ONLY — no polling. lines mirrors App.Logs() (oldest first).
  logs: { open: false, loaded: false, loading: false, error: '', lines: [], seq: 0 },
  // lastPathField is the last path field the operator focused (f-dir/f-file/
  // f-probe/f-folder); the full-tree browser's Choose fills exactly that one.
  lastPathField: null,
  finished: false,
  announce: '',
  focusId: null,
  // focusCaret: the field whose caret render() restores after a read-
  // discarding keystroke (see the render focus block).
  focusCaret: null,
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

// folderCheck validates the SCAN-input folder against the CONNECTED export
// (the one a scan would actually walk), never the draft export field.
function folderCheck() {
  const t = S.flow.target || {};
  return validateFolder(S.form.folder, t.export || '', S.form.wholeExport);
}

// wholeExportAvailable is the review-item-14 gate for the Scan screen's
// checkbox: it is live only when the folder (as far as it is well formed) IS
// the export root. It deliberately does NOT require the folder check to pass
// as a whole — validateFolder refuses the export root precisely while the
// box is unticked, so requiring ok would make the box unreachable.
function wholeExportAvailable(c) {
  const t = S.flow.target || {};
  const exp = t.export || '';
  return !!(c && c.clean && exp && cleanPosix(c.clean) === cleanPosix(exp) && cleanPosix(exp) !== '/');
}

function excludesList() {
  return String(S.form.excludesText || '')
    .split(/[\n,]/)
    .map((x) => x.trim())
    .filter(Boolean);
}

// committedTarget is the server/export as CONNECTED (the values sent in the
// Connect request), not the live draft form (review item 2): every screen
// past Connect names that pair. The FOLDER, however, is scan input (design
// section 13.1) — it comes from the Scan screen's field, and editing it
// invalidates downstream results on the way (item 1) without touching the
// session.
function committedTarget() {
  const t = S.flow.target || {};
  return {
    server: t.server || '',
    export: t.export || '',
    folder: S.form.folder || '',
    wholeExport: !!S.form.wholeExport,
    excludes: excludesList(),
  };
}

// frozenTarget builds the Confirm/Preview screens' scope block from the
// BACKEND's preview record: the report carries the root/server/export the
// dry run actually walked, and the excludes list is the one frozen at the
// scan. The editable form never feeds these screens (review item 1).
function frozenTarget(preview) {
  const p = preview || {};
  const rep = p.report || {};
  const committed = S.flow.target || {};
  const folder = rep.root || S.form.folder || '';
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

// applyTarget names the scope the Apply screens show (review round 2, item
// 6). S.applyLast is the frozen walk of the RUNNING or FINISHED apply, and it
// belongs to those screens only: after applying A and re-pointing the scan at
// B, the Preview/Confirm screens must label B, never A. The precedence:
//   - apply running: the scope the write is walking (applyLast);
//   - a live preview id: the scope the preview froze;
//   - the finished apply's result screen: applyLast (its report's root as
//     fallback);
//   - every other Apply screen: the scope the last finished scan walked
//     (what the next preview will run on — the B the operator is heading
//     into), falling back to the committed form when nothing has run.
function applyTarget() {
  if (S.applyOp.running && S.applyLast) return S.applyLast;
  if (S.flow.preview) return frozenTarget(S.flow.preview);
  if (S.applyOp.shownResult && S.flow.apply) return S.applyLast || frozenTarget({ report: S.flow.apply.report });
  if (S.flow.scan && S.flow.scan.report) return frozenTarget({ report: S.flow.scan.report, excludes: excludesList() });
  return committedTarget();
}

// scopeChanged is the one answer to "the scope moved under a finished
// result": bump the revision (stamps in-flight launches stale), void the
// flow's downstream state, and drop any outstanding backend preview id.
// The event says WHICH scope moved: a scan-input edit (folder, whole-export)
// reduces as folderChanged; an export or excludes edit as scopeChanged. Both
// invalidate the same downstream results and clear neither the spec nor the
// session (design section 13.1).
function scopeChanged(event) {
  S.inputRev++;
  S.flow = reduce(S.flow, event || { type: 'scopeChanged' });
  if (S.flow.preview || S.preview.running) {
    api.invalidatePreview().catch(() => {});
  }
}

function folderInputChanged() {
  // The whole-export tick only means something AT the export root: a folder
  // that is not the root unticks it, so a stale tick can never ride a later
  // scan's request (the box's rendered state follows in liveScanGate).
  const c = folderCheck();
  if (S.form.wholeExport && !wholeExportAvailable(c)) S.form.wholeExport = false;
  scopeChanged({ type: 'folderChanged', folder: S.form.folder, wholeExport: !!S.form.wholeExport });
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

// effectiveProbe is the probe the app uses and displays: the operator's typed
// or browsed override when there is one, else the folder example (design
// section 13.1). It is never stored — the default follows the example every
// render, and only an explicit override survives an example change.
function effectiveProbe() {
  return String(S.build.probeOverride || '') || String(S.build.dir || '');
}

// liveProbeDisplay keeps the VISIBLE probe honest while the folder example is
// being typed (review round 2, item 3): what Read examples will send is
// effectiveProbe(), and the field under Details must show that same value the
// moment the keystroke lands — not only after some later repaint. An explicit
// (typed or browsed) override is the operator's own value and is never
// overwritten here. Both the live DOM property (real browsers) and the
// rendered attribute (this app's re-render model, and the test driver) are
// updated.
function liveProbeDisplay() {
  if (String(S.build.probeOverride || '') !== '') return; // override stands
  const pf = main.querySelector('[id="f-probe"]');
  if (!pf) return;
  const v = String(S.build.dir || '');
  pf.value = v;
  if (typeof pf.getAttribute === 'function' && pf.getAttribute('value') !== v) {
    pf.setAttribute('value', v);
  }
}

// acceptedSpecIsFresh answers review round 2's item 1: does the accepted spec
// still describe the exemplar pair the fields name? "Use this spec" stamps
// the pair the bytes were read from (flow.spec.exemplar); an edit that
// contradicts it blocks Continue/Scan until a fresh read + "Use this spec"
// restamps. Fields left BLANK are not a contradiction — a cleared form names
// no rival pair (the refusal path's "Choose different examples" lands here),
// so only NON-EMPTY fields that differ invalidate the accepted bytes.
function acceptedSpecIsFresh() {
  const spec = S.flow.spec;
  if (!spec) return false;
  const ex = spec.exemplar;
  if (!ex) return true; // a spec stamped before this rule: nothing contradicts it
  const dir = String(S.build.dir || '');
  const file = String(S.build.file || '');
  if (dir === '' && file === '') return true;
  return dir === String(ex.dir || '') && file === String(ex.file || '');
}

const SPEC_STALE_SENTENCE =
  'The examples changed since this spec was accepted: read them again on the Build spec screen.';

function buildVm() {
  // The probe defaults to the folder example (design section 13.1), so the
  // review-item-15 test — the capture refuses a probe AT the export root —
  // applies to the effective probe: the typed value, or the default.
  const effProbe = effectiveProbe();
  const exportP = (S.flow.target && S.flow.target.export) || '';
  const read = S.build.read;
  return {
    dir: S.build.dir,
    file: S.build.file,
    probeDir: effProbe,
    busy: S.build.busy,
    probeBlocked: !!(effProbe && exportP && cleanPosix(effProbe) === cleanPosix(exportP)),
    canBuild: !S.build.busy && !!(S.build.dir && S.build.file && effProbe),
    refusal: S.build.refusal,
    // The read result drives phase 2 of the screen; it is NOT the flow's
    // spec — only "Use this spec" freezes the bytes (reduce specBuilt).
    read: read
      ? {
          dir: read.dir,
          file: read.file,
          dirAces: read.dirAces,
          fileAces: read.fileAces,
          dirMode: read.dirMode,
          fileMode: read.fileMode,
          dirOwner: read.dirOwner,
          fileOwner: read.fileOwner,
          yaml: read.yaml,
        }
      : null,
    // Item 3: rebuilding invalidates downstream at its START — while one
    // runs, the old spec's Continue/Scan affordances are off. An accepted
    // spec stays ready only while no read of its own is pending on screen,
    // AND the exemplar fields still name the pair it was built from (review
    // round 2, item 1: an edited exemplar contradicts the old bytes, and
    // Continue must stop working until a fresh read is accepted).
    specReady: !!S.flow.spec && !S.build.read && !S.build.refusal && !S.build.busy && acceptedSpecIsFresh(),
    specStale: !!S.flow.spec && !S.build.read && !S.build.busy && !acceptedSpecIsFresh(),
    specText: S.flow.spec ? S.flow.spec.specYaml : '',
    savedPath: S.build.savedPath,
    cli: cliBlock('build', cliVm({ dir: S.build.dir, file: S.build.file, probeDir: effProbe })),
    logs: S.logs,
  };
}


// scanBackTo is where the Scan screen's Back button leads (review round 2,
// item 7): the "Edit folder" view opened from a finished VERIFY backs to the
// Verify result while that result stands (Build is locked after a completed
// apply); once an edit has invalidated the verify/apply, Build is the correct
// previous step again. app.js recomputes it live as the folder field is typed
// (liveScanGate), so Back lands on the right step on the FIRST click.
function scanBackTo() {
  return (S.flow.verify && S.flow.verify.report) || S.flow.applyFinished ? 'verify' : 'build';
}

function scanVm() {
  const t = committedTarget();
  if (S.scan.running && !S.scan.asVerify) {
    return { phase: 'running', target: t, progress: S.scan.progress, cancelling: S.scan.cancelling };
  }
  if (S.flow.scan && S.flow.scan.report && !S.scanEdit) {
    return {
      phase: 'result',
      target: t,
      report: S.flow.scan.report,
      historical: !!S.flow.scan.historical,
      errorText: S.scan.errorText,
      saveError: S.scan.saveError,
      excludesText: S.form.excludesText,
      cli: cliBlock('scan', cliVm()),
      logs: S.logs,
    };
  }
  const c = folderCheck();
  return {
    // "Edit folder" (S.scanEdit) shows these pre-scan inputs instead of a
    // finished result WITHOUT launching anything (review item 5); starting a
    // scan from here simply runs a fresh one.
    phase: 'ready',
    target: t,
    folder: S.form.folder,
    wholeExport: !!S.form.wholeExport,
    folderCheck: c,
    wholeExportAvailable: wholeExportAvailable(c),
    excludesText: S.form.excludesText,
    cli: cliBlock('scan', cliVm()),
    // Scan stays locked until the folder passes the instant checks (design
    // section 4: a blank field keeps Scan locked), and until the accepted
    // spec still matches its exemplars (review round 2, item 1: a scan
    // launched on contradicted bytes could re-arm Preview apply from an old
    // spec read).
    canRun: !!S.flow.spec && acceptedSpecIsFresh() && !S.build.busy && c.ok,
    specStale: !!S.flow.spec && !acceptedSpecIsFresh(),
    busy: S.build.busy,
    hasResult: !!(S.flow.scan && S.flow.scan.report),
    // The "Edit folder" view opened from a finished VERIFY must be able to
    // back out: Build is locked after a completed apply, so the honest exit
    // there is the Verify result. Everywhere else Back goes to Build.
    backTo: scanBackTo(),
    logs: S.logs,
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
    logs: S.logs,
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
      logs: S.logs,
    };
  }
  return { phase: 'ready', target: t, cli: cliBlock('scan', cliVm()), busy: false, logs: S.logs };
}

function screenFor() {
  if (S.fatal) {
    return { html: screens.renderFatalBackend({ detail: S.fatal }), announce: 'The app could not load its backend' };
  }
  if (S.err) {
    // The error screen's Details carries the shared Logs disclosure too
    // (design 13.3): S.err holds the error, logs come from the session state.
    return {
      html: screens.renderError(Object.assign({}, S.err, { logs: S.logs })),
      announce: S.err.error.sentence,
    };
  }
  switch (S.flow.current) {
    case 'connect':
      return { html: screens.renderConnect(connectVm()), announce: 'Connect to your FlashBlade' };
    case 'build':
      return {
        html: screens.renderBuild(buildVm()),
        announce: S.build.read ? 'These are the permissions you marked' : 'Build the spec',
      };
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
  const committed = S.flow.target || {};
  // Design section 13.1: Connect carries no folder — server, export and
  // identity are all it needs. The folder to repair gates the Scan screen.
  return {
    server: S.form.server,
    export: S.form.export,
    exports: S.exports,
    uid: S.form.uid,
    gid: S.form.gid,
    gids: S.form.gids,
    rpcTimeoutMs: S.form.rpcTimeoutMs,
    retryBudget: S.form.retryBudget,
    retryBaseMs: S.form.retryBaseMs,
    busy: !!S.connecting,
    logs: S.logs,
    connected: !!S.flow.connected && !!S.connectRes,
    committedServer: committed.server || '',
    committedExport: committed.export || '',
    identity: S.connectRes ? S.connectRes.identity : '',
    warnings: S.connectRes ? S.connectRes.warnings : [],
    canConnect: !!(
      S.form.server.trim() &&
      S.form.export.trim() &&
      id32(S.form.uid) &&
      id32(S.form.gid)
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
  // Details persistence (design 13.3): the Logs fetch re-renders the screen,
  // and an open Details block must not collapse underneath the operator.
  // The Logs disclosure persists through S.logs.open; everything keyed by
  // data-keep is preserved by snapshot. (The fake-DOM test driver returns no
  // nodes here — a no-op there.)
  const openKeep = {};
  const keepBefore = main.querySelectorAll('details[data-keep]:not([data-logs])');
  for (let i = 0; keepBefore && i < keepBefore.length; i++) {
    if (keepBefore[i].open) openKeep[keepBefore[i].getAttribute('data-keep')] = true;
  }
  // A listing response re-renders the dialog; the filter box (or any dialog
  // control with focus) is destroyed and rebuilt by that, so its caret is
  // captured here and restored below. (The fake-DOM driver models both.)
  const focusKeep = S.browse ? S.browse.focusKeep : null;
  const ae = focusKeep ? document.activeElement : null;
  const keepActive = !!(focusKeep && ae && ae.id === focusKeep);
  // A caret is only worth keeping on a control that HAS text state (the
  // filter box). Row/crumb buttons restored by focus key (review round 2,
  // item 8) carry no selectionStart — without the number check the restore
  // would hand setSelectionRange a NaN.
  const keepCaret =
    keepActive && typeof ae.setSelectionRange === 'function' && typeof ae.selectionStart === 'number'
      ? ae.selectionStart
      : null;
  main.innerHTML = screens.renderStepBar(S.flow) + screens.renderNotice({ items: notices }) + scr.html;
  const keepAfter = main.querySelectorAll('details[data-keep]:not([data-logs])');
  for (let i = 0; keepAfter && i < keepAfter.length; i++) {
    if (openKeep[keepAfter[i].getAttribute('data-keep')]) keepAfter[i].setAttribute('open', '');
  }
  S.announce = scr.announce;
  if (live) live.textContent = scr.announce;

  dialogHost.innerHTML = S.browse
    ? S.browse.tree
      ? screens.renderTreeDialog(
          Object.assign({}, S.browse, {
            filterAt: S.browse.pathIsDir === false ? parentPath(S.browse.path || S.browse.root) : S.browse.path || S.browse.root,
          })
        )
      : screens.renderBrowseDialog(S.browse)
    : '';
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
    if (n) {
      n.focus();
      // A keystroke that discarded a phase-2 read re-renders the screen while
      // the operator is typing; the caret goes back to the end of the field
      // they are in (typing a path appends far more often than it edits).
      if (S.focusCaret === S.focusId && typeof n.setSelectionRange === 'function') {
        const L = String(n.value || '').length;
        try { n.setSelectionRange(L, L); } catch (e) { /* type=non-text inputs */ }
      }
    }
    S.focusId = null;
    S.focusCaret = null;
  } else {
    // A tree/listing response must NOT steal focus from a control the
    // operator is using: while the dialog is open and one of its named
    // controls held focus when the re-render started, focus (and the filter
    // box's caret) goes right back to it instead of jumping to the heading.
    let target = null;
    if (S.browse && focusKeep && keepActive) {
      target = document.getElementById(focusKeep) || null;
      if (target) {
        target.focus();
        if (keepCaret !== null && typeof target.setSelectionRange === 'function') {
          const L = String(target.value || '');
          const pos = Math.max(0, Math.min(Number(keepCaret), L.length));
          try { target.setSelectionRange(pos, pos); } catch (e) { /* non-text inputs */ }
        }
      }
    }
    if (!target) {
      target = dialogHost.querySelector('[tabindex="-1"]') || document.getElementById('screen-heading');
      if (target) target.focus();
    }
  }
}

// ---------------------------------------------------------------------
// operations
// ---------------------------------------------------------------------

// refreshLogs fetches the session log (App.Logs, oldest first) for the
// Details > Logs disclosure every screen carries (design 13.3). It runs ONLY
// when the disclosure opens and when Refresh is clicked — no timer, no
// polling. The newest request wins; screens bounds the view to LOG_LINES.
function refreshLogs() {
  if (S.logs.loading) return;
  S.logs.loading = true;
  S.logs.error = '';
  const req = ++S.logs.seq;
  render();
  api.logs().then((lines) => {
    if (S.logs.seq !== req) return;
    S.logs.loading = false;
    S.logs.loaded = true;
    S.logs.lines = Array.isArray(lines) ? lines.slice(-screens.LOG_LINES) : [];
    render();
  }).catch((e) => {
    if (S.logs.seq !== req) return;
    S.logs.loading = false;
    S.logs.error = ((e && e.message) || 'could not read the session log');
    render();
  });
}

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
  // No folder gate here (design section 13.1): Connect needs only server,
  // export and identity; the folder to repair is validated on the Scan screen.
  if (!connectVm().canConnect) return;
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
    // Review round 2, item 2: any new connection (server/export change, or
    // a lost session now replaced) discards a read result that was never
    // accepted. The old connection may already be gone — "Use this spec"
    // must not freeze bytes whose safe-read proof ran on a dead session. An
    // ALREADY-ACCEPTED spec is the flow's business (same target keeps it,
    // different target clears from step 1); the pending read is app state
    // this transition always owns.
    S.build.read = null;
    S.build.refusal = null;
    S.build.refusalYaml = '';
    // …and a read still in flight dialed the replaced connection: discard it
    // so its reply cannot land on this new session's screen (and the frozen
    // fields unlock with it).
    discardPendingBuild();
    // Item 13: remember the generation this session installed under; later
    // session:lost events for an OLDER generation are stale teardowns.
    S.sessionGen = res && typeof res.gen === 'number' ? res.gen : null;
    S.connectRes = res || { warnings: [] };
    // Design section 13.1: the connection carries server and export only.
    // The folder to repair waits on the Scan screen, and the probe defaults
    // to the FOLDER EXAMPLE (see the f-dir handler), never to the repair
    // folder.
    S.flow = reduce(S.flow, {
      type: 'connected',
      server: req.server,
      export: req.export,
    });
    loadExports();
    render();
  } catch (e) {
    S.connecting = false;
    showError('connect', (e && e.message) || String(e));
    render();
  }
}

// discardPendingBuild drops a read still in flight: its reply must not land a
// result the operator has moved past (Back mid-read, a lost or replaced
// session), so "Use this spec" can never take it. Bumping the launch token
// makes every older reply fail buildReplyIsCurrent; busy and the frozen
// request die with it so the fields unlock.
function discardPendingBuild() {
  S.build.seq++;
  S.build.busy = false;
  S.build.frozen = null;
}

// buildReplyIsCurrent is the stale-capture guard: accept a read's reply only
// while it is still the newest launch (seq), on the same connection generation
// (reqGen — a reconnect or session loss replaced the session the read dialed),
// and under the same input revision it stamped (reqRev — a scope edit moved
// the tree out from under it).
function buildReplyIsCurrent(seq) {
  return S.build.seq === seq && S.build.reqGen === S.sessionGen && S.build.reqRev === S.inputRev;
}

async function doBuild() {
  if (S.build.busy) return;
  const frozen = {
    dir: String(S.build.dir || ''),
    file: String(S.build.file || ''),
    probe: effectiveProbe(),
  };
  // Review item 17, widened by the sibling-path review: paths are sent
  // EXACTLY as typed, and a NAME with a space at its start or end
  // ("/data/projects /") is refused in the same plain words the Scan folder
  // field shows (folder.mjs) — trimming or cleaning it would capture a
  // different object than the operator wrote. Review round 2, item 4 brings
  // the EFFECTIVE PROBE under the same rule: the padded probe is where the
  // safe-read proof would create its folder, and build.go refuses it too —
  // the screen must not dial a request the backend is going to refuse.
  const padded = [frozen.dir, frozen.file, frozen.probe].find((v) => v !== '' && hasPaddedSegment(v));
  if (padded !== undefined) {
    showError('build', PADDED_PATH_MESSAGE);
    render();
    return;
  }
  S.build.busy = true;
  S.build.refusal = null;
  S.build.refusalYaml = '';
  S.build.savedPath = '';
  // Design 13.2: a read in flight supersedes any result still on screen.
  S.build.read = null;
  // Item 3: a read STARTS by invalidating everything downstream — the
  // old scan/preview describe bytes that may be about to change — and it
  // stamps a new input revision so a still-running scan/preview result is
  // dropped when it lands. The flow's spec is NOT replaced here: the read
  // result only becomes the spec when the operator accepts it ("Use this
  // spec"), which is what reduces specBuilt.
  S.flow = reduce(S.flow, { type: 'specChanged' });
  S.inputRev++;
  // Freeze the request and its stamps NOW (stale-capture review): the reply
  // is judged against these, never against the live fields.
  S.build.frozen = frozen;
  const seq = ++S.build.seq;
  S.build.reqGen = S.sessionGen;
  S.build.reqRev = S.inputRev;
  render();
  try {
    const res = await api.buildSpec({
      folder: frozen.dir,
      file: frozen.file,
      probeDir: frozen.probe,
    });
    if (S.build.seq !== seq) return; // a Back/reconnect/newer read discarded it
    if (S.build.reqGen !== S.sessionGen || S.build.reqRev !== S.inputRev) {
      // Same launch, but the connection or the scope moved underneath it:
      // the reply describes an object this screen no longer names.
      S.build.busy = false;
      S.build.frozen = null;
      render();
      return;
    }
    S.build.busy = false;
    // The read result lives on the screen until it is used or discarded;
    // daclOnly/refusal decide which phase-2 form it renders as. The paths it
    // names are the FROZEN launch values, not whatever the fields hold now.
    S.build.read = {
      dir: frozen.dir,
      file: frozen.file,
      dirAces: (res && res.dirAces) || [],
      fileAces: (res && res.fileAces) || [],
      // A MISSING mode stays missing (null) — review item 12: 0 is a real
      // mode (0000) and must not be conflated with "the server said nothing".
      dirMode: res && res.dirMode !== undefined && res.dirMode !== null ? res.dirMode : null,
      fileMode: res && res.fileMode !== undefined && res.fileMode !== null ? res.fileMode : null,
      // Per-exemplar owner ids {uid,gid,uidState,gidState} as the read
      // returned them; a missing object stays null and the panels render
      // every field "not available" (ownerText), never a guess.
      dirOwner: (res && res.dirOwner) || null,
      fileOwner: (res && res.fileOwner) || null,
      yaml: (res && res.yaml) || '',
      daclOnly: !!(res && res.daclOnly),
    };
    S.build.frozen = null;
    if (res && res.refusal) {
      S.build.refusal = plainError(res.refusal);
      // The refused spec still comes back: "Save spec for CLI" must be able
      // to save exactly these bytes (never a silently stripped spec).
      S.build.refusalYaml = (res && res.yaml) || '';
      render();
      return;
    }
    S.build.refusalYaml = '';
    render();
  } catch (e) {
    if (S.build.seq !== seq) return; // a discarded read's rejection is not this screen's error
    S.build.busy = false;
    S.build.frozen = null;
    if (S.build.reqGen !== S.sessionGen || S.build.reqRev !== S.inputRev) {
      render();
      return; // it failed on a connection/scope that no longer exists
    }
    showError('build', (e && e.message) || String(e));
    render();
  }
}

// clearBuildRead discards the phase-2 read result. Any edit of an example or
// probe field after a read does this (design 13.2: what is on screen must be
// what the marked pair produced), landing the screen back on phase 1. A
// refusal is part of the read result and dies with it.
function clearBuildRead() {
  const had = !!(S.build.read || S.build.refusal);
  S.build.read = null;
  S.build.refusal = null;
  S.build.refusalYaml = '';
  return had;
}

// doUseSpec is phase 2's primary: freeze the read's bytes as the flow's spec
// (the old Build-success transition) and move to Scan. The read itself never
// advanced the step; this does.
function doUseSpec() {
  const read = S.build.read;
  if (!read || S.build.busy || read.daclOnly === false) return;
  S.scanEdit = false;
  // The spec carries the pair its bytes were read from: the exemplar fields
  // must keep naming that pair for the flow to continue on it (review round
  // 2, item 1). The stamp is the READ's frozen pair, not the live fields.
  S.flow = reduce(S.flow, {
    type: 'specBuilt',
    specYaml: read.yaml || '',
    exemplar: { dir: read.dir || '', file: read.file || '' },
  });
  S.flow = reduce(S.flow, { type: 'enter', step: 'scan' });
  S.build.read = null;
  S.build.refusal = null;
  S.build.refusalYaml = '';
  S.err = null;
  render();
}

async function doSaveSpec() {
  // Item 16: after a refusal, the bytes on screen are the refused result —
  // saving must write THOSE, not the previous DACL-only spec that may still
  // sit in the flow. In phase 2 generally, the bytes on screen are the read's
  // own (accepted or refused); only with no read does an accepted spec's
  // bytes become the save target.
  let yaml = '';
  if (S.build.refusal) yaml = S.build.refusalYaml || '';
  if (!yaml && S.build.read) yaml = S.build.read.yaml || '';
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
  // Any launched scan replaces the "Edit folder" view with its own running
  // screen; the edit view is no longer on screen.
  S.scanEdit = false;
  const spec = S.flow.spec && S.flow.spec.specYaml;
  if (!spec || S.build.busy) {
    showError('scan', 'scan needs a spec: capture one in this window or load a spec file');
    render();
    return;
  }
  // Review round 2, item 1: the accepted spec's exemplars moved — this scan
  // would run on contradicted bytes and a mismatches verdict would re-arm
  // Preview apply from an old spec read. The screen's Scan button is already
  // locked (scanVm.canRun); this guard is the launch-time truth.
  if (!acceptedSpecIsFresh()) {
    showError(asVerify ? 'verify' : 'scan', SPEC_STALE_SENTENCE);
    render();
    return;
  }
  // Item 2 (revised by design section 13.1): the server/export must be the
  // CONNECTED pair — draft edits that never went through Connect cannot
  // redirect a scan — while the folder is the Scan screen's own input,
  // refused here unless it passes the instant checks (the backend stays
  // authoritative on top of them).
  const c = folderCheck();
  if (!c.ok) {
    showError(asVerify ? 'verify' : 'scan', c.message || 'choose the folder to repair');
    render();
    return;
  }
  const conn = S.flow.target;
  if (!conn || !conn.server || !conn.export) {
    showError(asVerify ? 'verify' : 'scan', 'no active session; connect first');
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
  // Item 14: whole-export is canonical (folder == export after cleaning).
  // The scan walks the CANONICAL form of the field (validateFolder's clean;
  // the Go guard accepts an unclean absolute path and walks the clean form).
  const t = committedTarget();
  const whole = !!(t.export && c.clean && cleanPosix(c.clean) === cleanPosix(t.export));
  const req = {
    specYaml: spec,
    root: c.clean,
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
  // Review round 2, item 6: a fresh preview supersedes a FINISHED apply's
  // result screen. Without this reset, an "applied" result left shownResult
  // true made applyPhase() answer 'result' after the new preview landed —
  // the operator clicked "Preview apply again" and got the old write's
  // summary instead of the new dry run's.
  S.applyOp.shownResult = false;
  S.preview.running = true;
  S.preview.id = null;
  S.preview.progress = null;
  S.preview.cancelling = false;
  S.preview.errorText = '';
  S.preview.expiresAt = 0;
  const seq = ++S.preview.latestSeq;
  S.preview.rev = S.inputRev;
  // Whole-export is canonical (scan-input folder == export after cleaning);
  // the backend re-derives the same fact from the scan's frozen root.
  const t = committedTarget();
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
  S.scanEdit = false;
  S.flow = reduce(S.flow, { type: 'enter', step: 'apply' });
  S.applySub = 'summary';
  if (canPreview(S.flow)) launchPreview();
  else S.applyOp.shownResult = !!S.flow.apply;
  render();
}

function doBack(to) {
  S.scanEdit = false;
  // Back mid-read discards the pending read (stale-capture review): the
  // operator has left the screen that result belongs to, so its reply must
  // not land a result "Use this spec" could take on the way back.
  if (S.build.busy) discardPendingBuild();
  const dropId = S.flow.current === 'apply' && S.flow.preview && to !== 'apply';
  S.flow = reduce(S.flow, { type: 'back', to });
  if (dropId) api.invalidatePreview().catch(() => {});
  if (to !== 'apply') S.applySub = 'summary';
  render();
}

function doRedo() {
  S.scanEdit = false;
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
  // Stale capture: a read in flight dialed the session that just died.
  // Discard it so its late reply cannot land a result "Use this spec"
  // could take; the reconnect's generation change guards it too.
  // Review round 2, item 2 extends this to a read that ALREADY landed and
  // was never accepted: its safe-read proof ran on the dead connection, so
  // phase 2 goes back to phase 1 with the typed fields. (An accepted spec
  // is not discarded here — the flow's reconnect rules own that.)
  S.build.read = null;
  S.build.refusal = null;
  S.build.refusalYaml = '';
  S.scanEdit = false;
  discardPendingBuild();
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
  'f-probe': ['build', 'probeOverride'],
  'excludes-text': ['form', 'excludesText'],
};

function liveConnectGate() {
  // Item 7: every dependent keystroke recomputes the Connect gate (a full
  // re-render would drop the caret, so only the button changes here).
  // Design section 13.1: the folder field is not on this screen any more —
  // Connect opens on server, export and identity alone.
  const btn = main.querySelector('[data-action="connect"]');
  if (btn) btn.disabled = !connectVm().canConnect || !!S.connecting;
}

// exemplarEdited is review item 4's invalidation: an example path moved
// after a scan result, so the scan result, the apply gate, the preview and
// the verify — all of which stand under the spec these examples produced —
// are void. It reduces specChanged (the flow keeps the spec bytes and the
// session, and drops everything downstream), stamps a new input revision so
// any in-flight scan/preview result is dropped when it lands, and releases
// an outstanding backend preview id. A fresh read + "Use this spec" is then
// required before Preview apply can be offered again.
function exemplarEdited() {
  S.inputRev++;
  S.flow = reduce(S.flow, { type: 'specChanged' });
  if (S.flow.preview || S.preview.running) {
    api.invalidatePreview().catch(() => {});
  }
}

function liveScanGate() {
  // Item 7 for the Scan screen's folder field: every keystroke recomputes
  // the feedback line, the whole-export box's availability and the Scan
  // button (a full re-render would drop the caret). The button stays
  // disabled until the folder passes (folder.mjs), and typing INTO the
  // export root lights the box without waiting for a render — the operator
  // can tick it against the very next refusal-free folder.
  const c = folderCheck();
  const fb = document.getElementById('folder-feedback');
  if (fb) {
    fb.textContent = c.ok ? 'Folder looks well formed; the server confirms it exists.' : c.message;
    fb.className = 'field__msg ' + (c.ok ? 'is-ok' : 'is-bad');
  }
  const box = main.querySelector('[data-field="f-whole"]');
  if (box) box.disabled = !wholeExportAvailable(c);
  const btn = main.querySelector('[data-action="start-scan"]');
  if (btn) btn.disabled = !scanVm().canRun;
  // Review round 2, item 7: a folder keystroke here can INVALIDATE the
  // verify/apply that made Back lead to Verify (the "Edit folder" escape
  // opened from a finished Verify). Navigation refreshes with the results:
  // the Back button's step is rewritten the moment its old target stops
  // being enterable, so Back works on the FIRST click, not the second.
  const bb = main.querySelector('[data-action="back"]');
  if (bb) {
    const want = scanBackTo();
    if (typeof bb.getAttribute === 'function' && bb.getAttribute('data-step') !== want) {
      bb.setAttribute('data-step', want);
    }
  }
}

function liveBuildGate() {
  // Item 7: typing BOTH exemplar paths enables Build; deleting either
  // disables it again — recomputed on every dependent keystroke.
  const btn = main.querySelector('[data-action="build"]');
  if (btn) btn.disabled = !buildVm().canBuild;
  // Review round 2, item 1: "Continue to Scan" live-tracks the accepted
  // spec's exemplar stamp. An exemplar keystroke that moves the fields off
  // the pair the accepted bytes were read from DISABLES Continue (and shows
  // the reason) on the very keypress that did it; typing the accepted pair
  // back re-arms it. A fresh read + "Use this spec" is the way forward
  // either way — Continue can never carry the operator onward on a spec the
  // screen contradicts.
  const cont = main.querySelector('[data-action="continue-scan"]');
  if (cont) {
    const vm = buildVm();
    cont.disabled = !vm.specReady;
    const note = main.querySelector('[data-note="continue-stale"]');
    if (note && typeof note.setAttribute === 'function' && typeof note.removeAttribute === 'function') {
      if (vm.specStale) note.removeAttribute('hidden');
      else note.setAttribute('hidden', '');
    }
  }
}

// scopeField ids invalidate downstream results as the operator types
// (review item 1): a finished scan/preview describes the OLD scope.
// f-folder is the SCAN screen's own field now (design section 13.1): its
// edits reduce as folderChanged, which clears results but never the spec or
// the session.
const SCOPE_FIELDS = new Set(['f-folder', 'f-export', 'excludes-text']);

main.addEventListener('input', (ev) => {
  const t = ev.target;
  if (!t || !t.dataset) return;
  const map = FIELD_MAP[t.id];
  if (map) {
    S[map[0]][map[1]] = t.value;
    if (t.id === 'f-server' || t.id === 'f-export' || t.id === 'f-uid' || t.id === 'f-gid') liveConnectGate();
    if (t.id === 'f-dir' || t.id === 'f-file' || t.id === 'f-probe') {
      // Design 13.2: editing an example (or the probe) after a read discards
      // the read — the screen must never keep showing a result for a pair it
      // no longer names. Review item 4: editing an EXEMPLAR goes further and
      // invalidates everything downstream of the spec (scan result, apply
      // gate, preview, verify) — those results describe bytes whose examples
      // just changed, so a fresh read + "Use this spec" is required before
      // any of them can be offered again. The keystroke that changes the
      // screen re-renders and puts the caret back at the end of the field.
      let repainted = clearBuildRead();
      if (t.id === 'f-dir' || t.id === 'f-file') exemplarEdited();
      // The Probe field's DERIVED default moves with every folder keystroke
      // (review round 2, item 3): update the displayed value now, not only
      // when something else happens to repaint the screen. On a repaint the
      // render already derives it from the model, so this only has to cover
      // the live path below.
      if (t.id === 'f-dir') liveProbeDisplay();
      // With an accepted spec on the flow, an exemplar keystroke changes the
      // whole actionRow (Continue live/disabled, the reason line, Back), so
      // the screen repaints for it — the same caret-restoring path a
      // read-discarding keystroke already uses. The live gate keeps the
      // probe/no-spec cases exact without a repaint.
      if (repainted || (S.flow.spec && (t.id === 'f-dir' || t.id === 'f-file'))) {
        S.focusId = t.id;
        S.focusCaret = t.id;
        render();
        return;
      }
      liveBuildGate();
    }
    if (SCOPE_FIELDS.has(t.id)) {
      if (t.id === 'f-folder') folderInputChanged(); // model first (may untick whole-export)
      else scopeChanged();
    }
    if (t.id === 'f-folder') liveScanGate(); // then the display follows the model
    return;
  }
});

main.addEventListener('change', (ev) => {
  const t = ev.target;
  if (!t || !t.dataset) return;
  if (t.id === 'f-whole') {
    // The whole-export box is scan input (design section 13.1): ticking it
    // invalidates results like a folder edit does, and it only ever lights
    // when the folder IS the export root (wholeExportAvailable).
    S.form.wholeExport = !!t.checked;
    S.focusId = 'f-whole';
    folderInputChanged();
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
    case 'use-spec': doUseSpec(); break;
    case 'reset-examples': {
      // Phase 2's "Choose different examples": the read result goes back to
      // the marked pair. On a REFUSAL the refused examples themselves go too
      // (the pair named on screen is the one the server said is unusable);
      // after an accepted-style read the fields stay, so the operator can
      // tweak one path and re-read.
      const wasRefusal = !!S.build.refusal;
      S.build.read = null;
      S.build.refusal = null;
      S.build.refusalYaml = '';
      S.build.savedPath = '';
      if (wasRefusal) {
        // The probe default is DERIVED (probeOverride || folder example), so
        // clearing the example re-defaults the probe on its own; a hand-typed
        // or hand-browsed override is the operator's and survives.
        S.build.dir = '';
        S.build.file = '';
      }
      render();
      break;
    }
    case 'continue-scan':
      if (S.build.busy) break; // item 3: no downstream action mid-rebuild
      S.scanEdit = false;
      S.flow = reduce(S.flow, { type: 'enter', step: 'scan' });
      S.err = null;
      render();
      break;
    case 'edit-folder':
      // Review item 5: show the pre-scan folder inputs WITHOUT launching a
      // scan. The finished result stays in the flow untouched — editing the
      // folder from here invalidates downstream as usual (folderInputChanged),
      // and pressing Scan simply runs a fresh one.
      S.scanEdit = true;
      S.err = null;
      if (S.flow.current !== 'scan') S.flow = reduce(S.flow, { type: 'enter', step: 'scan' });
      render();
      break;
    case 'start-scan': startScanCommon(false); break;
    case 'start-verify': startScanCommon(true); break;
    case 'cancel-scan': doCancel(); break;
    case 'preview': launchPreview(); break;
    case 'preview-again': enterApplyFresh(); break;
    case 'to-step':
      if (S.build.busy && (step === 'scan' || step === 'verify' || step === 'apply')) break; // item 3
      S.scanEdit = false;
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
    case 'browse-tree': openTree(); break;
    case 'logs-refresh': refreshLogs(); break;
    default: break;
  }
});

// Details > Logs (design 13.3): opening the disclosure fetches once per
// first open; Refresh (data-action) always refetches. "toggle" does NOT
// bubble (unlike click), so the old bubble-phase listener never fired in a
// real browser — the disclosure is re-created by every render's innerHTML, so
// the durable option is the CAPTURE phase on the stable container: the event
// passes main on its way down to the details element, and the listener sees
// it before the element is ever replaced. Only the logs disclosure carries
// data-logs. Closing just records the state so a re-render does not silently
// pop it open again.
main.addEventListener('toggle', (ev) => {
  const d = ev.target;
  if (!d || !d.dataset || !('logs' in d.dataset)) return;
  S.logs.open = !!d.open;
  if (d.open) {
    if (!S.logs.loaded && !S.logs.loading) refreshLogs();
  } else {
    render(); // the disclosure's open state is state-backed; repaint it closed
  }
}, true); // capture — a non-bubbling event is only seen this way (or on the element itself)

// The full-tree browser fills "the last-focused path field" (design 13.3):
// remember which of the path fields the operator touched last.
main.addEventListener('focusin', (ev) => {
  const id = ev.target && ev.target.id;
  if (PATH_FIELDS.indexOf(id) >= 0) S.lastPathField = id;
});

// ---------------------------------------------------------------------
// browse dialog (one-level list via listDir — not a tree; the default per Q7)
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
  if (S.build.busy) return; // a read in flight freezes every path picker
  const kind = fieldId === 'f-file' ? 'file' : 'folder';
  const val = fieldId === 'f-file' ? S.build.file
    : fieldId === 'f-dir' ? S.build.dir
    : fieldId === 'f-folder' ? S.form.folder
    : effectiveProbe(); // the probe field SHOWS the effective value; browse it from there
  // Start from the CONNECTED export for the scan-input field (that is the
  // tree a scan of this folder would live in); the draft field elsewhere.
  const start = val ? parentPath(String(val))
    : cleanPosix((fieldId === 'f-folder' && S.flow.target && S.flow.target.export) || S.form.export || '/');
  S.browse = { field: fieldId, kind, path: start, entries: [], truncated: false, loading: true, error: '', reqSeq: 0 };
  render();
  refreshBrowse();
}

// ---------------------------------------------------------------------
// Full tree browser (design 13.3): Details > "Browse the full tree" on the
// Build spec and Scan pre-scan screens. Lazy — expanding a folder lists it
// through the SAME listDir binding as the one-level dialog, per-node newest-
// request rules mirror refreshBrowse (item 19). Choose fills the last-focused
// path field with the listing's EXACT characters (item 17), folders only for
// folder fields and a file for the file field. The backdrop, focus trap and
// Escape handling are the existing dialog's (S.browse + renderBrowseDialog's
// scaffolding, reused by screens.renderTreeDialog).
// ---------------------------------------------------------------------

const PATH_FIELDS = ['f-dir', 'f-file', 'f-probe', 'f-folder'];

// treeTargetField is the full-tree browser's Choose target, scoped to the
// CURRENT screen: Build offers f-dir/f-file/f-probe; the Scan pre-scan
// screen offers f-folder (the probe field is not on it). Review round 2,
// item 5: the Probe folder became a valid target — it is a visible field of
// this screen behind Details, so a last-focused Probe field must be able to
// use the full tree, not only the one-level Browse. A last-focused field
// from another screen stays a hidden field here — Choose never writes one.
// Default per screen when the remembered focus is not on this screen: Folder
// on Build, Folder to repair on Scan.
function treeTargetField() {
  const allowed = S.flow.current === 'scan' ? ['f-folder'] : ['f-dir', 'f-file', 'f-probe'];
  if (allowed.indexOf(S.lastPathField) >= 0) return S.lastPathField;
  return S.flow.current === 'scan' ? 'f-folder' : 'f-dir';
}

// FIELD_LABEL names each tree target for the dialog title, so every pick
// states the field it will write ("Choosing a folder for: Probe folder").
const FIELD_LABEL = {
  'f-dir': 'Folder example',
  'f-file': 'File example',
  'f-probe': 'Probe folder',
  'f-folder': 'Folder to repair',
};

function fieldValue(fieldId) {
  return fieldId === 'f-file' ? S.build.file
    : fieldId === 'f-dir' ? S.build.dir
    : fieldId === 'f-folder' ? S.form.folder
    : effectiveProbe();
}

function treeNodeAt(my, path) {
  if (!my.nodes) my.nodes = {};
  let n = my.nodes[path];
  if (!n) n = my.nodes[path] = { entries: null, expanded: false, loading: false, error: '', truncated: false, seq: 0 };
  return n;
}

function loadTreeDir(my, path) {
  const n = treeNodeAt(my, path);
  if (n.loading || n.entries) return;
  n.loading = true;
  n.error = '';
  const req = ++n.seq;
  render(); // the folder's own Loading line shows immediately (item 19)
  api.listDir(path, 500).then((res) => {
    if (S.browse !== my || my.nodes[path] !== n || n.seq !== req) return; // closed/re-pointed/superseded
    n.entries = ((res && res.entries) || []).map((e) => ({
      name: e.name,
      isDir: !!e.isDir,
      isSymlink: !!e.isSymlink,
      path: joinPath(path, e.name),
    }));
    n.truncated = !!(res && res.truncated);
    n.loading = false;
    render();
  }).catch((e) => {
    if (S.browse !== my || my.nodes[path] !== n || n.seq !== req) return;
    n.loading = false;
    n.error = ((e && e.message) || 'could not list this folder');
    render();
  });
}

// expandChainTo marks every folder from the tree root down to target expanded
// and starts each listing (the lazy load is per folder).
function expandChainTo(my, target) {
  treeNodeAt(my, my.root).expanded = true;
  loadTreeDir(my, my.root);
  const segs = String(target).split('/').filter(Boolean);
  const rootDepth = String(my.root).split('/').filter(Boolean).length;
  let p = my.root;
  for (let i = rootDepth; i < segs.length; i++) {
    p = joinPath(p, segs[i]);
    treeNodeAt(my, p).expanded = true;
    loadTreeDir(my, p);
  }
}

function openTree() {
  if (S.build.busy) return; // a read in flight freezes every path picker
  if (S.flow.current !== 'build' && S.flow.current !== 'scan') return; // no tree button off these screens
  const fieldId = treeTargetField();
  const kind = fieldId === 'f-file' ? 'file' : 'folder';
  const val = fieldValue(fieldId);
  // Same starting rule as openBrowse: from the focused field's own parent,
  // else the connected export (f-folder) / the draft export.
  const root = val ? parentPath(String(val))
    : cleanPosix((fieldId === 'f-folder' && S.flow.target && S.flow.target.export) || S.form.export || '/');
  const my = {
    tree: true,
    field: fieldId,
    kind,
    // Review round 2, item 5: the dialog says out loud which field Choose
    // will write ("Choosing a folder for: Probe folder").
    title: 'Choosing a ' + (kind === 'file' ? 'file' : 'folder') + ' for: ' + (FIELD_LABEL[fieldId] || 'path field'),
    root,
    path: val ? String(val) : root,
    // A folder field's current value is a folder; the file field's typed
    // value is a file — Choose's rule follows this flag, never the field id.
    pathIsDir: !(fieldId === 'f-file' && val),
    filter: '',
    nodes: {},
    reqSeq: 0,
  };
  S.browse = my;
  render();
  expandChainTo(my, my.path);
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
  if (action === 'tree-toggle' && actionPath) {
    const n = treeNodeAt(my, actionPath);
    n.expanded = !n.expanded;
    if (n.expanded) loadTreeDir(my, actionPath);
    render();
    return;
  }
  if (action === 'tree-select' && actionPath) {
    // A row click selects the path Choose will fill; selecting a folder also
    // expands it (that is where the operator is clearly heading).
    my.path = actionPath;
    my.pathIsDir = btn.dataset.isdir === '1';
    if (my.pathIsDir) {
      treeNodeAt(my, actionPath).expanded = true;
      loadTreeDir(my, actionPath);
    }
    render();
    return;
  }
  if (action === 'tree-crumb' && actionPath) {
    my.path = actionPath;
    my.pathIsDir = true;
    expandChainTo(my, actionPath);
    render();
    return;
  }
  if (action === 'browse-choose') {
    if (my.tree) {
      // Tree mode: a folder field never fills a file and the file field
      // never fills a folder (the markup disables the button; this guard
      // keeps a hand-made click from bypassing it). Item 19 still applies to
      // a selected folder whose own listing is loading or failed.
      const wantFile = my.kind === 'file';
      if (wantFile ? my.pathIsDir !== false : my.pathIsDir === false) return;
      const sn = (my.nodes || {})[my.path];
      if (!wantFile && sn && (sn.loading || sn.error)) return;
      applyBrowseValue(my.path);
      return;
    }
    if (my.loading || my.error) return; // item 19: Choose is dead until a listing succeeded
    applyBrowseValue(my.path);
    return;
  }
  if (action === 'browse-close') {
    closeBrowse();
  }
});

// The tree dialog's filter box (design 13.3): view state only — no re-fetch.
// Focus and caret go back to the box after the re-render so typing stays put.
// Remember which dialog control holds focus, so an async listing response
// (which re-renders the dialog) can hand focus back to it instead of
// stealing it for the heading (review: listing must not steal focus).
dialogHost.addEventListener('focusin', (ev) => {
  const id = ev.target && ev.target.id;
  if (!S.browse || !id) return;
  S.browse.focusKeep = id;
});

dialogHost.addEventListener('input', (ev) => {
  const t = ev.target;
  if (!t || !t.dataset || t.dataset.field !== 'tree-filter') return;
  if (!S.browse || !S.browse.tree) return;
  S.browse.filter = String(t.value || '');
  S.focusId = 'tree-filter';
  S.focusCaret = 'tree-filter';
  render();
});

function closeBrowse() {
  const my = S.browse;
  if (!my) return;
  S.browse = null;
  S.focusId = my.tree ? 'browse-tree' : 'browse-' + my.field; // item 20: focus returns to the opener
  render();
}

function applyBrowseValue(path) {
  const my = S.browse;
  if (!my) return;
  // Item 17: the chosen value is the listing's EXACT characters — Browse
  // writes back precisely what was pointed at.
  if (my.field === 'f-file') {
    S.build.file = path;
    clearBuildRead(); // a re-picked example discards the read like a typed edit (13.2)
    exemplarEdited(); // and invalidates downstream like one (review item 4)
  } else if (my.field === 'f-dir') {
    S.build.dir = path;
    clearBuildRead(); // a re-picked example discards the read like a typed edit (13.2)
    exemplarEdited(); // and invalidates downstream like one (review item 4)
  } else if (my.field === 'f-folder') {
    S.form.folder = path;
    folderInputChanged(); // a browse pick invalidates like a typed one
  } else {
    S.build.probeOverride = path; // a browsed probe is an explicit override (13.1)
    clearBuildRead(); // a re-picked probe discards the read too (13.2)
  }
  S.browse = null;
  S.focusId = my.tree ? 'browse-tree' : 'browse-' + my.field;
  render();
}

document.addEventListener('keydown', (ev) => {
  if (S.browse && ev.key === 'Tab') {
    // Item 20's focus trap: while the dialog is up, Tab cycles inside it.
    // The cycle counts only REAL tab stops — enabled buttons and inputs. The
    // dialog wrapper and its title carry tabindex="-1" (programmatically
    // focusable, never a Tab stop), so counting them would make Shift+Tab
    // from the first control "wrap" to the title instead of the last control.
    const focusables = dialogHost.querySelectorAll('button:not([disabled]), input:not([disabled])');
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
    const last = open[open.length - 1];
    if (last.dataset && 'logs' in last.dataset) {
      // The Logs disclosure's open state lives in S.logs (it must survive
      // re-renders); Escape closes it through the state, not just the DOM.
      S.logs.open = false;
      render();
    } else {
      last.removeAttribute('open');
    }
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
