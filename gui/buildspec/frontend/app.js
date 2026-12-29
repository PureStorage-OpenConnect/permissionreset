// app.js — the thin controller of the linear-flow app. ALL markup lives in
// screens.mjs (pure, node-testable); this file owns:
//   - state (flow.mjs machine + form fields + the ops.mjs operation owner),
//   - the api.js calls and the event listeners, with generation-scoped tokens
//     and concrete backend ids deciding which event may move the screen,
//   - one delegated click/change/submit path on the main container,
//   - focus: screen-key changes focus the heading; same-screen redraws keep
//     focus, caret, pane scroll and open disclosures through renderkeep.mjs,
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
import { initialFlow, reduce, canPreview, canEnter } from './flow.mjs';
import {
  createOps, opSlot, beginOp, launchReply, opEvent, settleOp,
  beginCancel, finishCancel, retireOp, retireAll, connectionEstablished,
} from './ops.mjs';
import { plainError, isStartCancellation, isAuditProofFailure } from './errors.mjs';
import { validateFolder, cleanPosix, hasPaddedSegment, PADDED_PATH_MESSAGE } from './folder.mjs';
import { scanHeadline, applyHeadline } from './verdicts.mjs';
import { acksFor, ackKey, confirmState } from './apply-gate-ui.mjs';
import * as screens from './screens.mjs';
import { actionId, actionState, STOP_PENDING_WAIT, EARLIER_PREVIEW_WAIT, CONNECT_PENDING_WAIT } from './actions.mjs';
import { cliBlock } from './cli.mjs';
import { initialBrowse, browseReduce, changedSinceViewed, samePermissions, capturePermissions, pathWithinExport, treeRowMatches, testFolderValue, ARROW_SETTLE_MS } from './browse.mjs';
import { captureRenderState, restoreRenderState, renderScreenKey, renderViewKey } from './renderkeep.mjs';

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
  // Build spec coordinates the capture request only. Proof, panels, reads,
  // example marks and staged captures live in browse's reducer state.
  // seq/reqGen/reqRev reject a capture reply after Back or a connection/scope
  // change. frozen owns the exact marked paths and test folder sent.
  // accepted belongs only to the current revision; starting a rebuild clears
  // it before the request so old YAML cannot authorize Continue or Scan.
  build: { busy: false, savedPath: '', seq: 0, reqGen: null, reqRev: null, frozen: null, accepted: null, revision: 0 },
  // scanEdit: the "Edit folder" view (design section 5). True shows the
  // pre-scan folder inputs INSTEAD of a finished result, without launching
  // anything; a scan launch, a Back or any step change clears it.
  scanEdit: false,
  folderAttempted: false,
  ops: createOps(),
  invalidating: null, // shared Go preview-invalidation promise; launches wait for it
  disconnecting: false,
  disconnectPendingReason: '',
  actionReason: null,
  actionNotice: '',
  scan: { progress: null, errorText: '', saveError: '' },
  preview: { progress: null, errorText: '', expiresAt: 0, retiredToken: 0 },
  verify: { errorText: '' },
  applyOp: { progress: null, errorText: '', saveError: '', shownResult: false },
  applyDisconnectUnknown: false,
  pointerDown: false,
  pointerTimer: null,
  renderPending: false,
  renderFlushPending: false,
  selectionRenderPending: false,
  selectionTimer: null,
  selectionDeadline: 0,
  expiryShown: '',
  acksStored: null,
  applySub: 'summary', // 'summary' | 'confirm' (apply step sub-screen)
  err: null, // {error, stage, action:{id,label}}
  // inlineNote reports a refused launch without replacing the current screen.
  inlineNote: '',
  banner: '',
  closeBlocked: '',
  closeBlockedPending: null,
  cancelCalls: 0,
  cancelGeneration: 0,
  dialog: null, // Scan's folder Browse dialog: {field, kind, path, entries, ...}
  browse: initialBrowse(),
  tree: null,
  testFolderInput: '',
  // false only when this exact draft came from an unconfirmed folder listing;
  // null means an explicitly typed draft, true means a listed directory.
  testFolderConfirmed: null,
  arrowTimer: null,
  proofTimer: null,
  proofInFlight: false,
  proofFlight: null,
  // A typed Open path cannot be proved until its directory listing succeeds.
  // Rows and crumbs already name directories known by the tree.
  selectedDirConfirmed: false,
  // Only reads that can contradict an example gate downstream launches.
  // Tokens make settlement idempotent across selection and proof changes.
  exampleReadSeq: 0,
  pendingExampleReads: new Set(),
  // tree is Build's permanent listing model; dialog.tree remains Scan's
  // optional full-folder browser (design 13.3).
  // Session log behind every Details block (13.3): fetched on open and on
  // Refresh ONLY — no polling. lines mirrors App.Logs() (oldest first).
  logs: { open: false, loaded: false, loading: false, error: '', lines: [], seq: 0 },
  // lastPathField remembers the Scan folder field for its tree dialog.
  lastPathField: null,
  finished: false,
  announce: '',
  focusId: null,
  // Selection actions request one nearest-block reveal after their redraw.
  revealSelected: false,
  excludesComposing: false,
  excludesRenderPending: false,
  busyPhase: '',
  // Monotonic owner token for Connect. Detach invalidates the active token;
  // only the newest attempt may settle state or render its own failure.
  connectAttempt: 0,
  // inputRev counts spec/folder/export/whole/excludes edits. Launches stamp
  // it; done handlers drop on a mismatch (item 3's revision rule).
  inputRev: 0,
  // sessionGen is the generation the newest successful Connect reported;
  // session:lost events tagged with an older generation are stale teardowns
  // of a superseded session and must not move this screen (item 13).
  sessionGen: null,
  // Highest generation already detached locally. A later Disconnect cannot
  // erase it; delayed session:lost events at or below it stay harmless.
  sessionGenFloor: 0,
  pendingSessionLosses: new Map(),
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

const operation = (name) => opSlot(S.ops, name);
const operationRunning = (name) => operation(name).phase === 'running';
const anyOperationRunning = () => ['scan', 'preview', 'apply', 'capture', 'exports', 'history', 'save'].some(operationRunning) || S.build.busy;
const earlierPreviewUnsettled = () => operationRunning('preview') && S.preview.retiredToken !== 0;

const main = document.getElementById('main');
const dialogHost = document.getElementById('dialog-host');
const live = document.getElementById('live');
let lastRenderKey = null;
let lastViewKey = null;
let lastOperationRenderKey = null;
let actionInProgress = false;

// ---------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------

function normalizeCredentialToken(value) {
  return String(value === undefined || value === null ? '' : value).replace(/[\u200B-\u200D\uFEFF]/g, '').trim();
}

function normalizeAuxGids(text) {
  return String(text || '').split(',').map(normalizeCredentialToken).join(',');
}

function id32(s) {
  const t = normalizeCredentialToken(s);
  if (!/^\d+$/.test(t)) return false;
  return Number(t) <= 4294967295;
}

function noteDetachedGeneration(gen) {
  if (typeof gen === 'number' && Number.isFinite(gen)) {
    S.sessionGenFloor = Math.max(S.sessionGenFloor, gen);
  }
}

function auxGidsValid(text) {
  const raw = String(text || '').trim();
  if (!raw) return true;
  return raw.split(',').every((part) => {
    const value = normalizeCredentialToken(part);
    if (!/^\+?\d+$/.test(value)) return false;
    const numeric = Number(value);
    return Number.isSafeInteger(numeric) && numeric >= 0;
  });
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
  if ((operationRunning('apply') || operation('apply').phase === 'unknown') && S.applyLast) return S.applyLast;
  if (S.flow.preview) return frozenTarget(S.flow.preview);
  if (S.applyOp.shownResult && S.flow.apply) return S.applyLast || frozenTarget({ report: S.flow.apply.report });
  if (S.flow.scan && S.flow.scan.report) return frozenTarget({ report: S.flow.scan.report, excludes: excludesList() });
  return committedTarget();
}

// invalidateBackendPreview serializes Go's preview revision change. Launchers
// await the same promise so an old invalidation cannot land after a new claim.
function invalidateBackendPreview() {
  if (!S.invalidating) {
    const pending = api.invalidatePreview().catch(() => {});
    S.invalidating = pending;
    pending.finally(() => {
      if (S.invalidating === pending) S.invalidating = null;
    });
  }
  return S.invalidating;
}

async function waitForInvalidation(name, token) {
  const pending = S.invalidating;
  if (!pending) return true;
  const generation = S.ops.gen;
  await pending;
  return generation === S.ops.gen && operation(name).token === token && operationRunning(name);
}

// launchCanDispatch is the last ownership check before a backend call. An await
// can outlive its session or overlap replacement Connect, so operation-token
// validity alone is not enough to let a delayed launch start another session's
// work. Calls that already dispatched keep their existing ownership semantics.
function launchCanDispatch(name, token, generation) {
  return !S.connecting && generation === S.sessionGen && operation(name).token === token && operationRunning(name);
}

function abandonUndispatchedLaunch(name, token) {
  // Nothing reached the backend: retire only this local token and repaint the
  // resulting idle state. A late reply/event still has no authority, and no
  // global error screen replaces whatever step the operator chose meanwhile.
  if (settleOp(S.ops, name, token, 'canceled')) render();
}

// scopeChanged is the one answer to "the scope moved under a finished
// result": bump the revision (stamps in-flight launches stale), void the
// flow's downstream state, and drop any outstanding backend preview id.
// The event says WHICH scope moved: a scan-input edit (folder, whole-export)
// reduces as folderChanged; an export or excludes edit as scopeChanged. Both
// invalidate the same downstream results and clear neither the spec nor the
// session (design section 13.1).
function clearRunErrors() {
  S.scan.errorText = '';
  S.verify.errorText = '';
}

function scopeChanged(event) {
  clearRunErrors();
  S.inputRev++;
  S.flow = reduce(S.flow, event || { type: 'scopeChanged' });
  if (S.flow.preview || operationRunning('preview')) {
    invalidateBackendPreview();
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

function showError(stage, raw, options) {
  const err = plainError(raw, Object.assign({ server: S.form.server.trim() }, options));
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
  if (operation('apply').phase === 'unknown') return 'unknown';
  if (operationRunning('apply')) return 'running';
  if (operationRunning('preview')) return 'preview-running';
  if (S.applyOp.shownResult && S.flow.apply) return 'result';
  if (S.applySub === 'confirm' && S.flow.preview) return 'confirm';
  return 'preview';
}

// acceptedSpecIsFresh is the sole Continue/Scan authorization for the spec.
// Path equality is insufficient: a recapture of the same paths may stage,
// refuse or fail, and the old acceptance must stay retired throughout.
function acceptedSpecIsFresh() {
  const accepted = S.build.accepted;
  return !!S.flow.spec && accepted !== null && accepted.revision === S.build.revision;
}

function invalidateAcceptedSpec() {
  S.build.accepted = null;
  S.build.revision++;
}

const SPEC_STALE_SENTENCE =
  'The examples changed since this spec was accepted: read them again on the Build spec screen.';
const PERMISSION_READ_PENDING_SENTENCE = 'Wait for the permission read to finish, then try again';

// isExamplePath covers current marks plus the frozen paths in staged and
// accepted captures. Those reads can change downstream authorization.
function isExamplePath(path) {
  const b = S.browse;
  for (const which of ['dir', 'file']) {
    if (b && b.examples[which] && b.examples[which].path === path) return true;
    if (b && b.staged && b.staged[which] === path) return true;
    const accepted = S.build.accepted;
    if (accepted && accepted[which] && accepted[which].path === path) return true;
  }
  return false;
}

function permissionReadPending() {
  if (S.pendingExampleReads.size > 0) return true;
  const b = S.browse;
  return !!(S.arrowTimer && b && b.selected && isExamplePath(b.selected.path));
}

function refusePendingPermissionRead() {
  if (!permissionReadPending()) return false;
  S.inlineNote = PERMISSION_READ_PENDING_SENTENCE;
  render();
  return true;
}

function refuseLaunchWhileWaiting() {
  if (S.connecting) {
    S.actionNotice = CONNECT_PENDING_WAIT;
    render();
    return true;
  }
  if (earlierPreviewUnsettled()) {
    S.actionNotice = EARLIER_PREVIEW_WAIT;
    render();
    return true;
  }
  if (S.cancelCalls === 0) return false;
  S.actionNotice = STOP_PENDING_WAIT;
  render();
  return true;
}

function buildVm() {
  const b = S.browse || initialBrowse();
  const selectedNode = b.selected && S.tree ? S.tree.nodes[b.selected.path] : null;
  const openPath = b.selected && b.selected.kind === 'dir' && !S.selectedDirConfirmed ? {
    loading: !!(selectedNode && selectedNode.loading) || !selectedNode || (!selectedNode.error && !Array.isArray(selectedNode.entries)),
    error: selectedNode && selectedNode.error ? selectedNode.error : '',
  } : null;
  const browse = Object.assign({}, b, { selectedDirConfirmed: S.selectedDirConfirmed, openPath });
  const examples = b.examples || { dir: null, file: null };
  const dir = examples.dir ? examples.dir.path : '';
  const file = examples.file ? examples.file.path : '';
  const probeDir = (b.proof && b.proof.dir) || b.lastDir || S.testFolderInput || '';
  const tree = S.tree ? Object.assign({}, S.tree, {
    filterAt: S.tree.filterAt || S.tree.path || S.tree.root,
    goToPath: S.tree.goToPath || S.tree.root,
  }) : null;
  return {
    browse,
    inlineNote: S.inlineNote,
    tree,
    busy: S.build.busy,
    specReady: !!S.flow.spec && !S.build.busy && acceptedSpecIsFresh(),
    specStale: !!S.flow.spec && !acceptedSpecIsFresh(),
    specText: S.flow.spec ? S.flow.spec.specYaml : '',
    savedPath: S.build.savedPath,
    testFolderInput: testFolderValue(S),
    cli: cliBlock('build', cliVm({ dir, file, probeDir })),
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
  return (S.flow.verify && S.flow.verify.report) || S.flow.applyFinished ? 'apply' : 'build';
}

function scanVm() {
  const t = committedTarget();
  if (operationRunning('scan') && operation('scan').mode !== 'verify') {
    return { phase: 'running', target: t, progress: S.scan.progress, cancelling: operation('scan').cancelling };
  }
  if (S.flow.scan && S.flow.scan.report && !S.scanEdit) {
    return {
      phase: 'result',
      target: t,
      report: S.flow.scan.report,
      historical: !!S.flow.scan.historical,
      outdated: !!S.flow.scan.outdated,
      applyFinished: !!S.flow.applyFinished,
      backTo: scanBackTo(),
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
    folderAttempted: S.folderAttempted,
    wholeExportAvailable: wholeExportAvailable(c),
    excludesText: S.form.excludesText,
    cli: cliBlock('scan', cliVm()),
    // Scan stays locked until the folder passes the instant checks (design
    // section 4: a blank field keeps Scan locked), and until the accepted
    // spec still matches its exemplars (review round 2, item 1: a scan
    // launched on contradicted bytes could re-arm Preview apply from an old
    // spec read).
    canRun: !!S.flow.spec && acceptedSpecIsFresh() && !S.build.busy && !permissionReadPending() && c.ok,
    specStale: !!S.flow.spec && !acceptedSpecIsFresh(),
    busy: S.build.busy,
    hasResult: !!(S.flow.scan && S.flow.scan.report),
    errorText: S.scan.errorText,
    applyFinished: !!S.flow.applyFinished,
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
    connected: !!S.flow.connected,
    disconnectUnknown: S.applyDisconnectUnknown,
    progress: phase === 'running' ? S.applyOp.progress : S.preview.progress,
    cancelling: operation('preview').cancelling,
    newSpecBusy: anyOperationRunning(),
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
  if (operationRunning('scan') && operation('scan').mode === 'verify') {
    return { phase: 'running', target: t, progress: S.scan.progress, cancelling: operation('scan').cancelling };
  }
  if (S.flow.verify && S.flow.verify.report) {
    return {
      phase: 'result',
      target: t,
      report: S.flow.verify.report,
      historical: !!S.flow.verify.historical,
      errorText: S.verify.errorText,
      saveError: S.scan.saveError,
      finished: S.finished,
      newSpecBusy: anyOperationRunning(),
      cli: cliBlock('scan', cliVm()),
      logs: S.logs,
    };
  }
  return { phase: 'ready', target: t, cli: cliBlock('scan', cliVm()), busy: false, logs: S.logs, errorText: S.verify.errorText };
}

function actionView() {
  const b = S.browse || initialBrowse();
  const selected = b.selected || null;
  const target = applyTarget();
  const dialogPath = S.dialog
    ? (S.dialog.pathIsDir === false ? parentPath(S.dialog.path || S.dialog.root) : S.dialog.path || S.dialog.root)
    : '';
  const dialogRoot = S.dialog ? S.dialog.root || dialogPath : '';
  let browseCanChoose;
  if (S.dialog && !S.dialog.tree) {
    browseCanChoose = !S.dialog.loading && !S.dialog.error;
  } else if (S.dialog) {
    const d = S.dialog;
    const rn = (d.nodes || {})[d.root];
    const selNode = (d.nodes || {})[d.path || d.root];
    const havePick = d.kind === 'file' ? d.pathIsDir === false : d.pathIsDir !== false;
    const selBusy = !!(selNode && (selNode.loading || selNode.error));
    browseCanChoose = havePick && !(d.kind === 'file' ? !havePick : selBusy || !rn || rn.loading || !!rn.error);
  }
  return {
    flow: S.flow,
    ops: {
      scan: operation('scan').phase,
      preview: operation('preview').phase,
      apply: operation('apply').phase,
      capture: operation('capture').phase,
      exports: operation('exports').phase,
      history: operation('history').phase,
      save: operation('save').phase,
    },
    pendingRead: permissionReadPending(),
    scanEdit: S.scanEdit,
    logsLoading: S.logs.loading,
    buildBusy: S.build.busy,
    specFresh: acceptedSpecIsFresh(),
    folderOk: folderCheck().ok,
    canConnect: connectVm().canConnect,
    connecting: S.connecting,
    markedDir: !!(b.examples && b.examples.dir),
    markedFile: !!(b.examples && b.examples.file),
    captureRefusal: b.staged && b.staged.error || '',
    proofState: b.proof ? b.proof.state : 'none',
    proofInFlight: S.proofInFlight,
    selectionKind: selected && selected.kind,
    selectedHasView: !!(b.panel && !b.panel.error),
    selectedDirConfirmed: S.selectedDirConfirmed,
    testFolderInput: testFolderValue(S),
    testFolderConfirmed: S.testFolderConfirmed,
    testFolderSelectedPath: selected ? selected.path : '',
    previewExpired: previewExpired(),
    acks: S.flow.preview && S.flow.preview.previewId ? acksFor(S.acksStored, S.flow.preview.previewId) : {},
    wholeExportRoot: !!(target.export && target.folder && cleanPosix(target.folder) === cleanPosix(target.export)),
    scanCancelling: operation('scan').cancelling,
    previewCancelling: operation('preview').cancelling,
    previewUnsettled: earlierPreviewUnsettled(),
    stopPending: S.cancelCalls > 0,
    saveAvailable: !!((b.staged && b.staged.yaml) || (S.flow.spec && S.flow.spec.specYaml)),
    disconnecting: S.disconnecting,
    disconnectPendingReason: S.disconnectPendingReason,
    actionReason: S.actionReason,
    browseAtExportTop: !!(S.dialog && cleanPosix(dialogPath) === cleanPosix(dialogRoot)),
    browseDialogOpen: !!S.dialog,
    browseLoading: !!(S.dialog && S.dialog.loading),
    browseCanChoose,
    treeGoToInsideExport: !S.tree || pathWithinExport(S.tree.root, S.tree.goToPath || S.tree.root),
  };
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
        announce: 'Build the spec',
      };
    case 'scan': {
      const vm = scanVm();
      const head = vm.phase === 'result' ? scanHeadline(vm.report) : null;
      return { html: screens.renderScan(vm), announce: head ? head.headline : 'Scan' };
    }
    case 'apply': {
      const vm = applyVm();
      const head = vm.phase === 'result' && vm.report ? applyHeadline(vm.report) : null;
      return { html: screens.renderApply(vm), announce: head ? 'Apply finished. ' + head.headline : 'Apply' };
    }
    case 'verify': {
      const vm = verifyVm();
      const head = vm.phase === 'result' ? scanHeadline(vm.report) : null;
      return { html: screens.renderVerify(vm), announce: head ? 'Verify finished. ' + head.headline : 'Verify' };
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

function disconnectHtml() {
  if (!S.flow.connected && operation('apply').phase !== 'unknown') return '';
  return '<div class="shell__disconnect"><button type="button" class="btn btn--ghost" id="disconnect" data-action="disconnect">Disconnect</button></div>';
}

const SELECTION_REPAINT_CAP_MS = 60000;

function selectionHoldsRepaint() {
  if (!('getSelection' in window) || typeof window.getSelection !== 'function') return false;
  const selection = window.getSelection();
  if (!selection || selection.isCollapsed || !selection.anchorNode || !selection.focusNode) return false;
  return [main, dialogHost].some((root) => root.contains(selection.anchorNode) && root.contains(selection.focusNode));
}

function operationRenderKey() {
  const slots = Object.keys(S.ops.slots).sort().map((name) => {
    const slot = S.ops.slots[name];
    return [name, slot.phase, !!slot.cancelling];
  });
  const proof = S.browse && S.browse.proof ? S.browse.proof : {};
  const errorsIn = (model) => Object.keys((model && model.nodes) || {}).sort().map((path) => [path, model.nodes[path].error || '']);
  // Listing failures are status changes, not selection-safe background work.
  // Successful listing completion remains deferrable: its model-derived action
  // states still synchronize in place before the full repaint.
  return JSON.stringify([
    slots, S.build.busy, !!S.connecting, S.disconnecting, S.flow.current, !!S.flow.applyRunning,
    S.proofInFlight, proof.state || '', proof.error || '',
    S.browse && S.browse.panel && S.browse.panel.error || '',
    errorsIn(S.tree), S.dialog && S.dialog.error || '', errorsIn(S.dialog),
    S.preview.errorText, S.preview.progress, S.applyOp.errorText, S.applyOp.progress, S.scan.errorText, S.scan.progress,
  ]);
}

function clearSelectionDefer() {
  if (S.selectionTimer) clearTimeout(S.selectionTimer);
  S.selectionTimer = null;
  S.selectionDeadline = 0;
  S.selectionRenderPending = false;
}

function render(force) {
  if (S.pointerDown) {
    S.renderPending = true;
    return;
  }
  const operationKey = operationRenderKey();
  if (!force && (actionInProgress || lastOperationRenderKey === operationKey) && selectionHoldsRepaint()) {
    S.renderPending = true;
    S.selectionRenderPending = true;
    if (!S.selectionTimer) {
      S.selectionDeadline = Date.now() + SELECTION_REPAINT_CAP_MS;
      S.selectionTimer = setTimeout(() => {
        S.selectionTimer = null;
        render(true);
      }, SELECTION_REPAINT_CAP_MS);
    }
    // Deferring markup must never defer authorization or an action's enabled
    // state. Operation transitions themselves bypass this branch entirely.
    if (document.getElementById('confirm-unmet-reasons')) syncConfirmReasons();
    syncActionControls(main);
    syncActionControls(dialogHost);
    return;
  }
  clearSelectionDefer();
  S.renderPending = false;
  paint();
  lastOperationRenderKey = operationKey;
}

function paint() {
  if (!permissionReadPending()) S.inlineNote = '';
  const key = renderScreenKey(S);
  const viewKey = renderViewKey(S, S.flow.current === 'apply' ? applyPhase() : '');
  const screenChanged = lastRenderKey !== key;
  const viewChanged = lastViewKey !== viewKey;
  const state = captureRenderState([main, dialogHost], document);
  const requestedFocus = S.focusId;
  const revealSelected = !!S.revealSelected;
  S.focusId = null;
  S.revealSelected = false;
  lastRenderKey = key;
  lastViewKey = viewKey;

  const scr = screenFor();
  if (S.fatal) {
    main.innerHTML = scr.html;
    S.announce = scr.announce;
    if (live) live.textContent = S.inlineNote || scr.announce;
    dialogHost.innerHTML = '';
    restoreRenderState(state, [main, dialogHost], document, {
      screenChanged, viewChanged, focusId: requestedFocus, revealSelected,
    });
    return;
  }
  const notices = [];
  if (S.banner) notices.push({ text: S.banner, kind: 'warn' });
  if (S.closeBlocked) notices.push({ text: S.closeBlocked, kind: 'bad' });
  if (S.inlineNote) notices.push({ text: S.inlineNote, kind: 'info', inlineNote: 'permission-read' });
  if (S.actionNotice) notices.push({ text: S.actionNotice, kind: 'info' });

  main.className = S.flow.current === 'build' ? 'shell__main shell__main--build' : 'shell__main';
  main.innerHTML = screens.withActions(actionView(), screens.renderStepBar(S.flow, { connecting: S.busyPhase === 'connecting' }, actionView()) + disconnectHtml() + screens.renderNotice({ items: notices }) + scr.html);
  S.announce = scr.announce;
  if (live) live.textContent = S.inlineNote || scr.announce;

  dialogHost.innerHTML = screens.withActions(actionView(), S.dialog
    ? S.dialog.tree
      ? screens.renderTreeDialog(
          Object.assign({}, S.dialog, {
            filterAt: S.dialog.pathIsDir === false ? parentPath(S.dialog.path || S.dialog.root) : S.dialog.path || S.dialog.root,
          })
        )
      : screens.renderBrowseDialog(S.dialog)
    : '');
  // Review item 20: while the browse dialog is up the app behind it is
  // inert — clicks and tab focus belong to the dialog until it closes.
  if (S.dialog) {
    main.setAttribute('inert', '');
    main.setAttribute('aria-hidden', 'true');
  } else {
    main.removeAttribute('inert');
    main.removeAttribute('aria-hidden');
  }

  restoreRenderState(state, [main, dialogHost], document, {
    screenChanged, viewChanged, focusId: requestedFocus, revealSelected,
  });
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
    reconcileSessionStatus();
    render();
  });
}

// renderAfterRun repaints a result and refreshes an already-open Logs view.
// When Logs is closed, invalidating loaded makes its next open fetch anew.
function renderAfterRun() {
  S.logs.loaded = false;
  if (!S.logs.open) { render(); return; }
  S.logs.seq++; // invalidate any pre-completion request still in flight
  S.logs.loading = false;
  refreshLogs();
}

async function loadExports() {
  const token = beginOp(S.ops, 'exports', { gen: S.sessionGen === null ? S.ops.gen : S.sessionGen });
  try {
    const res = await api.exports();
    if (!settleOp(S.ops, 'exports', token, 'done', res)) return;
    S.exports = (res && res.exports) || [];
    if (S.flow.current === 'connect' && !S.err) render();
    else syncActionControls(main);
  } catch (e) {
    settleOp(S.ops, 'exports', token, 'failed', e);
    reconcileSessionStatus();
    /* export discovery is optional; the field always accepts a typed path */
  }
}

function finishDisconnected(applyRecord, teardownError) {
  noteDetachedGeneration(S.sessionGen);
  retireSessionStatusProbes();
  resetCancelState();
  clearRunErrors();
  S.proofInFlight = false;
  S.proofFlight = null;
  connectionEstablished(S.ops);
  if (applyRecord) S.ops.slots.apply = { ...applyRecord, phase: 'unknown' };
  endProof();
  invalidateBackendPreview();
  S.browse = initialBrowse(S.browse);
  S.build.accepted = null;
  S.build.savedPath = '';
  S.applyOp.shownResult = false;
  S.applyOp.progress = null;
  S.applyLast = null;
  S.acksStored = null;
  S.pendingExampleReads.clear();
  S.connectRes = null;
  S.sessionGen = null;
  S.tree = null;
  S.dialog = null;
  S.form.folder = '';
  S.form.wholeExport = false;
  S.form.excludesText = '';
  S.folderAttempted = false;
  S.flow = reduce(S.flow, { type: 'newSpec' });
  S.flow = reduce(S.flow, { type: 'disconnected' });
  S.disconnecting = false;
  S.disconnectPendingReason = '';
  S.actionReason = null;
  S.applyDisconnectUnknown = !!applyRecord;
  if (applyRecord) {
    S.flow = { ...S.flow, applyRunning: true, current: 'apply' };
    S.banner = teardownError ? 'Disconnected, but teardown reported an error.' : '';
  } else {
    S.banner = teardownError ? 'Disconnected, but teardown reported an error.' : 'Disconnected.';
  }
  S.actionNotice = teardownError || '';
  render();
}

async function doDisconnect() {
  if (S.disconnecting || S.connecting) return;
  if (S.arrowTimer) {
    clearTimeout(S.arrowTimer);
    S.arrowTimer = null;
  }
  const applyRecord = operation('apply').phase === 'running' || operation('apply').phase === 'unknown'
    ? { ...operation('apply') }
    : null;
  S.disconnecting = true;
  S.disconnectPendingReason = operationRunning('capture')
    ? 'Waiting for the capture to finish, then disconnecting.'
    : operationRunning('scan') || operationRunning('preview')
      ? 'Stopping the running scan, then disconnecting.'
      : 'Disconnecting…';
  S.actionReason = null;
  render();
  try {
    await api.disconnect();
  } catch (e) {
    const raw = (e && e.message) || String(e);
    if (raw === 'an apply is running; wait for it to finish') {
      S.disconnecting = false;
      S.disconnectPendingReason = '';
      S.actionReason = { id: 'disconnect', reason: raw };
      render();
      return;
    }
    // Drain/close errors happen after Go detached. Only the exact Apply refusal
    // proves preservation; every other failure disconnects explicitly.
    finishDisconnected(applyRecord, raw);
    return;
  }
  finishDisconnected(applyRecord, '');
}

async function doConnect() {
  if (S.connecting || S.disconnecting) return;
  // No folder gate here (design section 13.1): Connect needs only server,
  // export and identity; the folder to repair is validated on the Scan screen.
  if (!connectVm().canConnect) return;
  if (!auxGidsValid(S.form.gids)) {
    // cmdflags.ParseGIDList runs before Go detaches. Reject the same malformed
    // list here so an existing session, proof and operations are untouched.
    showError('connect', '--auth-gids: each entry must be a non-negative number');
    render();
    return;
  }
  const attempt = ++S.connectAttempt;
  const replacing = !!(S.flow.connected && S.connectRes);
  S.proofInFlight = false;
  S.proofFlight = null;
  const applyRefusalCouldPreserve = operation('apply').phase === 'running' || operation('apply').phase === 'unknown';
  if (!applyRefusalCouldPreserve) {
    clearRunErrors();
    // End the old UI proof at Connect start, not after the handshake. This also
    // cancels an arrow-settle timer before it can issue another old-proof read.
    endProof();
  }
  S.connecting = true;
  S.busyPhase = 'connecting';
  S.err = null;
  try {
    render();
    // Any reconnect must start the backend handshake fresh; the call is safe
    // to make with no session (InvalidatePreview never waits).
    await invalidateBackendPreview();
    if (S.connectAttempt !== attempt) return;
    const req = {
      transport: 'userspace',
      server: S.form.server.trim(),
      export: S.form.export.trim(),
      authUid: Number(normalizeCredentialToken(S.form.uid)),
      authGid: Number(normalizeCredentialToken(S.form.gid)),
    };
    const authGids = normalizeAuxGids(S.form.gids);
    if (authGids) req.authGids = authGids;
    const to = Number(S.form.rpcTimeoutMs);
    if (S.form.rpcTimeoutMs.trim() && isFinite(to) && to > 0) req.rpcTimeoutMs = to;
    const rb = Number(S.form.retryBudget);
    if (S.form.retryBudget.trim() && isFinite(rb) && rb > 0) req.retryBudget = rb;
    const rd = Number(S.form.retryBaseMs);
    if (S.form.retryBaseMs.trim() && isFinite(rd) && rd > 0) req.retryBaseMs = rd;
    const res = await api.connect(req);
    if (S.connectAttempt !== attempt) return;
    S.banner = '';
    clearCloseBlocked();
    // Commit is the ownership boundary: a Stop started while the replacement
    // reply was outstanding cannot gate operations of the committed session.
    noteDetachedGeneration(S.sessionGen);
    retireSessionStatusProbes();
    resetCancelState();
    retireAll(S.ops, 'replaced by a committed Connect');
    connectionEstablished(S.ops);
    S.applyDisconnectUnknown = false;
    S.dialog = null;
    S.inputRev++;
    S.browse = initialBrowse(S.browse);
    S.testFolderInput = S.browse.lastDir || '';
    S.testFolderConfirmed = null;
    S.form.folder = '';
    S.form.wholeExport = false;
    S.form.excludesText = '';
    S.folderAttempted = false;
    S.build.accepted = null;
    S.build.savedPath = '';
    S.applyOp.shownResult = false;
    S.applyLast = null;
    S.acksStored = null;
    S.finished = false;
    // A capture from the old connection must not land on the new session's
    // screen (and the frozen fields unlock with the new connection).
    discardPendingBuild();
    // Item 13: remember the generation this session installed under; later
    // session:lost events for an OLDER generation are stale teardowns.
    S.sessionGen = res && typeof res.gen === 'number' ? res.gen : null;
    S.connectRes = res || { warnings: [] };
    S.tree = null;
    // Design section 13.1: the connection carries server and export only.
    // Folder to repair and the test folder are separate later choices.
    S.flow = reduce(S.flow, {
      type: 'connected',
      server: req.server,
      export: req.export,
    });
    loadExports();
    if (S.flow.current === 'build') initBuildTree();
    render();
    flushPendingSessionLoss(S.sessionGen);
  } catch (e) {
    if (S.connectAttempt === attempt) {
      const raw = (e && e.message) || String(e);
      const preservesSession = raw === 'an apply is running; wait for it to finish' || raw.startsWith('--auth-gids:');
      if (replacing && !preservesSession) {
        // Go has already detached the old session before a replacement dial.
        // Fail closed except for the exact refusal that proves the old Apply
        // and its connection were left alone.
        retireAll(S.ops, 'connection replaced by a failed Connect');
        connectionEstablished(S.ops);
        endProof();
        S.browse = initialBrowse(S.browse);
        S.build.accepted = null;
        S.build.savedPath = '';
        S.connectRes = null;
        S.sessionGen = null;
        S.tree = null;
        S.applyOp.shownResult = false;
        S.pendingExampleReads.clear();
        S.flow = reduce(S.flow, { type: 'newSpec' });
        S.flow = reduce(S.flow, { type: 'disconnected' });
      }
      flushPendingSessionLoss(S.sessionGen);
      showError('connect', raw);
    }
  } finally {
    // A detached or superseded attempt owns none of the newer attempt's state.
    if (S.connectAttempt === attempt) {
      S.connecting = false;
      if (S.busyPhase === 'connecting') S.busyPhase = '';
      render();
    }
  }
}

// discardPendingBuild drops a read still in flight: its reply must not land a
// result the operator has moved past (Back mid-read, a lost or replaced
// session), so "Use this spec" can never take it. Bumping the launch token
// makes every older reply fail buildReplyIsCurrent; busy and the frozen
// request die with it so the fields unlock.
function discardPendingBuild() {
  retireOp(S.ops, 'capture', 'capture discarded');
  S.build.seq++;
  S.build.busy = false;
  S.build.frozen = null;
}

function dispatchBrowse(event) {
  S.browse = browseReduce(S.browse || initialBrowse(), event);
  if (event && (event.type === 'proofStarted' || event.type === 'proofEnded')) {
    if (S.arrowTimer) clearTimeout(S.arrowTimer);
    S.arrowTimer = null;
  }
  return S.browse;
}

function clearProofTimer() {
  if (S.proofTimer) clearTimeout(S.proofTimer);
  S.proofTimer = null;
}

function scheduleProofExpiry(at) {
  clearProofTimer();
  const generation = S.sessionGen;
  const deadline = at + 15 * 60 * 1000;
  const delay = Math.max(0, deadline - Date.now());
  S.proofTimer = setTimeout(() => {
    S.proofTimer = null;
    const proof = S.browse && S.browse.proof;
    if (!proof || proof.deadline !== deadline || proof.state !== 'proven' || generation !== S.sessionGen) return;
    dispatchBrowse({ type: 'proofExpired', attempt: proof.attempt });
    render();
  }, delay);
}

function endProof() {
  clearProofTimer();
  invalidateAcceptedSpec();
  S.pendingExampleReads.clear();
  S.inlineNote = '';
  dispatchBrowse({ type: 'proofEnded' });
}

function initBuildTree() {
  const root = (S.connectRes && S.connectRes.root) || (S.flow.target && S.flow.target.export) || '/';
  if (S.tree && S.tree.root === root) {
    loadBuildTreeDir(root);
    return;
  }
  S.tree = {
    root,
    path: root,
    pathIsDir: true,
    goToPath: root,
    filter: '',
    filterAt: root,
    nodes: {},
  };
  loadBuildTreeDir(root);
}

function buildTreeNode(path) {
  if (!S.tree) return null;
  const my = S.tree;
  if (!my.nodes[path]) {
    my.nodes[path] = { entries: null, expanded: path === my.root, loading: false, error: '', truncated: false, seq: 0 };
  }
  return my.nodes[path];
}

function loadBuildTreeDir(path) {
  const my = S.tree;
  if (!my || !pathWithinExport(my.root, path)) return;
  const n = buildTreeNode(path);
  if (!n || n.loading || n.entries) return;
  n.loading = true;
  n.error = '';
  const req = ++n.seq;
  api.listDir(path, 500).catch((e) => {
    if (S.tree !== my || my.nodes[path] !== n || n.seq !== req) return;
    reconcileSessionStatus();
    n.entries = null;
    n.loading = false;
    n.error = ((e && e.message) || 'could not list this folder');
  }).then((res) => {
    if (!n.error) {
      if (S.tree !== my || my.nodes[path] !== n || n.seq !== req) return;
      n.entries = ((res && res.entries) || []).map((e) => ({
        name: e.name,
        isDir: !!e.isDir,
        isSymlink: !!e.isSymlink,
        path: joinPath(path, e.name),
      }));
      n.truncated = !!(res && res.truncated);
      n.loading = false;
      if (S.browse && S.browse.selected && S.browse.selected.path === path && S.browse.selected.kind === 'dir') {
        S.selectedDirConfirmed = true;
        if (testFolderValue(S) === path) S.testFolderConfirmed = true;
      }
    }
  }).then(() => {
    if (S.flow.current === 'build') {
      render();
      filterTreeRows(main);
    }
  });
}

// readRetiresSpec compares every marked-path reply with the capture that owns
// authorization, never with the last panel read. Selection and sequence affect
// only panel placement: a reply remains authoritative for freshness while its
// proof attempt and connection generation still match the request.
function readRetiresSpec(attempt, generation, result) {
  const b = S.browse;
  if (!b || !result || b.proof.attempt !== attempt || S.sessionGen !== generation) return false;
  const accepted = S.build.accepted;
  if (acceptedSpecIsFresh()) {
    for (const which of ['dir', 'file']) {
      if (accepted[which] && accepted[which].path === result.path) {
        return !samePermissions(accepted[which], result);
      }
    }
  }
  const staged = b.staged;
  for (const which of ['dir', 'file']) {
    if (staged && staged[which] === result.path) {
      return !samePermissions(capturePermissions(staged, which), result);
    }
  }
  // Starting a new capture retires the old acceptance before its replacement
  // exists. Until BuildSpec returns a snapshot, a changed marked-path read
  // still retires that in-flight request; its own reply cannot mint authority.
  if (S.build.busy) {
    for (const which of ['dir', 'file']) {
      const example = b.examples[which];
      if (example && example.path === result.path && example.view) {
        return !samePermissions(example.view, result);
      }
    }
  }
  return false;
}

function readSelectedObject() {
  const b = S.browse;
  if (!b || !b.selected || b.proof.state !== 'proven') return;
  const seq = b.seq;
  const attempt = b.proof.attempt;
  const generation = S.sessionGen;
  const path = b.selected.path;
  let pendingToken = 0;
  if (isExamplePath(path)) {
    pendingToken = ++S.exampleReadSeq;
    S.pendingExampleReads.add(pendingToken);
  }
  const settlePending = () => {
    const settled = pendingToken && S.pendingExampleReads.delete(pendingToken);
    if (settled && !permissionReadPending()) {
      S.inlineNote = '';
      if (S.actionReason && S.actionReason.reason === PERMISSION_READ_PENDING_SENTENCE) S.actionReason = null;
      if (S.actionNotice === PERMISSION_READ_PENDING_SENTENCE) S.actionNotice = '';
    }
    return settled;
  };
  api.readObject(path).then((result) => {
    const settled = settlePending();
    if (generation !== S.sessionGen) return;
    if (readRetiresSpec(attempt, generation, result)) {
      exemplarEdited();
      if (S.flow.current === 'build' && S.flow.spec) showError('build', SPEC_STALE_SENTENCE);
    }
    dispatchBrowse({ type: 'readDone', seq, result });
    if (S.flow.current === 'build' || settled) render();
  }).catch((e) => {
    const settled = settlePending();
    if (generation !== S.sessionGen) return;
    reconcileSessionStatus();
    const raw = (e && e.message) || String(e);
    if (plainError(raw).sentence === 'Choose a test folder to show permissions') {
      // The backend refusal belongs to the proof under which this read was
      // issued. A newer proof may already have passed; an old read must not
      // end it. The sequence check still discards the stale panel result.
      if (S.browse && S.browse.proof.attempt === attempt) endProof();
    } else {
      dispatchBrowse({ type: 'readFailed', seq, error: raw });
    }
    if (S.flow.current === 'build' || settled) render();
  });
}

function selectBuildPath(path, kind, fromKeyboard, dirConfirmed) {
  if (!S.tree || kind === 'symlink') return;
  if (S.arrowTimer) clearTimeout(S.arrowTimer);
  S.arrowTimer = null;
  if (!permissionReadPending()) S.inlineNote = '';
  dispatchBrowse({ type: 'selected', path, kind });
  S.tree.path = path;
  S.tree.pathIsDir = kind === 'dir';
  S.tree.filterAt = kind === 'dir' ? path : parentPath(path);
  const selectedNode = kind === 'dir' ? buildTreeNode(path) : null;
  S.selectedDirConfirmed = kind === 'dir' && (dirConfirmed === true || !!(
    selectedNode && !selectedNode.loading && !selectedNode.error && Array.isArray(selectedNode.entries)
  ));
  if (kind === 'dir') {
    S.testFolderInput = path;
    S.testFolderConfirmed = S.selectedDirConfirmed;
  }
  S.focusId = 'row-' + encodeURIComponent(path);
  S.revealSelected = true;
  if (selectedNode) {
    selectedNode.expanded = true;
    loadBuildTreeDir(path);
  }
  if (fromKeyboard) {
    S.arrowTimer = setTimeout(() => {
      S.arrowTimer = null;
      readSelectedObject();
      if (!permissionReadPending() && S.inlineNote) {
        S.inlineNote = '';
        render();
      }
    }, ARROW_SETTLE_MS);
  } else {
    readSelectedObject();
  }
  render();
}

async function proveTestFolder(dir) {
  if (S.proofInFlight) {
    S.actionReason = { id: 'set-test-folder', reason: 'A proof is already running. Wait for it to finish.' };
    syncActionControls(main);
    return;
  }
  const target = String(dir === undefined ? testFolderValue(S) : dir);
  if (!target.trim()) {
    S.actionReason = { id: 'set-test-folder', reason: 'Enter or select a test folder first.' };
    render();
    return;
  }
  if (dir === undefined && S.testFolderConfirmed === false) {
    S.actionReason = { id: 'set-test-folder', reason: 'Select a folder first.' };
    render();
    return;
  }
  S.proofInFlight = true;
  // Every replacement submission retires the old UI proof immediately,
  // including empty and padded values. ProveReads then does the same at the
  // backend before it rejects the value, so neither side keeps read authority.
  endProof();
  S.testFolderInput = target;
  if (S.tree) S.tree.goToPath = target;
  // A new proof ends all earlier reads immediately. A capture already in
  // flight still completes: its comparison sees the null baseline and stages.
  dispatchBrowse({ type: 'proofStarted', dir: target });
  const attempt = S.browse.proof.attempt;
  const generation = S.sessionGen;
  const flight = { attempt, generation };
  S.proofFlight = flight;
  render();
  try {
    await api.proveReads(target);
    if (generation !== S.sessionGen) return;
    const provenAt = Date.now();
    dispatchBrowse({ type: 'proofPassed', dir: target, attempt, at: provenAt });
    if (S.browse.proof.state === 'proven' && S.browse.proof.attempt === attempt) {
      scheduleProofExpiry(provenAt);
      readSelectedObject();
    }
  } catch (e) {
    if (generation !== S.sessionGen) return;
    reconcileSessionStatus();
    dispatchBrowse({ type: 'proofFailed', dir: target, attempt, error: (e && e.message) || String(e) });
  } finally {
    if (S.proofFlight === flight) {
      S.proofInFlight = false;
      S.proofFlight = null;
    }
  }
  render();
}

function visibleBuildEntries() {
  const out = [];
  const walk = (path) => {
    if (!S.tree) return;
    const n = S.tree.nodes[path];
    if (!n || !Array.isArray(n.entries)) return;
    let entries = n.entries;
    entries = entries.filter((e) => treeRowMatches(S.tree, e.path));
    for (const e of entries) {
      const kind = e.isSymlink ? 'symlink' : e.isDir ? 'dir' : 'file';
      if (kind !== 'symlink') out.push({ path: e.path, kind });
      if (kind === 'dir') {
        const child = S.tree.nodes[e.path];
        if (child && child.expanded) walk(e.path);
      }
    }
  };
  if (S.tree) walk(S.tree.root);
  return out;
}

function moveBuildSelection(delta) {
  const entries = visibleBuildEntries();
  if (!entries.length) return;
  const selected = S.browse.selected ? S.browse.selected.path : '';
  let index = entries.findIndex((e) => e.path === selected);
  if (index < 0) index = delta > 0 ? 0 : entries.length - 1;
  else index = Math.max(0, Math.min(entries.length - 1, index + delta));
  selectBuildPath(entries[index].path, entries[index].kind, true, true);
}

function markExample(which) {
  const type = which === 'dir' ? 'useForFolders' : 'useForFiles';
  const before = S.browse.examples[which];
  dispatchBrowse({ type });
  if (S.browse.examples[which] !== before) exemplarEdited();
  render();
}

function acceptBuiltSpec(build) {
  const examples = S.browse.examples;
  S.scanEdit = false;
  S.inlineNote = '';
  S.flow = reduce(S.flow, {
    type: 'specBuilt',
    specYaml: build.yaml || '',
    exemplar: { dir: build.dir || examples.dir.path, file: build.file || examples.file.path },
  });
  S.build.accepted = {
    revision: S.build.revision,
    dir: {
      path: build.dir || examples.dir.path,
      ...capturePermissions(build, 'dir'),
    },
    file: {
      path: build.file || examples.file.path,
      ...capturePermissions(build, 'file'),
    },
  };
  S.flow = reduce(S.flow, { type: 'enter', step: 'scan' });
  S.build.busy = false;
  S.build.frozen = null;
  S.err = null;
  render();
}

async function useOneScreenSpec() {
  if (S.build.busy) return;
  const staged = S.browse.staged;
  if (staged) {
    if (staged.error) return;
    // Acceptance consumes the decision. Back or a later panel read must never
    // reuse YAML from the capture the operator has already accepted.
    dispatchBrowse({ type: 'stageDropped' });
    acceptBuiltSpec(staged);
    return;
  }
  const examples = S.browse.examples;
  if (!examples.dir || !examples.file) return;
  const frozen = {
    dir: examples.dir.path,
    file: examples.file.path,
    probe: (S.browse.proof && S.browse.proof.dir) || S.browse.lastDir || S.testFolderInput,
  };
  const padded = [frozen.dir, frozen.file, frozen.probe].find((v) => v && hasPaddedSegment(v));
  if (padded !== undefined) {
    showError('build', PADDED_PATH_MESSAGE);
    render();
    return;
  }
  S.build.busy = true;
  S.build.savedPath = '';
  invalidateAcceptedSpec();
  S.flow = reduce(S.flow, { type: 'specChanged' });
  S.inputRev++;
  const seq = ++S.build.seq;
  const token = beginOp(S.ops, 'capture', { gen: S.sessionGen, inputRev: S.inputRev });
  const proofAttempt = S.browse.proof.attempt;
  S.build.reqGen = S.sessionGen;
  S.build.reqRev = S.inputRev;
  S.build.frozen = frozen;
  render();
  try {
    const build = await api.buildSpec({ folder: frozen.dir, file: frozen.file, probeDir: frozen.probe });
    if (!settleOp(S.ops, 'capture', token, 'done', build)) return;
    // A current launch always completes its busy state, even when an example
    // edit makes its RESULT stale. An older launch cannot clear a newer one's
    // busy flag; discardPendingBuild already retired that older launch.
    if (S.build.seq === seq) {
      S.build.busy = false;
      S.build.frozen = null;
    }
    if (!buildReplyIsCurrent(seq)) {
      render();
      return;
    }
    build.dir = frozen.dir;
    build.file = frozen.file;
    // Refusals and missed views both stage. In particular, proofEnded keeps
    // the marks but nulls their views, so an identical capture is still new
    // information the operator must see before accepting it.
    const changed = changedSinceViewed(S.browse.examples.dir, build, 'dir') ||
      changedSinceViewed(S.browse.examples.file, build, 'file');
    if (!build.refusal && !changed) {
      acceptBuiltSpec(build);
      return;
    }
    dispatchBrowse({ type: 'staged', build: Object.assign({}, build, { error: build.refusal || '' }) });
    render();
  } catch (e) {
    if (!settleOp(S.ops, 'capture', token, 'failed', e)) return;
    if (!buildReplyIsCurrent(seq)) return;
    reconcileSessionStatus();
    const raw = (e && e.message) || String(e);
    // The failed capture proof revokes the same browse proof that authorized
    // this launch. A stale reply must not end a newer proof or one on another
    // connection/input revision.
    if (buildReplyIsCurrent(seq) && S.browse && S.browse.proof.attempt === proofAttempt && isAuditProofFailure(e)) {
      dispatchBrowse({ type: 'proofEnded' });
    }
    S.build.busy = false;
    S.build.frozen = null;
    showError('build', raw);
    render();
  }
}

// buildReplyIsCurrent is the stale-capture guard: accept a read's reply only
// while it is still the newest launch (seq), on the same connection generation
// (reqGen — a reconnect or session loss replaced the session the read dialed),
// and under the same input revision it stamped (reqRev — a scope edit moved
// the tree out from under it).
function buildReplyIsCurrent(seq) {
  return S.build.seq === seq && S.build.reqGen === S.sessionGen && S.build.reqRev === S.inputRev;
}

async function doSaveSpec() {
  // Saving always prefers the staged capture now on screen, including an
  // audited refusal. The previously accepted spec is only the fallback.
  let yaml = '';
  const staged = S.browse && S.browse.staged;
  if (staged) yaml = staged.yaml || '';
  if (!yaml && S.flow.spec && S.flow.spec.specYaml) yaml = S.flow.spec.specYaml;
  if (!yaml) return;
  const token = beginOp(S.ops, 'save', { gen: S.sessionGen, inputRev: S.inputRev });
  try {
    const res = await api.saveSpec(yaml, 'permissionreset-spec.yaml');
    if (!settleOp(S.ops, 'save', token, 'done', res)) return;
    if (res && res.path) {
      S.build.savedPath = res.path;
      render();
    }
  } catch (e) {
    if (!settleOp(S.ops, 'save', token, 'failed', e)) return;
    showError('build', (e && e.message) || String(e));
    render();
  }
}

async function startScanCommon(asVerify) {
  if (refuseLaunchWhileWaiting()) return;
  if (operationRunning('scan')) return;
  if (operationRunning('preview') || operationRunning('apply')) return;
  if (refusePendingPermissionRead()) return;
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
  S.folderAttempted = true;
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
  const generation = S.sessionGen;
  const token = beginOp(S.ops, 'scan', { inputRev: S.inputRev, mode: asVerify ? 'verify' : 'scan' });
  S.scan.progress = null;
  (asVerify ? S.verify : S.scan).errorText = '';
  S.scan.saveError = '';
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
    verify: !!asVerify,
  };
  if (isMock) req.total = 315; // mock-only knob: a short walk to watch
  const invalidationReady = !S.invalidating || await waitForInvalidation('scan', token);
  if (!invalidationReady || !launchCanDispatch('scan', token, generation)) {
    abandonUndispatchedLaunch('scan', token);
    return;
  }
  api.startScan(req).then((res) => {
    const launch = launchReply(S.ops, 'scan', token, res);
    if (!launch.accepted) return;
    for (const event of launch.events) {
      if (event && event.report) handleScanDone(event);
      else handleScanProgress(event);
    }
    if (!launch.events.length) render();
    retryPendingCancel('scan', token);
  }).catch((e) => {
    if (!launchReply(S.ops, 'scan', token, e).accepted) return;
    const raw = (e && e.message) || String(e);
    if (isStartCancellation(raw)) {
      handleStartCancellation(asVerify ? 'verify' : 'scan', e);
      return;
    }
    reconcileSessionStatus();
    const stage = asVerify ? 'verify' : 'scan';
    if (S.flow.current === stage) showError(stage, raw, { folderCheck: true, verify: asVerify });
    else (asVerify ? S.verify : S.scan).errorText = raw; // keep an offscreen refusal attached to its run
    render();
  });
  render();
}

function beginCancelCall() {
  S.cancelCalls++;
  syncActionControls(main);
  return S.cancelGeneration;
}

function endCancelCall(generation) {
  if (generation !== S.cancelGeneration) return;
  S.cancelCalls = Math.max(0, S.cancelCalls - 1);
  syncActionControls(main);
}

function resetCancelState() {
  S.cancelGeneration++;
  S.cancelCalls = 0;
  operation('scan').cancelling = false;
  operation('preview').cancelling = false;
  syncActionControls(main);
}

async function cancelOperation(name, token, id) {
  const generation = beginCancelCall();
  try {
    await api.cancelScan(id);
  } catch (e) {
    // A Done racing the cancel owns the verdict. Its settlement also seals the
    // operation token, so the later cancel reply cannot repaint or clear a
    // replacement operation's independent cancelling flag.
  } finally {
    endCancelCall(generation);
  }
  if (finishCancel(S.ops, name, token)) render();
}

async function cancelPreflightOperation(generation) {
  const cancelGeneration = beginCancelCall();
  try {
    await api.cancelScanForGeneration(generation);
  } catch (e) {
    // A pre-dispatch refusal (including "no scan is running") does not clear
    // slot.cancelling. The launch reply retries with its concrete id.
  } finally {
    endCancelCall(cancelGeneration);
  }
}

function retryPendingCancel(name, token) {
  const slot = operation(name);
  if (slot.token !== token || slot.phase !== 'running' || !slot.cancelling) return;
  if (slot.backendId === null || slot.backendId === undefined) {
    // Exactly one Scan/Preview launch can be outstanding. Its preflight Stop is
    // fenced to the generation current at the click; a known id never uses this
    // generation-scoped legacy path.
    cancelPreflightOperation(S.sessionGen);
    return;
  }
  cancelOperation(name, token, slot.backendId);
}

function doCancel() {
  if (S.connecting) {
    S.actionNotice = CONNECT_PENDING_WAIT;
    render();
    return;
  }
  const name = operationRunning('scan') ? 'scan' : operationRunning('preview') ? 'preview' : null;
  if (!name) return;
  const token = operation(name).token;
  if (!beginCancel(S.ops, name, token)) return;
  render();
  // A launch whose reply has not arrived has no id yet: legacy cancellation
  // reaches its StatDir preflight. Its launch reply falls back to the concrete
  // id when the unscoped call reports that nothing was running yet.
  retryPendingCancel(name, token);
}

async function launchPreview() {
  if (refuseLaunchWhileWaiting()) return;
  if (operationRunning('preview') || operationRunning('apply') || operationRunning('scan')) return;
  if (refusePendingPermissionRead()) return;
  if (S.flow.spec && !acceptedSpecIsFresh()) {
    showError('apply', SPEC_STALE_SENTENCE);
    render();
    return;
  }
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
  const generation = S.sessionGen;
  const token = beginOp(S.ops, 'preview', { inputRev: S.inputRev });
  S.preview.progress = null;
  S.preview.errorText = '';
  S.preview.expiresAt = 0;
  S.preview.retiredToken = 0;
  // Whole-export is canonical (scan-input folder == export after cleaning);
  // the backend re-derives the same fact from the scan's frozen root.
  const t = committedTarget();
  const whole = !!(t.export && t.folder && cleanPosix(t.folder) === cleanPosix(t.export));
  const invalidationReady = !S.invalidating || await waitForInvalidation('preview', token);
  if (!invalidationReady || !launchCanDispatch('preview', token, generation)) {
    abandonUndispatchedLaunch('preview', token);
    return;
  }
  api.previewApply({ wholeExport: whole })
    .then((res) => {
      const launch = launchReply(S.ops, 'preview', token, res);
      if (!launch.accepted) return;
      for (const event of launch.events) {
        if (event && event.report) handlePreviewDone(event);
        else handlePreviewProgress(event);
      }
      if (!launch.events.length) render();
      retryPendingCancel('preview', token);
    })
    .catch((e) => {
      if (!launchReply(S.ops, 'preview', token, e).accepted) return;
      if (isStartCancellation((e && e.message) || String(e))) {
        handleStartCancellation('preview', e);
        return;
      }
      reconcileSessionStatus();
      if (S.flow.current === 'apply') showError('apply', (e && e.message) || String(e));
      else S.preview.errorText = (e && e.message) || String(e);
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
  invalidateBackendPreview();
  render();
}

function doApplyNow() {
  if (refuseLaunchWhileWaiting()) return;
  if (refusePendingPermissionRead()) return;
  if (S.flow.spec && !acceptedSpecIsFresh()) {
    showError('apply', SPEC_STALE_SENTENCE);
    render();
    return;
  }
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
  S.finished = false;
  S.flow = reduce(S.flow, { type: 'applyStarted' });
  const token = beginOp(S.ops, 'apply', { inputRev: S.inputRev });
  S.applyOp.shownResult = false;
  S.applyOp.progress = null;
  S.applyOp.errorText = '';
  S.applyOp.saveError = '';
  api.startApply({
    previewId: p.previewId,
    ackRecovery: !!acks.ackRecovery,
    ackCanary: !!acks.ackCanary,
    ackWholeExport: !!acks.ackWholeExport,
  })
    .then((res) => {
      const launch = launchReply(S.ops, 'apply', token, res);
      if (!launch.accepted) return;
      if (S.closeBlockedPending) {
        const pending = S.closeBlockedPending;
        S.closeBlockedPending = null;
        handleCloseBlocked(pending);
      }
      for (const event of launch.events) {
        if (event && event.report) handleApplyDone(event);
        else handleApplyProgress(event);
      }
      if (!launch.events.length) render();
    })
    .catch((e) => {
      if (!launchReply(S.ops, 'apply', token, e).accepted) return;
      clearCloseBlocked();
      reconcileSessionStatus();
      // Item 10: a REFUSED launch (lock contention, expiry, stale id) ends
      // the run before it began: clear the running flags (flow too — the
      // step bar must not keep claiming an apply is in flight), route back
      // to Preview with the plain error, and drop the id at the backend so
      // the operator starts from a clean handshake.
      S.flow = reduce(S.flow, { type: 'applyFailed' });
      S.applySub = 'summary';
      S.preview.errorText = plainError((e && e.message) || String(e)).sentence;
      invalidateBackendPreview();
      render();
    });
  render();
}

function enterApplyFresh() {
  S.scanEdit = false;
  S.inlineNote = '';
  S.flow = reduce(S.flow, { type: 'enter', step: 'apply' });
  S.applySub = 'summary';
  if (canPreview(S.flow)) launchPreview();
  else S.applyOp.shownResult = !!S.flow.apply;
  render();
}

function startNewSpec() {
  if (anyOperationRunning() || !S.flow.connected) return;
  S.inputRev++;
    S.folderAttempted = false;
  S.finished = false;
  S.build.accepted = null;
  S.build.savedPath = '';
  S.applyOp.shownResult = false;
  S.pendingExampleReads.clear();
  invalidateBackendPreview();
  dispatchBrowse({ type: 'newSpec' });
  S.flow = reduce(S.flow, { type: 'newSpec' });
  initBuildTree();
  render();
}

function doBack(to) {
  if (!canEnter(S.flow, to)) {
    const candidates = S.flow.current === 'scan'
      ? ['apply', 'build', 'connect']
      : S.flow.current === 'verify'
        ? ['apply', 'scan', 'connect']
        : ['scan', 'build', 'connect'];
    const fallback = candidates.find((step) => step !== S.flow.current && canEnter(S.flow, step));
    if (!fallback) return;
    to = fallback;
  }
  S.scanEdit = false;
  S.inlineNote = '';
  S.err = null;
  // Back mid-read discards the pending read (stale-capture review): the
  // operator has left the screen that result belongs to, so its reply must
  // not land a result "Use this spec" could take on the way back.
  if (S.build.busy) discardPendingBuild();
  // Leaving either Confirm or an in-flight Preview retires authorization. The
  // backend revision check prevents an offscreen finish from minting a new id.
  const dropId = S.flow.current === 'apply' && (S.flow.preview || operationRunning('preview')) && to !== 'apply';
  S.flow = reduce(S.flow, { type: 'back', to });
  if (dropId) {
    invalidateBackendPreview();
    // Retire authorization, not the operation record. Go still owns its slot
    // until Done/failure, so the operation keeps running in the UI while this
    // token alone suppresses every late id and deadline.
    if (operationRunning('preview')) S.preview.retiredToken = operation('preview').token;
  }
  if (to !== 'apply') S.applySub = 'summary';
  if (to === 'apply') S.applyOp.shownResult = !!S.flow.apply;
  if (to === 'build') initBuildTree();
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

// handleStartCancellation presents a cancelled preflight through the existing
// cancelled-run result, never the generic error screen. Preview has no result
// verdict for "stopped before the walk", so its stop uses that same Scan state;
// only an offscreen completion leaves an already-chosen step alone.
function handleStartCancellation(stage, payload) {
  const operationName = stage === 'preview' ? 'preview' : 'scan';
  const slot = operation(operationName);
  const stale = slot.inputRev !== S.inputRev || (stage === 'preview' && S.preview.retiredToken === slot.token);
  settleOp(S.ops, operationName, slot.token, 'canceled', payload);
  if (stale) {
    // Same stale-result signal as a normal Done: an edit before the launch
    // reply already discarded this run. Release the busy operation and check
    // the session, but publish no result and clear no unrelated error.
    render();
    reconcileSessionStatus();
    return;
  }
  const report = {
    verdict: 'cancelled', complete: false,
    preflightCancelled: stage !== 'preview', previewStopped: stage === 'preview',
    counts: { enumerated: 0 }, warnings: [], problems: [],
  };
  const returnToScan = stage === 'preview' && S.flow.current === 'apply';
  S.scan.progress = null;
  const errorStage = stage === 'preview' ? 'apply' : stage;
  if (S.err && S.err.stage === errorStage) S.err = null;
  S.finished = false;
  if (stage === 'preview') {
    S.preview.progress = null;
    S.preview.errorText = '';
    S.preview.expiresAt = 0;
    S.preview.retiredToken = 0;
    S.applySub = 'summary';
    S.acksStored = null;
    S.applyOp.shownResult = false;
  } else {
    (stage === 'verify' ? S.verify : S.scan).errorText = '';
  }
  S.flow = reduce(S.flow, { type: stage === 'verify' ? 'verifyDone' : 'scanDone', report });
  if (returnToScan) S.flow = { ...S.flow, current: 'scan' };
  renderAfterRun();
  // The backend may have coalesced a real StatDir failure with the caller's
  // cancellation. Status, not that potentially false error result, decides
  // whether the already-gone session must still disconnect the UI.
  reconcileSessionStatus();
}

function handleScanDone(d) {
  if (opEvent(S.ops, 'scan', d) !== 'accept') return;
  const slot = operation('scan');
  const asVerify = slot.mode === 'verify';
  const stale = slot.inputRev !== S.inputRev;
  if (stale) {
    settleOp(S.ops, 'scan', slot.token, 'canceled', d);
    (asVerify ? S.verify : S.scan).errorText = 'The scope changed while the scan was running; its result does not describe the current target.';
    render();
    return;
  }
  settleOp(S.ops, 'scan', slot.token, d && d.report && d.report.verdict === 'cancelled' ? 'canceled' : 'done', d);
  (asVerify ? S.verify : S.scan).errorText = (d && d.error) || '';
  S.scan.saveError = (d && d.saveError) || '';
  S.finished = false;
  S.flow = reduce(S.flow, { type: asVerify ? 'verifyDone' : 'scanDone', report: d ? d.report : null });
  renderAfterRun();
}

function handleScanProgress(p) {
  if (opEvent(S.ops, 'scan', p) !== 'accept' || operation('scan').inputRev !== S.inputRev) return;
  S.scan.progress = p;
  render();
}
onScanProgress(handleScanProgress);
onScanDone(handleScanDone);

function handlePreviewDone(d) {
  if (opEvent(S.ops, 'preview', d) !== 'accept') return;
  const slot = operation('preview');
  const retired = S.preview.retiredToken === slot.token;
  const stale = slot.inputRev !== S.inputRev;
  if (isStartCancellation(d && d.error)) {
    if (retired || stale) {
      // A token the operator already left, or an input tree that has moved,
      // gets only its operation settlement: no stop result may overwrite the
      // newly chosen step or the superseding spec's state.
      settleOp(S.ops, 'preview', slot.token, 'canceled', d);
      render();
      reconcileSessionStatus();
      return;
    }
    handleStartCancellation('preview', d);
    return;
  }
  S.preview.retiredToken = 0;
  if (stale) {
    settleOp(S.ops, 'preview', slot.token, 'canceled', d);
    S.preview.errorText = 'The scope changed while the preview was running; it authorized nothing.';
    S.preview.expiresAt = 0;
    render();
    return;
  }
  settleOp(S.ops, 'preview', slot.token, d && d.error ? 'failed' : 'done', d);
  S.preview.errorText = retired ? '' : (d && d.error) || '';
  // Item 9: the countdown starts from the BACKEND's instant, not a local
  // guess at the TTL.
  const expMs = !retired && d && d.previewId && d.expiresAt ? new Date(d.expiresAt).getTime() : 0;
  S.preview.expiresAt = isFinite(expMs) ? expMs : 0;
  S.acksStored = null; // acknowledgements are fresh per preview id
  S.applySub = 'summary';
  S.flow = reduce(S.flow, {
    type: 'previewDone',
    previewId: retired ? '' : (d && d.previewId) || '',
    report: d ? d.report : null,
    differedAtLastScan: d ? d.differedAtLastScan : null,
    excludes: d ? d.excludes : null,
    expiresAt: d ? d.expiresAt : '',
  });
  renderAfterRun();
}

function handlePreviewProgress(p) {
  if (opEvent(S.ops, 'preview', p) !== 'accept' || operation('preview').inputRev !== S.inputRev) return;
  S.preview.progress = p;
  render();
}
onApplyPreviewProgress(handlePreviewProgress);
onApplyPreviewDone(handlePreviewDone);

function handleApplyProgress(p) {
  if (!operationRunning('apply') || opEvent(S.ops, 'apply', p) !== 'accept') return;
  S.applyOp.progress = p;
  render();
}
onApplyProgress(handleApplyProgress);

function handleApplyDone(d) {
  if (opEvent(S.ops, 'apply', d) !== 'accept') return;
  const slot = operation('apply');
  const historical = slot.phase === 'unknown';
  settleOp(S.ops, 'apply', slot.token, d && d.error ? 'failed' : 'done', d);
  S.applyOp.errorText = (d && d.error) || '';
  S.applyOp.saveError = (d && d.saveError) || '';
  S.applyOp.shownResult = true;
  S.applyDisconnectUnknown = false;
  clearCloseBlocked();
  S.flow = reduce(S.flow, { type: 'applyDone', report: d ? d.report : null, historical });
  renderAfterRun();
}
onApplyDone(handleApplyDone);

const sessionStatusProbes = new Map();

function retireSessionStatusProbes() {
  sessionStatusProbes.clear();
}

// reconcileSessionStatus covers a missed session:lost event: window focus and
// session-dependent failures ask the backend directly. Each connection owns an
// independent in-flight record, so an old held probe cannot block a new session
// and can settle only its own queue. A disconnected result reuses the exact
// event handler so proof, operations and Apply-outcome handling cannot diverge.
async function reconcileSessionStatus() {
  if (!S.flow.connected || S.connecting || !S.connectRes) return;
  const generation = S.sessionGen;
  let probe = sessionStatusProbes.get(generation);
  if (!probe) {
    probe = { inFlight: false, queued: false };
    sessionStatusProbes.set(generation, probe);
  }
  if (probe.inFlight) {
    probe.queued = true;
    return;
  }
  probe.inFlight = true;
  try {
    const status = await api.sessionStatus();
    if (sessionStatusProbes.get(generation) !== probe) return;
    if (!status || !S.flow.connected || generation !== S.sessionGen) return;
    if (status.connected === false) {
      handleSessionLost({ reason: 'The session is no longer connected.', gen: generation });
    }
  } catch (e) {
    // Missing bindings and status-call failures stay nonfatal: session:lost
    // remains the primary signal, and this probe must never invent a session.
  } finally {
    probe.inFlight = false;
    if (sessionStatusProbes.get(generation) !== probe) return;
    if (probe.queued && generation === S.sessionGen && S.flow.connected && !S.connecting) {
      probe.queued = false;
      reconcileSessionStatus();
    } else if (generation !== S.sessionGen || !probe.queued) {
      sessionStatusProbes.delete(generation);
    }
  }
}

function flushPendingSessionLoss(gen) {
  const pending = typeof gen === 'number' ? S.pendingSessionLosses.get(gen) : null;
  S.pendingSessionLosses.clear();
  if (!pending) return;
  S.connecting = false;
  if (S.busyPhase === 'connecting') S.busyPhase = '';
  handleSessionLost(pending);
}

function handleSessionLost(payload) {
  // session:lost carries {reason, gen} (Go SessionLostEvent). An event whose
  // generation is OLDER than the live session's belongs to a session a newer
  // Connect already replaced: its teardown must not clear THIS session's
  // screen (review item 13). Untagged events (older backend) still pass.
  const pl = payload && typeof payload === 'object' ? payload : { reason: String(payload || '') };
  if (S.connecting && typeof pl.gen === 'number') {
    // Connect's returned generation is the commit proof. Until it arrives a
    // loss cannot be matched safely to a live session, so retain it by id.
    S.pendingSessionLosses.set(pl.gen, pl);
    return;
  }
  if (typeof pl.gen === 'number') {
    // The floor survives Disconnect (sessionGen becomes null). An old loss at
    // or below it, or one for anything except the currently live generation,
    // cannot retire a replacement Connect or erase its completed screen.
    if (pl.gen <= S.sessionGenFloor) return;
    if (typeof S.sessionGen !== 'number' || pl.gen !== S.sessionGen) return;
  }
  noteDetachedGeneration(typeof pl.gen === 'number' ? pl.gen : S.sessionGen);
  retireSessionStatusProbes();
  S.pendingSessionLosses.clear();
  if (S.connecting) S.connectAttempt++; // retire only the attempt detached here
  S.connecting = false;
  if (S.busyPhase === 'connecting') S.busyPhase = '';
  const err = plainError(pl.reason || 'connection closed');
  S.banner = err.sentence + ' Your fields are still filled in; reconnect on the Connect screen.';
  S.err = null;
  clearCloseBlocked();
  resetCancelState();
  clearRunErrors();
  retireAll(S.ops, err.sentence);
  S.sessionGen = null;
  S.proofInFlight = false;
  S.proofFlight = null;
  S.dialog = null; // item 20: a dialog browsing a dead session has nothing left to list
  endProof();
  // A capture in flight dialed the dead session; retire its reply. The
  // reducer also clears panels, cached views and any staged comparison.
  S.scanEdit = false;
  discardPendingBuild();
  S.flow = reduce(S.flow, { type: 'sessionLost' });
  render();
}
onSessionLost(handleSessionLost);

function clearCloseBlocked() {
  S.closeBlocked = '';
  S.closeBlockedPending = null;
}

function handleCloseBlocked(payload) {
  // A refused close is meaningful only while that writer may still be active.
  // A tagged event can arrive before StartApply's reply: keep that one payload
  // until the reply either binds its id or proves the launch belonged elsewhere.
  const slot = operation('apply');
  if (slot.phase !== 'running' && slot.phase !== 'unknown') {
    S.closeBlockedPending = null;
    return;
  }
  const tagged = payload && typeof payload === 'object' && typeof payload.id === 'number';
  if (tagged && slot.backendId === null) {
    if (!S.closeBlockedPending || payload.id >= S.closeBlockedPending.id) {
      S.closeBlockedPending = { id: payload.id, reason: payload.reason };
    }
    return;
  }
  if (tagged && slot.backendId !== payload.id) return;
  const reason = payload && typeof payload === 'object' ? payload.reason : payload;
  const pl = plainError(reason || 'an apply is running');
  S.closeBlocked = pl.sentence + ' The window stays open until it finishes.';
  render();
}
onCloseBlocked(handleCloseBlocked);

function connectSpinnerActive() {
  return S.busyPhase === 'connecting' || !!S.connecting;
}

onBusy((phase) => {
  // Backend busy events carry no attempt id. While Connect is pending, only
  // its owning settlement or a session detach may change the Connect spinner.
  const wasActive = connectSpinnerActive();
  if (!S.connecting) S.busyPhase = phase || '';
  if (wasActive !== connectSpinnerActive()) render();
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
  'excludes-text': ['form', 'excludesText'],
};

function liveConnectGate() {
  // Item 7: every dependent keystroke recomputes the Connect gate (a full
  // re-render would drop the caret, so only the button changes here).
  // Design section 13.1: the folder field is not on this screen any more —
  // Connect opens on server, export and identity alone.
  const btn = main.querySelector('[data-action="connect"]');
  if (btn) btn.disabled = !actionState(actionView(), 'connect').enabled;
  syncActionControls(main);
}

// exemplarEdited is the single invalidation for moved examples and fresh
// reads that contradict their old capture. The old acceptance, downstream
// results, staged decision and any pending capture all die together; a reply
// already in flight is retired by the new input revision and build sequence.
function exemplarEdited() {
  // Invalidate the backend handshake before flow reduction clears the local
  // preview state. The backend revision also stops an in-flight scan or
  // preview from publishing fresh authorization for the contradicted capture.
  invalidateBackendPreview();
  S.inputRev++;
  invalidateAcceptedSpec();
  S.flow = reduce(S.flow, { type: 'specChanged' });
  dispatchBrowse({ type: 'stageDropped' });
  if (S.build.busy) discardPendingBuild();
}

function setTextIfChanged(node, text) {
  if (!node) return;
  const value = String(text || '');
  if (!('textContent' in node) || node.textContent !== value) node.textContent = value;
}

function setHtmlIfChanged(node, html) {
  if (!node) return;
  if (!('innerHTML' in node) || node.innerHTML !== html) node.innerHTML = html;
}

function setAttributeIfChanged(node, name, value) {
  if (!node || typeof node.getAttribute !== 'function') return;
  const text = String(value);
  if (node.getAttribute(name) !== text) node.setAttribute(name, text);
}

function removeAttributeIfPresent(node, name) {
  if (node && typeof node.getAttribute === 'function' && node.getAttribute(name) !== null) node.removeAttribute(name);
}

function syncActionControls(root) {
  if (!root) return;
  const buttons = root.querySelectorAll('[data-action]') || [];
  for (const button of buttons) {
    const action = button.dataset.action;
    const step = button.dataset.step;
    const id = actionId(action, { step });
    const wasDisabled = !!button.disabled;
    const state = actionState(actionView(), id, { step, disabled: wasDisabled });
    const reason = state.reason || '';
    if (wasDisabled === state.enabled) button.disabled = !state.enabled;
    const externalReasonId = typeof button.getAttribute === 'function' && button.getAttribute('data-reason-target');
    if (externalReasonId) {
      if (reason) setAttributeIfChanged(button, 'aria-describedby', externalReasonId);
      else removeAttributeIfPresent(button, 'aria-describedby');
      continue;
    }
    const reasonId = typeof button.getAttribute === 'function' && button.getAttribute('data-action-reason');
    if (reasonId) {
      const note = document.getElementById(reasonId);
      if (note) {
        setTextIfChanged(note, reason);
        if (reason) removeAttributeIfPresent(note, 'hidden');
        else setAttributeIfChanged(note, 'hidden', '');
      }
      if (reason) setAttributeIfChanged(button, 'aria-describedby', reasonId);
      else removeAttributeIfPresent(button, 'aria-describedby');
    }
  }
  // Off-screen operation settlement can synchronize controls without a full
  // repaint. Remember that synchronized state so a later selected-text repaint
  // does not mistake an old operation transition for a new one.
  lastOperationRenderKey = operationRenderKey();
}

function filterTreeRows(root) {
  const model = root === dialogHost ? S.dialog : S.tree;
  if (!model) return;
  const needle = String(model.filter || '').toLowerCase();
  const rows = root.querySelectorAll('[data-action="tree-select"]') || [];
  const visibleRows = [];
  for (const row of rows) {
    const matches = treeRowMatches(model, String(row.dataset.path || ''));
    row.hidden = !matches;
    if (matches) visibleRows.push(row);
    const container = typeof row.closest === 'function' ? row.closest('li') : null;
    if (container) container.hidden = !matches;
  }
  if (root === main) {
    const current = visibleRows.find((row) => row.getAttribute('tabindex') === '0');
    const activePath = current ? current.dataset.path : visibleRows.length ? visibleRows[0].dataset.path : '';
    for (const row of rows) setAttributeIfChanged(row, 'tabindex', row.dataset.path === activePath ? '0' : '-1');
    const twists = root.querySelectorAll('[data-action="tree-toggle"]') || [];
    for (const twist of twists) setAttributeIfChanged(twist, 'tabindex', twist.dataset.path === activePath ? '0' : '-1');
  }
  const emptyNotices = root.querySelectorAll('[data-tree-filter-empty]') || [];
  const filterAt = model.filterAt || (model.pathIsDir === false ? parentPath(model.path || model.root) : model.path || model.root);
  const anyMatch = Array.from(rows).some((row) => {
    const path = String(row.dataset.path || '');
    return parentPath(path) === filterAt && treeRowMatches(model, path);
  });
  for (const notice of emptyNotices) {
    const noticePath = typeof notice.getAttribute === 'function' ? notice.getAttribute('data-tree-filter-path') : '';
    notice.hidden = !needle || anyMatch || cleanPosix(noticePath || filterAt) !== cleanPosix(filterAt);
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
    fb.textContent = c.ok ? 'Folder looks well formed.' : S.folderAttempted ? c.message : 'Choose a folder to repair.';
    fb.className = c.ok ? 'field__msg is-ok' : S.folderAttempted ? 'field__msg is-bad' : 'field__hint';
    if (typeof fb.setAttribute === 'function') fb.setAttribute('class', fb.className);
  }
  const box = main.querySelector('[data-field="f-whole"]');
  if (box) {
    const checked = S.form.wholeExport && wholeExportAvailable(c);
    box.disabled = !wholeExportAvailable(c);
    box.checked = checked;
    if (checked) box.setAttribute('checked', '');
    else box.removeAttribute('checked');
  }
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
  syncActionControls(main);
}

// scopeField ids invalidate downstream results as the operator types
// (review item 1): a finished scan/preview describes the OLD scope.
// f-folder is the SCAN screen's own field now (design section 13.1): its
// edits reduce as folderChanged, which clears results but never the spec or
// the session.
const SCOPE_FIELDS = new Set(['f-folder', 'f-export', 'excludes-text']);

// Excludes edits invalidate model state on every input, but only a result,
// navigation choice or action that actually disappears requires a repaint.
function excludesViewSignature(flow) {
  const f = flow || {};
  return JSON.stringify([
    f.current,
    !!f.scan,
    !!f.scanAuthorized,
    canPreview(f),
    !!f.preview,
    !!f.previewReport,
    !!f.apply,
    !!f.verify,
    !!f.applyFinished,
  ]);
}

function updateScanCliText() {
  if (S.flow.current !== 'scan') return;
  const cli = cliBlock('scan', cliVm());
  const lines = main.querySelectorAll('[data-cli-shell]') || [];
  for (const line of lines) {
    const shell = typeof line.getAttribute === 'function' ? line.getAttribute('data-cli-shell') : '';
    if ((shell === 'posix' || shell === 'powershell') && line.textContent !== cli[shell]) {
      line.textContent = cli[shell];
    }
  }
}

function updateExcludesView(before) {
  // Extra excludes changes the visible command even when the logical view
  // stays mounted. Update only the two CLI text nodes, never the textarea.
  updateScanCliText();
  if (excludesViewSignature(S.flow) !== before) S.excludesRenderPending = true;
  if (!S.excludesRenderPending || S.excludesComposing) return;
  S.excludesRenderPending = false;
  setTimeout(render, 0);
}

function pointerPressed() {
  S.pointerDown = true;
  if (S.pointerTimer) clearTimeout(S.pointerTimer);
  S.pointerTimer = setTimeout(pointerReleased, 30000);
}
function pointerReleased() {
  if (S.pointerTimer) clearTimeout(S.pointerTimer);
  S.pointerTimer = null;
  S.pointerDown = false;
  if (S.selectionRenderPending) {
    const capExpired = S.selectionDeadline > 0 && Date.now() >= S.selectionDeadline;
    if (selectionHoldsRepaint() && !capExpired) return;
    clearSelectionDefer();
    if (capExpired) {
      render(true);
      return;
    }
  }
  if (S.renderPending && !S.renderFlushPending) {
    S.renderFlushPending = true;
    setTimeout(() => {
      S.renderFlushPending = false;
      if (S.renderPending) render();
    }, 0);
  }
}
// Async replies may land during a native pointer sequence. Keep the pressed
// node alive until mouseup/click/cancel (or a bounded safety timeout).
document.addEventListener('mousedown', pointerPressed, true);
document.addEventListener('mouseup', pointerReleased, true);
document.addEventListener('click', pointerReleased, true);
document.addEventListener('pointercancel', pointerReleased, true);
document.addEventListener('dragend', pointerReleased, true);
document.addEventListener('keydown', pointerReleased, true);
document.addEventListener('selectionchange', () => {
  if (!S.selectionRenderPending || selectionHoldsRepaint()) return;
  clearSelectionDefer();
  S.renderPending = true;
  if (!S.pointerDown) render(true);
}, true);
function selectionUserAction() {
  if (S.selectionRenderPending || S.renderPending) render(true);
}
function selectionKeyboardAction(ev) {
  const key = ev.key || '';
  if ((ev.ctrlKey || ev.metaKey) && (key.toLowerCase() === 'c' || key.toLowerCase() === 'a')) return false;
  if (ev.shiftKey && key.startsWith('Arrow')) return false;
  const target = ev.target && typeof ev.target.closest === 'function' ? ev.target.closest('[data-action]') : null;
  const action = target && target.dataset ? target.dataset.action : '';
  return key === 'Escape' ||
    ((key === 'Enter' || key === ' ') && !!target) ||
    (key.startsWith('Arrow') && (action === 'tree-select' || action === 'tree-toggle')) ||
    (key === 'Tab' && !ev.ctrlKey && !ev.metaKey && !ev.altKey);
}
// Input/change run after their target handlers, so the forced repaint contains
// the edit as well as the state that was waiting on the text selection.
document.addEventListener('input', selectionUserAction, false);
document.addEventListener('change', selectionUserAction, false);
document.addEventListener('click', (ev) => {
  const action = ev.target && typeof ev.target.closest === 'function' ? ev.target.closest('[data-action]') : null;
  actionInProgress = !!action;
}, true);
document.addEventListener('keydown', (ev) => {
  actionInProgress = selectionKeyboardAction(ev);
}, true);
document.addEventListener('click', (ev) => {
  const action = ev.target && typeof ev.target.closest === 'function' ? ev.target.closest('[data-action]') : null;
  actionInProgress = false;
  if (action) selectionUserAction();
}, false);
document.addEventListener('visibilitychange', () => {
  if (document.hidden) pointerReleased();
  else reconcileSessionStatus();
}, true);
if (typeof window.addEventListener === 'function') {
  window.addEventListener('focus', (ev) => {
    if (ev.target === window) reconcileSessionStatus();
  }, true);
  window.addEventListener('blur', (ev) => {
    if (ev.target === window || ev.target === ev.currentTarget) pointerReleased();
  }, true);
}
document.addEventListener('mousemove', (ev) => {
  if (ev.buttons === 0) pointerReleased();
}, true);
document.addEventListener('mouseenter', (ev) => {
  if (ev.buttons === 0) pointerReleased();
}, true);
document.addEventListener('pointermove', (ev) => {
  if (ev.buttons === 0) pointerReleased();
}, true);

function syncTestFolderDraftHint() {
  const note = document.getElementById('test-folder-draft-state');
  const proof = S.browse && S.browse.proof;
  if (!note || !proof) return;
  const differs = proof.state === 'proven' && proof.dir && cleanPosix(testFolderValue(S)) !== cleanPosix(proof.dir);
  setTextIfChanged(note, differs ? 'Field is not proven yet.' : '');
  if (differs) removeAttributeIfPresent(note, 'hidden');
  else setAttributeIfChanged(note, 'hidden', '');
}

main.addEventListener('input', (ev) => {
  S.actionNotice = '';
  const t = ev.target;
  if (!t || !t.dataset) return;
  if (t.id === 'test-folder') {
    S.testFolderInput = String(t.value || '');
    S.testFolderConfirmed = null;
    const field = main.querySelector('[id="test-folder"]');
    if (field && typeof field.setAttribute === 'function') field.setAttribute('value', S.testFolderInput);
    syncTestFolderDraftHint();
    syncActionControls(main);
    return;
  }
  if (t.id === 'build-tree-path') {
    if (S.tree) S.tree.goToPath = String(t.value || '');
    syncActionControls(main);
    return;
  }
  if (t.id === 'build-tree-filter') {
    if (S.tree) {
      S.tree.filter = String(t.value || '');
      const currentDir = S.tree.pathIsDir === false ? parentPath(S.tree.path || S.tree.root) : S.tree.path || S.tree.root;
      S.tree.filterAt = S.browse.selected && S.browse.selected.kind === 'dir'
        ? S.browse.selected.path
        : currentDir;
    }
    filterTreeRows(main);
    return;
  }
  const map = FIELD_MAP[t.id];
  if (map) {
    S[map[0]][map[1]] = t.value;
    if (t.id === 'f-server' || t.id === 'f-export' || t.id === 'f-uid' || t.id === 'f-gid') liveConnectGate();
    if (SCOPE_FIELDS.has(t.id)) {
      if (t.id === 'f-folder') folderInputChanged(); // model first (may untick whole-export)
      else {
        const before = t.id === 'excludes-text' ? excludesViewSignature(S.flow) : null;
        scopeChanged();
        if (t.id === 'excludes-text') updateExcludesView(before);
      }
    }
    if (t.id === 'f-folder') liveScanGate(); // then the display follows the model
    return;
  }
});

main.addEventListener('compositionstart', (ev) => {
  if (ev.target && ev.target.id === 'excludes-text') S.excludesComposing = true;
});

main.addEventListener('compositionend', (ev) => {
  if (!ev.target || ev.target.id !== 'excludes-text') return;
  S.excludesComposing = false;
  if (!S.excludesRenderPending) return;
  S.excludesRenderPending = false;
  setTimeout(render, 0);
});

function syncConfirmReasons() {
  const list = main.querySelector('[id="confirm-unmet-reasons"]');
  const p = S.flow.preview;
  if (!list || !p) return;
  const target = applyTarget();
  const wholeExportRoot = !!(target.export && target.folder && cleanPosix(target.folder) === cleanPosix(target.export));
  const acks = acksFor(S.acksStored, p.previewId);
  const state = confirmState({
    previewId: p.previewId,
    previewExpired: previewExpired(),
    ackRecovery: !!acks.ackRecovery,
    ackCanary: !!acks.ackCanary,
    wholeExportRoot,
    ackWholeExport: !!acks.ackWholeExport,
  });
  const html = state.reasons.map((reason) => '<li class="reasons__item">' + screens.esc(reason) + '</li>').join('');
  setHtmlIfChanged(list, html);
  if (state.reasons.length) removeAttributeIfPresent(list, 'hidden');
  else setAttributeIfChanged(list, 'hidden', '');
}

main.addEventListener('change', (ev) => {
  const t = ev.target;
  if (!t || !t.dataset) return;
  if (t.id === 'f-whole') {
    // The whole-export box is scan input (design section 13.1): ticking it
    // invalidates results like a folder edit does, and it only ever lights
    // when the folder IS the export root (wholeExportAvailable).
    S.form.wholeExport = !!t.checked;
    folderInputChanged();
    liveScanGate();
    syncActionControls(main);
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
    syncConfirmReasons();
    syncActionControls(main);
  }
});

function handleMainClick(ev) {
  const btn = ev.target && ev.target.closest ? ev.target.closest('[data-action]') : null;
  if (!btn) return;
  const action = btn.dataset.action;
  const step = btn.dataset.step;
  const id = actionId(action, { step });
  const authorization = actionState(actionView(), id, { step, disabled: !!btn.disabled });
  if (btn.disabled || !authorization.enabled || authorization.render === false) {
    if ((id === 'scan' || id === 'scan-again') && !folderCheck().ok) S.folderAttempted = true;
    if (previewExpired() && (id === 'apply-now' || id === 'continue-to-confirm')) {
      handlePreviewExpired();
      return;
    }
    const reason = authorization.reason || 'This action is not available.';
    S.actionReason = { id, reason };
    S.actionNotice = reason;
    if (reason === PERMISSION_READ_PENDING_SENTENCE) S.inlineNote = PERMISSION_READ_PENDING_SENTENCE;
    render();
    return;
  }
  S.actionReason = null;
  S.actionNotice = '';
  switch (action) {
    case 'connect': doConnect(); break;
    case 'disconnect': doDisconnect(); break;
    case 'save-spec': doSaveSpec(); break;
    case 'use-spec': useOneScreenSpec(); break;
    case 'set-test-folder': proveTestFolder(); break;
    case 'use-as-test-folder':
      if (S.browse.selected && S.browse.selected.kind === 'dir' && S.selectedDirConfirmed) proveTestFolder(S.browse.selected.path);
      break;
    case 'use-as-folder-example': markExample('dir'); break;
    case 'use-as-file-example': markExample('file'); break;
    case 'clear-example':
      dispatchBrowse({ type: 'clearExample', which: btn.dataset.which });
      exemplarEdited();
      render();
      break;
    case 'tree-open':
      if (S.tree) {
        const target = S.tree.goToPath || S.tree.root;
        if (pathWithinExport(S.tree.root, target)) selectBuildPath(target, 'dir', false, false);
      }
      break;
    case 'continue-scan':
      S.inlineNote = '';
      if (refusePendingPermissionRead()) break;
      if (S.build.busy) break; // item 3: no downstream action mid-rebuild
      S.scanEdit = false;
      S.flow = reduce(S.flow, { type: 'enter', step: 'scan' });
      S.err = null;
      render();
      break;
    case 'edit-folder':
      S.inlineNote = '';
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
      S.inlineNote = '';
      if (S.build.busy && (step === 'scan' || step === 'verify' || step === 'apply')) break; // item 3
      S.scanEdit = false;
      if (step === 'apply') enterApplyFresh();
      else if (step === 'scan') { S.flow = reduce(S.flow, { type: 'enter', step: 'scan' }); startScanCommon(false); }
      else if (step === 'build') { S.flow = reduce(S.flow, { type: 'enter', step: 'build' }); initBuildTree(); render(); }
      else if (step === 'verify') { S.flow = reduce(S.flow, { type: 'enter', step: 'verify' }); render(); }
      break;
    case 'enter-confirm':
      S.inlineNote = '';
      // Item 9: entering Confirm re-reads the deadline at the transition —
      // an id that aged out between screens never shows its confirm form.
      if (previewExpired()) { handlePreviewExpired(); break; }
      S.applySub = 'confirm';
      render();
      break;
    case 'apply-now': doApplyNow(); break;
    case 'new-spec': startNewSpec(); break;
    case 'back': if (step) doBack(step); break;
    case 'redo': doRedo(); break;
    case 'finish': S.finished = true; render(); break;
    case 'dismiss-error': S.err = null; render(); break;
    case 'open-runbook': api.openRunbook(); break;
    case 'tree-toggle':
      if (S.tree && btn.dataset.path) {
        const n = buildTreeNode(btn.dataset.path);
        n.expanded = !n.expanded;
        if (n.expanded) loadBuildTreeDir(btn.dataset.path);
        render();
      }
      break;
    case 'tree-select':
      selectBuildPath(btn.dataset.path, btn.dataset.kind || (btn.dataset.isdir === '1' ? 'dir' : 'file'), false, true);
      break;
    case 'tree-crumb':
      selectBuildPath(btn.dataset.path, 'dir', false, false);
      break;
    case 'browse': openBrowse(btn.dataset.fieldTarget); break;
    case 'browse-tree': openTree(); break;
    case 'logs-refresh': refreshLogs(); break;
    default:
      // Step-bar navigation deliberately shares Back: unlike to-step it never
      // launches Scan/Preview/Apply/Verify, and leaving Confirm invalidates the
      // pending preview id with the same acknowledgement rules as Back.
      if (action.startsWith('enter-') && step) doBack(step);
      break;
  }
}
main.addEventListener('click', handleMainClick);
// Native buttons activate from Enter and Space. The strict test DOM has no
// native default-action model, so route those keys through the exact click
// handler and prevent the browser's duplicate synthetic click as well.
main.addEventListener('keydown', (ev) => {
  if (ev.ctrlKey || ev.metaKey || ev.altKey) return;
  if (ev.key !== 'Enter' && ev.key !== ' ') return;
  const btn = ev.target && ev.target.closest ? ev.target.closest('[data-action]') : null;
  if (!btn || !btn.dataset.action || !btn.dataset.action.startsWith('enter-')) return;
  ev.preventDefault();
  handleMainClick({ target: btn });
});

// Details > Logs (design 13.3): opening the disclosure fetches the current
// lines; Refresh (data-action) always refetches. "toggle" does NOT
// bubble (unlike click), so the old bubble-phase listener never fired in a
// real browser — the disclosure is re-created by every render's innerHTML, so
// the durable option is the CAPTURE phase on the stable container: the event
// passes main on its way down to the details element, and the listener sees
// it before the element is ever replaced. Only the logs disclosure carries
// data-logs. Closing just records the state so a re-render does not silently
// pop it open again.
function closeLogs() {
  S.logs.open = false;
  S.logs.seq++; // invalidate every reply belonging to the closed disclosure
  S.logs.loading = false;
  render();
}

main.addEventListener('toggle', (ev) => {
  const d = ev.target;
  if (!d || !d.dataset || !('logs' in d.dataset)) return;
  const wasOpen = S.logs.open;
  const isOpen = !!d.open;
  if (isOpen === wasOpen) return; // a re-created open disclosure fires toggle too
  S.logs.open = isOpen;
  if (isOpen) {
    if (!S.logs.loading) refreshLogs();
  } else {
    closeLogs();
  }
}, true); // capture — a non-bubbling event is only seen this way (or on the element itself)

// The full-tree browser fills "the last-focused path field" (design 13.3):
// remember which of the path fields the operator touched last.
main.addEventListener('focusin', (ev) => {
  const id = ev.target && ev.target.id;
  if (PATH_FIELDS.indexOf(id) >= 0) S.lastPathField = id;
});
main.addEventListener('focusout', (ev) => {
  if (!ev.target || ev.target.id !== 'f-folder') return;
  if (!folderCheck().ok) S.folderAttempted = true;
  liveScanGate();
});

// ---------------------------------------------------------------------
// browse dialog (one-level list via listDir — not a tree; the default per Q7)
// ---------------------------------------------------------------------

async function refreshBrowse() {
  const my = S.dialog;
  if (!my) return;
  if (!pathWithinExport(my.root, my.path)) {
    my.loading = false;
    my.error = 'Choose a path inside the export.';
    render();
    return;
  }
  const generation = S.sessionGen;
  my.loading = true;
  my.error = '';
  const req = ++my.reqSeq; // item 19: only the newest navigation may land
  render(); // item 19: the loading state shows IMMEDIATELY on navigation
  try {
    const res = await api.listDir(my.path, 500);
    if (generation !== S.sessionGen || S.dialog !== my || my.reqSeq !== req) return; // closed, re-pointed, or superseded
    my.entries = ((res && res.entries) || []).map((e) => ({
      name: e.name,
      isDir: !!e.isDir,
      isSymlink: !!e.isSymlink,
      path: joinPath(my.path, e.name),
    }));
    my.truncated = !!(res && res.truncated);
    my.loading = false;
  } catch (e) {
    if (generation !== S.sessionGen || S.dialog !== my || my.reqSeq !== req) return;
    reconcileSessionStatus();
    my.loading = false;
    my.error = ((e && e.message) || 'could not list this folder');
  }
  render();
}

function openBrowse(fieldId) {
  if (S.flow.current !== 'scan' || fieldId !== 'f-folder') return;
  const val = S.form.folder;
  const root = cleanPosix((S.flow.target && S.flow.target.export) || S.form.export || '/');
  const candidate = val ? parentPath(String(val)) : root;
  const start = pathWithinExport(root, candidate) ? cleanPosix(candidate) : root;
  S.dialog = { field: fieldId, kind: 'folder', root, path: start, entries: [], truncated: false, loading: true, error: '', reqSeq: 0 };
  render();
  refreshBrowse();
}

// ---------------------------------------------------------------------
// Scan folder tree dialog (design 13.3). Build has its own permanent tree
// above; this dialog fills only Scan's f-folder field from exact listings.
// ---------------------------------------------------------------------

const PATH_FIELDS = ['f-folder'];

// Scan's dialog has exactly one destination, regardless of past focus.
function treeTargetField() {
  return 'f-folder';
}

// The dialog title states the field Choose will write.
const FIELD_LABEL = { 'f-folder': 'Folder to repair' };

function fieldValue(fieldId) {
  return fieldId === 'f-folder' ? S.form.folder : '';
}

function treeNodeAt(my, path) {
  if (!my.nodes) my.nodes = {};
  let n = my.nodes[path];
  if (!n) n = my.nodes[path] = { entries: null, expanded: false, loading: false, error: '', truncated: false, seq: 0 };
  return n;
}

function loadTreeDir(my, path) {
  if (!pathWithinExport(my.root, path)) return;
  const n = treeNodeAt(my, path);
  if (n.loading || n.entries) return;
  n.loading = true;
  n.error = '';
  const req = ++n.seq;
  const generation = S.sessionGen;
  render(); // the folder's own Loading line shows immediately (item 19)
  api.listDir(path, 500).catch((e) => {
    if (generation !== S.sessionGen || S.dialog !== my || my.nodes[path] !== n || n.seq !== req) return;
    reconcileSessionStatus();
    n.loading = false;
    n.error = ((e && e.message) || 'could not list this folder');
    render();
    filterTreeRows(dialogHost);
  }).then((res) => {
    if (n.error) return;
    if (generation !== S.sessionGen || S.dialog !== my || my.nodes[path] !== n || n.seq !== req) return; // closed/re-pointed/superseded
    n.entries = ((res && res.entries) || []).map((e) => ({
      name: e.name,
      isDir: !!e.isDir,
      isSymlink: !!e.isSymlink,
      path: joinPath(path, e.name),
    }));
    n.truncated = !!(res && res.truncated);
    n.loading = false;
    render();
    filterTreeRows(dialogHost);
  });
}

// expandChainTo marks every folder from the tree root down to target expanded
// and starts each listing (the lazy load is per folder).
function expandChainTo(my, target) {
  if (!pathWithinExport(my.root, target)) return;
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
  if (S.flow.current !== 'scan') return; // Build has its own permanent tree
  const fieldId = treeTargetField();
  const kind = 'folder';
  const val = fieldValue(fieldId);
  // Same starting rule as openBrowse: from the focused field's own parent,
  // else the connected export (f-folder) / the draft export.
  const root = cleanPosix((fieldId === 'f-folder' && S.flow.target && S.flow.target.export) || S.form.export || '/');
  const requested = val && pathWithinExport(root, String(val)) ? cleanPosix(String(val)) : root;
  const my = {
    tree: true,
    field: fieldId,
    kind,
    // Review round 2, item 5: the dialog says out loud which field Choose
    // will write ("Choosing a folder for: Probe folder").
    title: 'Choosing a ' + (kind === 'file' ? 'file' : 'folder') + ' for: ' + (FIELD_LABEL[fieldId] || 'path field'),
    root,
    path: requested,
    // A folder field's current value is a folder; the file field's typed
    // value is a file — Choose's rule follows this flag, never the field id.
    pathIsDir: true,
    filter: '',
    nodes: {},
    reqSeq: 0,
  };
  S.dialog = my;
  render();
  expandChainTo(my, my.path);
}

dialogHost.addEventListener('click', (ev) => {
  const btn = ev.target && ev.target.closest ? ev.target.closest('[data-action]') : null;
  if (!btn || btn.disabled) return;
  const my = S.dialog;
  if (!my) return;
  const action = btn.dataset.action;
  const actionPath = btn.dataset.path;
  if (action === 'browse-enter' && actionPath) {
    my.path = actionPath;
    refreshBrowse();
    return;
  }
  if (action === 'browse-up') {
    const directory = my.tree && my.pathIsDir === false ? parentPath(my.path) : my.path;
    const next = parentPath(directory);
    if (!pathWithinExport(my.root, next) || cleanPosix(next) === cleanPosix(directory)) return;
    if (my.tree) {
      my.path = cleanPosix(next);
      my.pathIsDir = true;
      my.filterAt = my.path;
      expandChainTo(my, my.path);
      render();
    } else {
      my.path = cleanPosix(next);
      refreshBrowse();
    }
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
    my.filterAt = my.pathIsDir ? my.path : parentPath(my.path);
    // Some pointer engines do not focus a button on click; keep its row key.
    S.focusId = btn.id || ('row-' + encodeURIComponent(actionPath));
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
    my.filterAt = my.path;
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
  if (!S.dialog || !id) return;
  S.dialog.focusKeep = id;
});

dialogHost.addEventListener('input', (ev) => {
  const t = ev.target;
  if (!t || !t.dataset || t.dataset.field !== 'tree-filter') return;
  if (!S.dialog || !S.dialog.tree) return;
  S.dialog.filter = String(t.value || '');
  filterTreeRows(dialogHost);
});

function closeBrowse() {
  const my = S.dialog;
  if (!my) return;
  S.dialog = null;
  S.focusId = my.tree ? 'browse-tree' : 'browse-' + my.field; // item 20: focus returns to the opener
  render();
}

function applyBrowseValue(path) {
  const my = S.dialog;
  if (!my) return;
  // Item 17: the chosen value is the listing's EXACT characters — Browse
  // writes back precisely what was pointed at.
  if (my.field === 'f-folder') {
    S.form.folder = path;
    folderInputChanged(); // a browse pick invalidates like a typed one
  }
  S.dialog = null;
  S.focusId = my.tree ? 'browse-tree' : 'browse-' + my.field;
  render();
}

document.addEventListener('keydown', (ev) => {
  if (S.dialog && ev.key === 'Tab') {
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
      const activeId = active && active.id;
      if (!dialogHost.contains(active)) {
        ev.preventDefault();
        first.focus();
      } else if (ev.shiftKey && activeId === first.id) {
        ev.preventDefault();
        last.focus();
      } else if (!ev.shiftKey && activeId === last.id) {
        ev.preventDefault();
        first.focus();
      }
    }
    return;
  }
  if (!S.dialog && S.flow.current === 'build' &&
      ev.target && ev.target.dataset &&
      (ev.target.dataset.action === 'tree-select' || ev.target.dataset.action === 'tree-toggle') &&
      typeof ev.target.closest === 'function' && ev.target.closest('.build-tree')) {
    if (ev.key === 'ArrowDown' || ev.key === 'ArrowRight') {
      ev.preventDefault();
      moveBuildSelection(1);
      return;
    }
    if (ev.key === 'ArrowUp' || ev.key === 'ArrowLeft') {
      ev.preventDefault();
      moveBuildSelection(-1);
      return;
    }
    if (ev.key === 'Enter' && S.browse.selected && S.browse.selected.kind === 'dir') {
      const path = S.browse.selected.path;
      const n = buildTreeNode(path);
      if (n) {
        n.expanded = true;
        loadBuildTreeDir(path);
        S.focusId = 'row-' + encodeURIComponent(path);
        render();
      }
      return;
    }
  }
  if (ev.key !== 'Escape') return;
  if (S.dialog) {
    closeBrowse(); // item 20: Escape closes the dialog and restores the opener
    return;
  }
  const open = main.querySelectorAll('details[open]');
  if (open.length) {
    const last = open[open.length - 1];
    if (last.dataset && 'logs' in last.dataset) {
      // The Logs disclosure's open state lives in S.logs (it must survive
      // re-renders); Escape closes it through the state, not just the DOM.
      closeLogs();
    } else {
      last.removeAttribute('open');
    }
  }
});

document.addEventListener('keydown', (ev) => {
  const isAction = selectionKeyboardAction(ev);
  actionInProgress = false;
  if (isAction) selectionUserAction();
}, false);

// A live preview id expires at the BACKEND's deadline (review item 9): this
// slow tick only keeps the confirm screen's disabled state honest between
// renders; every decision point (enter-confirm, apply-now) re-checks at its
// own instant.
setInterval(() => {
  const p = S.flow.preview;
  if (!p) {
    S.expiryShown = '';
    return;
  }
  if (p.previewId && S.preview.expiresAt > 0 && applyPhase() === 'confirm' && Date.now() > S.preview.expiresAt && S.expiryShown !== p.previewId) {
    S.expiryShown = p.previewId;
    render();
  }
}, 30000);

// ---------------------------------------------------------------------
// boot: restore the persisted reports as HISTORY only (never an unlock)
// ---------------------------------------------------------------------

async function boot() {
  if (S.fatal) return;
  const scanToken = beginOp(S.ops, 'history');
  try {
    const res = await api.lastScan();
    if (!settleOp(S.ops, 'history', scanToken, 'done', res)) return;
    if (res && res.found && !S.flow.scan) {
      S.flow = reduce(S.flow, { type: 'scanDone', report: res.report, historical: true });
    }
  } catch (e) {
    settleOp(S.ops, 'history', scanToken, 'failed', e);
  }
  if (operation('history').token !== scanToken || operation('history').phase === 'canceled') return;
  const applyToken = beginOp(S.ops, 'history');
  try {
    const resA = await api.lastApply();
    if (!settleOp(S.ops, 'history', applyToken, 'done', resA)) return;
    if (resA && resA.found && !S.flow.apply) {
      S.flow = reduce(S.flow, { type: 'applyDone', report: resA.report, historical: true });
      S.applyOp.shownResult = true;
    }
  } catch (e) {
    if (!settleOp(S.ops, 'history', applyToken, 'failed', e)) return;
  }
  render();
}

render();
if (!S.fatal) {
  loadExports();
  boot();
}
