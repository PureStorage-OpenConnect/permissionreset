// screens.mjs — every byte of markup the linear-flow app shows, as HTML
// strings. Pure: plain view-model objects in, strings out. No DOM, no window,
// no timers, so `node` can import every screen and assert its exact shape
// (see frontend_screens_test.go). app.js owns state and side effects; it
// assigns these strings to container.innerHTML.
//
// Rules this file keeps (docs/design-gui-linear-flow.md sections 3, 5, 10):
//   - EVERY interpolated value goes through esc(): server names, paths, spec
//     text, error details and warnings are all untrusted server/operator text
//     and must never reach the DOM as markup.
//   - Exactly one .btn--primary per screen (the apply-running screen is the
//     one honest exception: it has no action at all and says why).
//   - One headline, one plain sentence; everything longer lives behind a
//     collapsed "Details" disclosure.
//   - The step bar is an <ol> whose current step carries aria-current="step".
//   - Verdicts announce through a polite live region, and every tone carries
//     an icon AND a word — never colour alone.
//   - The screen heading is focusable (tabindex="-1") so app.js can move
//     focus to it after each render.

import { STEPS, stepStatus } from './flow.mjs';
import { scanHeadline, applyHeadline, previewSummary, warningsBlock } from './verdicts.mjs';
import { confirmState } from './apply-gate-ui.mjs';
import { cleanPosix } from './folder.mjs';
import { parseAce, modeText, rulesSummary } from './aclview.mjs';

// esc is the ONE escaping helper; every interpolation in this file uses it.
export function esc(v) {
  if (v === undefined || v === null) return '';
  return String(v)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function fmtInt(n) {
  const x = typeof n === 'number' && isFinite(n) ? Math.trunc(n) : 0;
  return x.toLocaleString('en-US');
}

// icon draws from the svg sprite in index.html; only ids this file uses are
// kept there.
function icon(name) {
  return (
    '<svg class="icon" width="15" height="15" aria-hidden="true" focusable="false">' +
    '<use href="#' + esc(name) + '"></use></svg>'
  );
}

function heading(text) {
  return '<h1 class="screen__title" id="screen-heading" tabindex="-1">' + esc(text) + '</h1>';
}

function screen(inner) {
  return '<section class="screen">' + inner + '</section>';
}

// toneMeta pairs each verdict tone with an icon and a word. Colour is never
// the only signal (design section 10, accessibility).
const TONE_META = {
  ok: { icon: 'i-check', word: 'OK' },
  warn: { icon: 'i-alert', word: 'Warning' },
  bad: { icon: 'i-alert', word: 'Attention' },
  neutral: { icon: 'i-refresh', word: 'Info' },
};

// verdictBlock draws the tone badge and the counts. The headline itself is the
// screen's <h1> (the design makes the verdict THE headline), and the one-line
// sentence is rendered next to it, so the block carries no duplicate text —
// just the icon+word tone marker and the counts with their scope labels.
function verdictBlock(head) {
  const tone = TONE_META[head.tone] ? head.tone : 'neutral';
  const meta = TONE_META[tone];
  const counts = head.counts && head.counts.length
    ? '<ul class="counts">' +
      head.counts
        .map((c) => '<li class="count"><span class="count__value">' + esc(fmtInt(c.value)) + '</span><span class="count__label">' + esc(c.label) + '</span></li>')
        .join('') +
      '</ul>'
    : '';
  return (
    '<div class="verdict verdict--' + tone + '">' +
    '<p class="verdict__head">' + icon(meta.icon) + '<span class="verdict__tone">' + esc(meta.word) + '</span></p>' +
    '<p class="verdict__line" aria-live="polite">' + esc(head.line) + '</p>' +
    counts +
    '</div>'
  );
}

// warningsList renders the ONE block every result screen shows (probe
// leftovers lead it under every verdict, green included — verdicts.warningsBlock
// keeps that ordering). Lines flagged warn get the warn class.
function warningsList(report, errorText) {
  const lines = warningsBlock(report, errorText);
  if (!lines.length) return '';
  const warnCount = lines.filter((l) => l.warn).length;
  const title = warnCount > 0 ? 'Warnings (' + warnCount + ')' : 'Notes from this run';
  return (
    '<section class="warnings"><h2 class="warnings__title">' + esc(title) + '</h2><ul class="warnings__list">' +
    lines
      .map((l) => '<li class="warnings__item' + (l.warn ? ' warnings__item--warn' : '') + '">' + esc(l.text) + '</li>')
      .join('') +
    '</ul></section>'
  );
}

function details(inner, label) {
  if (!inner) return '';
  return (
    '<details class="details"><summary class="details__summary">' + esc(label || 'Details') + '</summary>' +
    '<div class="details__body">' + inner + '</div></details>'
  );
}

// cliBlock is the CLI-equivalent line every screen carries behind Details,
// marked as an approximation (design section 12, Q8). cli.mjs renders BOTH
// supported shells under explicit labels (review item 24); there is no
// cmd.exe form. The single-command shape stays accepted for older callers.
function cliBlock(cli) {
  if (!cli) return '';
  if (!cli.posix && !cli.command) return '';
  const lines = cli.posix
    ? '<p class="cli__label">CLI equivalent — POSIX sh</p>' +
      '<pre class="cli__line">' + esc(cli.posix) + '</pre>' +
      '<p class="cli__label">CLI equivalent — PowerShell</p>' +
      '<pre class="cli__line">' + esc(cli.powershell || '') + '</pre>'
    : '<p class="cli__label">CLI equivalent</p>' + '<pre class="cli__line">' + esc(cli.command) + '</pre>';
  return (
    '<div class="cli">' +
    lines +
    '<p class="cli__note">' + esc(cli.note || 'Approximate. The app runs the same engine in-process; compare with --help.') + '</p>' +
    '</div>'
  );
}

function targetBlock(vm) {
  const t = vm.target || {};
  const excludes = (t.excludes || []).filter(Boolean);
  const row = (label, value) =>
    '<div class="target__row"><dt class="target__label">' + esc(label) + '</dt><dd class="target__value"><code>' + esc(value || '') + '</code></dd></div>';
  return (
    '<dl class="target">' +
    row('Server', t.server) +
    row('Export', t.export) +
    row('Folder', t.wholeExport ? t.export + ' (whole export)' : t.folder) +
    row('Excludes', excludes.length ? excludes.join(', ') : 'none') +
    '</dl>'
  );
}

function actionRow(items) {
  const html = items.filter(Boolean).join('');
  return html ? '<div class="actions">' + html + '</div>' : '';
}

function primary(label, action, disabled, attrs) {
  return (
    '<button type="button" class="btn btn--primary" data-action="' + esc(action) + '"' +
    (disabled ? ' disabled' : '') + (attrs || '') + '>' + esc(label) + '</button>'
  );
}

function ghost(label, action, attrs) {
  return '<button type="button" class="btn btn--ghost" data-action="' + esc(action) + '"' + (attrs || '') + '>' + esc(label) + '</button>';
}

function backBtn(to) {
  return ghost('Back', 'back', ' data-step="' + esc(to) + '"');
}

function notice(text, kind) {
  if (!text) return '';
  return '<div class="notice notice--' + esc(kind || 'info') + '" role="status">' + esc(text) + '</div>';
}

// renderNotice stacks the app-level banners (session lost, close blocked)
// above the step's own screen. vm.items: [{text, kind}]
export function renderNotice(vm) {
  const items = (vm && vm.items) || [];
  return items.filter((i) => i && i.text).map((i) => notice(i.text, i.kind)).join('');
}

export function renderStepBar(flowState) {
  const status = stepStatus(flowState);
  const items = STEPS.map(function (step, i) {
    const st = status[step.key] ? status[step.key].status : 'locked';
    const aria = st === 'current' ? ' aria-current="step"' : '';
    const mark = st === 'done' ? ' ' + icon('i-check') : '';
    const lockedWord = st === 'locked' ? '<span class="steps__locked">locked</span>' : '';
    return (
      '<li class="steps__item steps__item--' + esc(st) + '"' + aria + '>' +
      '<span class="steps__num">' + esc(i + 1) + '</span>' +
      '<span class="steps__label">' + esc(step.label) + '</span>' + mark + lockedWord +
      '</li>'
    );
  });
  return '<nav class="steps"><ol class="steps__list" aria-label="Progress">' + items.join('') + '</ol></nav>';
}

// ---------------------------------------------------------------------
// 1 Connect
// ---------------------------------------------------------------------

// connectResultBlock is the line a FINISHED connect leaves on the Connect
// screen (review item 25): the COMMITTED target, the effective identity the
// backend said it connected as, and the Connect result's warnings in the
// Warnings block style — never dropped.
function connectResultBlock(v) {
  if (!v.connected) return '';
  const warns = (v.warnings || []).filter(Boolean);
  const warn = warns.length
    ? '<section class="warnings"><h2 class="warnings__title">Warnings (' + warns.length + ')</h2><ul class="warnings__list">' +
      warns.map((w) => '<li class="warnings__item warnings__item--warn">' + esc(w) + '</li>').join('') +
      '</ul></section>'
    : '';
  return (
    '<p class="screen__line" id="connect-result">Connected to <code>' + esc(v.committedServer || '') +
    '</code> export <code>' + esc(v.committedExport || '') + '</code>. Running as ' +
    esc(v.identity || 'an identity the app could not name') + '.</p>' + warn
  );
}

// renderConnect draws server, export and identity only (design section 13.1):
// the folder to repair and the whole-export checkbox live on the Scan screen,
// so Connect needs no folder and the Connect button opens without one.
export function renderConnect(vm) {
  const v = vm || {};
  const fid = 'f-server';
  const busy = !!v.busy;
  // Review item 2: the inputs are frozen while the handshake runs, so the
  // operator cannot type a different target into a screen whose Connect
  // request is already in flight.
  const dis = busy ? ' disabled' : '';
  const exportsList = (v.exports || []).filter(Boolean);
  const dl = exportsList.length
    ? '<datalist id="export-options">' + exportsList.map((x) => '<option value="' + esc(x) + '"></option>').join('') + '</datalist>'
    : '';
  const field = (id, label, value, hint, attrs) =>
    '<div class="field">' +
    '<label class="field__label" for="' + esc(id) + '">' + esc(label) + '</label>' +
    '<input class="field__input" id="' + esc(id) + '" data-field="' + esc(id) + '" type="text" value="' + esc(value || '') + '"' + dis + (attrs || '') + ' />' +
    (hint ? '<p class="field__hint">' + esc(hint) + '</p>' : '') +
    '</div>';
  const adv =
    '<div class="field"><label class="field__label" for="f-gids">Auxiliary gids</label>' +
    '<input class="field__input" id="f-gids" data-field="f-gids" type="text" value="' + esc(v.gids || '') + '"' + dis + ' />' +
    '<p class="field__hint">Comma-separated, like the CLI --auth-gids. Optional. Left blank, the connection carries NO extra groups — the app never inherits this computer\'s groups behind a typed uid/gid.</p></div>' +
    '<div class="field"><label class="field__label" for="f-timeout">RPC timeout (ms)</label>' +
    '<input class="field__input" id="f-timeout" data-field="f-timeout" type="text" inputmode="numeric" value="' + esc(v.rpcTimeoutMs || '') + '"' + dis + ' placeholder="30000" /></div>' +
    '<div class="field"><label class="field__label" for="f-retries">Retry budget</label>' +
    '<input class="field__input" id="f-retries" data-field="f-retries" type="text" inputmode="numeric" value="' + esc(v.retryBudget || '') + '"' + dis + ' placeholder="5" /></div>' +
    '<div class="field"><label class="field__label" for="f-retrydelay">Retry base delay (ms)</label>' +
    '<input class="field__input" id="f-retrydelay" data-field="f-retrydelay" type="text" inputmode="numeric" value="' + esc(v.retryBaseMs || '') + '"' + dis + ' placeholder="100" /></div>' +
    '<p class="field__hint">Transport: direct userspace NFSv4.1 (the only one this app uses).</p>';

  return screen(
    heading('Connect to your FlashBlade') +
    '<p class="screen__line">Connect using this identity and pick the export.</p>' +
    connectResultBlock(v) +
    field(fid, 'Server', v.server, '') +
    '<div class="field"><label class="field__label" for="f-export">Export</label>' +
    '<input class="field__input" id="f-export" data-field="f-export" type="text" value="' + esc(v.export || '') + '" list="export-options"' + dis + ' />' +
    '<p class="field__hint">Pick a discovered export or type the path.</p></div>' + dl +
    '<div class="field-row">' +
    '<div class="field"><label class="field__label" for="f-uid">uid</label>' +
    '<input class="field__input" id="f-uid" data-field="f-uid" type="text" inputmode="numeric" value="' + esc(v.uid || '') + '"' + dis + ' /></div>' +
    '<div class="field"><label class="field__label" for="f-gid">gid</label>' +
    '<input class="field__input" id="f-gid" data-field="f-gid" type="text" inputmode="numeric" value="' + esc(v.gid || '') + '"' + dis + ' /></div>' +
    '</div>' +
    '<p class="field__hint">Both uid and gid are required.</p>' +
    '<p class="field__hint">The folder to repair is chosen on the Scan screen, after the examples are seen.</p>' +
    details(adv, 'Details — transport, auxiliary gids, timeouts') +
    actionRow([primary('Connect', 'connect', busy || !v.canConnect)])
  );
}

// ---------------------------------------------------------------------
// 2 Build spec
// ---------------------------------------------------------------------

// The Build step has two phases (design sections 5 and 13.2). Phase 1 marks
// the examples and reads them ("Read examples"); a successful read lands on
// phase 2, which shows both examples' ACLs in plain words — and the resulting
// rules — BEFORE anything continues. "Use this spec" then freezes the bytes
// and moves to Scan (the old Build-success transition); the read itself never
// advances the step.

const ACE_TYPE_WORD = { allow: 'Allow', deny: 'Deny', audit: 'Audit', alarm: 'Alarm' };

// aceItem is one numbered entry in plain words. An unparseable line shows its
// raw text (esc'd) — never a guess.
function aceItem(parsed) {
  if (parsed.type === 'unknown') {
    return '<li class="ace ace--unknown"><code>' + esc(parsed.raw) + '</code></li>';
  }
  const inherited = parsed.inherited ? ' ace--inherited' : '';
  const mark = parsed.inherited ? ' <span class="ace__inherited">(inherited)</span>' : '';
  const typeWord = ACE_TYPE_WORD[parsed.type] || parsed.type;
  const perms = parsed.perms.length
    ? '<p class="ace__perms">' + esc(parsed.perms.join(', ')) + '</p>'
    : '<p class="ace__perms">no permissions listed</p>';
  const inherit = parsed.inherit.length
    ? '<p class="ace__inherit">applies to: ' + esc(parsed.inherit.join(', ')) + '</p>'
    : '';
  return (
    '<li class="ace ace--' + esc(parsed.type) + inherited + '">' +
    '<p class="ace__head"><span class="ace__type ace__type--' + esc(parsed.type) + '">' + esc(typeWord) + '</span> ' +
    '<span class="ace__who">' + esc(parsed.whoLabel) + '</span>' + mark + '</p>' +
    perms + inherit +
    '</li>'
  );
}

// acePanel is one example: its path, the mode as the server reported it, and
// the numbered entries. Owner/group IDS are not read over NFS (design 13.2's
// closing paragraph) — the notes under the panels say so; the panel shows the
// Owner/Group ENTRIES instead of guessing ids.
function acePanel(kind, path, mode, aces) {
  const list = Array.isArray(aces) ? aces : [];
  const mt = modeText(mode);
  const modeLine = mt
    ? '<p class="aclpanel__mode">Mode ' + esc(mt) + ' (read from the server)</p>'
    : '<p class="aclpanel__mode">Mode not reported by the server</p>';
  const items = list.length
    ? '<ol class="aclpanel__aces">' + list.map((line) => aceItem(parseAce(line))).join('') + '</ol>'
    : '<p class="aclpanel__empty">No entries.</p>';
  return (
    '<div class="aclpanel">' +
    '<p class="aclpanel__head"><span class="aclpanel__kind">' + esc(kind) + '</span> <code>' + esc(path || '') + '</code></p>' +
    modeLine + items +
    '</div>'
  );
}

function aclGridBlock(read) {
  return (
    '<div class="aclgrid">' +
    acePanel('FOLDER', read.dir, read.dirMode, read.dirAces) +
    acePanel('FILE', read.file, read.fileMode, read.fileAces) +
    '</div>' +
    '<p class="aclgrid__note">(inherited entries are marked)</p>'
  );
}

function specApplyBlock(dirAces, fileAces) {
  const rs = rulesSummary(dirAces, fileAces);
  return (
    '<section class="specapply"><h2 class="specapply__title">The spec will apply:</h2>' +
    '<ul class="specapply__lines">' + rs.lines.map((l) => '<li>' + esc(l) + '</li>').join('') + '</ul>' +
    '<ul class="specapply__notes">' + rs.notes.map((n) => '<li>' + esc(n) + '</li>').join('') + '</ul>' +
    '</section>'
  );
}

export function renderBuild(vm) {
  const v = vm || {};
  // Review item 3: while a read runs, the exemplar fields are frozen — the
  // result on screen must not be typed over mid-flight.
  const busy = !!v.busy;
  const dis = busy ? ' disabled' : '';
  const pathField = (id, label, value, hint) =>
    '<div class="field">' +
    '<label class="field__label" for="' + esc(id) + '">' + esc(label) + '</label>' +
    '<div class="field__with-btn">' +
    '<input class="field__input" id="' + esc(id) + '" data-field="' + esc(id) + '" type="text" value="' + esc(value || '') + '"' + dis + ' />' +
    '<button type="button" class="btn btn--sm" id="browse-' + esc(id) + '" data-action="browse" data-field-target="' + esc(id) + '"' + dis + '>Browse</button>' +
    '</div>' + (hint ? '<p class="field__hint">' + esc(hint) + '</p>' : '') +
    '</div>';

  // Item 16: the saved-path receipt follows the save action wherever it ran
  // (phase 1's committed spec, the success view, and the refusal view).
  const savedLine = v.savedPath
    ? '<p class="screen__line">Saved to <code>' + esc(v.savedPath) + '</code> (never overwrites an existing file).</p>'
    : '';

  // Design section 13.1: with the folder to repair gone from Connect, the
  // probe defaults to the FOLDER EXAMPLE's own path — the same place a human
  // would test — and stays editable under Details (design 13.3). Review item
  // 15: the real capture refuses a probe at the export root
  // (session.checkPath), so when the effective probe (the typed value, or the
  // default) sits at the export root the screen says so instead of dialing a
  // guaranteed refusal.
  const probeHint = v.probeBlocked
    ? 'The export root itself cannot hold the probe. Pick another folder inside the export.'
    : 'Where the app creates and removes one temporary test folder to prove safe reads. Defaults to the folder example; edit to choose another.';
  const probe =
    '<div class="field">' +
    '<label class="field__label" for="f-probe">Probe folder</label>' +
    '<div class="field__with-btn">' +
    '<input class="field__input" id="f-probe" data-field="f-probe" type="text" value="' + esc(v.probeDir || '') + '"' + dis + ' />' +
    '<button type="button" class="btn btn--sm" id="browse-f-probe" data-action="browse" data-field-target="f-probe"' + dis + '>Browse</button>' +
    '</div>' +
    '<p class="field__hint">' + esc(probeHint) + '</p>' +
    (v.probeBlocked ? '<p class="field__msg is-bad" id="probe-feedback">' + (String(v.probeDir || '').trim() ? 'The export root cannot hold the probe; choose a different folder here.' : 'Choose a probe folder: the export root is refused by the capture.') + '</p>' : '') +
    '</div>';

  // Design 13.3: the DACL switch is restored as optional behind Details,
  // disabled, with the reason — this version reads and applies DACLs only.
  const daclOff =
    '<div class="check"><input type="checkbox" id="f-dacl" disabled />' +
    '<label for="f-dacl">Capture audit entries too (DACL switch)</label></div>' +
    '<p class="field__hint">Disabled: audit entries are refused by this flow, so the app reads DACLs only.</p>';

  const errBlock = v.error ? '<pre class="pre--raw">' + esc(v.error.details || v.error.sentence) + '</pre>' : '';

  // ----- Phase 2: a read result is on screen (success or refusal) -----
  if (v.read) {
    const read = v.read;
    const rawLines = []
      .concat((read.dirAces || []).map((l) => 'folder ' + l))
      .concat((read.fileAces || []).map((l) => 'file ' + l))
      .join('\n');
    // The example fields stay live under Details here: editing either one
    // discards this read (app.js), which is how "Choose different examples"
    // lands back on the marked pair.
    const readFields =
      pathField('f-dir', 'Folder', v.dir) +
      pathField('f-file', 'File', v.file);
    const readDetails =
      '<div class="field"><span class="field__label">Folder example</span><code>' + esc(read.dir || '') + '</code></div>' +
      '<div class="field"><span class="field__label">File example</span><code>' + esc(read.file || '') + '</code></div>';
    const specPre = read.yaml
      ? '<div class="spec"><p class="spec__label">Spec text</p><pre class="spec__pre">' + esc(read.yaml) + '</pre>' +
        '<button type="button" class="btn btn--sm" data-action="save-spec">Save spec</button></div>'
      : '';
    const rawPre = rawLines ? '<p class="spec__label">ACE lines as stored</p><pre class="pre--raw">' + esc(rawLines) + '</pre>' : '';
    const refuseRaw = v.refusal && v.refusal.details ? '<pre class="pre--raw">' + esc(v.refusal.details) + '</pre>' : '';
    const phase2Details = readFields + readDetails + probe + specPre + rawPre + (v.cli ? cliBlock(v.cli) : '') + refuseRaw + errBlock;
    const panels = aclGridBlock(read);

    if (v.refusal) {
      // Audit (SACL) examples: the same ACL view plus the refusal, which
      // stays exactly the decision it was (design section 8, example 7):
      // saving for the command line or choosing other examples — there is no
      // "Use this spec" here.
      const refusalBlock =
        '<div class="verdict verdict--bad">' +
        '<p class="verdict__head">' + icon('i-alert') + '<span class="verdict__tone">Attention</span></p>' +
        '<h2 class="verdict__title">' + esc(v.refusal.sentence) + '</h2>' +
        '<p class="verdict__line" aria-live="polite">' + esc(v.refusal.action) + '</p>' +
        '</div>';
      return screen(
        heading('These are the permissions you marked') +
        '<p class="screen__line">Read with a safe-read proof. Nothing was written to either example.</p>' +
        panels +
        refusalBlock +
        savedLine +
        details(phase2Details, 'Details — examples, probe folder, spec text, ACE lines, CLI equivalent') +
        actionRow([
          '<button type="button" class="btn btn--primary" data-action="reset-examples">Choose different examples</button>',
          '<button type="button" class="btn btn--sm" data-action="save-spec">Save spec for CLI</button>',
        ])
      );
    }

    return screen(
      heading('These are the permissions you marked') +
      '<p class="screen__line">Read with a safe-read proof. Nothing was written to either example.</p>' +
      panels +
      specApplyBlock(read.dirAces, read.fileAces) +
      savedLine +
      details(phase2Details, 'Details — examples, probe folder, spec text, ACE lines, CLI equivalent') +
      actionRow([
        '<button type="button" class="btn btn--primary" data-action="use-spec">Use this spec</button>',
        ghost('Choose different examples', 'reset-examples'),
      ])
    );
  }

  // ----- Phase 1: mark the examples; this step only reads -----
  const primaryBtn =
    '<button type="button" class="btn btn--primary" data-action="build"' + (busy || !v.canBuild ? ' disabled' : '') + '>' +
    (busy ? 'Reading…' : 'Read examples') + '</button>';
  const actions = [primaryBtn];
  if (v.specReady) {
    // A spec already stands accepted (an earlier "Use this spec", or a
    // refused rebuild of one): the read on this screen never touched it, and
    // Continue still works from here.
    actions.push(ghost('Continue to Scan', 'continue-scan'));
  } else {
    actions.push(backBtn('connect'));
  }

  const committedSpec =
    v.specReady && v.specText
      ? '<div class="spec"><p class="spec__label">Spec text (accepted)</p><pre class="spec__pre">' + esc(v.specText) + '</pre>' +
        '<button type="button" class="btn btn--sm" data-action="save-spec">Save spec</button></div>'
      : '';

  return screen(
    heading('Build the spec') +
    '<p class="screen__line">Mark one folder and one file whose permissions are right. This step only reads.</p>' +
    pathField('f-dir', 'Folder', v.dir) +
    pathField('f-file', 'File', v.file) +
    savedLine +
    details(probe + daclOff + committedSpec + (v.cli ? cliBlock(v.cli) : '') + errBlock, 'Details — probe folder, DACL switch, CLI equivalent') +
    actionRow(actions)
  );
}

// ---------------------------------------------------------------------
// 3 Scan
// ---------------------------------------------------------------------

export function renderScan(vm) {
  const v = vm || {};
  const t = v.target || {};

  if (v.phase === 'running') {
    return screen(
      heading('Scanning ' + (t.wholeExport ? t.export : t.folder || '')) +
      '<p class="screen__line">Checks existing ACLs without changing them. Creates a temporary test folder.</p>' +
      '<p class="progress">' + esc(fmtInt(v.progress && v.progress.enumerated)) + ' found so far</p>' +
      actionRow([
        primary(v.cancelling ? 'Cancelling' : 'Cancel', 'cancel-scan', !!v.cancelling),
      ])
    );
  }

  if (v.phase === 'result') {
    const head = scanHeadline(v.report);
    const known =
      v.report && Array.isArray(v.report.problems) && v.report.problems.length
        ? '<p class="known">' +
          esc(String(v.report.problems[0])) +
          (v.report.problems.length > 1 ? ' (' + esc(v.report.problems.length - 1) + ' more in Details)' : '') +
          '</p>'
        : '';
    const hist = v.historical
      ? '<p class="badge badge--hist">This report is history from a previous run. It never unlocks Apply.</p>'
      : '';
    const saveErr = v.saveError ? '<p class="field__msg is-bad">' + esc(v.saveError) + '</p>' : '';
    let primaryBtn;
    if (head.primaryAction) {
      primaryBtn = primary(head.primaryAction.label, 'to-step', false, ' data-step="' + esc(head.primaryAction.step) + '"');
    } else if (head.secondaryAction) {
      primaryBtn = primary(head.secondaryAction.label, 'to-step', false, ' data-step="' + esc(head.secondaryAction.step) + '"');
    } else {
      primaryBtn = primary('Scan again', 'to-step');
    }
    // The verdict's secondary action (always "Scan again" where the design
    // defines one) is a REAL control on the row, not just data: a smoke or
    // manual pass must be able to re-run from the result screen.
    const secondaryBtn = head.secondaryAction && head.primaryAction
      ? ghost(head.secondaryAction.label, 'to-step', ' data-step="' + esc(head.secondaryAction.step) + '"')
      : '';
    const fullReport = v.report ? '<pre class="pre--raw">' + esc(JSON.stringify(v.report, null, 2)) + '</pre>' : '';
    return screen(
      heading(head.headline.replace(/\.$/, '')) +
      verdictBlock(head) +
      hist +
      targetBlock(v) +
      known +
      warningsList(v.report, v.errorText) +
      saveErr +
      details(
        '<div class="field"><label class="field__label" for="excludes-text">Extra excludes</label>' +
        '<textarea class="field__input" id="excludes-text" data-field="excludes-text" rows="2">' + esc(v.excludesText || '') + '</textarea>' +
        '<p class="field__hint">Comma- or newline-separated patterns, on top of the spec’s own excludes.</p></div>' +
        fullReport +
        cliBlock(v.cli),
        'Details — extra excludes, full report, CLI equivalent'
      ) +
      actionRow([primaryBtn, secondaryBtn, backBtn('build')])
    );
  }

  // ready — pre-scan. Design section 13.1: the folder to repair is chosen
  // HERE, after the examples and their ACLs have been seen, together with
  // the deliberate whole-export checkbox. The Scan button stays locked until
  // the folder passes the instant field checks (folder.mjs; the backend
  // stays authoritative).
  const check = v.folderCheck || { ok: false, message: 'choose the folder to repair' };
  const feedback = check.ok
    ? '<p class="field__msg is-ok" id="folder-feedback">Folder looks well formed; the server confirms it exists.</p>'
    : '<p class="field__msg is-bad" id="folder-feedback">' + esc(check.message) + '</p>';
  // Review item 14: whole-export is a property of the CANONICAL folder vs
  // export, not of a checkbox that can be ticked against any folder. The box
  // is available only when the folder IS the export root; every later screen
  // derives the same fact from the frozen root, not from this flag.
  const wholeAvailable = !!v.wholeExportAvailable;
  const wholeHint = wholeAvailable
    ? ''
    : '<p class="field__hint">Available when the folder to repair is the export root itself.</p>';
  const sdis = v.busy ? ' disabled' : '';
  const again = v.hasResult ? 'Scan again' : 'Scan';
  return screen(
    heading('Scan') +
    '<p class="screen__line">Checks existing permissions against the spec without changing them. Creates a temporary test folder.</p>' +
    '<div class="field"><label class="field__label" for="f-folder">Folder to repair</label>' +
    '<div class="field__with-btn">' +
    '<input class="field__input" id="f-folder" data-field="f-folder" type="text" value="' + esc(v.folder || '') + '" placeholder="/export/projects"' + sdis + ' />' +
    '<button type="button" class="btn btn--sm" id="browse-f-folder" data-action="browse" data-field-target="f-folder"' + sdis + '>Browse</button>' +
    '</div>' +
    '<p class="field__hint">Required.</p>' + feedback + '</div>' +
    '<div class="check"><input type="checkbox" id="f-whole" data-field="f-whole"' + (v.wholeExport && wholeAvailable ? ' checked' : '') + (wholeAvailable ? '' : ' disabled') + ' />' +
    '<label for="f-whole">Repair the whole export (needs an extra confirm at Apply)</label>' + wholeHint + '</div>' +
    details(
      '<div class="field"><label class="field__label" for="excludes-text">Extra excludes</label>' +
      '<textarea class="field__input" id="excludes-text" data-field="excludes-text" rows="2">' + esc(v.excludesText || '') + '</textarea></div>' +
      cliBlock(v.cli),
      'Details — extra excludes, CLI equivalent'
    ) +
    actionRow([primary(again, 'start-scan', v.busy || !v.canRun), backBtn('build')])
  );
}

// ---------------------------------------------------------------------
// 4 Apply (preview -> confirm -> running -> result)
// ---------------------------------------------------------------------

// applyRootIsExportRoot is the CANONICAL whole-export test (review item 14):
// does the preview's frozen folder equal the export, after path
// canonicalization? It never consults a checkbox — the extra acknowledgement
// and its label belong to the tree the run actually targets, and a checkbox
// ticked against a subfolder must neither add nor remove it.
function applyRootIsExportRoot(vm) {
  const t = (vm && vm.target) || {};
  if (!t.export) return false;
  const root = t.folder;
  if (!root) return false;
  return cleanPosix(String(root)) === cleanPosix(String(t.export));
}

export function renderApply(vm) {
  const v = vm || {};
  const t = v.target || {};
  const phase = v.phase || 'preview';

  if (phase === 'preview-running') {
    return screen(
      heading('Previewing the apply') +
      '<p class="screen__line">A dry run reads no current permissions and writes nothing.</p>' +
      '<p class="progress">' + esc(fmtInt(v.progress && v.progress.enumerated)) + ' seen so far</p>' +
      actionRow([primary(v.cancelling ? 'Cancelling' : 'Cancel', 'cancel-scan', !!v.cancelling)])
    );
  }

  if (phase === 'preview') {
    const sum = previewSummary(v.report, v.differedAtLastScan);
    const sample =
      v.report && Array.isArray(v.report.sample) && v.report.sample.length
        ? '<p class="known">Sample paths (bounded, first ' + esc(v.report.sample.length) + '): ' +
          esc(v.report.sample.slice(0, 2).join(', ')) +
          (v.report.sample.length > 2 ? ' (' + esc(v.report.sample.length - 2) + ' more in Details)' : '') +
          '</p>'
        : '';
    const noId = v.errorText
      ? '<p class="field__msg is-bad">' + esc(v.errorText) + '</p>'
      : '';
    return screen(
      heading('Preview the apply') +
      '<p class="screen__line">' + esc(sum.candidatesLine) + ' ' + esc(sum.upperBound) + ' ' + esc(sum.driftNote) + '</p>' +
      (sum.differedLine ? '<p class="screen__line">' + esc(sum.differedLine) + '</p>' : '') +
      noId +
      targetBlock(v) +
      // Review item 27: the preview screen carries the same Warnings block the
      // other result screens show (warnings first, then the incomplete
      // reasons, then the surfaced error text) — words, not raw JSON.
      warningsList(v.report, '') +
      sample +
      details(
        (v.report ? '<pre class="pre--raw">' + esc(JSON.stringify(v.report, null, 2)) + '</pre>' : '') +
        (v.report && Array.isArray(v.report.sample) ? '<ul class="pathlist">' + v.report.sample.map((p) => '<li><code>' + esc(p) + '</code></li>').join('') + '</ul>' : '') +
        cliBlock(v.cli),
        'Details — sample report, CLI equivalent'
      ) +
      actionRow([
        v.canConfirm
          ? primary('Continue to confirm', 'enter-confirm')
          : primary('Preview again', 'preview'),
        backBtn('scan'),
      ])
    );
  }

  if (phase === 'confirm') {
    const wholeExportRoot = applyRootIsExportRoot(v);
    const acks = v.acks || {};
    const cs = confirmState({
      previewId: v.previewId,
      previewExpired: !!v.previewExpired,
      ackRecovery: !!acks.ackRecovery,
      ackCanary: !!acks.ackCanary,
      wholeExportRoot: wholeExportRoot,
      ackWholeExport: !!acks.ackWholeExport,
    });
    const reasons = cs.reasons.length
      ? '<ul class="reasons">' + cs.reasons.map((r) => '<li class="reasons__item">' + esc(r) + '</li>').join('') + '</ul>'
      : '';
    const box = (id, label, checked) =>
      '<div class="check"><input type="checkbox" id="' + esc(id) + '" data-field="' + esc(id) + '"' + (checked ? ' checked' : '') + ' />' +
      '<label for="' + esc(id) + '">' + esc(label) + '</label></div>';
    return screen(
      heading('Apply to this folder') +
      targetBlock(v) +
      // Review item 27: the preview's warnings are still true at confirm —
      // carry them onto the screen the operator signs off from.
      warningsList(v.warningsReport, '') +
      '<p class="warn-sentence">This app cannot undo writes. Written objects can lose SMB inheritance.</p>' +
      '<p class="warn-sentence">Another client can still write to this folder while this run goes.</p>' +
      box('ack-recovery', 'I have a verified snapshot or other recovery point for this file system.', !!acks.ackRecovery) +
      box('ack-canary', 'I ran a canary subtree and checked it from a client.', !!acks.ackCanary) +
      (wholeExportRoot
        ? box('ack-whole', 'I confirm repairing the whole export, every folder in it, not just one folder.', !!acks.ackWholeExport)
        : '') +
      reasons +
      actionRow([
        '<button type="button" class="btn btn--primary" data-action="apply-now"' + (cs.canApply ? '' : ' disabled') + '>Apply to this folder</button>',
        backBtn('scan'),
      ])
    );
  }

  if (phase === 'running') {
    // No Stop button: the bounded engine stop does not exist in this version,
    // and a fake control would be a lie (design section 7, Q2). The screen
    // says so instead.
    return screen(
      heading('Applying to ' + (t.wholeExport ? t.export : t.folder || '')) +
      '<p class="screen__line">Writing ACLs. A completed ACL write is not rolled back by Stop.</p>' +
      '<p class="progress">' + esc(fmtInt(v.progress && v.progress.enumerated)) + ' objects seen so far</p>' +
      '<p class="stop-note">Stop is not available in this version, and the window cannot be closed until this apply finishes.</p>'
    );
  }

  // result
  const head = applyHeadline(v.report);
  const hist = v.historical
    ? '<p class="badge badge--hist">This report is history from a previous run.</p>'
    : '';
  const saveErr = v.saveError ? '<p class="field__msg is-bad">' + esc(v.saveError) + '</p>' : '';
  let primaryBtn;
  if (head.primaryAction) {
    primaryBtn = primary(head.primaryAction.label, 'to-step', false, ' data-step="' + esc(head.primaryAction.step) + '"');
  } else {
    primaryBtn = primary('Scan again', 'to-step', false, ' data-step="scan"');
  }
  return screen(
    heading(head.headline.replace(/[.—-]+$/, '').trim()) +
    verdictBlock(head) +
    hist +
    targetBlock(v) +
    warningsList(v.report, v.errorText) +
    saveErr +
    details(
      (v.report ? '<pre class="pre--raw">' + esc(JSON.stringify(v.report, null, 2)) + '</pre>' : '') +
      cliBlock(v.cli),
      'Details — full report, CLI equivalent'
    ) +
    actionRow([primaryBtn, backBtn('scan')])
  );
}

// ---------------------------------------------------------------------
// 5 Verify
// ---------------------------------------------------------------------

export function renderVerify(vm) {
  const v = vm || {};
  const t = v.target || {};

  if (v.phase === 'running') {
    return screen(
      heading('Verifying ' + (t.wholeExport ? t.export : t.folder || '')) +
      '<p class="screen__line">Checks existing ACLs without changing them. Creates a temporary test folder.</p>' +
      '<p class="progress">' + esc(fmtInt(v.progress && v.progress.enumerated)) + ' found so far</p>' +
      actionRow([primary(v.cancelling ? 'Cancelling' : 'Cancel', 'cancel-scan', !!v.cancelling)])
    );
  }

  if (v.phase === 'result') {
    const head = scanHeadline(v.report);
    const drift = v.report && v.report.verdict === 'mismatches' && v.report.complete === true;
    const saveErr = v.saveError ? '<p class="field__msg is-bad">' + esc(v.saveError) + '</p>' : '';
    let primaryBtn;
    if (drift) {
      // Drift needs a NEW preview and confirmation — never the old id.
      primaryBtn = primary('Preview apply again', 'preview-again');
    } else if (head.key === 'all match') {
      primaryBtn = primary('Done', 'finish', false, ' data-done="' + (v.finished ? 'shown' : '') + '"');
    } else if (head.key === 'nothing-compared') {
      // Review item 21: after a completed apply, Build is LOCKED (the
      // applied spec is frozen for this Verify) — routing "Review scope"
      // there is a dead button. The scope that can still be reviewed at this
      // point is the SCAN scope: the Scan screen's excludes editor and, for
      // the folder/export themselves, the Connect screen. Send the operator
      // to the step where editing actually works.
      primaryBtn = primary('Review scope', 'to-step', false, ' data-step="scan"');
    } else if (head.key === 'incomplete' || head.key === 'cancelled' || head.key === 'no-result') {
      // Review item 21: an unproven Verify needs a re-run of VERIFY, not a
      // trip to the ordinary Scan screen (whose run would lose the
      // verify context and the finished-apply story).
      primaryBtn = primary('Verify again', 'start-verify');
    } else if (head.primaryAction) {
      primaryBtn = primary(head.primaryAction.label, 'to-step', false, ' data-step="' + esc(head.primaryAction.step) + '"');
    } else {
      primaryBtn = primary('Verify again', 'start-verify');
    }
    const doneNote = v.finished && head.key === 'all match'
      ? '<p class="badge badge--done">Done. You can close this window when you are ready.</p>'
      : '';
    return screen(
      heading(head.headline.replace(/\.$/, '')) +
      verdictBlock(head) +
      doneNote +
      targetBlock(v) +
      warningsList(v.report, v.errorText) +
      saveErr +
      details(
        (v.report ? '<pre class="pre--raw">' + esc(JSON.stringify(v.report, null, 2)) + '</pre>' : '') +
        cliBlock(v.cli),
        'Details — full report, CLI equivalent'
      ) +
      actionRow([primaryBtn, backBtn('apply')])
    );
  }

  return screen(
    heading('Verify the repair') +
    '<p class="screen__line">Runs the same scan again, after the apply, to confirm the result.</p>' +
    targetBlock(v) +
    details(cliBlock(v.cli), 'Details — CLI equivalent') +
    actionRow([primary('Verify', 'start-verify', v.busy), backBtn('apply')])
  );
}

// ---------------------------------------------------------------------
// Error (design section 8: one plain sentence + one action + raw under Details)
// ---------------------------------------------------------------------

export function renderError(vm) {
  const v = vm || {};
  const err = v.error || { sentence: 'Something went wrong.', action: 'Try again; open Details for the full message.', details: '' };
  const action = v.action || {};
  return screen(
    heading(err.sentence) +
    '<p class="screen__line">' + esc(err.action) + '</p>' +
    (v.stage ? '<p class="badge badge--stage">Stage: ' + esc(v.stage) + '</p>' : '') +
    details(
      '<pre class="pre--raw">' + esc(err.details || '(no further text)') + '</pre>' +
      '<button type="button" class="btn btn--sm" data-action="open-runbook">Open runbook</button>',
      'Details — full technical message, runbook'
    ) +
    actionRow([primary(action.label || 'Back', action.id || 'dismiss-error')])
  );
}

// renderFatalBackend is the startup screen for review item 18: the Wails
// bindings or the event runtime are missing and this is NOT the explicit
// ?mock=1 mode, so there is no working backend to talk to at all. It is a
// blocking screen — no Connect form, no false affordances, no actions that
// cannot work — saying exactly that.
export function renderFatalBackend(vm) {
  const v = vm || {};
  return screen(
    heading('The app could not load its backend') +
    '<p class="screen__line">Close this window and start the app again. If it comes back to this screen, reinstall the app.</p>' +
    notice(v.detail || 'The desktop bridge (window.go) or its event runtime (window.runtime.EventsOn) is missing.', 'bad')
  );
}

// ---------------------------------------------------------------------
// Browse dialog (one-level directory list; NOT a tree — design Q7)
// ---------------------------------------------------------------------

export function renderBrowseDialog(vm) {
  const v = vm || {};
  const entries = v.entries || [];
  const rows = entries
    .map(function (e) {
      const kind = e.isSymlink ? 'symlink' : e.isDir ? 'dir' : 'file';
      const selectable = kind === 'dir' || (kind === 'file' && v.kind === 'file');
      const act = kind === 'dir' ? 'browse-enter' : 'browse-pick';
      return (
        '<li class="browerow">' +
        '<button type="button" class="browerow__name' + (selectable ? '' : ' is-disabled') + '" data-action="' + esc(act) + '" data-path="' + esc(e.path) + '"' +
        (selectable ? '' : ' disabled') + '>' +
        icon(kind === 'dir' ? 'i-folder' : 'i-file') + ' ' + esc(e.name) +
        (e.isSymlink ? ' <span class="browerow__tag">symlink</span>' : '') +
        '</button></li>'
      );
    })
    .join('');
  const body = v.loading
    ? '<p class="field__hint">Loading…</p>'
    : v.error
    ? '<p class="field__msg is-bad">' + esc(v.error) + '</p>'
    : rows
    ? '<ul class="browlist">' + rows + '</ul>' + (v.truncated ? '<p class="field__hint">Listing truncated; use the path field to go deeper.</p>' : '')
    : '<p class="field__hint">Empty folder.</p>';
  const canChoose = v.kind !== 'file';
  // Review item 19: while the listing is loading (or failed), Choose names a
  // folder the app has not proven it can read — it is disabled until a
  // successful listing is on screen. The Cancel/Close exits never go away.
  const chooseOff = v.loading || !!v.error;
  return (
    '<div class="dialog-backdrop">' +
    '<div class="dialog" role="dialog" aria-modal="true" aria-labelledby="browse-title" tabindex="-1">' +
    '<h2 class="dialog__title" id="browse-title" tabindex="-1">' + esc(v.title || 'Choose a path') + '</h2>' +
    '<p class="dialog__path"><code>' + esc(v.path || '') + '</code></p>' +
    body +
    actionRow([
      primary(canChoose ? 'Choose this folder' : 'Close', canChoose ? 'browse-choose' : 'browse-close', canChoose ? chooseOff : false),
      v.path && v.path !== '/' ? ghost('Up', 'browse-up', chooseOff ? ' disabled' : '') : '',
      ghost('Cancel', 'browse-close'),
    ]) +
    '</div></div>'
  );
}
