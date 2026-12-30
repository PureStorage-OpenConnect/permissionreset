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
//     focus to it when the logical screen changes.

import { STEPS, stepStatus, stepLockReason } from './flow.mjs';
import { scanHeadline, applyHeadline, previewSummary, warningsBlock } from './verdicts.mjs';
import { confirmState } from './apply-gate-ui.mjs';
import { cleanPosix } from './folder.mjs';
import { parseAce, modeText, inheritText, ownerText, objectSummary, groupEntries, SMB_STATE_NOTE } from './aclview.mjs';
import { treeTags, changedSinceViewed, treeRowMatches, testFolderValue } from './browse.mjs';
import { plainError } from './errors.mjs';
import { actionId, actionState } from './actions.mjs';
import { formatCount, rateLines } from './rate.mjs';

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

// withActions is the single rendered-button gate. Each complete button is
// transformed, so reason paragraphs always follow </button>, never its content.
// Enabled controls keep a hidden placeholder for later in-place updates.
export function withActions(vm, html) {
  const source = String(html || '');
  const rowRanges = [];
  const rowRe = /<div class="([^"]*\bactions\b[^"]*)"[^>]*>/g;
  let row;
  while ((row = rowRe.exec(source))) {
    rowRanges.push({ start: row.index, end: source.indexOf('</div>', row.index) });
  }
  const tokens = [];
  const buttonRe = /<button\b[^>]*>[\s\S]*?<\/button>/g;
  let match;
  while ((match = buttonRe.exec(source))) {
    const raw = match[0];
    const openEnd = raw.indexOf('>') + 1;
    const open = raw.slice(0, openEnd);
    const actionMatch = /\sdata-action="([^"]+)"/.exec(open);
    if (!actionMatch) continue;
    const stepMatch = /\sdata-step="([^"]+)"/.exec(open);
    const extra = { step: stepMatch ? stepMatch[1] : undefined, disabled: /\sdisabled(?:\s|>|$)/.test(open) };
    const id = actionId(actionMatch[1], extra);
    const state = actionState(vm, id, extra);
    const controlMatch = /\sid="([^"]+)"/.exec(open);
    const externalReasonMatch = /\sdata-reason-target="([^"]+)"/.exec(open);
    const rowIndex = rowRanges.findIndex((range) => match.index >= range.start && match.index <= range.end);
    tokens.push({
      start: match.index, end: match.index + raw.length, raw, open, id, state, extra,
      controlId: controlMatch ? controlMatch[1] : '',
      externalReason: externalReasonMatch ? externalReasonMatch[1] : '',
      scope: rowIndex >= 0 ? 'row-' + rowIndex : 'control-' + tokens.length,
    });
  }
  const groups = new Map();
  const usedBase = new Map();
  for (const token of tokens) {
    const refusal = vm.actionReason && vm.actionReason.id === token.id ? vm.actionReason.reason : '';
    token.reason = refusal || token.state.reason;
    let next = token.open.replace(/\sdisabled(?=[\s>])/g, '').replace(/\saria-describedby="[^"]*"/g, '');
    if (!token.state.enabled) next = next.replace(' data-action="' + /\sdata-action="([^"]+)"/.exec(token.open)[1] + '"', ' data-action="' + /\sdata-action="([^"]+)"/.exec(token.open)[1] + '" disabled');
    token.next = next;
    const base = (token.id === 'tree-select' || token.id === 'browse-pick') && token.controlId
      ? token.controlId
      : token.id === 'save-spec' && token.controlId
        ? token.controlId
        : token.id === 'back'
          ? 'back-' + (token.extra.step || 'previous')
          : token.id;
    let reasonId = token.externalReason;
    if (!reasonId && token.reason) {
      const key = token.scope + '\n' + token.reason;
      if (groups.has(key)) {
        reasonId = groups.get(key);
      } else {
        reasonId = base + '-reason';
        groups.set(key, reasonId);
      }
    } else if (!reasonId) {
      const serial = (usedBase.get(base) || 0) + 1;
      usedBase.set(base, serial);
      reasonId = base + (serial === 1 ? '' : '-' + serial) + '-reason';
    }
    token.reasonId = reasonId;
    token.next = token.next.replace('<button', '<button data-action-reason="' + esc(reasonId) + '"');
    if (token.reason) token.next = token.next.replace(/>$/, ' aria-describedby="' + esc(reasonId) + '">');
  }
  const seenReason = new Set();
  const reasonGroups = new Map();
  for (const token of tokens) {
    if (token.externalReason) continue;
    const key = token.scope + '\n' + (token.reason || '');
    if (!reasonGroups.has(token.scope)) reasonGroups.set(token.scope, []);
    if (!seenReason.has(key)) {
      reasonGroups.get(token.scope).push(token);
      seenReason.add(key);
    }
  }
  let out = '', cursor = 0;
  let group = '';
  const flush = (scope) => {
    if (group === '') return;
    out += (reasonGroups.get(scope) || []).map((token) =>
      '<p class="field__hint action-reason" id="' + esc(token.reasonId) + '"' + (token.reason ? '' : ' hidden') + '>' + esc(token.reason) + '</p>'
    ).join('');
    group = '';
  };
  for (const token of tokens) {
    if (group !== token.scope) {
      flush(group);
      group = token.scope;
    }
    out += source.slice(cursor, token.start);
    cursor = token.start;
    if (token.state.render === false) {
      cursor = token.end;
      continue;
    }
    out += token.next + token.raw.slice(token.open.length);
    cursor = token.end;
  }
  flush(group);
  return out + source.slice(cursor);
}

// escAttr additionally protects C0 and DEL control characters whose literal
// form is normalised or discarded by the HTML parser inside an attribute
// value. Path and ACE attributes must recover the server-supplied characters.
export function escAttr(v) {
  return esc(v).replace(/[\u0000-\u001f\u007f]/g, (ch) => '&#' + ch.charCodeAt(0) + ';');
}

// icon draws from the svg sprite in index.html; only ids this file uses are
// kept there.
function icon(name) {
  return (
    '<svg class="icon" width="15" height="15" viewBox="0 0 24 24" aria-hidden="true" focusable="false">' +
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
        .map((c) => '<li class="count"><span class="count__value">' + esc(formatCount(c.value)) + '</span><span class="count__label">' + esc(c.label) + '</span></li>')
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

// details() carries data-keep keyed by its label so app.js's render can
// preserve the open state across re-renders (opening Details > Logs
// re-renders the screen; the open Details must not collapse under the
// operator mid-read). The Logs disclosure itself persists through S.logs.
function details(inner, label, keepKey) {
  if (!inner) return '';
  const lab = label || 'Details';
  const key = keepKey || lab;
  return (
    '<details class="details" data-keep="' + esc(key) + '"><summary class="details__summary" id="details-' + esc(encodeURIComponent(key)) + '">' + esc(lab) + '</summary>' +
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
      '<pre class="cli__line" data-cli-shell="posix">' + esc(cli.posix) + '</pre>' +
      '<p class="cli__label">CLI equivalent — PowerShell</p>' +
      '<pre class="cli__line" data-cli-shell="powershell">' + esc(cli.powershell || '') + '</pre>'
    : '<p class="cli__label">CLI equivalent</p>' + '<pre class="cli__line" data-cli-shell="command">' + esc(cli.command) + '</pre>';
  return (
    '<div class="cli">' +
    lines +
    '<p class="cli__note">' + esc(cli.note || 'Approximate. The app runs the same engine in-process; compare with --help.') + '</p>' +
    '</div>'
  );
}

// LOG_LINES bounds what the Logs disclosure renders: the backend ring is
// already 200 (app.go's logCap), and the view caps again so a hand-fed
// longer list still shows at most the newest 200, oldest first.
export const LOG_LINES = 200;

// logsBlock is the shared "Logs" disclosure every Details block carries
// (design 13.3): the session log from App.Logs(), escaped, monospace, newest
// last, bounded to the last LOG_LINES lines, with a Refresh button. app.js
// fetches on open and on Refresh only — this block never polls. There is no
// Copy button: no copy helper exists in this app.
export function logsBlock(logs) {
  const L = logs || {};
  const lines = Array.isArray(L.lines) ? L.lines.slice(-LOG_LINES) : [];
  const body = L.loading
    ? '<p class="field__hint">Loading…</p>'
    : L.error
    ? '<p class="field__msg is-bad">' + esc(L.error) + '</p>'
    : lines.length
    ? '<pre class="logs__pre">' + esc(lines.join('\n')) + '</pre>'
    : '<p class="field__hint">No log lines yet.</p>';
  return (
    '<details class="logs" data-logs' + (L.open ? ' open' : '') + '>' +
    '<summary class="details__summary" id="logs-summary">Logs</summary>' +
    '<div class="logs__body">' + body +
    '<button type="button" class="btn btn--sm" id="logs-refresh" data-action="logs-refresh"' + (L.loading ? ' disabled' : '') + '>' +
    icon('i-refresh') + ' Refresh</button>' +
    '</div></details>'
  );
}

// treeBlock opens Scan's optional full-folder browser (design 13.3).
// Build has a permanent tree and never uses this modal.
function treeBlock(busy) {
  return (
    '<div class="field"><button type="button" class="btn btn--sm" id="browse-tree" data-action="browse-tree"' + (busy ? ' disabled' : '') + '>Browse the full tree</button>' +
    '<p class="field__hint">Opens a directory tree with a filter and a breadcrumb; Choose fills the path field you focused last.</p></div>'
  );
}

// reportTargetBlock is the result screens' scope block: it names the
// BACKEND's actual walk — report.root/server/export are the exact values the
// finished run used — and falls back to the committed form target only for
// what the report does not carry. A result screen must never name a folder
// the scan did not walk (review: the result block names the backend's real
// root), even when the editable field or a loaded history left it elsewhere.
function reportTargetBlock(vm) {
  const rep = (vm && vm.report) || {};
  const t = (vm && vm.target) || {};
  const folder = rep.root || t.folder || '';
  const exportP = rep.export || t.export || '';
  return targetBlock({
    target: {
      server: rep.server || t.server || '',
      export: exportP,
      folder,
      wholeExport: !!(exportP && folder && cleanPosix(folder) === cleanPosix(exportP)),
      excludes: t.excludes || [],
    },
  });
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

function actionFocusId(action, attrs) {
  if (attrs.includes('id="')) return '';
  let suffix = '';
  for (const name of ['step', 'which', 'path']) {
    const match = new RegExp('\\sdata-' + name + '="([^"]*)"').exec(attrs);
    if (match) suffix += '-' + name + '-' + encodeURIComponent(match[1]);
  }
  return ' id="action-' + esc(action + suffix) + '"';
}

function primary(label, action, disabled, attrs) {
  const extra = attrs || '';
  const focusId = actionFocusId(action, extra);
  return (
    '<button type="button" class="btn btn--primary"' + focusId + ' data-action="' + esc(action) + '"' +
    (disabled ? ' disabled' : '') + extra + '>' + esc(label) + '</button>'
  );
}

function ghost(label, action, attrs) {
  const extra = attrs || '';
  const focusId = actionFocusId(action, extra);
  return '<button type="button" class="btn btn--ghost"' + focusId + ' data-action="' + esc(action) + '"' + extra + '>' + esc(label) + '</button>';
}

function backBtn(to) {
  return ghost('Back', 'back', ' data-step="' + esc(to) + '"');
}

function runRateLines(options) {
  return rateLines(options).map((line) => '<p class="run-rate">' + esc(line) + '</p>').join('');
}

function notice(text, kind, inlineNote) {
  if (!text) return '';
  const key = inlineNote ? ' data-inline-note="' + esc(inlineNote) + '"' : '';
  return '<div class="notice notice--' + esc(kind || 'info') + '"' + key + ' role="status" aria-live="polite">' + esc(text) + '</div>';
}

// renderNotice stacks app-level banners and same-screen launch refusals above
// the step's own screen. vm.items: [{text, kind, inlineNote}]
export function renderNotice(vm) {
  const items = (vm && vm.items) || [];
  return items.filter((i) => i && i.text).map((i) => notice(i.text, i.kind, i.inlineNote)).join('');
}

export function renderStepBar(flowState, busy, controls) {
  const status = stepStatus(flowState);
  const connectBusy = !!(busy && busy.connecting);
  const items = STEPS.map(function (step, i) {
    let st = status[step.key] ? status[step.key].status : 'locked';
    let lockReason = st === 'locked' ? stepLockReason(flowState, step.key) : '';
    if (controls && (st === 'available' || st === 'done')) {
      // Markup follows the same selector as click handling. A destination the
      // selector denies (for example every other step during Apply) is text,
      // never a disabled button that still looks like a navigation target.
      const action = actionState(controls, 'enter-' + step.key, { step: step.key });
      if (!action.enabled) {
        st = 'locked';
        lockReason = action.reason || stepLockReason(flowState, step.key);
      }
    }
    const aria = st === 'current' ? ' aria-current="step"' : '';
    const spinner = step.key === 'connect' && connectBusy
      ? ' <svg class="icon steps__spinner" width="15" height="15" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><use href="#i-refresh"></use></svg><span class="visually-hidden">Connecting</span>'
      : '';
    const mark = st === 'done' ? ' ' + icon('i-check') : '';
    const lockedWord = lockReason
      ? '<span class="steps__locked">locked</span><span class="visually-hidden">' + esc(lockReason) + '</span>'
      : '';
    const title = lockReason ? ' title="' + esc(lockReason) + '"' : '';
    const contents =
      '<span class="steps__num">' + esc(i + 1) + '</span>' +
      '<span class="steps__label">' + esc(step.label) + '</span>' + spinner + mark + lockedWord;
    const opening = '<li class="steps__item steps__item--' + esc(st) + '"' + aria + title + '>';
    if (st === 'available' || st === 'done') {
      return opening +
        '<button type="button" class="steps__button" id="step-enter-' + esc(step.key) + '" data-action="enter-' + esc(step.key) + '" data-step="' + esc(step.key) + '">' +
        contents + '</button></li>';
    }
    return opening + contents + '</li>';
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
    // Design 13.3: the transport returns as a FIXED read-only line (no
    // selector); the reason it is the only one is stated with it. The
    // Connect request keeps sending transport 'userspace' (app.js).
    '<p class="transport__line">Transport: Userspace (the only transport in this app)</p>' +
    '<p class="field__hint">The kernel transport needs a mount, which Windows and macOS do not have.</p>';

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
    details(adv + logsBlock(v.logs), 'Details — transport, auxiliary gids, timeouts, logs') +
    actionRow([primary('Connect', 'connect', busy || !v.canConnect)])
  );
}

// ---------------------------------------------------------------------
// 2 Build spec
// ---------------------------------------------------------------------

// The Build step uses design section 14's one-screen layout: a permanent
// tree, selected-object ACL view and three sections with a fixed footer.

const ACE_TYPE_WORD = { allow: 'Allow', deny: 'Deny', audit: 'Audit', alarm: 'Alarm' };

// aceItem is one numbered entry in plain words. An unparseable line shows its
// raw text (esc'd) — never a guess. objectWord names the panel's exemplar
// kind ("folder"/"file") so the inheritance line can truthfully say
// "applies to: this folder".
function aceItem(parsed, objectWord) {
  if (parsed.type === 'unknown') {
    return '<li class="ace ace--unknown"><code>' + esc(parsed.raw) + '</code></li>';
  }
  const inherited = parsed.inherited ? ' ace--inherited' : '';
  const mark = parsed.inherited ? ' <span class="ace__inherited">(inherited)</span>' : '';
  const typeWord = ACE_TYPE_WORD[parsed.type] || parsed.type;
  const perms = parsed.perms.length
    ? '<p class="ace__perms">' + esc(parsed.perms.join(', ')) + '</p>'
    : '<p class="ace__perms">no permissions listed</p>';
  const phrases = inheritText(parsed, objectWord);
  const inherit = phrases.length
    ? '<p class="ace__inherit">' + esc(phrases.join('; ')) + '</p>'
    : '';
  return (
    '<li class="ace ace--' + esc(parsed.type) + inherited + '">' +
    '<p class="ace__head"><span class="ace__type ace__type--' + esc(parsed.type) + '">' + esc(typeWord) + '</span> ' +
    '<span class="ace__who">' + esc(parsed.whoLabel) + '</span>' + mark + '</p>' +
    perms + inherit +
    '</li>'
  );
}

// buildObjectPanel draws exactly the selected ObjectResult. A staged capture
// can supply the selected example's replacement view after the changed banner;
// it never supplies a panel for a different current selection.
function buildObjectPanel(browse) {
  const b = browse || {};
  const selected = b.selected || null;
  let panel = b.panel && !b.panel.error ? b.panel : null;
  const build = b.staged;
  if (build && selected) {
    if (build.dir === selected.path) {
      panel = {
        path: build.dir, kind: 'dir', mode: build.dirMode, dacl: build.dirAces,
        sacl: build.dirSacl, owner: build.dirOwner,
      };
    } else if (build.file === selected.path) {
      panel = {
        path: build.file, kind: 'file', mode: build.fileMode, dacl: build.fileAces,
        sacl: build.fileSacl, owner: build.fileOwner,
      };
    }
  }
  if (panel && selected && panel.path === selected.path) return panel;
  return b.panel || null;
}

function buildModeLine(mode) {
  const mt = modeText(mode);
  return mt
    ? '<p class="aclpanel__mode">Mode ' + esc(mt) + ' (read from the server)</p>'
    : '<p class="aclpanel__mode">Mode not available</p>';
}

function buildAceGroup(label, lines, objectWord) {
  const list = Array.isArray(lines) ? lines : [];
  const body = list.length
    ? '<ol class="aclpanel__aces">' + list.map((line) => aceItem(parseAce(line), objectWord)).join('') + '</ol>'
    : '<p class="aclpanel__empty">No entries.</p>';
  return '<section class="acl-group"><h3>' + esc(label + ' (' + list.length + ')') + '</h3>' + body + '</section>';
}

function buildObjectHtml(browse) {
  const b = browse || {};
  const selected = b.selected || null;
  const panel = buildObjectPanel(b);
  const selectedPath = selected ? selected.path : panel && panel.path ? panel.path : '';
  const basename = String(selectedPath || '').split('/').filter(Boolean).pop() || selectedPath || '';
  const proven = !!(b.proof && b.proof.state === 'proven');
  const unconfirmedDir = !!(selected && selected.kind === 'dir' && b.selectedDirConfirmed === false);
  const selectedDir = !!(selected && selected.kind === 'dir' && !unconfirmedDir);
  const isDir = !!(panel && panel.kind === 'dir' && !panel.error);
  const isFile = !!(panel && panel.kind === 'file' && !panel.error);
  const testMarked = !!(proven && cleanPosix(b.proof.dir) === cleanPosix(selectedPath));
  const dirMarked = !!(b.examples && b.examples.dir && selected && b.examples.dir.path === selected.path);
  const fileMarked = !!(b.examples && b.examples.file && selected && b.examples.file.path === selected.path);
  const openError = unconfirmedDir && b.openPath ? b.openPath.error : '';
  const openingNote = unconfirmedDir
    ? '<p class="' + (openError ? 'field__msg is-bad' : 'field__hint') + '">' + esc(openError || 'Opening this path…') + '</p>'
    : '';

  let buttons = '';
  let body;
  if (!proven) {
    // Before a proof, selecting only identifies the folder. The one action is
    // deliberately in this pane, next to the name of the folder it will prove.
    if (unconfirmedDir) {
      buttons = '<div class="actions object-panel__actions">' +
        '<button type="button" class="btn btn--sm" id="use-as-test-folder" data-action="use-as-test-folder" disabled>Use as test folder</button></div>';
      body = '<h2>' + esc(basename) + '</h2>' +
        '<p class="object-panel__path"><code>' + esc(selectedPath) + '</code></p>';
    } else if (selectedDir) {
      buttons = '<div class="actions object-panel__actions">' +
        '<button type="button" class="btn btn--sm" id="use-as-test-folder" data-action="use-as-test-folder">Use as test folder</button></div>';
      body = '<h2>' + esc(basename) + '</h2>' +
        '<p class="object-panel__path"><code>' + esc(selectedPath) + '</code></p>' +
        '<p class="field__hint">The app creates 1 temporary folder here to check that it can read permissions, then deletes it.</p>';
    } else if (selected && selected.kind === 'file') {
      body = '<h2>' + esc(basename) + '</h2>' +
        '<p>Select a folder first. The test folder must be a folder, not a file.</p>';
    } else {
      body = '<h2>Choose a test folder to show permissions</h2>';
    }
  } else {
    if (selected) {
      buttons = '<div class="actions object-panel__actions">' +
        '<button type="button" class="btn btn--sm" id="use-as-test-folder" data-action="use-as-test-folder"' + (selectedDir ? '' : ' disabled') + '>' + (testMarked ? '✓ ' : '') + 'Use as test folder</button>' +
        '<button type="button" class="btn btn--sm" id="use-as-folder-example" data-action="use-as-folder-example"' + (isDir ? '' : ' disabled') + '>' + (dirMarked ? '✓ ' : '') + 'Use as folder example</button>' +
        '<button type="button" class="btn btn--sm" id="use-as-file-example" data-action="use-as-file-example"' + (isFile ? '' : ' disabled') + '>' + (fileMarked ? '✓ ' : '') + 'Use as file example</button>' +
        '</div>';
    }
    if (!panel) {
      body = selected
        ? '<h2>' + esc(basename) + '</h2><p class="object-panel__path"><code>' + esc(selectedPath) + '</code></p><p class="field__hint">Loading…</p>'
        : '<h2>Choose a test folder to show permissions</h2>';
    } else if (panel.error) {
      body = '<h2>Selected object</h2><p class="object-panel__path"><code>' + esc(panel.path || '') + '</code></p>' +
        '<p class="field__msg is-bad">' + esc(panel.error) + '</p>';
    } else {
      const objectWord = panel.kind === 'file' ? 'file' : 'folder';
      const groups = groupEntries(panel.dacl);
      const audit = Array.isArray(panel.sacl) ? panel.sacl : [];
      // ACE order is semantic in NFSv4. The explanatory groups may regroup the
      // DACL, but the raw view is exactly the server's DACL then SACL order.
      const rawDacl = Array.isArray(panel.dacl) ? panel.dacl : [];
      const raw = ([]).concat(rawDacl, audit).join('\n');
      const auditTag = audit.length ? '<span class="badge">Audit entries (' + audit.length + ')</span>' : '';
      const auditLine = audit.length
        ? '<p class="warn-sentence">This object carries audit entries, which this version cannot apply.</p>'
        : '';
      const auditGroup = audit.length ? buildAceGroup('Audit entries', audit, objectWord) : '';
      body =
        '<div class="object-panel__head"><div><h2>' + esc(basename) + '</h2></div>' + auditTag + '</div>' +
        '<p class="object-panel__path"><code>' + esc(panel.path || '') + '</code></p>' +
        '<p class="object-panel__summary">' + esc(objectSummary(panel)) + '</p>' + auditLine +
        buildAceGroup('Own entries', groups.own, objectWord) +
        buildAceGroup('Marked inherited', groups.inherited, objectWord) + auditGroup +
        '<p class="aclpanel__note">' + esc(SMB_STATE_NOTE) + '</p>' +
        '<details class="object-panel__raw" data-keep="raw-acl:' + escAttr(panel.path || '') + '"><summary id="raw-acl-' + esc(encodeURIComponent(panel.path || '')) + '">Raw ACL (nfs4_getfacl form)</summary><pre class="pre--raw">' + esc(raw) + '</pre></details>';
    }
  }
  return '<div class="object-panel"><div class="pane__scroll" data-scroll="build-object-panel" data-focus-pane="build-object">' + buttons + openingNote + body + '</div></div>';
}

// comparedCaptureLines renders a captured ACE list in capture order. A viewed
// baseline is consumed as a multiset: unchanged lines keep their place, new
// lines say "new", and viewed lines absent from the capture say "removed".
// With no baseline there is no honest comparison to make, so no marker appears.
function comparedCaptureLines(captured, viewed) {
  const current = Array.isArray(captured) ? captured : [];
  if (!Array.isArray(viewed)) return current.join('\n');
  const unmatched = viewed.slice();
  const out = current.map((line) => {
    const index = unmatched.indexOf(line);
    if (index < 0) return 'new ' + line;
    unmatched.splice(index, 1);
    return line;
  });
  return out.concat(unmatched.map((line) => 'removed ' + line)).join('\n');
}

function capturedChangesHtml(browse) {
  const b = browse || {};
  const build = b.staged;
  if (!build) return '';
  const examples = b.examples || {};
  const blocks = [];
  for (const which of ['dir', 'file']) {
    if (!changedSinceViewed(examples[which], build, which)) continue;
    const path = which === 'dir' ? build.dir : build.file;
    const mode = which === 'dir' ? build.dirMode : build.fileMode;
    const owner = which === 'dir' ? build.dirOwner : build.fileOwner;
    const aces = (which === 'dir' ? build.dirAces : build.fileAces) || [];
    const sacl = (which === 'dir' ? build.dirSacl : build.fileSacl) || [];
    const viewed = examples[which] && examples[which].view;
    const viewedDacl = viewed && viewed.dacl;
    const viewedSacl = viewed && viewed.sacl;
    const ownerWords = ownerText(owner);
    blocks.push('<section class="captured-change"><h3>' + (which === 'dir' ? 'Folders copy from' : 'Files copy from') + '</h3>' +
      '<code>' + esc(path || '') + '</code>' + buildModeLine(mode) +
      '<p class="aclpanel__owner">' + esc(ownerWords.owner) + '   ' + esc(ownerWords.group) + '</p>' +
      '<h4>DACL</h4><pre class="pre--raw">' + esc(comparedCaptureLines(aces, viewedDacl)) + '</pre>' +
      '<h4>Audit entries (SACL)</h4><pre class="pre--raw">' + esc(comparedCaptureLines(sacl, viewedSacl)) + '</pre></section>');
  }
  return blocks.join('');
}

function buildSectionBadge(number, done, next) {
  return '<span class="build-section__number' + (done ? ' is-done' : next ? ' is-next' : '') + '">' + (done ? '✓' : number) + '</span>';
}

function buildExampleSlot(which, example, build) {
  const label = which === 'dir' ? 'Folders copy from' : 'Files copy from';
  const changed = !!(build && changedSinceViewed(example, build, which));
  let detail = '<p class="field__hint">Not set.</p>';
  if (example) {
    const view = example.view || {};
    const mt = modeText(view.mode);
    const count = Array.isArray(view.dacl) ? view.dacl.length : 0;
    detail = '<code>' + esc(example.path || '') + '</code>' +
      (example.view ? '<p class="field__hint">' + esc(count + ' entries' + (mt ? '; mode ' + mt : '')) + '</p>' : '<p class="field__hint">Changed view needed.</p>');
  }
  return '<div class="example-slot"><span class="field__label">' + esc(label) + (changed ? ' <span class="badge">changed</span>' : '') + '</span>' + detail +
    '<button type="button" class="btn btn--sm" id="clear-example-' + esc(which) + '" data-action="clear-example" data-which="' + esc(which) + '"' + (example ? '' : ' disabled') + '>Clear</button></div>';
}

function buildTreeHtml(tree, browse) {
  const t = tree || {};
  const nodes = t.nodes || {};
  const root = t.root || '/';
  const rn = nodes[root];
  const listing = rn && rn.error
    ? '<p class="field__msg is-bad">' + esc(rn.error) + '</p>'
    : !rn || rn.loading || rn.entries === null || rn.entries === undefined
    ? '<p class="field__hint">Loading…</p>'
    : !rn.entries.length && !rn.truncated
    ? '<p class="field__hint">This folder is empty.</p>'
    : '<ul class="browlist browlist--tree">' + treeRows(t, root, browse, activeTreePath(t, browse)) + '</ul>' + (rn.truncated ? TREE_TRUNCATED_HINT : '');
  return '<div class="build-tree"><div class="pane__scroll" data-scroll="build-tree" data-focus-pane="build-tree">' +
    '<h2>Tree</h2>' +
    '<label class="field__label" for="build-tree-path">Go to path</label>' +
    '<div class="field__with-btn"><input class="field__input" id="build-tree-path" data-field="build-tree-path" type="text" value="' + esc(t.goToPath || root) + '" />' +
    '<button type="button" class="btn btn--sm" id="tree-open" data-action="tree-open">Open</button></div>' +
    '<label class="field__label" for="build-tree-filter">Filter names</label>' +
    '<input class="field__input" id="build-tree-filter" data-field="build-tree-filter" type="text" value="' + esc(t.filter || '') + '" />' +
    '<nav class="crumbs" aria-label="Path">' + treeCrumbs(t) + '</nav>' + listing + '</div></div>';
}

// renderBuild is the revision 4 one-phase screen. All panes read the Task 4
// reducer state; there is no example browse dialog and no second capture page.
export function renderBuild(vm) {
  const v = vm || {};
  const b = v.browse || {};
  const examples = b.examples || { dir: null, file: null };
  const proof = b.proof || { state: 'none', dir: '', error: '' };
  const build = b.staged;
  const refusal = build && build.error ? plainError(build.error) : null;
  const marked = !!(examples.dir && examples.file);
  const busy = !!v.busy || !!b.building;
  const nextSection = proof.state !== 'proven' ? 1 : !marked ? 2 : 3;
  const banner = build && !refusal
    ? '<div class="notice notice--warn" role="status">These permissions changed since you viewed them.</div>'
    : '';
  const refusalBlock = refusal
    ? '<div class="verdict verdict--bad">' +
      '<p class="verdict__head">' + icon('i-alert') + '<span class="verdict__tone">Attention</span></p>' +
      '<h2 class="verdict__title">' + esc(refusal.sentence) + '</h2>' +
      '<p class="verdict__line" aria-live="polite">' + esc(refusal.action) + '</p>' +
      '<button type="button" class="btn btn--sm" id="save-spec-refusal" data-action="save-spec">Save spec for CLI</button></div>'
    : '';
  const proofText = proof.state === 'proving'
    ? 'Proving safe reads…'
    : proof.state === 'proven'
    ? 'Safe reads proven.'
    : proof.state === 'failed'
    ? plainError(proof.error).sentence
    : proof.state === 'expired'
      ? 'Safe-read proof expired. Choose the test folder again.'
      : 'No safe-read proof.';
  const draftTestFolder = testFolderValue(v);
  const provenFolderLine = proof.state === 'proven' && proof.dir
    ? '<p class="field__hint" id="proven-folder">Proven folder: <code>' + esc(proof.dir) + '</code></p>'
    : '';
  const draftProofNote = proof.state === 'proven' && proof.dir
    ? '<p class="field__hint" id="test-folder-draft-state"' + (cleanPosix(draftTestFolder) !== cleanPosix(proof.dir) ? '' : ' hidden') + '>Field is not proven yet.</p>'
    : '';
  const rightDetails =
    '<div class="check"><input type="checkbox" id="f-dacl" disabled /><label for="f-dacl">Also write the DACL</label></div>' +
    '<p class="field__hint">Audit entries are not supported in this version, so this switch is off.</p>' +
    (build && build.yaml ? '<pre class="spec__pre">' + esc(build.yaml) + '</pre><button type="button" class="btn btn--sm" id="save-spec-details" data-action="save-spec">Save spec for CLI</button>' : '') +
    (!build && v.specText ? '<pre class="spec__pre">' + esc(v.specText) + '</pre><button type="button" class="btn btn--sm" id="save-spec-details" data-action="save-spec">Save spec</button>' : '') +
    (v.cli ? cliBlock(v.cli) : '') + logsBlock(v.logs);
  const right =
    '<div class="build-sections"><div class="pane__scroll" data-scroll="build-sections" data-focus-pane="build-sections">' +
    '<section class="build-section"><h2>' + buildSectionBadge(1, proof.state === 'proven', nextSection === 1) + ' Test folder</h2>' +
    '<label class="field__label" for="test-folder">Test folder</label>' +
    '<div class="field__with-btn field__with-btn--test-folder"><input class="field__input" id="test-folder" data-field="test-folder" type="text" value="' + esc(draftTestFolder) + '" />' +
    '<button type="button" class="btn btn--sm" id="set-test-folder" data-action="set-test-folder">Use as test folder</button></div>' +
    provenFolderLine + draftProofNote + '<p class="field__hint">' + esc(proofText) + '</p>' +
    (proof.state === 'failed' && proof.error ? '<pre class="pre--raw">' + esc(proof.error) + '</pre>' : '') + '</section>' +
    '<section class="build-section"><h2>' + buildSectionBadge(2, marked, nextSection === 2) + ' Examples</h2>' +
    buildExampleSlot('dir', examples.dir, build) + buildExampleSlot('file', examples.file, build) + '</section>' +
    '<section class="build-section"><h2>' + buildSectionBadge(3, false, nextSection === 3) + ' Spec</h2>' +
    '<p>Read the two examples and build the spec.</p>' +
    (v.savedPath ? '<p class="screen__line">Saved to <code>' + esc(v.savedPath) + '</code></p>' : '') +
    details(rightDetails, 'Details — DACL switch, spec text, CLI equivalent, logs') + '</section></div></div>';
  const status = marked ? '' : 'Needs a folder example and a file example.';
  const footer =
    '<footer class="build-footer"><div class="actions"><button type="button" class="btn btn--primary" id="use-spec" data-action="use-spec"' +
    (!marked ? ' data-reason-target="build-missing-examples-reason"' : '') +
    (!marked || busy || (build && build.error) ? ' disabled' : '') + '>Use This Spec</button>' +
    (v.specReady ? ' <button type="button" class="btn btn--sm" id="continue-scan" data-action="continue-scan">Continue to Scan</button>' : '') +
    backBtn('connect') + '</div>' +
    (v.inlineNote ? '<p id="build-footer-note" class="field__hint">' + esc(v.inlineNote) + '</p>' : '') +
    (status ? '<p id="build-missing-examples-reason">' + esc(status) + '</p>' : '') + '</footer>';
  return screen(
    '<div class="build-one-screen">' + heading('Build the spec') +
    '<p class="screen__line">Permissions are only read here. The read check creates 1 temporary folder in the test folder and then deletes it.</p>' +
    '<div class="build-grid">' + right + buildTreeHtml(v.tree, b) +
    '<div class="build-object"><div class="pane__scroll" data-scroll="build-object" data-focus-pane="build-object">' + banner + refusalBlock + capturedChangesHtml(b) + buildObjectHtml(b) + '</div></div></div>' +
    footer + '</div>'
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
      '<p class="progress">' + esc(formatCount(v.progress && v.progress.enumerated)) + ' found so far</p>' +
      runRateLines({ progress: v.progress }) +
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
    const outdated = v.outdated
      ? '<p class="badge badge--hist">From before Apply. Scan again to see the current state.</p>'
      : '';
    let primaryBtn;
    if (v.outdated) {
      primaryBtn = v.applyFinished
        ? primary('Verify', 'to-step', false, ' data-step="verify"')
        : primary('Scan again', 'to-step', false, ' data-step="scan"');
    } else if (head.primaryAction) {
      primaryBtn = primary(head.primaryAction.label, 'to-step', false, ' data-step="' + esc(head.primaryAction.step) + '"');
    } else if (head.secondaryAction) {
      primaryBtn = primary(head.secondaryAction.label, 'to-step', false, ' data-step="' + esc(head.secondaryAction.step) + '"');
    } else {
      primaryBtn = primary('Scan again', 'to-step');
    }
    // The verdict's secondary action (always "Scan again" where the design
    // defines one) is a REAL control on the row, not just data: a smoke or
    // manual pass must be able to re-run from the result screen.
    const secondaryBtn = v.outdated && v.applyFinished
      ? ghost('Scan again', 'to-step', ' data-step="scan"')
      : !v.outdated && head.secondaryAction && head.primaryAction
        ? ghost(head.secondaryAction.label, 'to-step', ' data-step="' + esc(head.secondaryAction.step) + '"')
        : '';
    const fullReport = v.report ? '<pre class="pre--raw">' + esc(JSON.stringify(v.report, null, 2)) + '</pre>' : '';
    const backControl = v.applyFinished ? ghost('Apply result', 'back', ' data-step="apply"') : backBtn(v.backTo || 'build');
    return screen(
      heading(head.headline.replace(/\.$/, '')) +
      verdictBlock(head) +
      runRateLines({ report: v.report }) +
      hist +
      outdated +
      reportTargetBlock(v) +
      known +
      warningsList(v.report, v.errorText) +
      saveErr +
      details(
        '<div class="field"><label class="field__label" for="excludes-text">Extra excludes</label>' +
        '<textarea class="field__input" id="excludes-text" data-field="excludes-text" rows="2">' + esc(v.excludesText || '') + '</textarea>' +
        '<p class="field__hint">Comma- or newline-separated patterns, on top of the spec’s own excludes.</p></div>' +
        fullReport +
        cliBlock(v.cli) +
        logsBlock(v.logs),
        'Details — extra excludes, full report, CLI equivalent, logs',
        'scan-inputs'
      ) +
      // Review item 5: "Edit folder" returns to the pre-scan inputs (the
      // Scan screen's ready phase) WITHOUT launching a scan, on every
      // verdict screen here — the operator may simply want to point the next
      // run at a different folder.
      actionRow([primaryBtn, secondaryBtn, ghost('Edit folder', 'edit-folder'), backControl])
    );
  }

  // ready — pre-scan. Design section 13.1: the folder to repair is chosen
  // HERE, after the examples and their ACLs have been seen, together with
  // the deliberate whole-export checkbox. The Scan button stays locked until
  // the folder passes the instant field checks (folder.mjs; the backend
  // stays authoritative).
  const check = v.folderCheck || { ok: false, message: 'choose the folder to repair' };
  const feedback = check.ok
    ? '<p class="field__msg is-ok" id="folder-feedback">Folder looks well formed.</p>'
    : v.folderAttempted
      ? '<p class="field__msg is-bad" id="folder-feedback">' + esc(check.message) + '</p>'
      : '<p class="field__hint" id="folder-feedback">Choose a folder to repair.</p>';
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
  const backControl = v.applyFinished ? ghost('Apply result', 'back', ' data-step="apply"') : backBtn(v.backTo || 'build');
  // Review round 2, item 1: a spec whose exemplar fields have moved off the
  // pair it was built from authorizes nothing — a scan run on it could
  // re-arm Preview apply from bytes the operator has already contradicted.
  // The same rule is reachable here through a same-target reconnect (the
  // flow lands on Scan whenever a spec stands), so the lock states its
  // reason on this screen too.
  const staleSpecLine = v.specStale && !v.busy
    ? '<p class="field__msg is-bad">The examples changed since this spec was accepted: Scan stays locked until they are read again on the Build spec screen.</p>'
    : '';
  return screen(
    heading('Scan') +
    '<p class="screen__line">Checks existing permissions against the spec without changing them. Creates a temporary test folder.</p>' +
    (v.errorText ? '<p class="field__msg is-bad">' + esc(v.errorText) + '</p>' : '') +
    staleSpecLine +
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
      treeBlock(v.busy) +
      cliBlock(v.cli) +
      logsBlock(v.logs),
      'Details — extra excludes, tree browser, CLI equivalent, logs',
      'scan-inputs'
    ) +
    // When this ready view is the "Edit folder" escape opened from a finished
    // apply/verify (Build is locked then), Back exits to Verify; otherwise it
    // is the ordinary pre-scan screen and Back is Build.
    actionRow([primary(again, 'start-scan', v.busy || !v.canRun), backControl])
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
      '<p class="progress">' + esc(formatCount(v.progress && v.progress.enumerated)) + ' seen so far</p>' +
      runRateLines({ progress: v.progress }) +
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
      runRateLines({ report: v.report }) +
      targetBlock(v) +
      // Review item 27: the preview screen carries the same Warnings block the
      // other result screens show (warnings first, then the incomplete
      // reasons, then the surfaced error text) — words, not raw JSON.
      warningsList(v.report, '') +
      sample +
      details(
        (v.report ? '<pre class="pre--raw">' + esc(JSON.stringify(v.report, null, 2)) + '</pre>' : '') +
        (v.report && Array.isArray(v.report.sample) ? '<ul class="pathlist">' + v.report.sample.map((p) => '<li><code>' + esc(p) + '</code></li>').join('') + '</ul>' : '') +
        cliBlock(v.cli) +
        logsBlock(v.logs),
        'Details — sample report, CLI equivalent, logs'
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
    const reasons = '<ul class="reasons" id="confirm-unmet-reasons"' + (cs.reasons.length ? '' : ' hidden') + '>' + cs.reasons.map((r) => '<li class="reasons__item">' + esc(r) + '</li>').join('') + '</ul>';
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
      actionRow([
        '<button type="button" class="btn btn--primary" id="apply-now" data-action="apply-now" data-reason-target="confirm-unmet-reasons"' + (cs.canApply ? '' : ' disabled') + '>Apply to this folder</button>',
        backBtn('scan'),
      ]) +
      reasons
    );
  }

  if (phase === 'unknown') {
    return screen(
      heading('Apply outcome unknown') +
      '<p class="warn-sentence">' + (v.disconnectUnknown
        ? 'Disconnected while Apply was unfinished. The outcome is not known yet.'
        : 'The connection was lost while applying. The outcome is not known yet.') + '</p>' +
      '<p class="screen__line">Reconnect only after the backend reports the old Apply Done or refuses the new connection.</p>' +
      actionRow([backBtn('connect')])
    );
  }

  if (phase === 'running') {
    // No Stop button: the bounded engine stop does not exist in this version,
    // and a fake control would be a lie (design section 7, Q2). The screen
    // says so instead.
    return screen(
      heading('Applying to ' + (t.wholeExport ? t.export : t.folder || '')) +
      '<p class="screen__line">Writing ACLs. A completed ACL write is not rolled back by Stop.</p>' +
      '<p class="progress">' + esc(formatCount(v.progress && v.progress.enumerated)) + ' objects seen so far</p>' +
      runRateLines({ progress: v.progress }) +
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
  if (v.connected === false) {
    primaryBtn = '';
  } else if (head.primaryAction) {
    primaryBtn = primary(head.primaryAction.label, 'to-step', false, ' data-step="' + esc(head.primaryAction.step) + '"');
  } else {
    primaryBtn = primary('Scan again', 'to-step', false, ' data-step="scan"');
  }
  return screen(
    heading(head.headline.replace(/[.—-]+$/, '').trim()) +
    verdictBlock(head) +
    runRateLines({ report: v.report, apply: true }) +
    hist +
    '<p class="badge badge--done" role="status" aria-live="polite">Apply finished.' + ' ' + esc(head.headline) + '</p>' +
    targetBlock(v) +
    warningsList(v.report, v.errorText) +
    saveErr +
    details(
      (v.report ? '<pre class="pre--raw">' + esc(JSON.stringify(v.report, null, 2)) + '</pre>' : '') +
      cliBlock(v.cli) +
      logsBlock(v.logs),
      'Details — full report, CLI equivalent, logs'
    ) +
    (v.connected === false ? '' : (v.newSpecBusy ? '<p class="field__hint">Start a new spec is available after the current operation finishes.</p>' : '')) +
    (v.connected === false
      ? actionRow([backBtn('connect')])
      : actionRow([primaryBtn, backBtn('scan'), ghost('Start a new spec', 'new-spec', v.newSpecBusy ? ' disabled' : '')]))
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
      '<p class="progress">' + esc(formatCount(v.progress && v.progress.enumerated)) + ' found so far</p>' +
      runRateLines({ progress: v.progress }) +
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
      primaryBtn = v.finished ? '' : primary('Done', 'finish', false, ' data-done=""');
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
      ? '<p class="badge badge--done" role="status" aria-live="polite">Finished. Disconnect or start a new spec when you are ready.</p>'
      : '';
    return screen(
      heading(head.headline.replace(/\.$/, '')) +
      verdictBlock(head) +
      runRateLines({ report: v.report }) +
      doneNote +
      '<p class="badge badge--done" role="status" aria-live="polite">Verify finished. ' + esc(head.headline) + '</p>' +
      reportTargetBlock(v) +
      warningsList(v.report, v.errorText) +
      saveErr +
      details(
        (v.report ? '<pre class="pre--raw">' + esc(JSON.stringify(v.report, null, 2)) + '</pre>' : '') +
        cliBlock(v.cli) +
        logsBlock(v.logs),
        'Details — full report, CLI equivalent, logs'
      ) +
      // Review item 5: same pre-scan escape hatch as the Scan result screens
      // — point the next run at another folder without launching anything.
      (v.newSpecBusy ? '<p class="field__hint">Start a new spec is available after the current operation finishes.</p>' : '') +
      actionRow([primaryBtn, ghost('Edit folder', 'edit-folder'), backBtn('apply'), ghost('Start a new spec', 'new-spec', v.newSpecBusy ? ' disabled' : '')])
    );
  }

  return screen(
    heading('Verify the repair') +
    '<p class="screen__line">Runs the same scan again, after the apply, to confirm the result.</p>' +
    (v.errorText ? '<p class="field__msg is-bad">' + esc(v.errorText) + '</p>' : '') +
    targetBlock(v) +
    details(cliBlock(v.cli) + logsBlock(v.logs), 'Details — CLI equivalent, logs') +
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
      '<button type="button" class="btn btn--sm" id="open-runbook" data-action="open-runbook">Open runbook</button>' +
      logsBlock(v.logs),
      'Details — full technical message, runbook, logs'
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
// Browse dialog (one-level directory list; the DEFAULT per design Q7) and
// the full tree browser behind Details (design 13.3). Both share the same
// dialog scaffolding — backdrop, modal role, focusable title — and the same
// Escape/close + focus-restore behavior in app.js.
// ---------------------------------------------------------------------

function dialogShell(titleId, title, pathLine, body, actions, hasRows) {
  return (
    '<div class="dialog-backdrop">' +
    '<div class="dialog" id="dialog-window" role="dialog" aria-modal="true" aria-labelledby="' + esc(titleId) + '" tabindex="-1" data-scroll="dialog-frame" data-focus-pane="dialog-list">' +
    '<h2 class="dialog__title" id="' + esc(titleId) + '" tabindex="-1">' + esc(title) + '</h2>' +
    pathLine +
    '<div class="dialog__body' + (hasRows ? '' : ' dialog__body--empty') + '" tabindex="-1" data-scroll="dialog-list" data-focus-pane="dialog-list">' + body + '</div>' +
    actions +
    '</div></div>'
  );
}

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
        '<button type="button" id="browse-row-' + esc(treeKey(e.path)) + '" class="browerow__name' + (selectable ? '' : ' is-disabled') + '" data-action="' + esc(act) + '" data-path="' + escAttr(e.path) + '"' +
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
  const exportTop = cleanPosix(v.path || v.root || '/') === cleanPosix(v.root || '/');
  return dialogShell('browse-title', v.title || 'Choose a path',
    '<p class="dialog__path"><code>' + esc(v.path || '') + '</code></p>',
    body,
    actionRow([
      primary(canChoose ? 'Choose this folder' : 'Close', canChoose ? 'browse-choose' : 'browse-close', canChoose ? chooseOff : false, canChoose ? ' id="browse-choose"' : ' id="browse-close-primary"'),
      v.path ? ghost('Up', 'browse-up', (v.loading || exportTop ? ' disabled' : '') + ' id="browse-up"') : '',
      ghost('Cancel', 'browse-close', ' id="browse-cancel"'),
    ]),
    !!rows
  );
}

// ---------------------------------------------------------------------
// Full tree browser (design 13.3): the one-level dialog's scaffolding plus
// expandable rows (children load lazily through the SAME listDir binding), a
// filter box (case-insensitive substring over the selected folder's entries)
// and a breadcrumb (every segment jumps there). Choose fills the last-focused
// path field with the listing's EXACT characters (review item 17); the picked
// value is assembled in app.js from the listing's own names, never retyped.
// vm: { field, kind: 'folder'|'file', title, root, path, pathIsDir, filter,
//       filterAt, nodes: { [path]: { entries|null, expanded, loading, error,
//       truncated } } }
// ---------------------------------------------------------------------

const TREE_TRUNCATED_HINT =
  '<p class="field__hint">Listing truncated here; narrow with the filter or type the path.</p>';

function treeJoin(p, name) {
  return p === '/' ? '/' + name : String(p).replace(/\/+$/, '') + '/' + name;
}

function treeSegs(p) {
  return String(p || '').split('/').filter(Boolean);
}

// treeKey is the stable focus key for one dialog control: every crumb, twist
// and row button carries id "<role>-<encodeURIComponent(path)>". The dialog
// re-renders wholesale as listings land, which destroys the clicked node;
// the id lets app.js hand keyboard focus back to the SAME control (not the
// dialog wrapper) across loading and completion renders. encodeURIComponent
// is injective, so distinct paths never share an id.
function treeKey(p) {
  return encodeURIComponent(String(p));
}

function treeCrumbs(v) {
  const root = v.root || '/';
  const rootSegs = treeSegs(root);
  const rootLabel = rootSegs.length ? rootSegs[rootSegs.length - 1] : '/';
  let out =
    '<button type="button" id="crumb-' + esc(treeKey(root)) + '" class="crumb" data-action="tree-crumb" data-path="' + escAttr(root) + '">' + esc(rootLabel) + '</button>';
  const sel = String(v.path || root);
  const rootClean = String(root).replace(/\/+$/, '');
  if (sel === root || (rootClean && sel.indexOf(rootClean + '/') === 0)) {
    let p = root;
    for (const seg of treeSegs(sel).slice(rootSegs.length)) {
      p = treeJoin(p, seg);
      out +=
        '<span class="crumb__sep" aria-hidden="true">/</span>' +
        '<button type="button" id="crumb-' + esc(treeKey(p)) + '" class="crumb" data-action="tree-crumb" data-path="' + escAttr(p) + '">' + esc(seg) + '</button>';
    }
  }
  return out;
}

// treeStatus is one expanded folder's own listing state. ERROR FIRST: a
// failed listing keeps entries null and loading false, so checking the
// loading/entries state before the error rendered a permanent "Loading…"
// line over the refusal — the operator never learned the listing had failed
// (review: a failed child listing must show its error).
function treeStatus(nodes, path) {
  const n = (nodes || {})[path];
  if (!n) return '<p class="field__hint">Loading…</p>';
  if (n.error) return '<p class="field__msg is-bad">' + esc(n.error) + '</p>';
  if (n.loading || n.entries === null || n.entries === undefined) return '<p class="field__hint">Loading…</p>';
  if (!n.entries.length && !n.truncated) return '<p class="field__hint">This folder is empty.</p>';
  return '';
}

// activeTreePath chooses the one keyboard stop for the whole expanded tree.
// The selected path wins only if rendered; filtering or collapsing it away
// moves the stop to the first rendered row instead of leaving no stop.
function activeTreePath(v, browse) {
  const rows = [];
  const walk = (path) => {
    const n = (v.nodes || {})[path];
    if (!n || !Array.isArray(n.entries)) return;
    let entries = n.entries;
    entries = entries.filter((e) => treeRowMatches(v, e.path));
    for (const e of entries) {
      const kind = e.isSymlink ? 'symlink' : e.isDir ? 'dir' : 'file';
      const selectable = kind !== 'symlink' && (!!browse || kind === 'dir' || (kind === 'file' && v.kind === 'file'));
      if (selectable) rows.push(e.path);
      const child = (v.nodes || {})[e.path];
      if (kind === 'dir' && e.path !== path && child && child.expanded) walk(e.path);
    }
  };
  walk(v.root || '/');
  const selected = browse && browse.selected ? browse.selected.path : v.path;
  return rows.indexOf(selected) >= 0 ? selected : (rows[0] || '');
}

// treeRows renders one folder's entries; expanded directories recurse. The
// filter applies ONLY to the selected folder's entries (design 13.3: "the
// currently expanded/selected folder"), so the rest of the tree stays put
// while the operator narrows one listing.
function treeRows(v, path, browse, activePath) {
  const n = (v.nodes || {})[path];
  if (!n || !Array.isArray(n.entries)) return '';
  const entries = n.entries || [];
  const matches = (e) => treeRowMatches(v, e.path);
  const filtering = !!(v.filter && path === v.filterAt);
  const hasMatch = filtering && entries.some(matches);
  const emptyNote = '<p class="field__hint" data-tree-filter-empty' + (!filtering || hasMatch ? ' hidden' : '') + ' data-tree-filter-path="' + escAttr(path) + '">No name here matches the filter.</p>';
  return emptyNote + entries
    .map(function (e) {
      const kind = e.isSymlink ? 'symlink' : e.isDir ? 'dir' : 'file';
      const child = (v.nodes || {})[e.path];
      const expanded = kind === 'dir' && e.path !== path && !!(child && child.expanded);
      const twist = kind === 'dir'
        ? '<button type="button" id="twist-' + esc(treeKey(e.path)) + '" class="browerow__twist" data-action="tree-toggle" data-path="' + escAttr(e.path) +
          '" aria-label="' + esc((expanded ? 'Collapse ' : 'Expand ') + e.name) + '"' +
          (browse ? ' tabindex="' + (e.path === activePath ? '0' : '-1') + '"' : '') + '>' + (expanded ? '▾' : '▸') + '</button>'
        : '<span class="browerow__twist browerow__twist--leaf" aria-hidden="true"></span>';
      const readTree = !!browse;
      const selectable = kind !== 'symlink' && (readTree || kind === 'dir' || (kind === 'file' && v.kind === 'file'));
      const selectedPath = readTree && browse.selected ? browse.selected.path : v.path;
      const isSel = e.path === selectedPath;
      const isActive = e.path === activePath;
      // Build's tree is ONE Tab stop. The active row's name and twist stay
      // tabbable; other rows leave Tab order. The dialog keeps every enabled
      // control tabbable.
      const rowTab = isActive ? '0' : '-1';
      const tags = readTree ? treeTags(browse, e.path) : [];
      const rowText = icon(kind === 'dir' ? 'i-folder' : 'i-file') + ' ' + esc(e.name) +
        (e.isSymlink ? ' <span class="browerow__tag">link, not followed</span>' : '') +
        tags.map((tag) => ' <span class="browerow__tag">' + esc(tag) + '</span>').join('');
      const nameBtn = e.isSymlink && readTree
        ? '<span id="row-' + esc(treeKey(e.path)) + '" class="browerow__name is-disabled">' + rowText + '</span>'
        : '<button type="button" id="row-' + esc(treeKey(e.path)) + '" class="browerow__name' + (selectable ? '' : ' is-disabled') + (isSel ? ' is-selected' : '') +
          '" data-action="tree-select" data-kind="' + esc(kind) + '" data-isdir="' + (kind === 'dir' ? '1' : '0') + '" data-path="' + escAttr(e.path) + '"' +
          (readTree ? ' tabindex="' + rowTab + '"' : '') +
          (selectable ? '' : ' disabled') + (matches(e) ? '' : ' hidden') + '>' + rowText + '</button>';
      const kids = expanded
        ? '<div class="browerow__kids">' + treeStatus(v.nodes, e.path) +
          '<ul class="browlist browlist--tree">' + treeRows(v, e.path, browse, activePath) + '</ul>' +
          (child.truncated ? TREE_TRUNCATED_HINT : '') + '</div>'
        : '';
      return '<li class="browerow browerow--tree"' + (matches(e) ? '' : ' hidden') + '><div class="browerow__line">' + twist + nameBtn + '</div>' + kids + '</li>';
    })
    .join('');
}

export function renderTreeDialog(vm) {
  const v = vm || {};
  const nodes = v.nodes || {};
  const root = v.root || '/';
  const rn = nodes[root];
  const tree =
    rn && rn.error
      ? '<p class="field__msg is-bad">' + esc(rn.error) + '</p>'
      : !rn || rn.loading || rn.entries === null || rn.entries === undefined
      ? '<p class="field__hint">Loading…</p>'
      : !rn.entries.length && !rn.truncated
      ? '<p class="field__hint">This folder is empty.</p>'
      : '<ul class="browlist browlist--tree">' + treeRows(v, root) + '</ul>' + (rn.truncated ? TREE_TRUNCATED_HINT : '');
  const filterBox =
    '<div class="field"><label class="field__label" for="tree-filter">Filter</label>' +
    '<input class="field__input" id="tree-filter" data-field="tree-filter" type="text" value="' + esc(v.filter || '') +
    '" placeholder="folder name contains…" />' +
    '<p class="field__hint">Filters the selected folder\'s entries (case-insensitive).</p></div>';
  const pathLine = '<p class="dialog__path"><code>' + esc(v.path || '') + '</code></p>';
  const crumbLine = '<nav class="crumbs" aria-label="Path">' + treeCrumbs(v) + '</nav>';
  // Choose mirrors the one-level dialog's honesty (review item 19): a folder
  // whose listing is loading or failed is not choosable; a file-field dialog
  // only takes a file, and a folder-field dialog never takes one.
  const selNode = nodes[v.path || root];
  const selBusy = !!(selNode && (selNode.loading || selNode.error));
  const fileKind = v.kind === 'file';
  const havePick = fileKind ? v.pathIsDir === false : v.pathIsDir !== false;
  const chooseOff = fileKind ? !havePick : selBusy || !rn || rn.loading || !!rn.error;
  const exportTop = cleanPosix(v.path || root) === cleanPosix(root);
  return dialogShell('browse-title', v.title || 'Browse the full tree',
    pathLine + filterBox + crumbLine,
    tree,
    actionRow([
      primary(fileKind ? 'Choose this file' : 'Choose this folder', 'browse-choose', !havePick || chooseOff, ' id="browse-choose"'),
      ghost('Up', 'browse-up', (exportTop ? ' disabled' : '') + ' id="browse-up"'),
      ghost('Cancel', 'browse-close', ' id="browse-cancel"'),
    ]),
    !!(rn && Array.isArray(rn.entries) && rn.entries.length)
  );
}
