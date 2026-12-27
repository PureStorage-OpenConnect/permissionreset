package main

import (
	"fmt"
	"testing"
)

// TestFrontendPersistentControlsHaveUniqueFocusIDs audits the controls that
// survive same-view redraws. Every focusable control needs its own stable id;
// restoreRenderState already falls back to a pane when that id disappears or
// becomes disabled.
func TestFrontendPersistentControlsHaveUniqueFocusIDs(t *testing.T) {
	url := frontendModuleURL(t, "screens.mjs")
	driver := fmt.Sprintf(nodeHarness+`
import { renderBuild, renderScan, renderBrowseDialog, renderTreeDialog } from %q;
const owner = { uid: '1000', gid: '100', uidState: 'ok', gidState: 'ok' };
const view = { path: '/data/templates', kind: 'dir', mode: 0o770, dacl: [], sacl: [], owner };
const file = { ...view, path: '/data/templates/file.txt', kind: 'file', mode: 0o660 };
const tree = { root: '/data', path: '/data/templates', pathIsDir: true, nodes: {
  '/data': { entries: [{ name: 'templates', isDir: true, path: '/data/templates' }], expanded: true },
  '/data/templates': { entries: [{ name: 'file.txt', isDir: false, path: '/data/templates/file.txt' }], expanded: true },
} };
const pages = {
  build: renderBuild({
    browse: { proof: { state: 'proven', dir: '/data/scratch' }, selected: view,
      panel: view, examples: { dir: { path: view.path, view }, file: { path: file.path, view: file } } },
    tree, specReady: true, specText: 'protocol: nfsv4', savedPath: '/tmp/spec.yaml',
    cli: { posix: 'p', powershell: 's' }, logs: { open: true, lines: ['line'] },
  }),
  scanReady: renderScan({ phase: 'ready', target: {}, canRun: true, folderCheck: { ok: true },
    cli: { posix: 'p', powershell: 's' }, logs: { open: true, lines: ['line'] } }),
  scanRunning: renderScan({ phase: 'running', target: {}, progress: { enumerated: 1 } }),
  browse: renderBrowseDialog({ kind: 'folder', path: '/data/templates', loading: false,
    entries: [{ name: 'file.txt', isDir: false, path: '/data/templates/file.txt' }] }),
  browseLoading: renderBrowseDialog({ kind: 'folder', path: '/data', loading: true }),
  treeDialog: renderTreeDialog({ kind: 'folder', root: '/data', path: '/data/templates', pathIsDir: true, nodes: tree.nodes }),
};
for (const [name, html] of Object.entries(pages)) {
  const controls = html.match(/<(?:button|summary|a)\b[^>]*>/g) || [];
  const missing = controls.filter((tag) => !/\sid="[^"]+"/.test(tag));
  eq(name + ': every button/link/summary has a focus id', missing, []);
  const ids = controls.map((tag) => (/\sid="([^"]+)"/.exec(tag) || [])[1]).filter(Boolean);
  eq(name + ': focus ids are unique', ids.length, new Set(ids).size);
}
ok('dialog Choose has a stable id', pages.treeDialog.includes('id="browse-choose"'));
ok('dialog Cancel has a stable id', pages.treeDialog.includes('id="browse-cancel"'));
ok('one-level Up has a stable id', pages.browse.includes('id="browse-up"'));
report();
`, url)
	runNodeDriver(t, "persistent_control_focus_ids.mjs", driver)
}

// TestFrontendEveryRenderedStateHasUniqueIDs covers the same screen phases and
// dialog states used by the screen and markup suites. Each rendered fragment
// is an independent main or dialog document.
func TestFrontendEveryRenderedStateHasUniqueIDs(t *testing.T) {
	url := frontendModuleURL(t, "screens.mjs")
	driver := fmt.Sprintf(nodeHarness+`
import {
  renderConnect, renderBuild, renderScan, renderApply, renderVerify,
  renderError, renderFatalBackend, renderBrowseDialog, renderTreeDialog, withActions,
} from %q;
const target = { server: 'fb.example', export: '/data', folder: '/data/projects', excludes: ['.snapshot'] };
const cli = { posix: 'posix', powershell: 'powershell', note: 'Approximate.' };
const owner = { uid: '1000', gid: '100', uidState: 'ok', gidState: 'ok' };
const panel = { path: '/data/A', kind: 'dir', mode: 0o770, dacl: ['A::OWNER@:r'], sacl: [], owner };
const tree = { root: '/data', path: '/data/A', pathIsDir: true, nodes: {
  '/data': { expanded: true, entries: [{ name: 'A', path: '/data/A', isDir: true }] },
  '/data/A': { expanded: true, entries: [{ name: 'file.txt', path: '/data/A/file.txt', isDir: false }] },
} };
const reports = [
  { verdict: 'mismatches', complete: true, counts: { mismatched: 2, matched: 3 } },
  { verdict: 'all match', complete: true, counts: { matched: 3 } },
  { verdict: 'nothing-compared', complete: true, counts: { enumerated: 3, noConstraint: 3 } },
  { verdict: 'incomplete', complete: false, counts: { unreadableDirs: 1 } },
  { verdict: 'cancelled', complete: false, counts: { enumerated: 3 } },
  { verdict: '', complete: false, counts: {} },
];
const pages = {
  'main/connect': renderConnect({ server: 'fb.example', export: '/data', uid: '1000', gid: '1000', canConnect: true, cli }),
  'main/connect-busy': renderConnect({ busy: true, canConnect: false }),
  'main/build-idle': renderBuild({ tree, browse: {} }),
  'main/build-object': renderBuild({ tree, browse: { selected: panel, panel,
    examples: { dir: { path: panel.path, view: panel }, file: null } }, specReady: true, specText: 'protocol: nfsv4', cli }),
  'main/build-refusal': renderBuild({ tree, browse: { selected: panel, panel,
    examples: { dir: { path: panel.path, view: panel }, file: null },
    staged: { dir: panel.path, file: '/data/A/file.txt', yaml: 'protocol: nfsv4', dirAces: panel.dacl,
      fileAces: [], dirSacl: [], fileSacl: [], dirMode: panel.mode, fileMode: 0o660,
      dirOwner: owner, fileOwner: owner, error: 'audit entries refused' } }, cli }),
  'main/scan-ready': renderScan({ phase: 'ready', target, folder: target.folder, folderCheck: { ok: true }, canRun: true, cli }),
  'main/scan-running': renderScan({ phase: 'running', target, progress: { enumerated: 5 } }),
  'main/apply-preview-running': renderApply({ phase: 'preview-running', target, progress: { enumerated: 5 } }),
  'main/apply-preview-confirm': renderApply({ phase: 'preview', target, report: { verdict: 'preview', counts: { candidates: 2 } }, canConfirm: true, cli }),
  'main/apply-preview-again': renderApply({ phase: 'preview', target, report: { verdict: 'preview', counts: { candidates: 2 } }, canConfirm: false, cli }),
  'main/apply-confirm': renderApply({ phase: 'confirm', target, previewId: 'p1', acks: {}, cli }),
  'main/apply-running': renderApply({ phase: 'running', target, progress: { enumerated: 5 } }),
  'main/verify-ready': renderVerify({ phase: 'ready', target, cli }),
  'main/verify-running': renderVerify({ phase: 'running', target, progress: { enumerated: 5 } }),
  'main/error': renderError({ error: { sentence: 'Failed', action: 'Try again', details: 'raw' }, stage: 'scan', action: { id: 'dismiss-error', label: 'Back to Scan' } }),
  'main/fatal': renderFatalBackend({ detail: 'missing' }),
  'dialog/browse-folder': renderBrowseDialog({ kind: 'folder', path: '/data/A', entries: [{ name: 'file.txt', path: '/data/A/file.txt', isDir: false }] }),
  'dialog/browse-file': renderBrowseDialog({ kind: 'file', path: '/data/A', entries: [{ name: 'file.txt', path: '/data/A/file.txt', isDir: false }] }),
  'dialog/browse-loading': renderBrowseDialog({ kind: 'folder', path: '/data', loading: true }),
  'dialog/browse-error': renderBrowseDialog({ kind: 'folder', path: '/data', error: 'failed' }),
  'dialog/tree': renderTreeDialog({ kind: 'folder', root: '/data', path: '/data/A', pathIsDir: true, nodes: tree.nodes }),
  'dialog/tree-loading': renderTreeDialog({ kind: 'folder', root: '/data', path: '/data', nodes: {} }),
  'dialog/tree-error': renderTreeDialog({ kind: 'folder', root: '/data', path: '/data', nodes: { '/data': { error: 'failed', entries: null } } }),
};
for (const report of reports) {
  const name = report.verdict || 'no-result';
  pages['main/scan-result-' + name] = renderScan({ phase: 'result', target, report, cli });
  pages['main/verify-result-' + name] = renderVerify({ phase: 'result', target, report, cli });
}
for (const verdict of ['applied', 'partly-applied', 'failed', '']) {
  pages['main/apply-result-' + (verdict || 'no-result')] = renderApply({ phase: 'result', target, report: { verdict, counts: { written: 1 } }, cli });
}
for (const [name, html] of Object.entries(pages)) {
  const ids = [...html.matchAll(/\sid="([^"]+)"/g)].map(match => match[1]);
  const duplicates = [...new Set(ids.filter((id, index) => ids.indexOf(id) !== index))];
  eq(name + ': duplicate id attributes', duplicates, []);
}
const actionProcessedRefusal = withActions({ flow: { current: 'build' }, ops: {}, saveAvailable: false }, pages['main/build-refusal']);
const actionIds = [...actionProcessedRefusal.matchAll(/\sid="([^"]+)"/g)].map(match => match[1]);
const duplicateActionIds = [...new Set(actionIds.filter((id, index) => actionIds.indexOf(id) !== index))];
eq('selector-processed refused Build: duplicate reason/control ids', duplicateActionIds, []);
function buttonDescendantViolations(html) {
  const forbidden = new Set(['p', 'div', 'ul', 'ol', 'li', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'section', 'pre', 'details', 'button']);
  const violations = [];
  let buttonDepth = 0;
  for (const match of html.matchAll(/<\s*(\/?)\s*([a-zA-Z][\w-]*)\b[^>]*>/g)) {
    const closing = match[1] === '/', tag = match[2].toLowerCase();
    if (closing) {
      if (tag === 'button') buttonDepth = Math.max(0, buttonDepth - 1);
      continue;
    }
    if (buttonDepth > 0 && forbidden.has(tag)) violations.push(tag);
    if (tag === 'button') buttonDepth++;
  }
  return violations;
}
for (const [name, rawHTML] of Object.entries(pages)) {
  const processed = withActions({ flow: { current: 'build' }, ops: {}, saveAvailable: false }, rawHTML);
  eq(name + ': no block/reason descendants inside buttons', buttonDescendantViolations(processed), []);
}
report();
`, url)
	runNodeDriver(t, "every_rendered_state_unique_ids.mjs", driver)
}

// TestFrontendDialogFooterFocusSurvivesDirectoryLoad focuses Cancel after the
// loading redraw but before the listing reply. Completion must restore that
// exact footer control, not the first dialog control (Filter).
func TestFrontendDialogFooterFocusSurvivesDirectoryLoad(t *testing.T) {
	runReviewDriver(t, "dialog_footer_focus_directory_load.mjs", `
await connectJourney();
await markExamplesJourney();
click('use-spec');
await waitForHtml('Folder to repair', 'Scan ready');
click('browse-tree');
await waitForHtml('data-path="/data/projects"', 'tree root listed');
const realList = m.api.listDir;
let releaseList;
m.api.listDir = (path, limit) => {
  if (path !== '/data/projects') return realList(path, limit);
  return new Promise((resolve, reject) => {
    releaseList = () => realList(path, limit).then(resolve, reject);
  });
};
click('tree-toggle', { path: '/data/projects' });
const cancel = findControl(dialog, 'browse-close');
fire(cancel, { type: 'focusin' });
cancel.focus();
releaseList();
await waitForHtml('data-path="/data/projects/alpha"', 'directory listing completed');
eq('directory load restores focused Cancel by id', document.activeElement && document.activeElement.id, 'browse-cancel');
`)
}

// TestFrontendApplyPhaseViewKeys distinguishes Apply's real rendered phases
// without adding Scan phases. Excludes edits can therefore replace a Scan
// result with its ready editor without losing textarea state.
func TestFrontendApplyPhaseViewKeys(t *testing.T) {
	url := frontendModuleURL(t, "renderkeep.mjs")
	driver := fmt.Sprintf(nodeHarness+`
import { renderViewKey } from %q;
const base = { fatal: '', flow: { current: 'apply' }, scanEdit: false, applySub: 'confirm', err: null };
const confirm = renderViewKey(base, 'confirm');
ok('Apply Confirm and Applying have different view keys', renderViewKey(base, 'running') !== confirm);
ok('Applying and Apply result have different view keys', renderViewKey(base, 'result') !== renderViewKey(base, 'running'));
ok('Apply result and Confirm have different view keys', renderViewKey(base, 'result') !== confirm);
ok('same Apply phase keeps its key', renderViewKey({ ...base, busyPhase: 'progress' }, 'confirm') === confirm);
const build = { ...base, flow: { current: 'build' } };
eq('Apply phase argument is ignored outside Apply', renderViewKey(build, 'confirm'), renderViewKey(build, 'running'));
const scan = { ...base, flow: { current: 'scan' } };
const readyKey = renderViewKey(scan);
eq('Scan running retains the ready view key', renderViewKey({ ...scan, scan: { running: true } }), readyKey);
eq('Scan result retains the ready view key', renderViewKey({ ...scan, flow: { current: 'scan', scan: { report: { verdict: 'mismatches' } } } }), readyKey);
report();
`, url)
	runNodeDriver(t, "apply_phase_view_keys.mjs", driver)
}

// TestFrontendExcludesInputUpdatesCLIInPlace proves the ready editor stays
// mounted and keeps its caret while both visible CLI strings follow each edit.
func TestFrontendExcludesInputUpdatesCLIInPlace(t *testing.T) {
	runReviewDriver(t, "excludes_input_updates_cli_in_place.mjs", `
await connectJourney();
await markExamplesJourney();
click('use-spec');
await waitForHtml('Folder to repair', 'Scan ready');
input('f-folder', '/data/projects');
const htmlAccessor = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(main), 'innerHTML');
let paints = 0;
Object.defineProperty(main, 'innerHTML', {
  configurable: true,
  get() { return htmlAccessor.get.call(this); },
  set(value) { paints++; htmlAccessor.set.call(this, value); },
});
const field = main.querySelector('[id="excludes-text"]');
field.value = 'one two';
field.focus();
field.setSelectionRange(2, 6, 'forward');
const posix = main.querySelector('[data-cli-shell="posix"]');
const powershell = main.querySelector('[data-cli-shell="powershell"]');
ok('POSIX CLI has an in-place update target', !!posix);
ok('PowerShell CLI has an in-place update target', !!powershell);
fire(field, { type: 'input' });
eq('excludes edit does not replace the ready view', paints, 0);
ok('POSIX CLI follows excludes input', posix && posix.textContent.includes("'--exclude' 'one two'"));
ok('PowerShell CLI follows excludes input', powershell && powershell.textContent.includes("'--exclude' 'one two'"));
ok('textarea keeps the same node', main.querySelector('[id="excludes-text"]') === field);
eq('textarea keeps focus and caret', [document.activeElement && document.activeElement.id, field.sel], ['excludes-text', [2, 6, 'forward']]);
`)
}
