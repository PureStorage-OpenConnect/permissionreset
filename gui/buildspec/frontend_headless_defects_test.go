package main

import (
	"fmt"
	"testing"
)

func TestTreeFilterScopesOnlySelectedFolderChildren(t *testing.T) {
	for _, mode := range []string{"build", "dialog"} {
		t.Run(mode, func(t *testing.T) {
			body := fmt.Sprintf(`
await bootReady();
if (%q === 'build') {
  await connectFlow();
  click('tree-select', { path: '/data/templates', isdir: '1' });
  await advance(200);
  await flushWails();
  click('tree-toggle', { path: '/data/templates/folder' });
  await advance(200);
  await flushWails();
} else {
  await buildToScan();
  click('browse-tree');
  await advance(500);
  await flushWails();
  click('tree-select', { path: '/data/templates', isdir: '1' });
  await advance(200);
  await flushWails();
  click('tree-toggle', { path: '/data/templates/folder' });
  await advance(200);
  await flushWails();
}
const root = %q === 'build' ? main : dialog;
if (%q === 'build') {
  fire({ id: 'build-tree-filter', value: 'readme', dataset: { field: 'build-tree-filter' }, __parent: main }, { type: 'input' });
} else {
  dialogInput('readme');
}
const row = (path) => findControl(root, 'tree-select', { path });
ok('selected folder stays visible', row('/data/templates') && !row('/data/templates').hidden);
ok('matching immediate child stays visible', row('/data/templates/readme.md') && !row('/data/templates/readme.md').hidden);
ok('nonmatching immediate child is hidden', row('/data/templates/file.txt') && row('/data/templates/file.txt').hidden);
ok('folder outside the selected listing is unaffected', row('/data/projects') && !row('/data/projects').hidden);
ok('descendant outside the selected listing is unaffected', row('/data/templates/folder/nested.conf') && !row('/data/templates/folder/nested.conf').hidden);
const note = root.querySelector('[data-tree-filter-empty]');
ok('a match hides the no-match notice', note && note.hidden);
if (%q === 'build') {
  fire({ id: 'build-tree-filter', value: 'no-such-child', dataset: { field: 'build-tree-filter' }, __parent: main }, { type: 'input' });
} else {
  dialogInput('no-such-child');
}
const visibleNotes = Array.from(root.querySelectorAll('[data-tree-filter-empty]')).filter((notice) => !notice.hidden);
eq('no selected-child match shows one notice', visibleNotes.length, 1);
ok('selected folder still stays visible with no match', !row('/data/templates').hidden);
ok('other folders still stay visible with no match', !row('/data/projects').hidden);
`, mode, mode, mode, mode)
			runScheduledDriver(t, "tree_filter_scopes_children_"+mode+".mjs", "", body)
		})
	}
}

func TestBrowseUpStopsAtExportTop(t *testing.T) {
	for _, mode := range []string{"one-level", "full-tree"} {
		t.Run(mode, func(t *testing.T) {
			body := `
await bootReady();
await buildToScan();
click('browse');
await advance(500);
await flushWails();
let up = control('browse-up');
ok('Up exists at the export top', !!up);
ok('Up is disabled at the export top', up && up.disabled);
has('export-top Up explains itself', 'Already at the top of the export.');
const callsAtTop = scheduledBackendCalls.filter((call) => call.name === 'listDir').length;
fire(up, { type: 'click' });
await drain();
eq('disabled Up requests no parent listing', scheduledBackendCalls.filter((call) => call.name === 'listDir').length, callsAtTop);
click('browse-enter', { path: '/data/templates' });
await advance(200);
await flushWails();
up = control('browse-up');
ok('Up enables below the export top', up && !up.disabled);
click('browse-up');
await advance(200);
await flushWails();
has('Up returns to the export root', '<code>/data</code>');
up = control('browse-up');
ok('Up disables again after returning to root', up && up.disabled);
`
			if mode == "full-tree" {
				body = `
await bootReady();
await buildToScan();
input('f-folder', '/data');
click('browse-tree');
await advance(500);
await flushWails();
let up = control('browse-up');
ok('full-tree Up exists at the export top', !!up);
ok('full-tree Up is disabled at the export top', up && up.disabled);
has('full-tree export-top Up explains itself', 'Already at the top of the export.');
click('tree-select', { path: '/data/templates', isdir: '1' });
await advance(200);
await flushWails();
up = control('browse-up');
ok('full-tree Up enables below root', up && !up.disabled);
click('browse-up');
await advance(200);
await flushWails();
has('full-tree Up returns to root', '<code>/data</code>');
up = control('browse-up');
ok('full-tree Up disables again at root', up && up.disabled);
`
			}
			runScheduledDriver(t, "browse_up_export_top_"+mode+".mjs", "", body)
		})
	}
}

func TestTypedGoToNeverListsOutsideExport(t *testing.T) {
	runScheduledDriver(t, "typed_go_to_inside_export.mjs", "", `
await bootReady();
await connectFlow();
fire({ id: 'build-tree-path', value: '/', dataset: { field: 'build-tree-path' }, __parent: main }, { type: 'input' });
const open = control('tree-open');
ok('outside typed Go-to is disabled', open && open.disabled);
has('outside typed Go-to explains itself', 'Choose a path inside the export.');
const before = scheduledBackendCalls.filter((call) => call.name === 'listDir').length;
directAction('tree-open');
await drain();
eq('typed Go-to guard sends no outside listing', scheduledBackendCalls.filter((call) => call.name === 'listDir').length, before);
fire({ id: 'build-tree-path', value: '/data/templates', dataset: { field: 'build-tree-path' }, __parent: main }, { type: 'input' });
ok('inside typed Go-to enables', control('tree-open') && !control('tree-open').disabled);
`)
}

func TestBuildMarkupGroupsButtonsAndDeduplicatesReasons(t *testing.T) {
	screensURL := frontendModuleURL(t, "screens.mjs")
	browseURL := frontendModuleURL(t, "browse.mjs")
	driver := fmt.Sprintf(`
import { renderBuild, withActions } from %q;
import { initialBrowse, browseReduce } from %q;
const tree = { root: '/data', path: '/data', pathIsDir: true, filter: '', filterAt: '/data', nodes: {
  '/data': { expanded: true, loading: false, entries: [{ name: 'projects', isDir: true, path: '/data/projects' }] },
} };
const panel = (kind) => ({ path: kind === 'dir' ? '/data/projects' : '/data/file.txt', kind, mode: 0o770, dacl: ['A::OWNER@:r'], sacl: [], owner: { uid: '1000', gid: '1000' } });
function readState(kind) {
  let b = initialBrowse();
  b = browseReduce(b, { type: 'proofStarted', dir: '/data/scratch' });
  b = browseReduce(b, { type: 'proofPassed', dir: '/data/scratch', attempt: b.proof.attempt, at: 1 });
  const view = panel(kind);
  b = browseReduce(b, { type: 'selected', path: view.path, kind });
  return browseReduce(b, { type: 'readDone', seq: b.seq, result: view });
}
function selectedWithoutProof(kind, confirmed) {
  return { ...initialBrowse(), selected: { path: kind === 'dir' ? '/data/projects' : '/data/file.txt', kind }, selectedDirConfirmed: confirmed };
}
let marked = readState('dir');
marked = browseReduce(marked, { type: 'useForFolders' });
marked = { ...marked, ...readState('file'), examples: { ...marked.examples, file: null } };
marked = browseReduce(marked, { type: 'useForFiles' });
const states = [
  ['empty', initialBrowse(), false],
  ['unconfirmed-folder', selectedWithoutProof('dir', false), false],
  ['folder-before-proof', selectedWithoutProof('dir', true), false],
  ['file-before-proof', selectedWithoutProof('file', true), false],
  ['folder-read', readState('dir'), false],
  ['file-read', readState('file'), false],
  ['marked', marked, false],
  ['marked-busy', marked, true],
  ['staged-refusal', { ...marked, staged: { error: 'capture refused', yaml: 'rules: []', dir: '/data/projects', file: '/data/file.txt' } }, false],
];
function rendered(browse, busy) {
  const selected = browse.selected || null;
  const actionVm = {
    flow: { current: 'build', connected: true, target: { server: 'fb.example', export: '/data' } }, ops: {},
    selectedDirConfirmed: browse.selectedDirConfirmed !== false,
    selectionKind: selected && selected.kind,
    selectedHasView: !!(browse.panel && !browse.panel.error),
    markedDir: !!(browse.examples && browse.examples.dir),
    markedFile: !!(browse.examples && browse.examples.file),
    proofState: browse.proof && browse.proof.state,
    captureRefusal: browse.staged && browse.staged.error || '',
    specFresh: true, buildBusy: busy, pendingRead: false, proofInFlight: false,
    saveAvailable: !!(browse.staged && browse.staged.yaml),
  };
  return withActions(actionVm, renderBuild({ browse, tree, busy, testFolderInput: '/data/scratch' }));
}
let failed = 0;
function check(condition, message) { if (!condition) { failed++; console.error('FAIL ' + message); } }
const temporary = 'Permissions are only read here. The read check creates 1 temporary folder in the test folder and then deletes it.';
for (const [name, browse, busy] of states) {
  const html = rendered(browse, busy);
  check((html.split(temporary).length - 1) === 1, name + ': static temporary-folder sentence repeats');
  const rows = [...html.matchAll(/<div class="[^"]*(?:object-panel__actions|actions)[^"]*"[^>]*>([\s\S]*?)<\/div>/g)];
  for (const row of rows) {
    const body = row[1];
    const lastButton = body.lastIndexOf('</button>');
    const firstReason = body.indexOf('<p class="field__hint action-reason"');
    check(firstReason < 0 || lastButton < 0 || firstReason > lastButton, name + ': reason splits a button group: ' + body);
    const reasons = [...body.matchAll(/<p class="field__hint action-reason"[^>]*>([^<]+)<\/p>/g)].map((match) => match[1]);
    check(new Set(reasons).size === reasons.length, name + ': one row repeats a reason');
  }
  const footer = /<footer class="build-footer">([\s\S]*?)<\/footer>/.exec(html);
  check(!!footer, name + ': footer missing');
  if (footer) {
    const close = footer[1].indexOf('</div>');
    const back = footer[1].indexOf('data-step="connect"');
    check(back >= 0 && back < close, name + ': Back left the footer action row');
  }
}
const empty = states[0][0];
const emptyHtml = rendered(states[0][1], false);
check((emptyHtml.split('Needs a folder example and a file example.').length - 1) === 1, empty + ': missing-folder reason is not shown once');
check(!emptyHtml.includes('Mark a folder example and a file example first.'), 'Build repeats the missing-example instruction with different wording');
if (failed) process.exit(1);
console.log('BUILD REASON MARKUP OK');
`, screensURL, browseURL)
	runNodeDriver(t, "build_reason_markup_states.mjs", driver)
}

func TestConfirmUnmetReasonsShareOneBlockBelowButtons(t *testing.T) {
	url := frontendModuleURL(t, "screens.mjs")
	driver := fmt.Sprintf(`
import { renderApply, withActions } from %q;
const vm = { phase: 'confirm', previewId: 'p1', target: { server: 'fb.example', export: '/data', folder: '/data/projects' }, acks: {} };
const flow = { current: 'apply', connected: true, target: vm.target, spec: { specYaml: 'x' }, scan: {}, preview: { previewId: 'p1' } };
const html = withActions({ flow, ops: {}, specFresh: true, acks: {}, previewExpired: false }, renderApply(vm));
let failed = 0;
function check(condition, message) { if (!condition) { failed++; console.error('FAIL ' + message); } }
const listStart = html.indexOf('<ul class="reasons" id="confirm-unmet-reasons"');
const actionStart = html.indexOf('<div class="actions">', html.indexOf('id="ack-canary"'));
const actionEnd = html.indexOf('</div>', actionStart);
check(listStart > actionEnd, 'combined reasons list does not follow the button row');
check((html.match(/class="reasons__item"/g) || []).length === 2, 'both unmet reasons are not listed once each');
check(html.includes('data-action="apply-now"') && html.includes('aria-describedby="confirm-unmet-reasons"'), 'Apply does not reference the combined block');
check(!html.includes('id="apply-now-reason"'), 'Apply still has a separate reason block');
if (failed) process.exit(1);
console.log('CONFIRM COMBINED REASONS OK');
`, url)
	runNodeDriver(t, "confirm_reasons_one_block.mjs", driver)
}

func TestSelectionDefersListingRepaintUntilSelectionChange(t *testing.T) {
	runScheduledDriver(t, "selection_defers_listing_repaint.mjs", `
holdApi('listDir');
`, `
await bootReady();
await connectFlow();
await advance(1000);
await flushWails();
selectTextIn(main);
const paints = mainRepaints;
await replyApi(apiCalls('listDir')[0], { entries: [
  { name: 'templates', isDir: true }, { name: 'projects', isDir: true }, { name: 'scratch', isDir: true },
] });
eq('listing completion does not repaint selected text', mainRepaints, paints);
ok('selected DOM does not yet contain replacement rows', !control('tree-select', { path: '/data/templates' }));
collapseTextSelection();
fire(docRoot, { type: 'selectionchange' });
eq('selection collapse drains the pending repaint', mainRepaints - paints, 1);
ok('release renders the completed listing', !!control('tree-select', { path: '/data/templates' }));
`)
}

func TestSelectionDeferredRepaintReleaseModes(t *testing.T) {
	for _, mode := range []string{"selectionchange", "click", "keydown", "input", "change"} {
		t.Run(mode, func(t *testing.T) {
			body := fmt.Sprintf(`
await bootReady();
await connectFlow();
holdApi('listDir');
click('tree-select', { path: '/data/templates', isdir: '1' });
await advance(0);
selectTextIn(main);
const paints = mainRepaints;
await replyApi(apiCalls('listDir')[0], { entries: [
  { name: 'folder', isDir: true }, { name: 'archive', isDir: true },
  { name: 'file.txt', isDir: false }, { name: 'readme.md', isDir: false },
] });
eq(%q + ': async listing leaves selected DOM mounted', mainRepaints, paints);
collapseTextSelection();
if (%q === 'selectionchange') fire(docRoot, { type: 'selectionchange' });
if (%q === 'click') click('tree-open');
if (%q === 'keydown') fire(docRoot, { type: 'keydown', key: 'Tab' });
if (%q === 'input') fire({ id: 'test-folder', value: '/data/scratch', dataset: { field: 'test-folder' }, __parent: main }, { type: 'input' });
if (%q === 'change') fire({ id: 'f-whole', checked: false, dataset: { field: 'f-whole' }, __parent: main }, { type: 'change' });
ok('release path renders the completed child listing', !!control('tree-select', { path: '/data/templates/readme.md' }));
`, mode, mode, mode, mode, mode, mode)
			runScheduledDriver(t, "selection_release_"+mode+".mjs", "", body)
		})
	}
}

func TestDialogSelectionDefersListingRepaintUntilSelectionChange(t *testing.T) {
	runScheduledDriver(t, "dialog_selection_defers_listing.mjs", "", `
await bootReady();
await buildToScan();
holdApi('listDir');
click('browse');
selectTextIn(dialog);
const paints = dialogRepaints;
await replyApi(apiCalls('listDir')[0], { entries: [{ name: 'templates', isDir: true }, { name: 'projects', isDir: true }] });
eq('dialog listing does not replace dialog text selection', dialogRepaints, paints);
collapseTextSelection();
fire(docRoot, { type: 'selectionchange' });
has('release renders dialog listing', 'data-path="/data/templates"');
`)
}

func TestSelectionDeferredRepaintSynchronizesActions(t *testing.T) {
	runScheduledDriver(t, "selection_syncs_action_state.mjs", "", `
await bootReady();
await buildToScan();
const baselineReadPromise = m.api.readObject('/data/templates/file.txt');
await advance(200);
const baselineRead = await baselineReadPromise;
holdApi('readObject');
directAction('tree-select', { path: '/data/templates/file.txt', isdir: '0' });
ok('pending permission read disables Scan', control('start-scan') && control('start-scan').disabled);
await advance(1000);
await flushWails();
selectTextIn(main);
const paints = mainRepaints;
await replyApi(apiCalls('readObject')[0], baselineRead);
eq('permission settlement defers selected-text repaint', mainRepaints, paints);
ok('permission settlement still enables Scan in place', control('start-scan') && !control('start-scan').disabled);
`)
}

func TestSelectionDeferredRepaintHasHardCap(t *testing.T) {
	runScheduledDriver(t, "selection_repaint_hard_cap.mjs", "", `
await bootReady();
await connectFlow();
await advance(1000);
await flushWails();
selectTextIn(main);
const paints = mainRepaints;
queueWails('busy', 'connecting');
await flushWails();
eq('state reply defers while text is selected', mainRepaints, paints);
for (const [id, timer] of clockTimers) if (timer.at === 60000) clockTimers.delete(id);
await advance(59999);
eq('selection deferral stays bounded before 60 seconds', mainRepaints, paints);
await advance(1);
ok('hard cap repaints even with an active selection', mainRepaints > paints);
`)
}

func TestOperationCompletionRepaintsDespiteSelection(t *testing.T) {
	runScheduledDriver(t, "selection_operation_completion.mjs", `
holdApi('startScan');
`, `
await bootReady();
await buildToScan();
click('start-scan');
await replyApi(apiCalls('startScan')[0], { id: 77 });
selectTextIn(main);
const paints = mainRepaints;
queueWails('scan:done', scanReport(77, '/data/projects', 'mismatches'));
await flushWails();
ok('operation completion never waits for text selection', mainRepaints > paints);
assertScreen('completed operation is current', 'Some objects differ');
`)
}
