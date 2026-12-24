package main

import (
	"fmt"
	"testing"
)

func TestSolTreeOpenGateRecomputesFromTypedPath(t *testing.T) {
	url := frontendModuleURL(t, "actions.mjs")
	driver := fmt.Sprintf(`
import { actionState } from %q;
const state = actionState({ treeGoToInsideExport: true }, 'tree-open', { disabled: true });
if (!state.enabled) throw new Error('Open keeps the previous disabled state instead of using the corrected typed path');
console.log('TYPED OPEN GATE OK');
`, url)
	runNodeDriver(t, "sol_typed_open_gate.mjs", driver)
}

func TestSolSelectionIgnoresNonActionReleaseEvents(t *testing.T) {
	for _, mode := range []string{"mousemove", "mouseup", "plain-click", "copy", "select-all", "shift-arrow"} {
		t.Run(mode, func(t *testing.T) {
			body := fmt.Sprintf(`
await bootReady();
await connectFlow();
await advance(1000);
await flushWails();
selectTextIn(main);
const paints = mainRepaints;
queueWails('busy', 'connecting');
await flushWails();
const deferred = mainRepaints;
if (%q === 'mousemove') fire(docRoot, { type: 'mousemove', buttons: 0 });
if (%q === 'mouseup') fire(docRoot, { type: 'mouseup' });
if (%q === 'plain-click') fire(docRoot, { type: 'click' });
if (%q === 'copy') fire(docRoot, { type: 'keydown', key: 'c', ctrlKey: true });
if (%q === 'select-all') fire(docRoot, { type: 'keydown', key: 'a', ctrlKey: true });
if (%q === 'shift-arrow') fire(docRoot, { type: 'keydown', key: 'ArrowRight', shiftKey: true });
await drain();
eq(%q + ' keeps the selected DOM and pending repaint', mainRepaints, deferred);
eq('setup did not repaint before the tested event', deferred, paints);
collapseTextSelection();
fire(docRoot, { type: 'selectionchange' });
`, mode, mode, mode, mode, mode, mode, mode)
			runScheduledDriver(t, "sol_selection_ignore_"+mode+".mjs", "", body)
		})
	}
}

func TestSolClickActionRunsBeforeDeferredRepaint(t *testing.T) {
	runScheduledDriver(t, "sol_click_action_before_repaint.mjs", "", `
await bootReady();
await connectFlow();
await advance(1000);
await flushWails();
selectTextIn(main);
const paints = mainRepaints;
queueWails('busy', 'connecting');
await flushWails();
let repaintsWhenDisconnectStarted = -1;
m.api.disconnect = () => {
  repaintsWhenDisconnectStarted = mainRepaints;
  return new Promise(() => {});
};
click('disconnect');
eq('Disconnect action runs against current state before selection repaint', repaintsWhenDisconnectStarted, paints);
`)
}

func TestSolProofFailureBypassesSelectionDefer(t *testing.T) {
	runScheduledDriver(t, "sol_proof_failure_status.mjs", "", `
await bootReady();
await connectFlow();
holdApi('proveReads');
input('test-folder', '/data/scratch');
click('set-test-folder');
has('proof starts in proving state', 'Proving safe reads…');
selectTextIn(main);
const paints = mainRepaints;
await rejectApi(apiCalls('proveReads')[0], 'proof denied here');
ok('proof failure repaints status immediately', mainRepaints > paints);
has('proof failure text replaces stale proving status', 'proof denied here');
`)
}

func TestSolPreviewExpiryRefreshesReasonsDuringSelection(t *testing.T) {
	runScheduledDriver(t, "sol_expiry_reasons_inplace.mjs", "", `
await bootReady();
await buildToScan();
await scanToMismatch();
holdApi('previewApply');
click('to-step', { step: 'apply' });
await replyApi(apiCalls('previewApply')[0], { id: 42 });
const done = previewDone(42, 'p42');
done.expiresAt = new Date(clockNow + 30000).toISOString();
queueWails('apply:preview-done', done);
await flushWails();
click('enter-confirm');
change('ack-recovery', true);
change('ack-canary', true);
ok('Apply starts enabled', control('apply-now') && !control('apply-now').disabled);
for (const [id, timer] of clockTimers) if (timer.at === 60000) clockTimers.delete(id);
selectTextIn(main);
await advance(60000);
const list = document.getElementById('confirm-unmet-reasons');
ok('expiry disables Apply during deferred repaint', control('apply-now') && control('apply-now').disabled);
ok('expiry reason is refreshed in place', list && !list.hidden && list.textContent.includes('This preview expired. Run the preview again.'));
ok('Apply references a visible reason list', control('apply-now').getAttribute('aria-describedby') === 'confirm-unmet-reasons');
`)
}

func TestSolBrowseChooseUsesListingModelDuringSelection(t *testing.T) {
	runScheduledDriver(t, "sol_browse_choose_model_gate.mjs", "", `
await bootReady();
await buildToScan();
holdApi('listDir');
click('browse');
selectTextIn(dialog);
ok('Choose starts disabled while listing loads', control('browse-choose') && control('browse-choose').disabled);
const paints = dialogRepaints;
await replyApi(apiCalls('listDir')[0], { entries: [{ name: 'templates', isDir: true }] });
eq('successful listing still defers selected-text repaint', dialogRepaints, paints);
ok('Choose enables from listing model despite its old disabled markup', control('browse-choose') && !control('browse-choose').disabled);
`)
}

func TestSolBrowseUpEnabledAfterListingError(t *testing.T) {
	screensURL := frontendModuleURL(t, "screens.mjs")
	driver := fmt.Sprintf(`
import { renderBrowseDialog, withActions } from %q;
const html = withActions({ flow: { current: 'scan', connected: true }, ops: {}, browseAtExportTop: false }, renderBrowseDialog({
  root: '/data', path: '/data/templates', kind: 'folder', entries: [], loading: false, error: 'listing denied',
}));
const up = /<button[^>]*data-action="browse-up"[^>]*>/.exec(html);
if (!up || /\sdisabled(?:\s|>)/.test(up[0])) throw new Error('Up remains disabled after a completed listing error: ' + html);
console.log('ERROR UP STATE OK');
`, screensURL)
	runNodeDriver(t, "sol_browse_up_after_error.mjs", driver)
}

func TestSolBuildFilterFollowsSelection(t *testing.T) {
	runScheduledDriver(t, "sol_filter_follows_selection.mjs", "", `
await bootReady();
await connectFlow();
fire({ id: 'build-tree-filter', value: 'readme', dataset: { field: 'build-tree-filter' }, __parent: main }, { type: 'input' });
fire({ id: 'build-tree-path', value: '/data/templates', dataset: { field: 'build-tree-path' }, __parent: main }, { type: 'input' });
click('tree-open');
await advance(200);
await flushWails();
const selected = control('tree-select', { path: '/data/templates' });
const match = control('tree-select', { path: '/data/templates/readme.md' });
const other = control('tree-select', { path: '/data/templates/file.txt' });
ok('new selected folder stays visible', selected && !selected.hidden);
ok('filter reapplies to new folder matching child', match && !match.hidden);
ok('filter reapplies to new folder nonmatching child', other && other.hidden);
`)
}

func TestSolBuildFilterMovesRovingTabstop(t *testing.T) {
	runScheduledDriver(t, "sol_filter_roving_tabstop.mjs", "", `
await bootReady();
await connectFlow();
const oldActive = control('tree-select', { path: '/data/templates' });
eq('initial tree tabstop', oldActive.getAttribute('tabindex'), '0');
fire({ id: 'build-tree-filter', value: 'projects', dataset: { field: 'build-tree-filter' }, __parent: main }, { type: 'input' });
const visible = control('tree-select', { path: '/data/projects' });
eq('filtered-out row is hidden', oldActive.hidden, true);
eq('filtered-out row leaves Tab order', oldActive.getAttribute('tabindex'), '-1');
eq('visible row gets Tab order', visible.getAttribute('tabindex'), '0');
ok('visible match stays visible', visible && !visible.hidden);
fire(visible, { type: 'keydown', key: 'ArrowDown' });
await advance(0);
ok('arrow navigation selects a visible row', visible.classList.contains('is-selected'));
ok('arrow navigation skips the filtered row', !control('tree-select', { path: '/data/templates' }).classList.contains('is-selected'));
`)
}

func TestSolActionSyncAvoidsUnchangedReasonWrites(t *testing.T) {
	runScheduledDriver(t, "sol_sync_skips_unchanged_reason.mjs", "", `
await bootReady();
await buildToScan();
input('f-folder', '/outside');
const note = document.getElementById('scan-reason');
ok('disabled-action reason is visible', note && !note.hidden && note.textContent.includes('Choose a valid folder'));
selectTextOn(note);
const textWrites = note.textContentWrites;
const attributeWrites = note.attributeWrites;
queueWails('busy', 'connecting');
await flushWails();
eq('unchanged selected reason text is not replaced', note.textContentWrites, textWrites);
eq('unchanged reason attributes are not rewritten', note.attributeWrites, attributeWrites);
`)
}

func TestSolBuildMissingExamplesReasonAria(t *testing.T) {
	screensURL := frontendModuleURL(t, "screens.mjs")
	driver := fmt.Sprintf(`
import { renderBuild, withActions } from %q;
const flow = { current: 'build', connected: true, target: { server: 'fb.example', export: '/data' } };
const html = withActions({ flow, ops: {}, markedDir: false, markedFile: false, specFresh: true }, renderBuild({
  browse: { proof: { state: 'none', dir: '', error: '' }, examples: { dir: null, file: null } },
  tree: { root: '/data', nodes: {} },
}));
const button = /<button[^>]*data-action="use-spec"[^>]*>/.exec(html);
if (!button || !button[0].includes('aria-describedby="build-missing-examples-reason"')) throw new Error('Use This Spec does not reference the visible missing-example explanation: ' + html);
if (!html.includes('id="build-missing-examples-reason"')) throw new Error('referenced missing-example explanation is not mounted: ' + html);
console.log('BUILD REASON ARIA OK');
`, screensURL)
	runNodeDriver(t, "sol_build_missing_reason_aria.mjs", driver)
}
