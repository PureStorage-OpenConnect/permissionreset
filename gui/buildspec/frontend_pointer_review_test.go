package main

import (
	"fmt"
	"testing"
)

func TestCompositionBackPointerSequenceSurvives(t *testing.T) {
	runScheduledDriver(t, "composition_back_pointer_sequence.mjs", "", `
await bootReady();
await buildToScan();
await scanToMismatch();
fire({ id: 'excludes-text', value: 'a', dataset: { field: 'excludes-text' }, __parent: main }, { type: 'compositionstart' });
fire({ id: 'excludes-text', value: 'a', dataset: { field: 'excludes-text' }, __parent: main }, { type: 'input' });
const back = control('back', { step: 'build' });
fire(back, { type: 'mousedown' });
fire({ id: 'excludes-text', value: 'a', dataset: { field: 'excludes-text' }, __parent: main }, { type: 'compositionend' });
await advance(0);
ok('composition end preserves the pressed Back node', control('back', { step: 'build' }) === back);
fire(back, { type: 'mouseup' });
fire(back, { type: 'click' });
assertScreen('Back click after composition reaches Build', 'Build the spec');
`)
}

func TestAsyncRenderDefersUntilPointerRelease(t *testing.T) {
	runScheduledDriver(t, "async_render_defers_until_pointer_release.mjs", "", `
await bootReady();
await buildToScan();
const back = control('back', { step: 'build' });
fire(back, { type: 'mousedown' });
queueWails('busy', 'connecting');
await flushWails();
ok('async listing does not replace pressed Back', control('back', { step: 'build' }) === back);
fire(back, { type: 'mouseup' });
fire(back, { type: 'click' });
assertScreen('Back click after async listing reaches Build', 'Build the spec');
`)
}

func TestConfirmExpiryRedrawsOnce(t *testing.T) {
	runScheduledDriver(t, "confirm_expiry_redraws_once.mjs", "", `
await bootReady();
await buildToScan();
await scanToMismatch();
await previewToSummary();
click('enter-confirm');
for (const [id, timer] of clockTimers) if (timer.at === 60000) clockTimers.delete(id);
const paints = mainRepaints;
await advance(15 * 60 * 1000);
await advance(30000);
const afterFirstTick = mainRepaints;
await advance(30000);
ok('expired Confirm becomes visibly disabled', mainRepaints > paints);
eq('second identical expiry tick does not repaint', mainRepaints, afterFirstTick);
`)
}

func TestStaleProofFinallyKeepsNewGuard(t *testing.T) {
	runScheduledDriver(t, "stale_proof_finally_keeps_new_guard.mjs", "", `
await bootReady();
await connectFlow();
holdApi('proveReads');
input('test-folder', '/data/scratch');
click('set-test-folder');
click('back', { step: 'connect' });
await connectFlow();
input('test-folder', '/data/projects');
click('set-test-folder');
await rejectApi(apiCalls('proveReads')[0], 'old proof failed');
// A late A finally must not clear B's in-flight guard. Rapidly edit and click
// again: if the old guard was cleared, this immediately mints a third proof.
for (let i = 0; i < 4; i++) {
  input('test-folder', '/data/projects');
  directAction('set-test-folder');
}
eq('late A cannot launch proof C while B is pending', apiCalls('proveReads').length, 2);
await replyApi(apiCalls('proveReads')[1], { probeDir: '/data/projects', note: 'Safe reads proven.' });
has('new proof still settles normally', 'Safe reads proven');
input('test-folder', '/data/templates');
directAction('set-test-folder');
eq('a new proof is allowed after B settles', apiCalls('proveReads').length, 3);
`)
}

func TestApplyResultIgnoresPreviewShownResultReset(t *testing.T) {
	runScheduledDriver(t, "apply_result_ignores_shown_result_reset.mjs", "", `
await bootReady();
await fullApplyJourney();
click('to-step', { step: 'verify' });
click('start-verify');
await finishMockScan('drift Verify');
click('preview-again');
await drain();
await advance(600);
await flushWails();
click('back', { step: 'scan' });
directAction('back', { step: 'apply' });
assertScreen('named Apply result remains the Apply report', 'Objects updated');
has('recorded Apply is still history displayable after its scan', 'Objects updated');
lacks('Apply result does not become a fresh Preview', 'Candidates seen');
`)
}

func TestFreshScanHasNamedApplyResultWithoutForwardBack(t *testing.T) {
	runScheduledDriver(t, "fresh_scan_no_forward_back.mjs", "", `
await bootReady();
await fullApplyJourney();
click('back', { step: 'scan' });
click('to-step', { step: 'scan' });
await finishMockScan('fresh post-Apply Scan');
lacks('fresh Scan has no forward generic Back', '>Back<');
const target = control('back', { step: 'apply' });
ok('fresh Scan still has named Apply result', !!target);
directAction('back', { step: 'apply' });
assertScreen('named Apply result returns to its report', 'Objects updated');
`)
}

func TestBrowsePickPreservesFileEligibility(t *testing.T) {
	url := frontendModuleURL(t, "screens.mjs")
	driver := fmt.Sprintf(`
import { withActions } from %q;
const html = withActions({ flow: { current: 'scan' }, ops: {} }, '<button id="row-file" data-action="browse-pick" data-kind="file" disabled>file.txt</button>');
if (!html.includes('data-action="browse-pick" disabled')) throw new Error('file pick re-enabled in folder-only dialog: ' + html);
console.log('BROWSE PICK ELIGIBILITY OK');
`, url)
	runNodeDriver(t, "browse_pick_file_eligibility.mjs", driver)
}

func TestClearingFilterRestoresLateListedRows(t *testing.T) {
	runScheduledDriver(t, "clearing_filter_restores_late_rows.mjs", "", `
await bootReady();
await connectFlow();
holdApi('listDir');
click('tree-select', { path: '/data/templates', isdir: '1' });
fire({ id: 'build-tree-filter', value: 'file.txt', dataset: { field: 'build-tree-filter' }, __parent: main }, { type: 'input' });
await replyApi(apiCalls('listDir')[0], { entries: [
  { name: 'templates', isDir: true }, { name: 'projects', isDir: true }, { name: 'scratch', isDir: true },
] });
await flushWails();
const lateRow = control('tree-select', { path: '/data/templates/projects' });
ok('matching late row is hidden in place', lateRow && lateRow.hidden);
fire({ id: 'build-tree-filter', value: '', dataset: { field: 'build-tree-filter' }, __parent: main }, { type: 'input' });
has('clearing filter restores late projects row', 'data-path="/data/templates/projects"');
ok('restored late row is not hidden', lateRow && !lateRow.hidden);
`)
}

func TestExportsSettlementSyncsOffScreenActions(t *testing.T) {
	runScheduledDriver(t, "exports_settlement_syncs_offscreen_actions.mjs", `
holdApi('exports');
`, `
await bootReady();
await buildToScan();
ok('pending exports locks Scan', control('start-scan') && control('start-scan').disabled);
for (const call of apiCalls('exports')) await replyApi(call, { exports: ['/data'], supported: true });
ok('settled exports enables Scan off the Connect screen', control('start-scan') && !control('start-scan').disabled);
`)
}

func TestWholeExportCheckboxFollowsModel(t *testing.T) {
	runScheduledDriver(t, "whole_export_checkbox_follows_model.mjs", "", `
await bootReady();
await buildToScan();
input('f-folder', '/data');
change('f-whole', true);
const boxBeforeEdit = main.querySelector('[data-field="f-whole"]');
boxBeforeEdit.checked = true;
boxBeforeEdit.setAttribute('checked', '');
input('f-folder', '/data/projects');
input('f-folder', '/data');
const box = main.querySelector('[data-field="f-whole"]');
ok('returning to export root does not leave stale checked state', box && box.getAttribute('checked') === null);
ok('model-cleared root still disables Scan until reticked', control('start-scan') && control('start-scan').disabled);
`)
}

func TestAcknowledgementsReasonsListUpdatesInPlace(t *testing.T) {
	runScheduledDriver(t, "ack_reasons_list_updates_in_place.mjs", "", `
await bootReady();
await buildToScan();
await scanToMismatch();
await previewToSummary();
click('enter-confirm');
change('ack-recovery', true);
const reasons = main.querySelector('[id="confirm-unmet-reasons"]');
ok('combined block names the remaining canary', reasons && reasons.textContent.includes('canary subtree'));
eq('one unmet reason remains after recovery is checked', reasons && reasons.querySelectorAll('li').length, 1);
ok('satisfied recovery reason leaves the list', reasons && !reasons.textContent.includes('verified snapshot or other recovery point'));
ok('Apply references the combined block', control('apply-now') && control('apply-now').getAttribute('aria-describedby') === 'confirm-unmet-reasons');
ok('reason list controls are not replaced by Apply redraw', !!control('apply-now'));
`)
}

func TestTreeReasonIdsUseStableRowIDs(t *testing.T) {
	url := frontendModuleURL(t, "screens.mjs")
	driver := fmt.Sprintf(`
import { withActions } from %q;
const html = withActions({ flow: { current: 'scan' }, ops: {} }, '<button id="row-a" data-action="tree-select">A</button><button id="row-b" data-action="tree-select" disabled>B</button>');
const ids = [...html.matchAll(/<p class="field__hint action-reason" id="([^"]+)"/g)].map((m) => m[1]);
if (ids.length !== 2 || ids[0] === ids[1]) throw new Error('row reason ids are not unique: ' + ids.join(','));
if (!ids.every((id) => id.startsWith('row-'))) throw new Error('row reason ids are not stable row ids: ' + ids.join(','));
console.log('TREE REASON IDS OK');
`, url)
	runNodeDriver(t, "tree_reason_ids_stable_rows.mjs", driver)
}

func TestConnectReasonClearsWhenEnabled(t *testing.T) {
	runScheduledDriver(t, "connect_reason_clears_when_enabled.mjs", "", `
await bootReady();
input('f-server', 'fb.example');
input('f-export', '/data');
input('f-uid', '1000');
input('f-gid', '1000');
const button = control('connect');
ok('Connect enables when required fields are complete', button && !button.disabled);
lacks('enabled Connect drops its required-fields reason', 'Enter server, export, uid and gid.');
ok('enabled Connect drops aria-describedby', !button || !button.getAttribute('aria-describedby'));
`)
}
