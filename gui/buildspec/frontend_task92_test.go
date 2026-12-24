package main

import (
	"fmt"
	"testing"
)

func TestTestFolderGateUsesSharedFieldAndConfirmation(t *testing.T) {
	url := frontendModuleURL(t, "actions.mjs")
	driver := fmt.Sprintf(`
import { actionState } from %q;
const base = { flow: { connected: true }, ops: {}, testFolderInput: '', testFolderSelectedPath: '/data/templates', selectedDirConfirmed: true };
const cases = [];
const check = (name, condition) => { if (!condition) cases.push(name); };
let state = actionState({ ...base, selectionKind: 'dir' }, 'set-test-folder');
check('blank enables the proof button', !state.enabled && state.reason === 'Enter or select a test folder first.');
state = actionState({ ...base, selectionKind: 'dir', testFolderInput: '/data/templates', selectedDirConfirmed: false }, 'set-test-folder');
check('unconfirmed selected folder enables proof', !state.enabled);
state = actionState({ ...base, selectionKind: 'dir', testFolderInput: '/data/other', selectedDirConfirmed: false }, 'set-test-folder');
check('typed path other than unconfirmed selection stays usable', !!state.enabled);
if (cases.length) throw new Error(cases.join('; '));
console.log('TEST FOLDER GATE OK');
`, url)
	runNodeDriver(t, "task92_test_folder_gate.mjs", driver)
}

func TestTestFolderFieldAndProofLifecycle(t *testing.T) {
	runScheduledDriver(t, "task92_test_folder_lifecycle.mjs", "", `
await bootReady();
await connectFlow();
const proofCalls = () => scheduledBackendCalls.filter((call) => call.name === 'proveReads');
const field = () => document.getElementById('test-folder');
ok('field starts empty', field() && field().value === '');
ok('empty field disables proof', control('set-test-folder') && control('set-test-folder').disabled);
has('empty field carries its reason', 'Enter or select a test folder first.');
click('tree-select', { path: '/data/templates', isdir: '1' });
await advance(200);
await flushWails();
eq('folder selection fills the field', field().value, '/data/templates');
ok('selected confirmed folder enables proof', control('set-test-folder') && !control('set-test-folder').disabled);
eq('selection alone makes no proof call', proofCalls().length, 0);
click('tree-select', { path: '/data/templates/file.txt', isdir: '0' });
await advance(120);
await flushWails();
eq('file selection leaves field alone', field().value, '/data/templates');
eq('file selection makes no proof call', proofCalls().length, 0);
click('set-test-folder');
eq('proof reads exactly the field text', proofCalls()[0].args[0], '/data/templates');
await advance(200);
await flushWails();
has('proof completes', 'Safe reads proven.');
has('proven folder has an explicit separate label', 'Proven folder: <code>/data/templates</code>');
click('tree-select', { path: '/data/projects', isdir: '1' });
await advance(200);
await flushWails();
eq('new folder selection updates only the field', field().value, '/data/projects');
has('old proven folder stays named', 'Proven folder: <code>/data/templates</code>');
has('different draft is clearly unproven', 'Field is not proven yet.');
ok('different draft can be proven explicitly', control('set-test-folder') && !control('set-test-folder').disabled);
const rowHtml = (path) => {
  const start = main._html.indexOf('id="row-' + encodeURIComponent(path) + '"');
  return start < 0 ? '' : main._html.slice(start, main._html.indexOf('</li>', start));
};
ok('Test folder tag remains on the proven row only', rowHtml('/data/templates').includes('Test folder') && !rowHtml('/data/projects').includes('Test folder'));
input('test-folder', '   ');
ok('blank spaces disable proof', control('set-test-folder') && control('set-test-folder').disabled);
has('blank field reason appears in place', 'Enter or select a test folder first.');
input('test-folder', '/data/projects');
ok('typed path enables proof', control('set-test-folder') && !control('set-test-folder').disabled);
lacks('blank field reason clears after typing', 'Enter or select a test folder first.');
click('set-test-folder');
eq('next proof still uses the exact typed path', proofCalls()[1].args[0], '/data/projects');
const beforeDefensiveBlank = proofCalls().length;
input('test-folder', '   ');
directAction('set-test-folder');
eq('blank draft makes no proof request', proofCalls().length, beforeDefensiveBlank);
`)
}

func TestTestFolderReconnectHasSingleFieldSource(t *testing.T) {
	runScheduledDriver(t, "task92_test_folder_reconnect.mjs", "", `
await bootReady();
await connectFlow();
input('test-folder', '/data/scratch');
click('set-test-folder');
await advance(200);
await flushWails();
has('first proof exists', 'Safe reads proven.');
click('back', { step: 'connect' });
await connectFlow();
const field = document.getElementById('test-folder');
eq('reconnect keeps one remembered field value', field && field.value, '/data/scratch');
ok('reconnect field enables proof for the same value', control('set-test-folder') && !control('set-test-folder').disabled);
has('old proof is not presented as current after reconnect', 'No safe-read proof.');
holdApi('proveReads');
click('set-test-folder');
const calls = apiCalls('proveReads');
eq('reconnect proof uses exactly the displayed shared field value', calls[calls.length - 1].args[0], field.value);
`)
}

func TestTestFolderUnconfirmedSelectionGate(t *testing.T) {
	runScheduledDriver(t, "task92_test_folder_unconfirmed.mjs", "", `
await bootReady();
await connectFlow();
fire({ id: 'build-tree-path', value: '/data/not-listed', dataset: { field: 'build-tree-path' }, __parent: main }, { type: 'input' });
click('tree-open');
await advance(0);
eq('unconfirmed selected folder still fills the field', document.getElementById('test-folder').value, '/data/not-listed');
ok('unconfirmed selected folder disables proof', control('set-test-folder') && control('set-test-folder').disabled);
input('test-folder', '/data/scratch');
ok('independent typed path remains usable', control('set-test-folder') && !control('set-test-folder').disabled);
`)
}

func TestRateFormattingAndBoundaries(t *testing.T) {
	url := frontendModuleURL(t, "rate.mjs")
	driver := fmt.Sprintf(`
import { rateLines } from %q;
const failures = [];
const eq = (name, got, want) => {
  if (JSON.stringify(got) !== JSON.stringify(want)) failures.push(name + ': got ' + JSON.stringify(got) + ', want ' + JSON.stringify(want));
};
const live = (enumerated, elapsedMs) => rateLines({ progress: { enumerated, elapsedMs } });
eq('live average', live(9, 4000), ['9 objects seen · 4 s elapsed · 2.25 objects/s average']);
eq('live fractional elapsed', live(5, 2500), ['5 objects seen · 2.5 s elapsed · 2 objects/s average']);
eq('below one second', live(2, 500), ['2 objects seen · under 1 s elapsed · too short to measure']);
for (const bad of [undefined, null, 0, -1, NaN, Infinity, 'bad']) eq('invalid progress elapsed ' + String(bad), live(2, bad), []);
for (const bad of [undefined, null, 0, -1, NaN, Infinity, 'bad']) eq('invalid report elapsed ' + String(bad), rateLines({ report: { elapsedNs: bad, counts: { enumerated: 2 } } }), []);
const report = { elapsedNs: 4e9, complete: true, counts: { enumerated: 9, written: 7 } };
eq('scan report seen rate', rateLines({ report }), ['Total time: 4 s · Objects seen per second: 2.25']);
eq('apply report seen and written rates', rateLines({ report, apply: true }), [
  'Total time: 4 s · Objects seen per second: 2.25',
  'Objects written per second: 1.75',
]);
eq('true zero written count is explicit', rateLines({ report: { ...report, counts: { enumerated: 9, written: 0 } }, apply: true }), [
  'Total time: 4 s · Objects seen per second: 2.25',
  'Objects written per second: 0',
]);
eq('missing written count omits only written line', rateLines({ report: { ...report, counts: { enumerated: 9 } }, apply: true }), ['Total time: 4 s · Objects seen per second: 2.25']);
eq('partial run labels its endpoint', rateLines({ report: { ...report, complete: false, verdict: 'cancelled' } }), ['Total time: 4 s · Objects seen per second (until it stopped): 2.25']);
eq('short apply has no rate at all', rateLines({ report: { ...report, elapsedNs: 5e8 }, apply: true }), ['Total time: under 1 s · too short to measure']);
if (failures.length) throw new Error(failures.join('\n'));
console.log('RATE FORMATTING OK');
`, url)
	runNodeDriver(t, "task92_rate_formatting.mjs", driver)
}

func TestRateLinesAppearOnRunScreens(t *testing.T) {
	url := frontendModuleURL(t, "screens.mjs")
	driver := fmt.Sprintf(`
import { renderScan, renderApply, renderVerify } from %q;
const failures = [];
const has = (name, html, text) => { if (!html.includes(text)) failures.push(name + ': missing ' + JSON.stringify(text)); };
const lacks = (name, html, text) => { if (html.includes(text)) failures.push(name + ': unexpectedly contains ' + JSON.stringify(text)); };
const target = { server: 'fb.example', export: '/data', folder: '/data/projects' };
const report = {
  elapsedNs: 4e9, complete: true, verdict: 'mismatches', root: '/data/projects', server: 'fb.example', export: '/data',
  counts: { enumerated: 9, matched: 6, mismatched: 3, noConstraint: 0, candidates: 7, written: 7 },
  problems: [], warnings: [],
};
has('Scan live', renderScan({ phase: 'running', target, progress: { enumerated: 9, elapsedMs: 4000 } }), '9 objects seen · 4 s elapsed · 2.25 objects/s average');
has('Verify live', renderVerify({ phase: 'running', target, progress: { enumerated: 9, elapsedMs: 4000 } }), '9 objects seen · 4 s elapsed · 2.25 objects/s average');
has('Preview live', renderApply({ phase: 'preview-running', target, progress: { enumerated: 9, elapsedMs: 4000 } }), '9 objects seen · 4 s elapsed · 2.25 objects/s average');
has('Apply live', renderApply({ phase: 'running', target, progress: { enumerated: 9, elapsedMs: 4000 } }), '9 objects seen · 4 s elapsed · 2.25 objects/s average');
has('Scan report', renderScan({ phase: 'result', target, report }), 'Total time: 4 s · Objects seen per second: 2.25');
has('Verify report', renderVerify({ phase: 'result', target, report }), 'Total time: 4 s · Objects seen per second: 2.25');
const preview = renderApply({ phase: 'preview', target, report, canConfirm: true });
has('Preview report', preview, 'Total time: 4 s · Objects seen per second: 2.25');
const applied = renderApply({ phase: 'result', target, report });
has('Apply seen report', applied, 'Objects seen per second: 2.25');
has('Apply written report', applied, 'Objects written per second: 1.75');
const partial = renderScan({ phase: 'result', target, report: { ...report, complete: false, verdict: 'cancelled' } });
has('Cancelled run endpoint', partial, 'Objects seen per second (until it stopped): 2.25');
const old = renderScan({ phase: 'result', target, report: { ...report, elapsedNs: undefined } });
lacks('Old saved report has no invented rate', old, 'run-rate');
for (const [name, html] of [['Scan', renderScan({ phase: 'result', target, report })], ['Apply', applied]]) {
  lacks(name + ' rate never calls objects checked', html, 'checked per second');
  lacks(name + ' has no NaN', html, 'NaN');
  lacks(name + ' has no Infinity', html, 'Infinity');
}
if (failures.length) throw new Error(failures.join('\n'));
console.log('RUN RATE MARKUP OK');
`, url)
	runNodeDriver(t, "task92_rate_markup.mjs", driver)
}

func TestSelectionCollapseDuringPointerPressRepaintsOnRelease(t *testing.T) {
	for _, held := range []bool{true, false} {
		name := "zero-ms-click"
		if held {
			name = "60-ms-press"
		}
		t.Run(name, func(t *testing.T) {
			body := fmt.Sprintf(`
await bootReady();
await connectFlow();
await advance(1000);
await flushWails();
selectTextIn(main);
const paints = mainRepaints;
queueWails('busy', 'connecting');
await flushWails();
fire(docRoot, { type: 'mousedown' });
if (%t) await advance(60);
collapseTextSelection();
fire(docRoot, { type: 'selectionchange' });
eq('selection collapse during pointer hold does not repaint yet', mainRepaints, paints);
fire(docRoot, { type: 'mouseup' });
fire(docRoot, { type: 'click' });
await advance(0);
eq('blank click releases pending repaint after selection collapse', mainRepaints - paints, 1);
`, held)
			runScheduledDriver(t, "task92_selection_click_"+name+".mjs", "", body)
		})
	}
}

func TestConnectStartupRepliesPreserveTypedFields(t *testing.T) {
	orders := [][]string{
		{"exports", "lastScan", "lastApply"},
		{"lastScan", "exports", "lastApply"},
		{"lastScan", "lastApply", "exports"},
	}
	for _, order := range orders {
		name := order[0] + "-" + order[1] + "-" + order[2]
		t.Run(name, func(t *testing.T) {
			body := fmt.Sprintf(`
const values = { 'f-server': 'typed.example', 'f-export': '/typed-export', 'f-uid': '2345', 'f-gid': '3456' };
function compose(id, value) {
  const target = document.getElementById(id);
  target.value = value;
  fire(target, { type: 'compositionstart' });
  fire(target, { type: 'input' });
  fire(target, { type: 'compositionend' });
}
function checkFields(stage) {
  for (const [id, value] of Object.entries(values)) {
    const field = document.getElementById(id);
    eq(stage + ': ' + id, field && field.value, value);
  }
}
for (const [id, value] of Object.entries(values)) compose(id, value);
checkFields('typed during startup');
for (const name of %s) {
  if (name === 'exports') queueWails('busy', 'connecting');
  await replyApi(apiCalls(name)[0], name === 'exports' ? { exports: ['/other'], supported: true } : { found: false });
  await flushWails();
  checkFields('after ' + name);
}
queueWails('session:lost', { reason: 'startup session ended' });
await flushWails();
queueWails('busy', '');
await flushWails();
checkFields('after session and busy events');
holdApi('connect');
click('connect');
await drain();
eq('one Connect request made', apiCalls('connect').length, 1);
const request = apiCalls('connect')[0].args[0];
eq('request server proves S.form.server', request.server, values['f-server']);
eq('request export proves S.form.export', request.export, values['f-export']);
eq('request uid proves S.form.uid', request.authUid, 2345);
eq('request gid proves S.form.gid', request.authGid, 3456);
`, fmt.Sprintf("[%q, %q, %q]", order[0], order[1], order[2]))
			runScheduledDriver(t, "task92_startup_fields.mjs", `
holdApi('exports');
holdApi('lastScan');
holdApi('lastApply');
`, body)
		})
	}
}

func TestConnectHistoryRestorePreservesTypedFields(t *testing.T) {
	runScheduledDriver(t, "task92_history_fields.mjs", `
holdApi('exports');
holdApi('lastScan');
holdApi('lastApply');
`, `
for (const [id, value] of Object.entries({ 'f-server': 'typed.example', 'f-export': '/typed-export', 'f-uid': '2345', 'f-gid': '3456' })) {
  const node = document.getElementById(id);
  node.value = value;
  fire(node, { type: 'input' });
}
await replyApi(apiCalls('lastScan')[0], { found: true, report: scanReport(41, '/data/projects', 'mismatches').report });
await replyApi(apiCalls('lastApply')[0], { found: true, report: applyDone(42).report });
await replyApi(apiCalls('exports')[0], { exports: ['/other'], supported: true });
assertScreen('history leaves Connect current', 'Connect to your FlashBlade');
eq('history preserves Server', document.getElementById('f-server').value, 'typed.example');
eq('history preserves uid', document.getElementById('f-uid').value, '2345');
eq('history preserves gid', document.getElementById('f-gid').value, '3456');
holdApi('connect');
click('connect');
await drain();
const request = apiCalls('connect')[0].args[0];
eq('history request preserves Server', request.server, 'typed.example');
eq('history request preserves uid', request.authUid, 2345);
eq('history request preserves gid', request.authGid, 3456);
`)
}
