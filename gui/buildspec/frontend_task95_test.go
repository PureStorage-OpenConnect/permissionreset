package main

import (
	"fmt"
	"testing"
)

func TestDraftConfirmationSurvivesFileSelection(t *testing.T) {
	runScheduledDriver(t, "task95_draft_confirmation.mjs", "", `
await bootReady();
await connectFlow();
input('test-folder', '/data/scratch');
click('set-test-folder');
await advance(200);
await flushWails();
has('old proof exists', 'Safe reads proven.');
fire({ id: 'build-tree-path', value: '/data/not-listed', dataset: { field: 'build-tree-path' }, __parent: main }, { type: 'input' });
holdApi('listDir');
click('tree-open');
await rejectApi(apiCalls('listDir')[0], 'listing denied');
await flushWails();
click('tree-select', { path: '/data/index.json', isdir: '0' });
await advance(120);
await flushWails();
eq('file selection preserves unconfirmed draft path', document.getElementById('test-folder').value, '/data/not-listed');
ok('unconfirmed draft stays disabled after selecting a file', control('set-test-folder') && control('set-test-folder').disabled);
const before = scheduledBackendCalls.filter((call) => call.name === 'proveReads').length;
directAction('set-test-folder');
eq('invalid draft cannot start a proof call', scheduledBackendCalls.filter((call) => call.name === 'proveReads').length, before);
has('invalid draft cannot retire old proof', 'Safe reads proven.');
input('test-folder', '/data/projects');
ok('explicitly typed valid draft remains usable', control('set-test-folder') && !control('set-test-folder').disabled);
`)
}

func TestTestFolderInputUpdatesDraftHintInPlace(t *testing.T) {
	runScheduledDriver(t, "task95_input_hint.mjs", "", `
await bootReady();
await connectFlow();
input('test-folder', '/data/scratch');
click('set-test-folder');
await advance(200);
await flushWails();
const paints = mainRepaints;
input('test-folder', '/data/projects');
eq('draft edit needs no repaint', mainRepaints, paints);
const hint = document.getElementById('test-folder-draft-state');
ok('different draft gains visible hint in place', hint && !hint.hidden && hint.textContent.includes('Field is not proven yet.'));
input('test-folder', '/data/scratch/');
ok('canonically equal draft hides hint in place', hint && hint.hidden);
eq('canonical and typed edits leave DOM mounted', mainRepaints, paints);
`)
}

func TestCanonicalTestFolderHintAndTag(t *testing.T) {
	url := frontendModuleURL(t, "screens.mjs")
	driver := fmt.Sprintf(`
import { renderBuild } from %q;
const html = renderBuild({
  testFolderInput: '/data/templates',
  browse: {
    proof: { state: 'proven', dir: '/data/templates/', error: '', attempt: 1 },
    examples: { dir: null, file: null }, selected: { path: '/data/templates', kind: 'dir' },
  },
  tree: { root: '/data', path: '/data/templates', pathIsDir: true, filterAt: '/data', nodes: {
    '/data': { expanded: true, loading: false, entries: [{ name: 'templates', isDir: true, path: '/data/templates' }] },
  } },
});
const hint = /<p class="field__hint" id="test-folder-draft-state"[^>]*>/.exec(html);
if (!hint) throw new Error('canonical draft hint placeholder missing');
if (!/\shidden(?:\s|>)/.test(hint[0])) throw new Error('trailing slash incorrectly makes same folder unproven: ' + hint[0]);
const rowAt = html.indexOf('id="row-%%2Fdata%%2Ftemplates"');
const rowEnd = html.indexOf('</li>', rowAt);
if (!html.slice(rowAt, rowEnd).includes('Test folder')) throw new Error('canonical proof folder lost Test folder tag');
console.log('CANONICAL PROOF IDENTITY OK');
`, url)
	runNodeDriver(t, "task95_canonical_hint.mjs", driver)
}

func TestSelectionCapExpiryDuringPointerPressFlushesOnRelease(t *testing.T) {
	runScheduledDriver(t, "task95_cap_during_press.mjs", "", `
await bootReady();
await connectFlow();
await advance(1000);
await flushWails();
selectTextIn(main);
const paints = mainRepaints;
queueWails('busy', 'connecting');
await flushWails();
fire(docRoot, { type: 'mousedown' });
const start = clockNow;
for (const [id, timer] of clockTimers) if (timer.at === start + 30000) clockTimers.delete(id);
for (const [id, timer] of clockTimers) if (timer.at === 60000) clockTimers.delete(id);
await advance(60000);
eq('cap cannot replace pressed DOM', mainRepaints, paints);
fire(docRoot, { type: 'mouseup' });
eq('release after expired cap flushes pending repaint despite live selection', mainRepaints - paints, 1);
`)
}

func TestRateElapsedNeverDecreasesWithinOperation(t *testing.T) {
	url := frontendModuleURL(t, "rate.mjs")
	driver := fmt.Sprintf(`
import { rateLines } from %q;
const line = (id, elapsedMs) => rateLines({ progress: { id, enumerated: 10, elapsedMs } })[0] || '';
const first = line(7, 4000);
const backward = line(7, 3000);
if (first !== backward) throw new Error('elapsed moved backward for one operation: ' + JSON.stringify({ first, backward }));
const next = line(8, 3000);
if (!next.includes('3 s elapsed')) throw new Error('new operation did not reset elapsed baseline: ' + next);
console.log('MONOTONIC RATE OK');
`, url)
	runNodeDriver(t, "task95_monotonic_rate.mjs", driver)
}

func TestRateRejectsStringElapsed(t *testing.T) {
	url := frontendModuleURL(t, "rate.mjs")
	driver := fmt.Sprintf(`
import { rateLines } from %q;
const live = rateLines({ progress: { enumerated: 2, elapsedMs: '1000' } });
if (live.length) throw new Error('string elapsedMs coerced into a rate: ' + JSON.stringify(live));
const report = rateLines({ report: { elapsedNs: '4000000000', counts: { enumerated: 2 } } });
if (report.length) throw new Error('string elapsedNs coerced into a rate: ' + JSON.stringify(report));
const count = rateLines({ progress: { enumerated: '2', elapsedMs: 1000 } });
if (count.length) throw new Error('string object count accepted: ' + JSON.stringify(count));
console.log('RATE TYPES OK');
`, url)
	runNodeDriver(t, "task95_rate_types.mjs", driver)
}

func TestRateSubsecondNeverRoundsUp(t *testing.T) {
	url := frontendModuleURL(t, "rate.mjs")
	driver := fmt.Sprintf(`
import { rateLines } from %q;
const live = rateLines({ progress: { enumerated: 2, elapsedMs: 999 } })[0] || '';
if (!live.includes('under 1 s elapsed') || live.includes('1.00') || /· 1(?:\\.0+)? s elapsed/.test(live)) {
  throw new Error('999 ms formatted as a full second: ' + live);
}
const report = rateLines({ report: { elapsedNs: 999000000, counts: { enumerated: 2 } } })[0] || '';
if (!report.includes('Total time: under 1 s · too short to measure')) throw new Error('subsecond report rounded past threshold: ' + report);
console.log('SUBSECOND RATE OK');
`, url)
	runNodeDriver(t, "task95_subsecond_rate.mjs", driver)
}
