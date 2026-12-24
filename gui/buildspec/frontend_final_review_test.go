package main

import (
	"fmt"
	"testing"
)

func TestFilterBlurDoesNotReleaseTreePointer(t *testing.T) {
	runScheduledDriver(t, "filter_blur_does_not_release_tree_pointer.mjs", "", `
await bootReady();
await buildToScan();
click('browse-tree');
await advance(200);
await flushWails();
const field = dialog.querySelector('[id="tree-filter"]');
const button = control('tree-toggle', { path: '/data/projects' });
fire(button, { type: 'mousedown' });
fire(field, { type: 'blur' });
queueWails('busy', 'connecting');
await advance(600);
await flushWails();
ok('input blur preserves pressed tree button object', control('tree-toggle', { path: '/data/projects' }) === button);
fire(button, { type: 'mouseup' });
fire(button, { type: 'click' });
`)
}

func TestFilterCountsOnlyImmediateVisibleMatches(t *testing.T) {
	runScheduledDriver(t, "filter_counts_only_immediate_visible_matches.mjs", "", `
await bootReady();
await connectFlow();
await buildToScan();
click('browse-tree');
await advance(500);
await flushWails();
click('tree-select', { path: '/data/templates/folder', isdir: '1' });
await advance(200);
await flushWails();
has('nested no-filter child is listed', 'nested.conf');
dialogInput('nested');
ok('deep match does not suppress immediate-level no-match', !dialog.querySelector('[data-tree-filter-empty]').hidden);
dialogInput('');
const crumb = control('tree-crumb', { path: '/data/scratch' });
ok('empty crumb remains available', !!crumb);
fire(crumb, { type: 'click' });
await advance(200);
await flushWails();
has('complete empty tree keeps its empty text', 'This folder is empty.');
ok('unfiltered empty tree does not show no-match', dialog.querySelector('[data-tree-filter-empty]').hidden);
`)
}

func TestConfirmReasonsStayMounted(t *testing.T) {
	runScheduledDriver(t, "confirm_reasons_stay_mounted.mjs", "", `
await bootReady();
await buildToScan();
await scanToMismatch();
await previewToSummary();
click('enter-confirm');
change('ack-recovery', true);
const first = main.querySelector('[id="confirm-unmet-reasons"]');
ok('additional reasons container mounts while nonempty', !!first);
for (const [id, timer] of clockTimers) if (timer.at === 60000) clockTimers.delete(id);
await advance(15 * 60 * 1000);
await flushWails();
const mounted = main.querySelector('[id="confirm-unmet-reasons"]');
ok('additional reasons remain mounted after expiry repaint', !!mounted);
change('ack-recovery', false);
const afterUntick = main.querySelector('[id="confirm-unmet-reasons"]');
ok('canary stays in the combined reasons list after unticking recovery', afterUntick && !afterUntick.hidden && afterUntick.textContent.includes('Tick the canary box'));
ok('unticking recovery restores it in the combined list', afterUntick && afterUntick.textContent.includes('Tick the recovery-point box') && afterUntick.querySelectorAll('li').length === 2);
ok('no separate Apply reason is created', !document.getElementById('apply-now-reason'));
`)
}

func TestPointerMoveRepaintsOnce(t *testing.T) {
	runScheduledDriver(t, "pointer_move_repaints_once.mjs", "", `
await bootReady();
await connectFlow();
const back = control('back', { step: 'connect' });
const paints = mainRepaints;
fire(back, { type: 'mousedown' });
queueWails('busy', 'connecting');
fire(docRoot, { type: 'mousemove', buttons: 0 });
fire(docRoot, { type: 'pointermove', buttons: 0 });
await advance(0);
await flushWails();
eq('mousemove and pointermove share one deferred repaint', mainRepaints - paints, 1);
`)
}

func TestEmptySymlinkFolderDoesNotShowNoMatch(t *testing.T) {
	url := frontendModuleURL(t, "screens.mjs")
	driver := fmt.Sprintf(`
import { renderTreeDialog } from %q;
const html = renderTreeDialog({ kind: 'folder', root: '/data', path: '/data', nodes: {
  '/data': { entries: [{ name: 'shortcut', isSymlink: true, path: '/data/shortcut' }], loading: false },
} });
if (/No name here matches the filter\.<\/p>/.test(html) && !/<p class="field__hint" data-tree-filter-empty hidden(?:\s|>)/.test(html)) {
  throw new Error('visible unfiltered no-match: ' + html);
}
console.log('SYMLINK EMPTY OK');
`, url)
	runNodeDriver(t, "empty_symlink_no_match.mjs", driver)
}

func TestBrowsePickReasonIDsAreUnique(t *testing.T) {
	url := frontendModuleURL(t, "screens.mjs")
	driver := fmt.Sprintf(`
import { withActions } from %q;
const html = withActions({ flow: { current: 'scan' }, ops: {} },
  '<button id="browse-row-data-a" data-action="browse-pick" data-path="/data/a" disabled>A</button>' +
  '<button id="browse-row-data-b" data-action="browse-pick" data-path="/data/b" disabled>B</button>');
const ids = [...html.matchAll(/<p class="field__hint action-reason" id="([^"]+)"/g)].map((m) => m[1]);
if (ids.length !== 2 || ids[0] === ids[1]) throw new Error('duplicate reason ids: ' + ids.join(','));
const refs = [...html.matchAll(/aria-describedby="([^"]+)"/g)].map((m) => m[1]);
if (!refs.includes(ids[0]) || !refs.includes(ids[1])) throw new Error('ARIA does not reference both reason elements: ' + refs.join(','));
console.log('BROWSE PICK IDS OK');
`, url)
	runNodeDriver(t, "browse_pick_unique_reason_ids.mjs", driver)
}

func TestNoMatchNoticeIsVisibleUntilCleared(t *testing.T) {
	runScheduledDriver(t, "no_match_visible_until_cleared.mjs", "", `
await bootReady();
await buildToScan();
click('browse-tree');
await advance(500);
await flushWails();
dialogInput('definitely-no-result');
const note = Array.from(dialog.querySelectorAll('[data-tree-filter-empty]')).find((notice) => !notice.hidden);
ok('no-match notice is visible', !!note);
dialogInput('');
ok('clearing hides no-match notice', note.hidden);
`)
}
