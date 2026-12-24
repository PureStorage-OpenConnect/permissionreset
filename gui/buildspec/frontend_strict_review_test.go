package main

import (
	"fmt"
	"runtime"
	"testing"
)

func TestBrowseNoMatchAndEmptyMessages(t *testing.T) {
	runScheduledDriver(t, "browse_no_match_and_empty_messages.mjs", "", `
await bootReady();
await buildToScan();
click('browse-tree');
ok('Browse full tree is open', dialog._html.includes('aria-modal="true"'));
await advance(1000);
await flushWails();
ok('Browse listing completed', dialog._html.includes('data-path="/data"'));
ok('Choose is enabled after listing', control('browse-choose') && !control('browse-choose').disabled);
await advance(1000);
await flushWails();
ok('Browse listing completed');
await drain();
const filterField = dialog.querySelector('[id="tree-filter"]');
ok('filter input exists', !!filterField);
fire(filterField, { type: 'input', __pd: false });
await drain();
has('active no-match filter shows its explanation', 'No name here matches the filter.');
fire(filterField, { type: 'input' });
ok('clearing hides no-match explanation', dialog.querySelector('[data-tree-filter-empty]').hidden);
const scratchCrumb = control('tree-crumb', { path: '/data/scratch' });
ok('empty-folder breadcrumb is reachable', !!scratchCrumb);
fire(scratchCrumb, { type: 'click' });
await advance(200);
await flushWails();
has('completed empty folder is explicit', 'This folder is empty.');
await drain();
`)
}

func TestTruncatedEmptyTreeDoesNotClaimComplete(t *testing.T) {
	url := frontendModuleURL(t, "screens.mjs")
	driver := `import { renderTreeDialog } from "` + url + `";
const base = { kind: 'folder', root: '/data', path: '/data', kind: 'folder', pathIsDir: true };
const complete = renderTreeDialog({ ...base, nodes: { '/data': { entries: [], loading: false } } });
if (!complete.includes('This folder is empty.')) throw new Error('empty completed folder missing text: ' + complete);
const partial = renderTreeDialog({ ...base, nodes: { '/data': { entries: [], loading: false, truncated: true } } });
if (partial.includes('This folder is empty.')) throw new Error('truncated listing claims complete empty folder: ' + partial);
const loading = renderTreeDialog({ ...base, nodes: { '/data': { loading: true } } });
if (loading.includes('This folder is empty.') || loading.includes('Empty folder.')) throw new Error('loading listing claims empty folder: ' + loading);
`
	runNodeDriver(t, "truncated_empty_tree.mjs", driver)
}

func TestPointerHoldSurvivesOverFiveSeconds(t *testing.T) {
	runScheduledDriver(t, "pointer_hold_survives_over_five_seconds.mjs", "", `
await bootReady();
await buildToScan();
const back = control('back', { step: 'build' });
fire(back, { type: 'mousedown' });
queueWails('busy', 'connecting');
await advance(5000);
await flushWails();
ok('long hold preserves the pressed Back node', control('back', { step: 'build' }) === back);
fire(back, { type: 'mouseup' });
fire(back, { type: 'click' });
await advance(0);
assertScreen('release and click still navigate', 'Build the spec');
`)
}

func TestAlternatePointerReleasePaths(t *testing.T) {
	for _, mode := range []string{"outside-release", "blur", "keydown"} {
		t.Run(mode, func(t *testing.T) {
			body := fmt.Sprintf(`
await bootReady();
await connectFlow();
const back = control('back', { step: 'connect' });
const paints = mainRepaints;
fire(back, { type: 'mousedown' });
queueWails('busy', 'connecting');
await advance(600);
await flushWails();
ok('600 ms hold preserves the pressed node', control('back', { step: 'connect' }) === back);
eq('600 ms hold remains unrendered', mainRepaints, paints);
if (%q === 'outside-release') fire(docRoot, { type: 'mousemove', buttons: 0 });
if (%q === 'blur') fire(docRoot, { type: 'blur' });
if (%q === 'keydown') fire(docRoot, { type: 'keydown', key: 'Tab' });
await advance(0);
await flushWails();
eq(%q + ' drains exactly one repaint', mainRepaints - paints, 1);
`, mode, mode, mode, mode)
			runScheduledDriver(t, "pointer_release_"+mode+".mjs", "", body)
		})
	}
}

func TestReasonBlocksFollowEveryButton(t *testing.T) {
	url := frontendModuleURL(t, "screens.mjs")
	driver := fmt.Sprintf(`
import { withActions } from %q;
const vm = { flow: { current: 'scan', connected: true, spec: { specYaml: 'x' } }, ops: {}, specFresh: true, folderOk: false };
const html = withActions(vm, '<div class="actions"><button data-action="start-scan">Scan</button><button data-action="start-scan">Scan</button></div>');
const row = html.slice(html.indexOf('<div class="actions">'), html.lastIndexOf('</div>'));
const lastButton = row.lastIndexOf('</button>');
const firstReason = row.indexOf('<p class="field__hint action-reason"');
if (firstReason <= lastButton) throw new Error('reason splits button row: ' + row);
const reason = 'Choose a valid folder and accepted spec first.';
if ((row.match(new RegExp(reason.replace(/[.*]/g, '\\$&'), 'g')) || []).length !== 1) throw new Error('shared reason duplicated: ' + row);
console.log('REASON MARKUP ORDER OK');
`, url)
	runNodeDriver(t, "reason_blocks_follow_buttons.mjs", driver)
}

func TestConfirmReasonAppearsOnce(t *testing.T) {
	runScheduledDriver(t, "confirm_reason_appears_once.mjs", "", `
await bootReady();
await buildToScan();
await scanToMismatch();
await previewToSummary();
click('enter-confirm');
const text = 'Tick the recovery-point box: this app cannot undo writes.';
const copies = main._html.split(text).length - 1;
eq('Confirm recovery reason appears exactly once', copies, 1);
`)
}

func TestConnectFixtureUsesPlatformIdentity(t *testing.T) {
	if runtime.GOOS == "windows" {
		if testConnectUID() <= 0 || testConnectGID() <= 0 {
			t.Fatal("Windows fixture must provide explicit uid/gid")
		}
		return
	}
	if testConnectUID() != -1 || testConnectGID() != -1 {
		t.Fatal("non-Windows fixture must retain process identity")
	}
}
