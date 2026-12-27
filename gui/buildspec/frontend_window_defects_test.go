package main

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestFolderBlurKeepsButtonIdentityAndClick(t *testing.T) {
	cases := []struct {
		name  string
		extra string
	}{
		{name: "start-scan", extra: `{}`},
		{name: "back", extra: `{ step: 'build' }`},
		{name: "browse", extra: `{ fieldTarget: 'f-folder' }`},
		{name: "disconnect", extra: `{}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`
await bootReady();
await buildToScan();
const action = %q, extra = %s, button = control(action, extra);
const paints = mainRepaints;
fire(button, { type: 'mousedown' });
fire({ id: 'f-folder', dataset: { field: 'f-folder' }, __parent: main }, { type: 'focusout' });
eq(action + ': blur requested no repaint', mainRepaints, paints);
const after = control(action, extra);
ok(action + ': blur preserves the exact button node', button === after);
fire(after, { type: 'click' });
`, tc.name, tc.extra)
			runScheduledDriver(t, "folder_blur_preserves_"+tc.name+".mjs", "", body)
		})
	}
}

func TestActionReasonsAreOutsideAndDeduplicated(t *testing.T) {
	url := frontendModuleURL(t, "screens.mjs")
	driver := fmt.Sprintf(`
import { withActions } from %q;
const vm = {
  flow: { current: 'scan', connected: true, spec: { specYaml: 'x' }, scan: {} },
  ops: {}, specFresh: true, folderOk: false,
};
const html = withActions(vm, '<div class="actions"><button id="one" data-action="start-scan">Scan</button><button id="two" data-action="start-scan">Scan</button></div>');
const scanEnd = html.indexOf('</button>');
const reasonStart = html.indexOf('<p class="field__hint action-reason"');
if (scanEnd < 0 || reasonStart < scanEnd + 9) throw new Error('reason is inside button: ' + html);
const count = (html.match(/Choose a valid folder and accepted spec first\./g) || []).length;
if (count !== 1) throw new Error('same row reason appears ' + count + ' times: ' + html);
const ids = [...html.matchAll(/aria-describedby="([^"]+)"/g)].map((m) => m[1]);
if (ids.length === 0 || ids.some((id) => id !== ids[0])) throw new Error('reason references are not shared: ' + html);
console.log('REASON LAYOUT OK');
`, url)
	runNodeDriver(t, "action_reasons_outside_deduplicated.mjs", driver)
}

func TestFolderTypingUpdatesScanReasonWithoutRepaint(t *testing.T) {
	runScheduledDriver(t, "folder_typing_updates_scan_reason_inplace.mjs", "", `
await bootReady();
await buildToScan();
input('f-folder', '');
const button = control('start-scan');
const paints = mainRepaints;
has('invalid Scan has its selector reason', 'Choose a valid folder and accepted spec first.');
input('f-folder', '/data/projects');
const after = control('start-scan');
has('valid folder text is concise', 'Folder looks well formed.');
lacks('stale Scan reason is removed', 'Choose a valid folder and accepted spec first.');
ok('valid folder enables Scan in place', after && !after.disabled);
ok('in-place update preserves button node', button === after);
ok('folder hint carries no server-write claim', !main._html.includes('the server confirms'));
eq('typed update makes no repaint', mainRepaints, paints);
`)
}

func TestProofActionAllowsOnlyOneInFlight(t *testing.T) {
	for _, action := range []string{"set-test-folder", "use-as-test-folder"} {
		t.Run(action, func(t *testing.T) {
			body := fmt.Sprintf(`
await bootReady();
await connectFlow();
holdApi('proveReads');
input('test-folder', '/data/scratch');
if (%q === 'use-as-test-folder') {
  click('tree-select', { path: '/data/templates', isdir: '1' });
  await advance(200);
  await flushWails();
}
for (let i = 0; i < 8; i++) directAction(%q);
eq('eight rapid clicks make one proof call', apiCalls('proveReads').length, 1);
const reason = 'A proof is already running. Wait for it to finish.';
has('second proof refusal is visible', reason);
ok('proof action is disabled while pending', control(%q) && control(%q).disabled);
await replyApi(apiCalls('proveReads')[0], { probeDir: '/data/templates', note: 'Safe reads proven.' });
`, action, action, action, action)
			runScheduledDriver(t, "proof_single_flight_"+action+".mjs", "", body)
		})
	}
}

func TestPostApplyScanHasNamedApplyResultNotBack(t *testing.T) {
	runScheduledDriver(t, "post_apply_scan_named_apply_result.mjs", "", `
await bootReady();
await fullApplyJourney();
click('back', { step: 'scan' });
assertScreen('outdated pre-Apply Scan', 'Some objects differ');
lacks('post-Apply Scan has no forward Back button', '>Back<');
const target = control('back', { step: 'apply' });
ok('named Apply result control exists', !!target);
has('target names Apply result', 'Apply result');
directAction('back', { step: 'apply' });
assertScreen('named control opens Apply result', 'Objects updated');
`)
}

func TestInputChangeFocusEventsPreserveOtherControls(t *testing.T) {
	cases := []struct {
		name  string
		setup string
		event string
	}{
		{name: "test-folder-input", setup: `await connectFlow();`, event: `fire({ id: 'test-folder', value: '/data/scratch', dataset: { field: 'test-folder' }, __parent: main }, { type: 'input' });`},
		{name: "server-input", setup: ``, event: `fire({ id: 'f-server', value: 'fb.example', dataset: { field: 'f-server' }, __parent: main }, { type: 'input' });`},
		{name: "build-path-input", setup: `await connectFlow();`, event: `fire({ id: 'build-tree-path', value: '/data/templates', dataset: {}, __parent: main }, { type: 'input' });`},
		{name: "build-filter-input", setup: `await connectFlow();`, event: `fire({ id: 'build-tree-filter', value: 'read', dataset: { field: 'build-tree-filter' }, __parent: main }, { type: 'input' });`},
		{name: "folder-input", setup: `await buildToScan();`, event: `fire({ id: 'f-folder', value: '/data/projects', dataset: { field: 'f-folder' }, __parent: main }, { type: 'input' });`},
		{name: "excludes-input", setup: `await buildToScan(); await scanToMismatch();`, event: `fire({ id: 'excludes-text', value: '.snapshot', dataset: { field: 'excludes-text' }, __parent: main }, { type: 'input' });`},
		{name: "whole-change", setup: `await buildToScan(); input('f-folder', '/data');`, event: `fire({ id: 'f-whole', checked: true, value: 'on', dataset: { field: 'f-whole' }, __parent: main }, { type: 'change' });`},
		{name: "ack-change", setup: `await buildToScan(); await scanToMismatch(); await previewToSummary(); click('enter-confirm');`, event: `fire({ id: 'ack-recovery', checked: true, value: 'on', dataset: { field: 'ack-recovery' }, __parent: main }, { type: 'change' });`},
		{name: "dialog-input", setup: `await buildToScan(); click('browse-tree'); await advance(200); await flushWails();`, event: `fire({ id: 'tree-filter', value: 'read', dataset: { field: 'tree-filter' }, __parent: dialog }, { type: 'input' });`},
		{name: "dialog-focusin", setup: `await buildToScan(); click('browse-tree');`, event: `fire({ id: 'browse-choose', dataset: {}, __parent: dialog }, { type: 'focusin' });`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`
await bootReady();
%s
const roots = [main, dialog];
const before = roots.map((root) => new Map(Array.from(root.querySelectorAll('[data-action]')).map((node) => [node.id, node])));
%s
roots.forEach((root, index) => {
  const after = new Map(Array.from(root.querySelectorAll('[data-action]')).map((node) => [node.id, node]));
  for (const [id, node] of before[index]) ok('handler preserves ' + id, after.get(id) === node);
});
`, tc.setup, tc.event)
			runScheduledDriver(t, "event_identity_"+tc.name+".mjs", "", body)
		})
	}
}

func TestReasonCSSPlacesRowsBelowButtons(t *testing.T) {
	data, err := os.ReadFile("frontend/app.css")
	if err != nil {
		t.Fatal(err)
	}
	css := string(data)
	if !strings.Contains(css, ".actions > .action-reason") || !strings.Contains(css, "flex-basis: 100%") {
		t.Errorf("action rows lack full-width reason placement below buttons")
	}
}
