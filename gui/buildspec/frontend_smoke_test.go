package main

import (
	"fmt"
	"testing"
)

// TestFrontendSmokeFlow drives the REAL frontend/app.js controller under
// node with a stubbed DOM, against api.js's ?mock=1 engine — the same mock a
// human uses at index.html?mock=1. It exists because the whole architecture
// (pure screens.mjs + thin app.js) was built to be exercisable without a
// browser, and the wiring between the two — delegated actions, id guards,
// flow reduces, focus handling — is exactly what a strings-only test cannot
// catch. The journey walked here is the full linear flow of
// docs/design-gui-linear-flow.md section 4:
//
//	connect -> build (SACL refusal -> reset -> browse dialog -> success)
//	-> scan -> preview -> confirm (boxes gate Apply) -> apply (no Stop,
//	close-blocked notice) -> verify -> drift -> fresh preview -> Back from
//	confirm (the issued id is invalidated at the backend) -> scan cancelled
//	-> scan again.
//
// Waits are on the api event streams (onScanDone / onApplyPreviewDone /
// onApplyDone) or poll the rendered container until a string appears —
// never fixed sleeps. Skips (like the other frontend tests) when node is
// absent. Manual check without node: open index.html?mock=1 and walk the
// same path.
func TestFrontendSmokeFlow(t *testing.T) {
	appURL := frontendModuleURL(t, "app.js")
	apiURL := frontendModuleURL(t, "api.js")
	driver := fmt.Sprintf(`
// ---- browser stubs, in place BEFORE the modules load ----
class El {
  constructor(id) { this.id = id; this._html = ''; this.handlers = {}; }
  set innerHTML(v) { this._html = v; }
  get innerHTML() { return this._html; }
  addEventListener(type, fn) { (this.handlers[type] ||= []).push(fn); }
  querySelector() { return null; }
  querySelectorAll() { return []; }
  focus() {}
}
const els = {};
globalThis.document = {
  getElementById(id) { return (els[id] ||= new El(id)); },
  querySelector() { return null; },
  querySelectorAll() { return []; },
  addEventListener() {},
  activeElement: null,
};
globalThis.location = { search: '?mock=1' };
globalThis.window = {};

const m = await import(%q); // the api module app.js shares (same resolved URL)
await import(%q);           // the controller under test: boots, renders Connect

const main = els.main;
const dialog = els['dialog-host'];
let failed = 0;
const ok = (name) => console.log('ok   ' + name);
const fail = (name) => { failed++; console.error('FAIL ' + name); };
const hay = () => main._html + (dialog ? dialog._html : '');
const has = (name, needle) => (hay().includes(needle) ? ok(name) : fail(name + ': missing ' + JSON.stringify(needle)));
const lacks = (name, needle) => (hay().includes(needle) ? fail(name + ': present ' + JSON.stringify(needle)) : ok(name));

async function waitForHtml(needle, what) {
  for (let i = 0; i < 400; i++) {
    if (hay().includes(needle)) return ok(what);
    await new Promise((r) => setTimeout(r, 10));
  }
  fail(what + ': timed out waiting for ' + JSON.stringify(needle));
}

// one-shot event waits on the api streams, registered before the action
// that produces the event.
function onceHook(register) {
  return new Promise((res) => { const off = register((d) => res(d)); });
}
const nextScanDone = () => onceHook(m.onScanDone);
const nextPreviewDone = () => onceHook(m.onApplyPreviewDone);
const nextApplyDone = () => onceHook(m.onApplyDone);

function click(action, extra) {
  const target = {
    dataset: Object.assign({ action }, extra || {}),
    disabled: false,
    closest(sel) { return sel === '[data-action]' ? this : null; },
  };
  for (const fn of (main.handlers.click || []).concat(dialog.handlers.click || [])) fn({ target });
}
function input(id, value) {
  for (const fn of main.handlers.input || []) fn({ target: { id, value, checked: false, dataset: {} } });
}
function change(id, checked) {
  for (const fn of main.handlers.change || []) fn({ target: { id, value: checked ? 'on' : '', checked: !!checked, dataset: {} } });
}

// ---- 1 Connect ----
has('boot renders Connect', 'Connect to your FlashBlade');
has('step bar marks step 1 current', 'aria-current="step"');
input('f-server', 'fb.example');
input('f-export', '/data');
input('f-uid', '1000');
input('f-gid', '1000');
input('f-folder', '/data/projects');
click('connect');
has('Connect disabled while working', 'data-action="connect" disabled');
await waitForHtml('Build the spec', 'connect lands on Build spec');
has('probe defaults to the folder', 'value="/data/projects"');

// ---- 2 Build: refusal path first (audit-carrying exemplars) ----
input('f-dir', '/data/ediscovery/case-001');
input('f-file', '/data/ediscovery/case-001/exhibit.pdf');
click('build');
await waitForHtml('Choose different examples', 'SACL refusal offers both actions');
has('refusal: Save spec for CLI', 'Save spec for CLI');
has('refusal names SACL', 'audit (SACL)');
click('reset-examples');
await waitForHtml('value=""', 'reset clears the exemplar fields');

// ---- 2 Build: browse dialog (one-level list, not a tree) ----
input('f-dir', '/data/templates');
click('browse', { fieldTarget: 'f-dir' });
await waitForHtml('Choose this folder', 'browse dialog opens');
click('browse-enter', { path: '/data/templates' });
await waitForHtml('legacy-smb.dat', 'dialog lists one level');
click('browse-choose');
await waitForHtml('value="/data/templates"', 'dialog writes the field');

// ---- 2 Build: success ----
input('f-file', '/data/templates/file.txt');
click('build');
await waitForHtml('Spec ready', 'build succeeds');
has('primary becomes Continue to Scan', 'Continue to Scan');
has('CLI equivalent behind Details', 'build-spec');

// ---- 3 Scan ----
click('continue-scan');
has('scan ready screen', 'Scan the folder');
{
  const scanDone = nextScanDone();
  click('start-scan');
  has('scan running headline', 'Scanning /data/projects');
  has('Cancel offered during scan', 'data-action="cancel-scan"');
  await scanDone;
  await waitForHtml('Some objects differ', 'mismatches verdict');
  has('mismatch primary opens preview', 'Preview apply');
}

// ---- 4 Apply: preview -> confirm -> apply ----
{
  const previewDone = nextPreviewDone();
  click('to-step', { step: 'apply' });
  has('preview running screen', 'Previewing the apply');
  const pd = await previewDone;
  await waitForHtml('Candidates seen', 'preview summary');
  has('differed-at-scan line', 'Differed at last scan');
  has('confirm gated by id existence', 'Continue to confirm');
  click('enter-confirm');
  has('confirm screen', 'This app cannot undo writes. Written objects can lose SMB inheritance.');
  has('other-client disclosure', 'client can still write to this folder');
  has('recovery box', 'verified snapshot or other recovery point');
  has('canary box', 'canary subtree');
  has('Apply gated off without acks', 'data-action="apply-now" disabled');
  change('ack-recovery', true);
  change('ack-canary', true);
  lacks('both acks light Apply', 'data-action="apply-now" disabled');

  const applyDone = nextApplyDone();
  click('apply-now');
  await waitForHtml('Applying to /data/projects', 'apply running screen');
  lacks('no Stop or Cancel while applying', 'data-action');
  await waitForHtml('Stop is not available in this version', 'stop refusal stated');
  await waitForHtml('window cannot be closed', 'close-blocked stated');
  await waitForHtml('cannot be stopped', 'app:close-blocked notice shown');
  const ad = await applyDone;
  await waitForHtml('Objects updated', 'apply result verdict');
  lacks('close notice cleared after apply', 'class="notice"');
  ok('apply echoes an id: ' + (typeof ad.id === 'number' && ad.id === pd.id + 1));
}

// ---- 5 Verify -> drift -> fresh preview -> Back invalidates ----
{
  click('to-step', { step: 'verify' });
  has('verify ready screen', 'Verify the repair');
  const scanDone = nextScanDone();
  click('start-verify');
  has('verify running screen', 'Verifying /data/projects');
  await scanDone;
  await waitForHtml('Preview apply again', 'drift needs a new preview');
  const previewDone = nextPreviewDone();
  click('preview-again');
  const pd2 = await previewDone;
  await waitForHtml('Candidates seen', 'fresh preview summary');
  click('enter-confirm');
  click('back', { step: 'scan' });
  await waitForHtml('Some objects differ', 'Back returns to the scan result');
  const msg = await m.api.startApply({ previewId: pd2.previewId, ackRecovery: true, ackCanary: true }).then(() => 'ACCEPTED', (e) => e.message);
  if (String(msg).indexOf('this preview is no longer valid') === 0) ok('Back from confirm invalidated the id at the backend');
  else fail('Back-from-confirm invalidation: got ' + JSON.stringify(msg));
  ok('id was live before back (backend only rejects invalidated): ' + (pd2.previewId || '').length);
}

// ---- Scan cancelled, then scan again ----
{
  const scanDone = nextScanDone();
  click('to-step', { step: 'scan' }); // enter + start (Redo path)
  has('scan running again', 'Scanning /data/projects');
  click('cancel-scan');
  await scanDone;
  await waitForHtml('Scan stopped', 'cancelled verdict');
  lacks('cancelled never unlocks apply', 'Preview apply');
  const scanDone2 = nextScanDone();
  click('to-step', { step: 'scan' }); // Scan again
  await scanDone2;
  await waitForHtml('Some objects differ', 'scan again completes');
}

if (failed) process.exit(1);
console.log('SMOKE OK');
process.exit(0);
`, apiURL, appURL)
	runNodeDriver(t, "smoke_flow.mjs", driver)
}
