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
//	-> scan again -> a scope edit voids the finished scan -> an expired
//	preview routes back at click time -> a stale session:lost is ignored
//	while the current one is honored -> Details > Logs (fetched on open and on
//	Refresh only) and the full tree browser (breadcrumb, filter, Choose fills
//	the last-focused field) from design section 13.3.
//
// The click helper is NOT free to fabricate clicks (review item 7): it
// parses the rendered markup, and a click on a control that is absent or
// disabled FAILS the test — enabled/disabled state is part of the contract
// the controller enforces through liveConnectGate/liveBuildGate.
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
// A tag-level fake DOM: enough for the controller's querySelector focus and
// gate updates, and enough for the strict click helper below to inspect the
// real disabled state.
function setDisabledOnTag(html, start, end, on) {
  const tag = html.slice(start, end);
  if (on) {
    if (/\sdisabled(\s|>|$)/.test(tag)) return html;
    return html.slice(0, start) + tag.replace(/>$/, ' disabled>') + html.slice(end);
  }
  return html.slice(0, start) + tag.replace(/\sdisabled(?=[\s>])/, '') + html.slice(end);
}

class El {
  constructor(id) { this.id = id; this._html = ''; this.handlers = {}; this.cap = {}; this.attrs = {}; }
  set innerHTML(v) { this._html = v; }
  get innerHTML() { return this._html; }
  addEventListener(type, fn, capture) { (this.handlers[type] ||= []).push(fn); (this.cap[type] ||= []).push(!!capture); }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  removeAttribute(k) { delete this.attrs[k]; }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  focus() {}
  contains() { return false; }
  querySelectorAll() { return []; }
  // querySelector understands the attribute-existence selectors app.js uses
  // ([data-action="x"], [tabindex="-1"]) and returns a proxy whose
  // .disabled setter mutates the rendered markup — so liveConnectGate and
  // liveBuildGate change the state the strict click helper will inspect.
  querySelector(sel) {
    const m = /^\[([\w-]+)(?:="([^"]*)")?\]$/.exec(sel);
    if (!m) return null;
    const attr = m[1], want = m[2];
    const re = /<[a-zA-Z][^>]*>/g;
    let t;
    while ((t = re.exec(this._html))) {
      const tag = t[0];
      const am = want === undefined
        ? new RegExp('\\s' + attr + '(=|[\\s>])').test(tag)
        : tag.includes(' ' + attr + '="' + want + '"');
      if (!am) continue;
      const self = this, start = t.index, end = t.index + tag.length;
      return {
        get disabled() { return /\sdisabled(\s|>|$)/.test(self._html.slice(start, end)); },
        set disabled(v) { self._html = setDisabledOnTag(self._html, start, end, !!v); },
        focus() {},
      };
    }
    return null;
  }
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

setTimeout(() => { console.error('FAIL: smoke driver watchdog — the journey hung'); process.exit(1); }, 90000);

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
  return new Promise((res) => {
    register((d) => res(d));
    setTimeout(() => res(undefined), 20000); // a missed event must FAIL, never hang the suite
  });
}
const nextScanDone = () => onceHook(m.onScanDone);
const nextPreviewDone = () => onceHook(m.onApplyPreviewDone);
const nextApplyDone = () => onceHook(m.onApplyDone);
const must = (ev, what) => { if (!ev) fail(what + ': event never arrived'); return ev || {}; };

// findButton locates the rendered <button> carrying data-action (and, when
// given, data-step / data-path / data-field-target) in main or the dialog.
function findButton(action, extra) {
  const ex = extra || {};
  const re = /<button[^>]*>/g;
  const pools = [main._html, dialog._html];
  for (const html of pools) {
    let t;
    while ((t = re.exec(html))) {
      const tag = t[0];
      if (!tag.includes('data-action="' + action + '"')) continue;
      let match = true;
      if (ex.step !== undefined && !tag.includes('data-step="' + ex.step + '"')) match = false;
      if (ex.path !== undefined && !tag.includes('data-path="' + ex.path + '"')) match = false;
      if (ex.fieldTarget !== undefined && !tag.includes('data-field-target="' + ex.fieldTarget + '"')) match = false;
      if (ex.isdir !== undefined && !tag.includes('data-isdir="' + ex.isdir + '"')) match = false;
      if (match) return { tag, target: {
        dataset: Object.assign({ action }, ex),
        closest(sel) { return sel === '[data-action]' ? this : null; },
      } };
    }
  }
  return null;
}

// controlState reports what the REAL markup says about a control — the
// strict click helper and the gating assertions both read this.
function controlState(action, extra) {
  const b = findButton(action, extra);
  if (!b) return 'absent';
  return /\sdisabled(\s|>|$)/.test(b.tag) ? 'disabled' : 'enabled';
}

// click FAILS the test when the control is absent or disabled (review item
// 7): a fabricated click could "pass" a screen whose button the operator
// could never press.
function click(action, extra) {
  const b = findButton(action, extra);
  if (!b) { fail('click ' + action + ': control not rendered'); return; }
  if (/\sdisabled(\s|>|$)/.test(b.tag)) { fail('click ' + action + ': control is disabled'); return; }
  for (const fn of (main.handlers.click || []).concat(dialog.handlers.click || [])) fn({ target: b.target });
}
function input(id, value) {
  for (const fn of main.handlers.input || []) fn({ target: { id, value, checked: false, dataset: {} } });
}
function change(id, checked) {
  for (const fn of main.handlers.change || []) fn({ target: { id, value: checked ? 'on' : '', checked: !!checked, dataset: {} } });
}

// ---- 1 Connect (design 13.1: server, export, identity only — no folder) ----
has('boot renders Connect', 'Connect to your FlashBlade');
has('step bar marks step 1 current', 'aria-current="step"');
lacks('connect screen carries no folder field', 'Folder to repair');
lacks('connect screen carries no whole-export box', 'Repair the whole export');
if (controlState('connect') === 'enabled') fail('Connect button enabled with empty fields'); else ok('Connect gated off until the fields are filled');
input('f-server', 'fb.example');
input('f-export', '/data');
input('f-uid', '1000');
if (controlState('connect') !== 'disabled') fail('Connect enabled before gid'); else ok('Connect still locked mid-fields');
input('f-gid', '1000');
if (controlState('connect') !== 'enabled') fail('server/export/uid/gid did not enable Connect without any folder'); else ok('Connect opens with no folder (13.1)');
click('connect');
has('Connect disabled while working', 'data-action="connect" disabled');
await waitForHtml('Build the spec', 'connect lands on Build spec');
// The probe no longer defaults to the folder to repair — it starts empty
// and follows the FOLDER EXAMPLE once one is set (13.1).
has('probe starts empty after Connect', 'id="f-probe" data-field="f-probe" type="text" value=""');
// The Connect result line (identity + warnings, review item 25) lives on the
// Connect screen: step back to it, assert, and reconnect the same target.
click('back', { step: 'connect' });
has('connect result names the identity', 'Running as uid 1000, gid 1000, no extra groups');
has('connect warnings block shown', 'Warnings (1)');
has('connect result names the committed target', 'Connected to <code>fb.example</code> export <code>/data</code>');
click('connect');
await waitForHtml('Build the spec', 'reconnect keeps Build (no spec yet)');

// ---- 2 Build: refusal path first (audit-carrying exemplars, design 13.2) ----
input('f-dir', '/data/ediscovery/case-001');
input('f-file', '/data/ediscovery/case-001/exhibit.pdf');
click('build');
await waitForHtml('These are the permissions you marked', 'the read lands on phase 2 even when refused');
has('refusal shows the ACL view too', 'aclpanel');
has('refusal: Save spec for CLI', 'Save spec for CLI');
has('refusal: Choose different examples', 'Choose different examples');
has('refusal names SACL', 'audit (SACL)');
lacks('refusal has no Use this spec', 'Use this spec');
click('reset-examples');
await waitForHtml('value=""', 'reset clears the exemplar fields');

// ---- 2 Build: browse dialog (one-level list, not a tree) ----
input('f-dir', '/data/templates');
click('browse', { fieldTarget: 'f-dir' });
has('browse shows loading at once', 'Loading');
has('Choose disabled while loading', 'data-action="browse-choose" disabled');
ok('background inert while the dialog is open', els.main.attrs.inert === '');
await waitForHtml('index.json', 'dialog lists the export folder');
click('browse-enter', { path: '/data/templates' });
await waitForHtml('legacy-smb.dat', 'dialog lists one level');
click('browse-choose');
await waitForHtml('value="/data/templates"', 'dialog writes the field');
ok('background live again after the dialog closes', els.main.attrs.inert === undefined);
// Design 13.1: the example set the probe by default (field stays editable).
has('probe defaults to the folder example', 'id="f-probe" data-field="f-probe" type="text" value="/data/templates"');

// ---- 2 Build: success = a READ on phase 2; only "Use this spec" continues ----
input('f-file', '/data/templates/file.txt');
if (controlState('build') !== 'enabled') fail('typing both exemplars did not enable Read examples'); else ok('Read examples enables on the dependent input event');
click('build');
await waitForHtml('These are the permissions you marked', 'read succeeds into phase 2');
has('both example panels shown', 'aclpanel');
has('folder mode as read', 'Mode 0770 (rwxrwx---) (read from the server)');
has('principal labels in plain words', 'Owner (owner@)');
has('resulting rules shown', 'Every folder under the folder to repair gets the folder permissions (5 entries).');
lacks('the ids-not-read note is gone now that ids are read', 'Owner and group ids are not read');
has('the folder owner ids are shown', 'Owner id: 1000   Group id: 100');
has('the file owner name state is shown', 'Owner: a name, not a numeric id');
has('the file group id is shown beside it', 'Group id: 101');
has('the SMB note is stated', 'SMB-only state (protected, auto-inherit) is not visible over NFS');
lacks('the read does not advance the step', 'Folder to repair');
has('Use this spec is the primary', 'data-action="use-spec">Use this spec');
// Editing an example after the read discards it: the screen is back on
// phase 1 with the same typed values (design 13.2's read belongs to the pair
// it names).
input('f-file', '/data/templates/file.txt');
has('editing an example discards the read', 'Read examples');
lacks('the discarded read is gone', 'Use this spec');
click('build');
await waitForHtml('Use this spec', 'a re-read reaches phase 2 again');
has('CLI equivalent behind Details', 'build-spec');
has('CLI line labelled POSIX sh', 'CLI equivalent — POSIX sh');
has('CLI line labelled PowerShell', 'CLI equivalent — PowerShell');

// ---- "Use this spec" is the only thing that freezes the bytes and moves on ----
click('use-spec');
await waitForHtml('Folder to repair', 'Use this spec lands on Scan');

// ---- Item 16: after a RE-READ refusal, "Save spec for CLI" must write the
// refused bytes now on screen, not the accepted DACL spec in the flow. ----
{
  click('back', { step: 'build' });
  await waitForHtml('Continue to Scan', 'phase 1 offers the accepted spec again');
  const origSave = m.api.saveSpec;
  let savedYaml = null;
  m.api.saveSpec = (yaml, name) => { savedYaml = String(yaml); return origSave(yaml, name); };
  input('f-dir', '/data/ediscovery/case-001');
  input('f-file', '/data/ediscovery/case-001/exhibit.pdf');
  click('build');
  await waitForHtml('Choose different examples', 're-read reaches the SACL refusal');
  click('save-spec');
  await waitForHtml('Saved to', 'save reports a path');
  if (savedYaml !== null && savedYaml.indexOf('U:fdS') >= 0 && savedYaml.indexOf('A:fd:OWNER@') < 0) {
    ok('saved the refused bytes, not the old DACL spec');
  } else {
    fail('Save spec after refusal wrote: ' + JSON.stringify(String(savedYaml).slice(0, 80)));
  }
  m.api.saveSpec = origSave;
  click('reset-examples'); // back to the accepted spec on screen
  await waitForHtml('Continue to Scan', 'journey resumes after the refusal detour');
}

// ---- 3 Scan (design 13.1: the folder to repair is chosen HERE) ----
click('continue-scan');
has('scan ready screen asks for the folder', 'Folder to repair');
has('the ordinary pre-scan screen still backs to Build', 'data-action="back" data-step="build">Back');
has('scan offers Browse for the folder', 'data-field-target="f-folder"');
has('scan offers the whole-export box', 'Repair the whole export (needs an extra confirm at Apply)');
if (controlState('start-scan') !== 'disabled') fail('Scan enabled before the folder was chosen'); else ok('Scan locked while the folder is blank (13.1)');
input('f-folder', '/data/projects');
if (controlState('start-scan') !== 'enabled') fail('a valid folder did not enable Scan'); else ok('folder keystroke enables Scan');
// The export root stays locked until the whole-export box (design Q1), and
// the box only lights AT the root; leaving the root unticks it again.
input('f-folder', '/data');
if (controlState('start-scan') !== 'disabled') fail('export root did not keep Scan locked without the box'); else ok('export root needs the box (Q1)');
ok('whole-export box lights at the export root', !/id="f-whole"[^>]*disabled/.test(hay()));
change('f-whole', true);
if (controlState('start-scan') !== 'enabled') fail('the whole-export box did not unlock Scan at the root'); else ok('whole-export box unlocks Scan at the root');
input('f-folder', '/data/projects');
if (controlState('start-scan') !== 'enabled') fail('subfolder did not keep Scan enabled'); else ok('subfolder keeps Scan enabled');
{
  const scanDone = nextScanDone();
  click('start-scan');
  has('scan running headline', 'Scanning /data/projects');
  has('Cancel offered during scan', 'data-action="cancel-scan"');
  must(await scanDone, 'first scan completion');
  await waitForHtml('Some objects differ', 'mismatches verdict');
  has('mismatch primary opens preview', 'Preview apply');
}

// ---- Items 12/13: session loss, same-target reconnect, stale events ----
{
  const liveGen = m.api.mockConnectGen();
  await m.api.mockEmitSessionLost({ reason: 'connection to the server was lost', gen: liveGen });
  await waitForHtml('reconnect on the Connect screen', 'current session:lost honored');
  has('session loss lands on Connect', 'Connect to your FlashBlade');
  click('connect');
  await waitForHtml('Some objects differ', 'reconnect to the same target lands on Scan (item 12)');
  click('to-step', { step: 'apply' }); // must stay locked: reconnect voids the scan authorization
  has('reconnect keeps apply locked (fresh scan needed)', 'Some objects differ');
  await m.api.mockEmitSessionLost({ reason: 'connection to the server was lost', gen: m.api.mockConnectGen() - 1 });
  has('stale session:lost ignored', 'Some objects differ');
  lacks('stale session:lost prints no banner', 'reconnect on the Connect screen');
  await m.api.mockEmitSessionLost({ reason: 'connection to the server was lost', gen: m.api.mockConnectGen() });
  await waitForHtml('reconnect on the Connect screen', 'the new session:current generation is honored too');
  click('connect');
  await waitForHtml('Some objects differ', 'reconnected again');
  const scanDone = nextScanDone();
  click('to-step', { step: 'scan' }); // Scan again (the result screen's only re-run button)
  await must(await scanDone, 'fresh scan after reconnect');
  await waitForHtml('Some objects differ', 'a fresh scan restores the apply authorization');
  has('fresh scan unlocks apply', 'Preview apply');
}

// ---- 4 Apply: preview -> confirm -> apply ----
{
  const previewDone = nextPreviewDone();
  click('to-step', { step: 'apply' });
  has('preview running screen', 'Previewing the apply');
  const pd = must(await previewDone, 'first preview completion');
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
  const ad = must(await applyDone, 'apply completion');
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
  must(await scanDone, 'verify completion');
  await waitForHtml('Preview apply again', 'drift needs a new preview');
  // Review item 5: the verify screen's "Edit folder" opens the pre-scan
  // folder inputs and launches NOTHING; leaving and returning keeps the
  // verify result (Back never clears a result).
  click('edit-folder');
  await waitForHtml('Folder to repair', 'verify Edit folder shows the pre-scan inputs');
  lacks('Edit folder launched no scan', 'found so far');
  lacks('edit view shows no verdict block', 'verdict--');
  has('the edit view backs to Verify (Build is locked post-apply)', 'data-action="back" data-step="verify">Back');
  click('back', { step: 'verify' });
  await waitForHtml('Preview apply again', 'the verify result survived the folder detour');
  const previewDone = nextPreviewDone();
  click('preview-again');
  const pd2 = must(await previewDone, 'drift preview completion');
  await waitForHtml('Candidates seen', 'fresh preview summary');
  ok('preview-done carries the backend expiry: ' + (typeof pd2.expiresAt === 'string' && pd2.expiresAt.length > 0));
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
  must(await scanDone, 'cancelled scan completion');
  await waitForHtml('Scan stopped', 'cancelled verdict');
  lacks('cancelled never unlocks apply', 'Preview apply');
  const scanDone2 = nextScanDone();
  click('to-step', { step: 'scan' }); // Scan again
  must(await scanDone2, 'second rescan completion');
  await waitForHtml('Some objects differ', 'scan again completes');
}

// ---- Item 1/3: editing the excludes voids the finished scan ----
{
  input('excludes-text', '.snapshot');
  click('to-step', { step: 'apply' }); // must NOT open an authorized apply screen
  has('scope edit voids the scan result', 'Folder to repair'); // back on the pre-scan screen
  lacks('stale mismatch verdict is gone', 'Some objects differ');
  input('excludes-text', '');
  const scanDone = nextScanDone();
  click('start-scan');
  must(await scanDone, 'rescan after scope clear');
  await waitForHtml('Some objects differ', 'scan completes after clearing the edit');
}

// ---- Item 10: a REFUSED StartApply (lock contention) clears the running
// flags and routes back to Preview with the plain error — never a screen
// claiming a write is running. ----
{
  const origApply = m.api.startApply;
  m.api.startApply = () => Promise.reject(new Error('another permissionreset apply is running on this machine'));
  const previewDone = nextPreviewDone();
  click('to-step', { step: 'apply' });
  must(await previewDone, 'item-10 preview');
  click('enter-confirm');
  change('ack-recovery', true);
  change('ack-canary', true);
  click('apply-now');
  await waitForHtml('Another apply is already running', 'refusal routed back to Preview with the plain error');
  lacks('no write screen after a refused launch', 'Applying to');
  lacks('no running-apply story after the refusal', 'Stop is not available in this version');
  m.api.startApply = origApply;
}

// ---- Item 9: an expired preview routes Apply back to Preview at click time ----
{
  const previewDone = nextPreviewDone();
  click('preview'); // the refusal screen's Preview again
  must(await previewDone, 'expiry-path preview');
  await waitForHtml('Continue to confirm', 'preview ready');
  click('enter-confirm');
  change('ack-recovery', true);
  change('ack-canary', true);
  if (controlState('apply-now') !== 'enabled') fail('Apply not enabled before expiry'); else ok('apply armed before the deadline');
  const realNow = Date.now;
  globalThis.Date.now = () => realNow() + 16 * 60 * 1000; // past the backend deadline
  click('apply-now'); // the click itself must notice the expiry
  globalThis.Date.now = realNow;
  has('expired Apply re-routes to Preview', 'This preview expired');
  lacks('expired Apply never launches a write', 'Applying to');
  lacks('expired Apply drops the confirm button', 'data-action="apply-now"');
}

// ---- Design 13.3 (restored optional items): Details > Logs and the full
// tree browser. Both live behind Details, never on the main path, and the
// Logs view fetches only on open and on Refresh (no polling exists). ----
{
	has('Details carries the Logs disclosure', 'data-logs');
	has('Logs block offers Refresh', 'data-action="logs-refresh"');
	lacks('Logs is not fetched before it opens', 'app started');
	// Review item 10: "toggle" does NOT bubble. The dispatch below models the
	// browser: the event is raised ON the details element with bubbles:false,
	// and an ancestor (main) only ever sees it through a CAPTURE-phase
	// listener. A listener registered the bubble way would never fire here —
	// which is exactly how the old code missed the disclosure in a real
	// webview while this test still passed by calling handlers directly.
	function fireToggle(open) {
		const details = { dataset: { logs: '' }, open: !!open, id: '', __parent: main };
		const ev = { type: 'toggle', target: details, bubbles: false, cancelable: false, preventDefault() {}, stopPropagation() {} };
		const list = main.handlers.toggle || [];
		const caps = main.cap.toggle || [];
		for (let i = 0; i < list.length; i++) if (caps[i]) list[i](ev);
		return ev;
	}
	ok('main registers a capture-phase toggle listener', (main.cap.toggle || []).some(Boolean));
	fireToggle(true);
	has('Refresh shows its loading state', 'data-action="logs-refresh" disabled');
	await waitForHtml('(mock) app started', 'opening Details > Logs fetched the session log');
	has('Logs names the connect line', 'connect: fb.example export /data');
	has('Logs renders the bounded monospace block', '<pre class="logs__pre">');
	click('logs-refresh'); // strict click: enabled and dispatched
	has('Refresh re-enters its loading state', 'data-action="logs-refresh" disabled');
	await waitForHtml('data-action="logs-refresh"><svg', 'Refresh re-enables after the refetch');
	fireToggle(false); // the same non-bubbling dispatch closes it
	has('closing repaints the disclosure closed', '<details class="logs" data-logs>');
}
{
	click('back', { step: 'scan' });
	await waitForHtml('Some objects differ', 'back on the scan result');
	click('back', { step: 'build' });
	await waitForHtml('Continue to Scan', 'back on Build phase 1');
	lacks('the tree dialog is not open yet', 'tree-filter');
	has('Build Details offers Browse the full tree', 'data-action="browse-tree"');
	// Focus the Folder field so Choose has a named target (13.3).
	for (const fn of (main.handlers.focusin || [])) fn({ target: { id: 'f-dir', dataset: {} } });
	click('browse-tree');
	has('tree dialog is modal', 'aria-modal="true"');
	has('tree dialog has the filter box', 'id="tree-filter"');
	ok('background inert while the tree dialog is open', els.main.attrs.inert === '');
	has('tree root starts loading', 'data-action="browse-choose" disabled');
	await waitForHtml('data-action="tree-select" data-isdir="1" data-path="/data/templates"', 'tree lazily lists the export root');
	has('breadcrumb carries the root crumb', 'data-action="tree-crumb" data-path="/data"');
	has('expandable rows carry the twist', 'data-action="tree-toggle" data-path="/data/templates"');
	await waitForHtml('data-action="browse-choose">Choose this folder', 'Choose arms once the listing lands');
	click('tree-select', { path: '/data/templates', isdir: '1' });
	await waitForHtml('data-path="/data/templates/readme.md"', 'selecting a folder expands and lazily lists it');
	has('breadcrumb grew to the selection', 'data-action="tree-crumb" data-path="/data/templates"');
	// Filter: case-insensitive substring over the SELECTED folder's entries;
	// the rest of the tree stays visible.
	for (const fn of (dialog.handlers.input || [])) fn({ target: { id: 'tree-filter', dataset: { field: 'tree-filter' }, value: 'READ' } });
	const dhas = (name, needle) => (dialog._html.includes(needle) ? ok(name) : fail(name + ': missing ' + JSON.stringify(needle)));
	const dlacks = (name, needle) => (dialog._html.includes(needle) ? fail(name + ': present ' + JSON.stringify(needle)) : ok(name));
	dhas('filter keeps the case-insensitive match', 'readme.md');
	dlacks('filter drops the non-matching entry', 'legacy-smb.dat');
	dhas('filter leaves the root listing alone', 'projects');
	for (const fn of (dialog.handlers.input || [])) fn({ target: { id: 'tree-filter', dataset: { field: 'tree-filter' }, value: '' } });
	dhas('clearing the filter restores the entries', 'legacy-smb.dat');
	click('browse-choose');
	await waitForHtml('id="f-dir" data-field="f-dir" type="text" value="/data/templates"', 'Choose fills the last-focused field with the listing EXACT characters');
	ok('tree dialog closed after Choose', !dialog._html.includes('tree-filter'));
	ok('background live again after the tree dialog', els.main.attrs.inert === undefined);
	// Escape/focus trap share the one-level dialog's wiring: Cancel exits.
	click('browse-tree');
	await waitForHtml('id="tree-filter"', 'tree reopened');
	click('browse-close');
	await waitForHtml('Continue to Scan', 'Cancel closes the tree dialog back on Build');
	ok('tree dialog closed by Cancel', !dialog._html.includes('tree-filter'));
}

if (failed) process.exit(1);
console.log('SMOKE OK');
process.exit(0);
`, apiURL, appURL)
	runNodeDriver(t, "smoke_flow.mjs", driver)
}
