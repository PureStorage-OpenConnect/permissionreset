package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// readFileOrFail loads a file relative to the package directory.
func readFileOrFail(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// readFrontendOrFail loads a frontend file relative to the package directory.
func readFrontendOrFail(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("frontend", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// frontend_review_test.go drives the REAL app.js controller under node with a
// fake DOM faithful enough to model what the second review pass touched and
// the old harness could not see:
//
//   - events with capture semantics and a bubbles flag (the toggle fix in
//     frontend_smoke_test.go covers the bubble-less case; this harness fires
//     every event the way a browser does, through a parent chain);
//   - dialogHost.querySelectorAll returning the dialog's REAL tab stops
//     (buttons and enabled inputs, document order, stable object identity) so
//     the focus trap's wrap-around is testable;
//   - document.activeElement + selectionStart/setSelectionRange so focus and
//     caret preservation across async re-renders are testable;
//   - scriptable api.buildSpec replies so a capture can be answered AFTER the
//     operator moved on (the stale-capture guards).
//
// Journeys: stale capture (discard on session loss, Back mid-read and a moved
// input revision), the probe default (derived, never a stored partial),
// exemplar edits invalidating downstream authorization, the full-tree
// Choose targeting only fields visible on the current screen, and the tree
// dialog's focus/caret/trap behavior. Skips (like the other frontend tests)
// when node is absent.

// reviewHarness is the shared stub-DOM prologue. runReviewDriver substitutes
// the two module URLs and the journey body.
const reviewHarness = `
// ---- browser stubs, in place BEFORE the modules load ----
function setDisabledOnTag(html, start, end, on) {
  const tag = html.slice(start, end);
  if (on) {
    if (/\sdisabled(\s|>|$)/.test(tag)) return html;
    return html.slice(0, start) + tag.replace(/>$/, ' disabled>') + html.slice(end);
  }
  return html.slice(0, start) + tag.replace(/\sdisabled(?=[\s>])/, '') + html.slice(end);
}
function tagId(tag) { const m = /\sid="([^"]*)"/.exec(tag); return m ? m[1] : ''; }
function tagDataset(tag) {
  const ds = {};
  const re = /\sdata-([\w-]+)="([^"]*)"/g;
  let m;
  while ((m = re.exec(tag))) ds[m[1].replace(/-([a-z])/g, (c, c2) => c2.toUpperCase())] = m[2];
  return ds;
}
function parseSel(sel) {
  const nots = [];
  let rest = sel.replace(/:not\(([^)]+)\)/g, (m, inner) => { nots.push(inner); return ''; });
  let tag = null;
  const tm = /^([a-zA-Z][\w-]*)/.exec(rest);
  if (tm) { tag = tm[1]; rest = rest.slice(tm[1].length); }
  const attrs = [];
  const am = /\[([\w-]+)(?:="([^"]*)")?\]/g;
  let m;
  while ((m = am.exec(rest))) attrs.push([m[1], m[2]]);
  const notMatchers = nots.map((n) => {
    const nm = /\[([\w-]+)(?:="([^"]*)")?\]/.exec(n);
    return nm ? [nm[1], nm[2]] : null;
  }).filter(Boolean);
  return function (tagStr) {
    const nameM = /^<([a-zA-Z][\w-]*)/.exec(tagStr);
    const name = nameM ? nameM[1] : '';
    if (tag && name.toLowerCase() !== tag.toLowerCase()) return false;
    for (const [k, v] of attrs) {
      if (v === undefined) { if (!new RegExp('\\s' + k + '(=|[\\s>])').test(tagStr)) return false; }
      else if (!tagStr.includes(' ' + k + '="' + v + '"')) return false;
    }
    for (const [k, v] of notMatchers) {
      if (v === undefined) { if (new RegExp('\\s' + k + '(=|[\\s>])').test(tagStr)) return false; }
      else if (tagStr.includes(' ' + k + '="' + v + '"')) return false;
    }
    return true;
  };
}
// ProxyEl is one parsed tag. Instances are CACHED per owner by their exact
// markup, so a driver and the controller see the SAME object for the same
// control across calls (the focus trap compares by identity).
class ProxyEl {
  constructor(owner, tag, start, end) {
    this.owner = owner; this.rawTag = tag; this.start = start; this.end = end;
    this.id = tagId(tag); this.dataset = tagDataset(tag); this.__parent = owner;
    this.focusCalls = 0;
  }
  get tag() { return this.owner._html.slice(this.start, this.end); }
  get disabled() { return /\sdisabled(\s|>|$)/.test(this.owner._html.slice(this.start, this.end)); }
  set disabled(v) { this.owner._html = setDisabledOnTag(this.owner._html, this.start, this.end, !!v); }
  focus() { globalThis.document.activeElement = this; this.focusCalls++; }
  setSelectionRange(a, b) { this.sel = [a, b]; }
  closest(sel) { return sel === '[data-action]' && this.dataset.action !== undefined ? this : null; }
  // Attributes, for app.js's Details-open persistence loop (it reads .open
  // and getAttribute/setAttribute on the <details data-keep> nodes).
  get open() { return /\sopen(\s|=|>)/.test(this.tag); }
  getAttribute(k) { const m = new RegExp('\\s' + k + '="([^"]*)"').exec(this.tag); return m ? m[1] : null; }
  setAttribute(k, v) {
    const cur = this.tag;
    if (new RegExp('\\s' + k + '=("[^"]*")?').test(cur)) {
      this.owner._html = this.owner._html.slice(0, this.start) + cur.replace(new RegExp('\\s' + k + '=("[^"]*")?'), ' ' + k + '="' + v + '"') + this.owner._html.slice(this.end);
    } else {
      this.owner._html = this.owner._html.slice(0, this.start) + cur.replace(/>$/, ' ' + k + '="' + v + '">') + this.owner._html.slice(this.end);
    }
    const gt = this.owner._html.indexOf('>', this.start);
    this.end = gt + 1;
  }
  removeAttribute(k) {
    this.owner._html = this.owner._html.slice(0, this.start) + this.tag.replace(new RegExp('\\s' + k + '(=("[^"]*")?)?'), '') + this.owner._html.slice(this.end);
  }
}
class El {
  constructor(id) { this.id = id; this._html = ''; this.handlers = {}; this.cap = {}; this.attrs = {}; this._pmap = new Map(); this.value = ''; this.selectionStart = 0; this.focusCalls = 0; this.sel = null; }
  set innerHTML(v) { this._html = v; this._pmap = new Map(); }
  get innerHTML() { return this._html; }
  addEventListener(type, fn, capture) { (this.handlers[type] ||= []).push(fn); (this.cap[type] ||= []).push(!!capture); }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  removeAttribute(k) { delete this.attrs[k]; }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  focus() { globalThis.document.activeElement = this; this.focusCalls++; }
  setSelectionRange(a, b) { this.sel = [a, b]; this.selectionStart = a; }
  contains(n) { let p = n; while (p) { if (p === this) return true; p = p.__parent; } return false; }
  querySelectorAll(selList) {
    const sels = String(selList).split(',').map((s) => s.trim()).filter(Boolean).map(parseSel);
    const out = [];
    const re = /<[a-zA-Z][^>]*>/g;
    let t;
    while ((t = re.exec(this._html))) {
      if (!sels.some((s) => s(t[0]))) continue;
      let p = this._pmap.get(t[0]);
      if (!p) { p = new ProxyEl(this, t[0], t.index, t.index + t[0].length); this._pmap.set(t[0], p); }
      else { p.start = this._html.indexOf(t[0]); p.end = p.start + t[0].length; }
      out.push(p);
    }
    return out;
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
}
const els = {};
const docRoot = new El('#document');
globalThis.document = {
  getElementById(id) { return (els[id] ||= new El(id)); },
  addEventListener: (type, fn, capture) => docRoot.addEventListener(type, fn, capture),
  querySelector() { return null; },
  querySelectorAll() { return []; },
  activeElement: null,
};
globalThis.location = { search: '?mock=1' };
globalThis.window = {};

const m = await import("__API__"); // the api module app.js shares (same resolved URL)
await import("__APP__");           // the controller under test: boots, renders Connect
setTimeout(() => { console.error('FAIL: review driver watchdog - the journey hung'); process.exit(1); }, 60000);

const main = els.main;
const dialog = els['dialog-host'];
main.__parent = docRoot; dialog.__parent = docRoot;
let failed = 0;
const ok = (name) => console.log('ok   ' + name);
const fail = (name) => { failed++; console.error('FAIL ' + name); };
const hay = () => main._html + (dialog ? dialog._html : '');
const has = (name, needle) => (hay().includes(needle) ? ok(name) : fail(name + ': missing ' + JSON.stringify(needle)));
const lacks = (name, needle) => (hay().includes(needle) ? fail(name + ': present ' + JSON.stringify(needle)) : ok(name));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitForHtml(needle, what) {
  for (let i = 0; i < 400; i++) {
    if (hay().includes(needle)) return ok(what);
    await sleep(10);
  }
  fail(what + ': timed out waiting for ' + JSON.stringify(needle));
}
// fire dispatches like a browser: capture phase down through ancestors, the
// target's own listeners, then the bubble phase ONLY when bubbles is true.
function deliv(node, ev, phase) {
  const list = (node.handlers && node.handlers[ev.type]) || [];
  const caps = (node.cap && node.cap[ev.type]) || [];
  for (let i = 0; i < list.length; i++) {
    const isCap = !!caps[i];
    if (phase === 'capture' && !isCap) continue;
    if (phase === 'bubble' && isCap) continue;
    list[i](ev);
  }
}
function fire(target, init) {
  const ev = Object.assign({ bubbles: true, cancelable: true, __pd: false, __stopped: false }, init);
  ev.target = target;
  ev.preventDefault = () => { ev.__pd = true; };
  ev.stopPropagation = () => { ev.__stopped = true; };
  const chain = [];
  for (let n = target; n; n = n.__parent) chain.push(n);
  for (let i = chain.length - 1; i > 0; i--) { deliv(chain[i], ev, 'capture'); if (ev.__stopped) return ev; }
  deliv(target, ev, 'target');
  if (ev.__stopped || !ev.bubbles) return ev;
  for (let i = 1; i < chain.length; i++) { deliv(chain[i], ev, 'bubble'); if (ev.__stopped) break; }
  return ev;
}
function findControl(owner, action, extra) {
  const ex = extra || {};
  for (const p of owner.querySelectorAll('[data-action]')) {
    if (p.dataset.action !== action) continue;
    if (ex.step !== undefined && p.dataset.step !== ex.step) continue;
    if (ex.path !== undefined && p.dataset.path !== ex.path) continue;
    if (ex.fieldTarget !== undefined && p.dataset.fieldTarget !== ex.fieldTarget) continue;
    if (ex.isdir !== undefined && p.dataset.isdir !== ex.isdir) continue;
    return p;
  }
  return null;
}
// click is STRICT: an absent or disabled control fails the test (a fabricated
// click could "pass" a screen whose button the operator could never press).
function click(action, extra) {
  const b = findControl(main, action, extra) || findControl(dialog, action, extra);
  if (!b) { fail('click ' + action + ': control not rendered'); return; }
  if (b.disabled) { fail('click ' + action + ': control is disabled'); return; }
  fire(b, { type: 'click' });
}
function input(id, value) { fire({ id, value, checked: false, dataset: {}, __parent: main }, { type: 'input' }); }
function change(id, checked) { fire({ id, value: checked ? 'on' : '', checked: !!checked, dataset: {}, __parent: main }, { type: 'change' }); }
function focusIn(owner, id) { fire({ id, dataset: {}, __parent: owner }, { type: 'focusin' }); }
function dialogInput(value) { fire({ id: 'tree-filter', value, dataset: { field: 'tree-filter' }, __parent: dialog }, { type: 'input' }); }
function keyTab(shift) { return fire(docRoot, { type: 'keydown', key: 'Tab', shiftKey: !!shift }); }
async function connectJourney() {
  input('f-server', 'fb.example');
  input('f-export', '/data');
  input('f-uid', '1000');
  input('f-gid', '1000');
  click('connect');
  await waitForHtml('Build the spec', 'connected -> Build spec');
}

/*BODY*/

if (failed) process.exit(1);
console.log('REVIEW OK');
process.exit(0);
`

// runReviewDriver assembles one journey on the shared harness and runs it.
func runReviewDriver(t *testing.T, name, body string) {
	t.Helper()
	driver := strings.NewReplacer(
		"__API__", frontendModuleURL(t, "api.js"),
		"__APP__", frontendModuleURL(t, "app.js"),
		"/*BODY*/", body,
	).Replace(reviewHarness)
	runNodeDriver(t, name, driver)
}

// TestFrontendStaleCapture walks the review's stale-capture rules on the real
// controller: a Build read freezes its exemplars and stamps its launch; the
// reply is accepted only while the launch is still newest, the connection
// generation is unchanged and the input revision has not moved. A session
// loss or a Back mid-read discards the pending read (its late reply must
// never land a result "Use this spec" could take), and while a read runs the
// exemplar Browse buttons and the full-tree button are frozen with the
// fields.
func TestFrontendStaleCapture(t *testing.T) {
	runReviewDriver(t, "stale_capture.mjs", `
await connectJourney();

const success = { yaml: 'protocol: nfsv4\\n', dirAces: ['A:fd:OWNER@:rwaDxtTcCoy'], fileAces: ['A::OWNER@:r'], dirMode: 0o770, fileMode: 0o660, daclOnly: true, refusal: '' };
const orig = m.api.buildSpec;

// (a) session lost mid-read: the reply of the read that dialed the dead
// session must not open phase 2 after a reconnect.
let resolveA;
m.api.buildSpec = () => new Promise((r) => { resolveA = r; });
input('f-dir', '/data/templates');
input('f-file', '/data/templates/file.txt');
click('build');
has('read in flight: Read examples shows its busy label', 'Reading');
ok('Browse frozen while a read runs', /id="browse-f-dir"[^>]*disabled/.test(main._html));
ok('full-tree frozen while a read runs', /id="browse-tree"[^>]*disabled/.test(main._html));
await m.api.mockEmitSessionLost({ reason: 'connection to the server was lost', gen: m.api.mockConnectGen() });
await waitForHtml('reconnect on the Connect screen', 'session loss banner');
click('connect');
await waitForHtml('Build the spec', 'back on Build after the reconnect');
resolveA({ ...success });
await sleep(80);
lacks('the lost-session reply opens no phase 2', 'These are the permissions you marked');
lacks('no Use this spec from the discarded read', 'Use this spec');
ok('fields unlocked after the discard', !/id="f-dir"[^>]*disabled/.test(main._html));

// (b) Back mid-read: leaving the screen discards the pending read.
let resolveB;
m.api.buildSpec = () => new Promise((r) => { resolveB = r; });
click('build');
click('back', { step: 'connect' });
await waitForHtml('Connect to your FlashBlade', 'Back mid-read lands on Connect');
click('connect');
await waitForHtml('Build the spec', 'reconnected again');
resolveB({ ...success });
await sleep(80);
lacks('the back-discarded reply opens no phase 2', 'These are the permissions you marked');
lacks('no Use this spec after Back-during-read', 'Use this spec');

// (c) the input revision moved mid-read: the reply describes a scope the
// screen no longer names. (The export field's input handler is id-keyed; a
// scope edit is exactly the scopeChanged the Connect screen would dispatch.)
let resolveC;
m.api.buildSpec = () => new Promise((r) => { resolveC = r; });
click('build');
input('f-export', '/other');
resolveC({ ...success });
await sleep(80);
lacks('the scope-moved reply is discarded', 'Use this spec');
input('f-export', '/data');

// (d) a fresh read still lands (the guards must not wedge the flow).
m.api.buildSpec = orig;
click('build');
await waitForHtml('Use this spec', 'a live read reaches phase 2');
has('phase 2 names the FROZEN exemplar pair', '/data/templates/file.txt');
m.api.buildSpec = orig;
`)
}

// TestFrontendProbeDefault pins the probe rule end to end: the probe USED and
// DISPLAYED is the typed override or the folder example, derived at every
// render and at capture. Typing the folder character by character must never
// capture with a partial probe; a typed override survives an example change;
// clearing it re-derives from the new example.
func TestFrontendProbeDefault(t *testing.T) {
	runReviewDriver(t, "probe_default.mjs", `
await connectJourney();

const orig = m.api.buildSpec;
const reqs = [];
m.api.buildSpec = (req) => { reqs.push(JSON.parse(JSON.stringify(req))); return orig(req); };

// Type the folder example ONE CHARACTER AT A TIME. The old controller stored
// the first keystroke into the probe field and never followed it; the
// effective probe must only ever be the whole example (or an override).
const full = '/data/templates';
for (let i = 1; i <= full.length; i++) input('f-dir', full.slice(0, i));
input('f-file', '/data/templates/file.txt');
click('build');
await waitForHtml('These are the permissions you marked', 'first read lands');
if (reqs.length === 1 && reqs[0].folder === full && reqs[0].file === '/data/templates/file.txt' && reqs[0].probeDir === full) {
  ok('capture used the folder example in full as the probe');
} else {
  fail('partial probe captured: ' + JSON.stringify(reqs.map((r) => r.probeDir)));
}
has('the probe field DISPLAYS the derived default', 'id="f-probe" data-field="f-probe" type="text" value="/data/templates"');
lacks('no partial probe ever rendered', 'value="/d"');
lacks('no bare-slash probe rendered', 'id="f-probe" data-field="f-probe" type="text" value="/"');

// A typed override survives changing the folder example.
click('reset-examples');
await waitForHtml('Read examples', 'phase 1 after choosing different examples');
input('f-probe', '/data/scratch');
input('f-dir', '/data/templatesX');
input('f-file', '/data/templates/file.txt');
click('build');
await waitForHtml('These are the permissions you marked', 'override read lands');
const r2 = reqs[reqs.length - 1];
if (r2 && r2.folder === '/data/templatesX' && r2.probeDir === '/data/scratch') ok('the typed override stands through an example change');
else fail('override lost: ' + JSON.stringify(r2));
has('the override is what the field shows', 'id="f-probe" data-field="f-probe" type="text" value="/data/scratch"');

// Clearing the override puts the default back on the CURRENT example.
click('reset-examples');
await waitForHtml('Read examples', 'phase 1 again');
input('f-probe', '');
input('f-dir', '/data/projects');
click('build');
await waitForHtml('These are the permissions you marked', 're-derived read lands');
const r3 = reqs[reqs.length - 1];
if (r3 && r3.folder === '/data/projects' && r3.probeDir === '/data/projects') ok('a cleared override re-derives from the folder example');
else fail('re-derivation failed: ' + JSON.stringify(r3));
`)
}

// TestFrontendExemplarEditInvalidates walks the review's downstream rule: a
// finished scan authorizes Preview apply, and editing an EXAMPLE afterwards
// (or re-reading) voids the scan result, the apply gate, the preview and the
// verify. "Continue to Scan" may not carry the operator back to a Preview
// apply earned by the old scan; a fresh read + "Use this spec" + a new scan
// re-arms it.
func TestFrontendExemplarEditInvalidates(t *testing.T) {
	runReviewDriver(t, "exemplar_edit_invalidates.mjs", `
await connectJourney();
input('f-dir', '/data/templates');
input('f-file', '/data/templates/file.txt');
click('build');
await waitForHtml('Use this spec', 'read landed');
click('use-spec');
await waitForHtml('Folder to repair', 'Use this spec lands on Scan');
input('f-folder', '/data/projects');
const scanDone = new Promise((res) => m.onScanDone(res));
click('start-scan');
await scanDone;
await waitForHtml('Some objects differ', 'mismatch verdict');
has('the fresh scan offers Preview apply', '>Preview apply');

click('back', { step: 'build' });
await waitForHtml('Continue to Scan', 'Build phase 1 after the scan');
// Edit an EXAMPLE after the scan result: the spec's provenance moved, so
// everything downstream of it (scan result, apply gate, preview, verify) is
// void before "Continue" is ever pressed.
input('f-dir', '/data/templates2');
click('continue-scan');
has('Scan is back on the pre-scan inputs', 'Folder to repair');
lacks('the old scan result is gone', 'Some objects differ');
lacks('Preview apply is not offered from the old scan', 'Preview apply');
// (The step bar is not clickable and no armed result exists — the honest
// check is that nothing on the screen can reach the old authorization.)
lacks('Apply stays locked after the exemplar edit', 'Preview apply');
has('still on the Scan inputs', 'Folder to repair');
ok('a fresh Scan is the way back', /data-action="start-scan"[^>]*>Scan<\/button>/.test(main._html));

// A fresh read + Use this spec + a new scan re-arms the gate honestly.
click('back', { step: 'build' });
click('build');
await waitForHtml('Use this spec', 're-read reached phase 2');
click('use-spec');
await waitForHtml('Folder to repair', 'back on Scan after Use this spec');
const scanDone2 = new Promise((res) => m.onScanDone(res));
click('start-scan');
await scanDone2;
await waitForHtml('Some objects differ', 'the fresh scan completed');
has('the fresh scan re-arms Preview apply', '>Preview apply');
`)
}

// TestFrontendTreeChooseTarget pins the full-tree browser's Choose scope: it
// fills only path fields VISIBLE on the current screen (Build: Folder and
// File; Scan: Folder to repair), defaults per screen, and never writes a
// field that belongs to another screen — even when that field was the last
// one focused. Picks are chosen to DIFFER from the field's current value.
func TestFrontendTreeChooseTarget(t *testing.T) {
	runReviewDriver(t, "tree_choose_target.mjs", `
await connectJourney();
input('f-dir', '/data/templates');
input('f-file', '/data/templates/readme.md');

// Last focus was the FILE field: the tree targets it and lists its parent.
focusIn(main, 'f-file');
click('browse-tree');
has('the tree opens on the focused File field value', '<code>/data/templates/readme.md</code>');
await waitForHtml('data-action="tree-select" data-isdir="0" data-path="/data/templates/file.txt"', 'the file rows list');
click('tree-select', { path: '/data/templates/file.txt', isdir: '0' });
await waitForHtml('>Choose this file', 'a file pick arms Choose');
click('browse-choose');
await waitForHtml('id="f-file" data-field="f-file" type="text" value="/data/templates/file.txt"', 'Choose fills the FILE field with a different path');
has('the Folder field kept its own value', 'id="f-dir" data-field="f-dir" type="text" value="/data/templates"');

// A remembered focus on the SCAN screen's folder field is a hidden field on
// Build: the tree must default to Folder (never fill the hidden field).
focusIn(main, 'f-folder');
click('browse-tree');
await waitForHtml('data-action="tree-select" data-isdir="1" data-path="/data/projects"', 'the tree defaults to the visible Folder field and lists the export');
click('tree-select', { path: '/data/projects', isdir: '1' });
// A selected folder must have LISTED before Choose arms (item 19): wait for
// its own child row, not just the button label.
await waitForHtml('data-path="/data/projects/alpha"', 'the picked folder listed its children');
click('browse-choose');
await waitForHtml('id="f-dir" data-field="f-dir" type="text" value="/data/projects"', 'Choose fills the visible Folder field, not the hidden one');

// Across the Build -> Scan transition the targets swap: on Scan the remembered
// File focus is hidden, so Choose must fill Folder to repair.
input('f-file', '/data/projects/notes.txt');
click('build');
await waitForHtml('Use this spec', 'spec read lands');
click('use-spec');
await waitForHtml('Folder to repair', 'on the Scan screen');
focusIn(main, 'f-file'); // stale: the file field is not on this screen
click('browse-tree');
await waitForHtml('data-action="tree-crumb" data-path="/data"', 'the Scan tree roots at the export for its own field');
await waitForHtml('data-action="tree-select" data-isdir="1" data-path="/data/ediscovery"', 'the Scan tree lists the export');
click('tree-select', { path: '/data/ediscovery', isdir: '1' });
await waitForHtml('data-path="/data/ediscovery/case-001"', 'the picked scan folder listed its children');
click('browse-choose');
await waitForHtml('id="f-folder" data-field="f-folder" type="text" value="/data/ediscovery"', 'on Scan, Choose fills Folder to repair');
click('back', { step: 'build' });
has('the Build folder still holds its own pick', 'id="f-dir" data-field="f-dir" type="text" value="/data/projects"');
`)
}

// TestFrontendTreeFocusAndTrap walks the tree dialog's focus rules while a
// listing is still PENDING (the mock's first listDir takes 200 ms): the
// dialog's tab cycle counts only real tab stops (no wrapper, no title);
// Shift+Tab from the first stop wraps to the last and Tab from the last wraps
// to the first; and when the pending listing lands, the re-render must not
// steal focus or the caret out of the filter box.
func TestFrontendTreeFocusAndTrap(t *testing.T) {
	runReviewDriver(t, "tree_focus_trap.mjs", `
await connectJourney();
input('f-dir', '/data/templates');
input('f-file', '/data/templates/file.txt');
focusIn(main, 'f-dir');
click('browse-tree');
has('a listing is pending', 'data-action="browse-choose" disabled');

focusIn(dialog, 'tree-filter');
const stops = dialog.querySelectorAll('button:not([disabled]), input:not([disabled])');
ok('the dialog has real tab stops', stops.length > 2);
ok('every tab stop is a button or input (no wrapper, no title)', stops.every((p) => /^<(button|input)\\b/.test(p.rawTag)));
const first = stops[0];
const last = stops[stops.length - 1];
ok('the first real stop is the filter box', first.id === 'tree-filter');
ok('the last real stop is the dialog exit', last.dataset.action === 'browse-close');

// Tab from the LAST stop wraps to the first; Shift+Tab from the FIRST wraps
// to the last. Both while the listing is still in flight.
last.focus();
let ev = keyTab(false);
ok('Tab from the last stop wraps to the first', ev.__pd && document.activeElement === first);
ev = keyTab(true);
ok('Shift+Tab from the first stop wraps to the last', ev.__pd && document.activeElement === last);

// Focus the filter, position the caret, then let the pending listing LAND.
// Its re-render must hand focus and the caret straight back.
first.focus();
dialogInput('rea');
const fe = els['tree-filter'];
fe.value = 'READ';
fe.selectionStart = 2;
await waitForHtml('data-action="tree-select"', 'the pending listing landed');
await sleep(30);
ok('the listing response kept focus in the filter box', document.activeElement && document.activeElement.id === 'tree-filter');
if (fe.sel && fe.sel[0] === 2 && fe.sel[1] === 2) ok('the caret survived the listing response', true);
else fail('caret after listing: ' + JSON.stringify(fe && fe.sel));
ok('the listing response did NOT grab focus for the heading', document.activeElement.id !== 'screen-heading');
`)
}

// TestLegacyCaptureVerifyBindingsGone pins the removal itself: the old
// single-screen bindings (which forwarded --with-dacl / --accept-unproven-
// read) must stay out of the desktop surface — the Go App, its session seam,
// and api.js. BuildSpec is the only capture path.
func TestLegacyCaptureVerifyBindingsGone(t *testing.T) {
	appGo := readFileOrFail(t, "app.go")
	if strings.Contains(appGo, "func (a *App) Capture(") {
		t.Error(`app.go still defines the legacy binding "func (a *App) Capture"`)
	}
	if strings.Contains(appGo, "func (a *App) Verify(") {
		t.Error(`app.go still defines the legacy binding "func (a *App) Verify"`)
	}
	if strings.Contains(appGo, "s.Verify(") {
		t.Error("app.go still calls the session's Verify; the linear flow proves the bypass through BuildSpec's probe")
	}
	if !strings.Contains(appGo, "Capture(string, string, speccapture.Options)") {
		t.Error("the sess seam must KEEP Capture: it is what BuildSpec (build.go) needs")
	}
	apiJS := readFrontendOrFail(t, "api.js")
	for _, banned := range []string{"App.Capture(", "App.Verify(", "capture: (dir", "verify: (scratch"} {
		if strings.Contains(apiJS, banned) {
			t.Errorf("frontend/api.js still exposes the legacy capture surface: %q", banned)
		}
	}
	appJS := readFrontendOrFail(t, "app.js")
	for _, banned := range []string{"api.capture(", "api.verify("} {
		if strings.Contains(appJS, banned) {
			t.Errorf("frontend/app.js still routes through a removed binding: %q", banned)
		}
	}
}

// TestCheckScanRootRefusesPaddedPaths pins the sibling-path fix on the Go
// side: checkScanRoot used to TrimSpace the field and then CLEAN it, so
// "/data/projects /" (a padded NAME before a trailing slash) quietly walked
// "/data/projects " -- a different object than the operator typed. The guard
// now REFUSES any path whose segments start or end with whitespace instead
// of rewriting them; clean paths still pass with their exact bytes.
func TestCheckScanRootRefusesPaddedPaths(t *testing.T) {
	const want = "A folder name has a space at its start or end. Remove it so the right folder is scanned."
	for _, tc := range []struct{ name, root, export string }{
		{"trailing space before slash", "/data/projects /", "/data"},
		{"trailing space", "/data/projects ", "/data"},
		{"leading space", " /data/projects", "/data"},
		{"padded segment mid-path", "/data /projects", "/data"},
		{"padded segment with trailing slash", "/data/projects /alpha/", "/data"},
		{"leading tab", "\t/data/projects", "/data"},
	} {
		_, err := checkScanRoot(tc.root, tc.export, false)
		if err == nil || err.Error() != want {
			t.Errorf("%s: checkScanRoot(%q) err = %v, want the padded-name refusal sentence", tc.name, tc.root, err)
		}
	}
	// Blank stays the blank answer, not the padded one.
	if _, err := checkScanRoot("   ", "/data", false); err == nil || err.Error() != "choose the folder to repair" {
		t.Errorf(`blank root: err = %v, want "choose the folder to repair"`, err)
	}
	// The ordinary cases keep working: clean paths pass, interior spaces are
	// legal name bytes, and the whole-export/server-root refusals survive.
	if got, err := checkScanRoot("/data/projects", "/data", false); err != nil || got != "/data/projects" {
		t.Errorf(`clean root: got %q, %v; want "/data/projects", nil`, got, err)
	}
	if got, err := checkScanRoot("/data/my projects", "/data", false); err != nil || got != "/data/my projects" {
		t.Errorf(`interior space: got %q, %v; want "/data/my projects", nil`, got, err)
	}
	if _, err := checkScanRoot("/data", "/data", false); err == nil || err.Error() != "repairing the whole export needs its own confirmation" {
		t.Errorf(`whole export: err = %v`, err)
	}
}

// TestBuildSpecRefusesPaddedExemplar pins the same refusal on the exemplar
// pair: the capture must not read a padded example (the clean sibling is a
// DIFFERENT object), and it refuses before any session I/O.
func TestBuildSpecRefusesPaddedExemplar(t *testing.T) {
	fake := &fakeSess{captureRes: plainResult()}
	a := newTestApp(&fakeRuntime{})
	a.sess = fake

	const want = "A folder name has a space at its start or end. Remove it so the right folder is scanned."
	if _, err := a.BuildSpec(BuildRequest{Folder: "/data/projects /", File: "/data/projects/f", ProbeDir: "/p"}); err == nil || err.Error() != want {
		t.Errorf("padded folder exemplar: err = %v, want the padded-name refusal", err)
	}
	if _, err := a.BuildSpec(BuildRequest{Folder: "/data/projects", File: "/data/projects/f ", ProbeDir: "/p"}); err == nil || err.Error() != want {
		t.Errorf("padded file exemplar: err = %v, want the padded-name refusal", err)
	}
	if fake.gotDir != "" || fake.gotFile != "" {
		t.Errorf("Capture must not run for a padded exemplar: gotDir=%q gotFile=%q", fake.gotDir, fake.gotFile)
	}
	// A clean pair still reaches the session (the refusal is narrow).
	if _, err := a.BuildSpec(BuildRequest{Folder: "/data/my projects", File: "/data/my projects/f", ProbeDir: "/p"}); err != nil {
		t.Errorf("clean exemplars: err = %v, want nil", err)
	}
	if fake.gotDir != "/data/my projects" {
		t.Errorf("clean exemplars must arrive byte-exact: gotDir = %q", fake.gotDir)
	}
}

// TestFrontendPaddedPathSentencePinned keeps the refusal sentence the same on
// both sides of the wire: folder.mjs's PADDED_PATH_MESSAGE and scan.go's
// paddedPathMessage are one operator contract, and a silent drift would make
// the UI promise words the backend never says.
func TestFrontendPaddedPathSentencePinned(t *testing.T) {
	folderJS := readFrontendOrFail(t, "folder.mjs")
	scanGo := readFileOrFail(t, "scan.go")
	const want = "A folder name has a space at its start or end. Remove it so the right folder is scanned."
	if !strings.Contains(folderJS, want) {
		t.Error("folder.mjs must carry the plain padded-path sentence verbatim")
	}
	if !strings.Contains(scanGo, want) {
		t.Error("scan.go's paddedPathMessage must be the same sentence, byte for byte")
	}
}
