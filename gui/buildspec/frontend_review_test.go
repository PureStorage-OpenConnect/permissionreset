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
let failed = 0;
process.on('uncaughtException', (err) => { failed++; console.error('UNCAUGHT ' + err.stack); });
process.on('unhandledRejection', (err) => { failed++; console.error('UNHANDLED ' + (err && err.stack || err)); });
function fakeNodeList(items) {
  const nodes = Array.from(items || []);
  const list = Object.create(null);
  Object.defineProperties(list, {
    length: { value: nodes.length, enumerable: true },
    item: { value: (index) => index >= 0 && index < nodes.length ? nodes[index] : null },
    forEach: { value: (callback, self) => nodes.forEach(callback, self) },
    [Symbol.iterator]: { value: () => nodes[Symbol.iterator]() },
  });
  nodes.forEach((node, index) => { list[index] = node; });
  return new Proxy(list, {
    get(target, property) {
      if (/^(0|[1-9]\d*)$/.test(String(property))) return target[property];
      if (property in target) return target[property];
      throw new TypeError('Unknown NodeList member ' + String(property));
    },
  });
}
function strictNode(target) {
  return new Proxy(target, {
    get(object, property) {
      if (property in object) {
        const value = Reflect.get(object, property, object);
        return typeof value === 'function' ? value.bind(object) : value;
      }
      throw new TypeError('Unknown DOM member ' + String(property));
    },
    set(object, property, value) { object[property] = value; return true; },
  });
}
const revealLog = [];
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
  const re = /\sdata-([\w-]+)(?:="([^"]*)")?/g;
  let m;
  while ((m = re.exec(tag))) ds[m[1].replace(/-([a-z])/g, (c, c2) => c2.toUpperCase())] = m[2] || '';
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
    this.scrollTop = 0; this.clientHeight = undefined;
    this.offsetTop = 0; this.offsetHeight = 20;
    this.id = tagId(tag); this.dataset = tagDataset(tag); this.__parent = owner;
    this.focusCalls = 0;
    this.textContentWrites = 0;
    this.attributeWrites = 0;
    this.revealCalls = [];
    const valueMatch = /\svalue="([^"]*)"/.exec(tag);
    this.value = valueMatch ? valueMatch[1] : '';
    if (/^<textarea\b/.test(tag)) {
      const close = owner._html.indexOf('</textarea>', end);
      this.value = owner._html.slice(end, close < 0 ? end : close);
    }
    this.selectionStart = 0;
    this.selectionEnd = 0;
    this.selectionDirection = 'none';
    return strictNode(this);
  }
  get outerHTML() { this.refresh(); return this.owner._html.slice(this.start, this.end); }
  getBoundingClientRect() { return { top: this.offsetTop, left: 0, right: 0, bottom: this.offsetTop + this.offsetHeight, height: this.offsetHeight }; }
  get handlers() { return {}; }
  get cap() { return {}; }
  get children() { return fakeNodeList([]); }
  get childNodes() { return fakeNodeList([]); }
  refresh() {
    if (!this.id) {
      const at = this.owner._html.indexOf(this.rawTag);
      if (at >= 0) { this.start = at; this.end = at + this.rawTag.length; this.dataset = tagDataset(this.rawTag); }
      return;
    }
    const at = this.owner._html.indexOf(' id="' + this.id + '"');
    if (at < 0) return;
    this.start = this.owner._html.lastIndexOf('<', at);
    this.end = this.owner._html.indexOf('>', at) + 1;
    this.rawTag = this.owner._html.slice(this.start, this.end);
    this.dataset = tagDataset(this.rawTag);
  }
  get hidden() { return this.__hiddenActive === undefined ? /\shidden(?:\s|=|>)/.test(this.tag) : this.__hiddenActive; }
  set hidden(value) { this.__hiddenActive = !!value; }
  get tag() { this.refresh(); return this.owner._html.slice(this.start, this.end); }
  get classList() {
    const self = this;
    return {
      contains(name) {
        const match = /\sclass="([^"]*)"/.exec(self.tag);
        return (match ? match[1] : '').split(/\s+/).includes(name);
      },
    };
  }
  get textContent() {
    this.refresh();
    const close = this.owner._html.indexOf('</', this.end);
    return close < 0 ? '' : this.owner._html.slice(this.end, close);
  }
  get innerHTML() {
    this.refresh();
    const close = this.owner._html.indexOf('</', this.end);
    return close < 0 ? '' : this.owner._html.slice(this.end, close);
  }
  set innerHTML(value) {
    this.refresh();
    const close = this.owner._html.indexOf('</', this.end);
    if (!this.owner || close < 0) return;
    this.owner._html = this.owner._html.slice(0, this.end) + String(value) + this.owner._html.slice(close);
  }
  set textContent(value) {
    this.textContentWrites++;
    this.refresh();
    const close = this.owner._html.indexOf('</', this.end);
    if (!this.owner || close < 0) return;
    const text = String(value).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    this.owner._html = this.owner._html.slice(0, this.end) + text + this.owner._html.slice(close);
  }
  get disabled() { this.refresh(); return /\sdisabled(\s|>|$)/.test(this.owner._html.slice(this.start, this.end)); }
  set disabled(v) { this.refresh(); this.owner._html = setDisabledOnTag(this.owner._html, this.start, this.end, !!v); }
  focus() {
    if (this.disabled || /\shidden(\s|=|>)/.test(this.tag)) return false;
    globalThis.document.activeElement = this;
    this.focusCalls++;
    return true;
  }
  setSelectionRange(a, b, direction) {
    this.sel = [a, b, direction || 'none'];
    this.selectionStart = a;
    this.selectionEnd = b;
    this.selectionDirection = direction || 'none';
  }
  scrollIntoView(options) { this.revealCalls.push(options); revealLog.push(options); }
  closest(sel) {
    if (sel === '[data-action]') return this.dataset.action !== undefined ? this : null;
    if (sel === '[data-scroll]') {
      // Model the selected row's nearest scrolling ancestor. The real DOM
      // walks the tree; this tag-level fake uses Build's stable pane bounds.
      const treeAt = this.owner._html.indexOf('<div class="build-tree">');
      const objectAt = this.owner._html.indexOf('<div class="build-object">');
      if (treeAt >= 0 && this.start > treeAt && (objectAt < 0 || this.start < objectAt)) {
        return this.owner.querySelector('[data-scroll="build-tree"]');
      }
      return null;
    }
    if (sel === '.build-tree') {
      // Proxy tags are not a full DOM tree. Build's tree occupies the markup
      // between these two pane roots, which is enough to model closest() for
     // keyboard events on the real tree controls.
      const treeAt = this.owner._html.indexOf('<div class="build-tree">');
      const objectAt = this.owner._html.indexOf('<div class="build-object">');
      return treeAt >= 0 && this.start > treeAt && (objectAt < 0 || this.start < objectAt) ? this : null;
    }
    return null;
  }
  // Attributes, for app.js's Details-open persistence loop (it reads .open
  // and getAttribute/setAttribute on the <details data-keep> nodes).
  get open() { return /\sopen(\s|=|>)/.test(this.tag); }
  getAttribute(k) { const m = new RegExp('\\s' + k + '(?:="([^"]*)")?(?=[\\s>])').exec(this.tag); return m ? (m[1] || '') : null; }
  setAttribute(k, v) {
    this.attributeWrites++;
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
    this.attributeWrites++;
    this.owner._html = this.owner._html.slice(0, this.start) + this.tag.replace(new RegExp('\\s' + k + '(=("[^"]*")?)?'), '') + this.owner._html.slice(this.end);
  }
}
class El {
  constructor(id) { this.id = id; this._html = ''; this.handlers = {}; this.cap = {}; this.attrs = {}; this._pmap = new Map(); this.value = ''; this.selectionStart = 0; this.focusCalls = 0; this.sel = null; this.__parent = null; this.scrollTop = 0; this.dataset = {}; return strictNode(this); }
  getBoundingClientRect() { return { top: 0, left: 0, right: 0, bottom: this.clientHeight, height: this.clientHeight }; }
  get disabled() { return false; }
  get hidden() { return false; }
  get classList() { return { contains: () => false }; }
  closest() { return null; }
  scrollIntoView() {}
  get children() { return fakeNodeList([]); }
  get childNodes() { return fakeNodeList([]); }
  set innerHTML(v) { this._html = v; this._pmap = new Map(); }
  get innerHTML() { return this._html; }
  addEventListener(type, fn, capture) { (this.handlers[type] ||= []).push(fn); (this.cap[type] ||= []).push(!!capture); }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  removeAttribute(k) { delete this.attrs[k]; }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  focus() { globalThis.document.activeElement = this; this.focusCalls++; }
  setSelectionRange(a, b, direction) { this.sel = [a, b, direction || 'none']; this.selectionStart = a; this.selectionEnd = b; this.selectionDirection = direction || 'none'; }
  contains(n) { let p = n; while (p) { if (p === this) return true; p = p.__parent; } return false; }
  querySelectorAll(selList) {
    const sels = String(selList).split(',').map((s) => s.trim()).filter(Boolean).map(parseSel);
    const out = [];
    const re = /<[a-zA-Z][^>]*>/g;
    let t;
    while ((t = re.exec(this._html))) {
      if (!sels.some((s) => s(t[0]))) continue;
      const stableId = tagId(t[0]);
      const key = stableId ? 'id:' + stableId : t[0];
      let p = this._pmap.get(key) || this._pmap.get(t[0]);
      if (!p) { p = new ProxyEl(this, t[0], t.index, t.index + t[0].length); }
      else { p.rawTag = t[0]; p.start = this._html.indexOf(t[0]); p.end = p.start + t[0].length; }
      this._pmap.set(key, p);
      this._pmap.set(t[0], p);
      out.push(p);
    }
    return fakeNodeList(out);
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
}
const els = {};
const docRoot = new El('#document');
globalThis.document = strictNode({
  getElementById(id) {
    if (id === 'main' || id === 'dialog-host' || id === 'live') return (els[id] ||= new El(id));
    for (const owner of [els.main, els['dialog-host']]) {
      if (!owner) continue;
      const found = owner.querySelector('[id="' + id + '"]');
      if (found) { els[id] = found; return found; }
    }
    return null;
  },
  addEventListener: (type, fn, capture) => docRoot.addEventListener(type, fn, capture),
  querySelector() { return null; },
  querySelectorAll() { return fakeNodeList([]); },
  activeElement: null,
  hidden: false,
  defaultView: null,
});
globalThis.location = { search: '?mock=1' };
let fakeTextSelection = { isCollapsed: true, anchorNode: null, focusNode: null };
globalThis.window = strictNode({ go: null, runtime: null, addEventListener: (type, fn, capture) => docRoot.addEventListener(type, fn, capture), hidden: false,
  getSelection: () => fakeTextSelection,
});
globalThis.selectTextOn = (node) => { fakeTextSelection = { isCollapsed: false, anchorNode: node, focusNode: node }; };
globalThis.selectTextIn = (root) => {
  const node = root.querySelector('[data-action]') || root;
  selectTextOn(node);
};
globalThis.collapseTextSelection = () => { fakeTextSelection = { isCollapsed: true, anchorNode: null, focusNode: null }; };

const m = await import("__API__"); // the api module app.js shares (same resolved URL)
await import("__APP__");           // the controller under test: boots, renders Connect
setTimeout(() => { console.error('FAIL: review driver watchdog - the journey hung'); process.exit(1); }, 60000);

const main = els.main;
const dialog = els['dialog-host'];
main.__parent = docRoot; dialog.__parent = docRoot;
failed = 0;
const fail = (name) => { failed++; console.error('FAIL ' + name); };
// ok asserts: with a condition argument it PASSES the condition or fails the
// test (a one-argument ok() stays a label for checks already made by the
// enclosing if/fail). The old helper ignored its condition, which silently
// voided every two-argument check made with it.
function ok(name, cond) {
  if (arguments.length < 2 || cond) console.log('ok   ' + name);
  else fail(name);
}
function eq(name, actual, expected) {
  ok(name + ': expected ' + JSON.stringify(expected) + ', got ' + JSON.stringify(actual), JSON.stringify(actual) === JSON.stringify(expected));
}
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
    if (ex.which !== undefined && p.dataset.which !== ex.which) continue;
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
  await waitForHtml('data-path="/data/templates"', 'Build tree lists the export');
}
async function proveJourney(dir) {
  input('test-folder', dir || '/data/scratch');
  click('set-test-folder');
  await waitForHtml('Safe reads proven', 'safe-read proof passed');
}
async function markExamplesJourney() {
  await proveJourney('/data/scratch');
  click('tree-select', { path: '/data/templates', isdir: '1' });
  await waitForHtml('Owner id: 1000', 'folder example read');
  click('use-as-folder-example');
  await waitForHtml('data-path="/data/templates/file.txt"', 'folder expanded');
  click('tree-select', { path: '/data/templates/file.txt', isdir: '0' });
  await waitForHtml('Group id: 101', 'file example read');
  click('use-as-file-example');
}

/*BODY*/

if (/is not a function|undefined|Cannot read|\[object/.test(main._html + (dialog ? dialog._html : ''))) { failed++; console.error('FAIL suspicious rendered error/object text'); }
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
await markExamplesJourney();
const success = { yaml: 'protocol: nfsv4\\n', dirAces: ['A:fd:OWNER@:rwaDxtTcCoy'], fileAces: ['A::OWNER@:r'], dirMode: 0o770, fileMode: 0o660, dirSacl: [], fileSacl: [], daclOnly: true, refusal: '' };
const orig = m.api.buildSpec;

// A reconnect retires the pending capture and its comparison baseline.
let resolveA;
m.api.buildSpec = () => new Promise((r) => { resolveA = r; });
click('use-spec');
has('Use This Spec disabled while capture runs', 'data-action="use-spec" disabled');
await m.api.mockEmitSessionLost({ reason: 'connection to the server was lost', gen: m.api.mockConnectGen() });
await waitForHtml('reconnect on the Connect screen', 'session loss banner');
click('connect');
await waitForHtml('Build the spec', 'back on Build after reconnect');
resolveA({ ...success });
await sleep(80);
lacks('lost-session capture does not move to Scan', 'Folder to repair');
lacks('lost-session capture is not staged', 'These permissions changed since you viewed them.');

// Back during a capture discards that launch; a later reply cannot land.
await markExamplesJourney();
let resolveB;
m.api.buildSpec = () => new Promise((r) => { resolveB = r; });
click('use-spec');
click('back', { step: 'connect' });
await waitForHtml('Connect to your FlashBlade', 'Back mid-capture lands on Connect');
click('connect');
await waitForHtml('Build the spec', 'back on Build again');
resolveB({ ...success });
await sleep(80);
lacks('Back-discarded capture not staged', 'These permissions changed since you viewed them.');

// A newer valid capture still accepts normally.
await markExamplesJourney();
m.api.buildSpec = orig;
click('use-spec');
await waitForHtml('Folder to repair', 'fresh capture accepted');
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
const full = '/data/scratch';
for (let i = 1; i <= full.length; i++) input('test-folder', full.slice(0, i));
click('set-test-folder');
await waitForHtml('Safe reads proven', 'typed proof lands');
click('tree-select', { path: '/data/templates', isdir: '1' });
await waitForHtml('Owner id: 1000', 'folder read');
click('use-as-folder-example');
await waitForHtml('data-path="/data/templates/file.txt"', 'file listed');
click('tree-select', { path: '/data/templates/file.txt', isdir: '0' });
await waitForHtml('Group id: 101', 'file read');
click('use-as-file-example');
click('use-spec');
await waitForHtml('Folder to repair', 'capture accepted');
if (reqs.length === 1 && reqs[0].folder === '/data/templates' && reqs[0].file === '/data/templates/file.txt' && reqs[0].probeDir === full) {
  ok('capture carries the proven test folder and marked paths');
} else {
  fail('wrong one-screen capture: ' + JSON.stringify(reqs));
}
click('back', { step: 'build' });
await waitForHtml('Use This Spec', 'marks survive');
has('last successful test folder remains the field default', 'value="/data/scratch"');
`)
}

// TestFrontendExemplarEditInvalidates walks the review's downstream rule: a
// finished scan authorizes Preview apply, and editing an EXAMPLE afterwards
// voids the scan result, the apply gate, the preview and the verify. Review
// round 2, item 1 adds the harder half: "Continue to Scan" must stop working
// THE MOMENT the exemplar fields contradict the pair the accepted spec was
// built from (disabled, with the reason), and a same-target reconnect —
// which lands straight on Scan — must not let a fresh scan re-arm Preview
// apply from those contradicted old bytes. A fresh read + "Use this spec" +
// a new scan is what re-arms it.
func TestFrontendExemplarEditInvalidates(t *testing.T) {
	runReviewDriver(t, "exemplar_edit_invalidates.mjs", `
await connectJourney();
await markExamplesJourney();
click('use-spec');
await waitForHtml('Folder to repair', 'Use this spec lands on Scan');
input('f-folder', '/data/projects');
const scanDone = new Promise((res) => m.onScanDone(res));
click('start-scan');
await scanDone;
await waitForHtml('Some objects differ', 'mismatch verdict');
has('the fresh scan offers Preview apply', '>Preview apply');

click('back', { step: 'build' });
await waitForHtml('Continue to Scan', 'Build after the scan');
has('Continue is live while marks match the accepted pair', 'data-action="continue-scan">');

// Re-marking an example invalidates downstream immediately and removes
// Continue. Scan stays locked until a fresh capture is accepted.
click('tree-select', { path: '/data/projects', isdir: '1' });
await waitForHtml('Owner id: 1000', 'replacement folder read');
click('use-as-folder-example');
lacks('no Continue survives a changed mark', 'data-action="continue-scan"');

// Reconnect is a stronger fence: it clears the contradicted spec, example
// marks and proof. No stale Continue or Preview can survive it.
click('back', { step: 'connect' });
await waitForHtml('Connect to your FlashBlade', 'Back to Connect');
click('connect');
await waitForHtml('Build the spec', 'same-target reconnect starts at Build');
await waitForHtml('data-path="/data/templates"', 'Build tree reloaded after reconnect');
lacks('reconnect leaves no Continue', 'data-action="continue-scan"');
has('reconnect leaves Use This Spec disabled without examples', 'data-action="use-spec" disabled');

// A fresh proof, reads and capture authorize a fresh Scan.
await proveJourney('/data/scratch');
click('tree-select', { path: '/data/templates', isdir: '1' });
await waitForHtml('Own entries', 'fresh folder read');
click('use-as-folder-example');
await waitForHtml('data-path="/data/templates/file.txt"', 'fresh file listed');
click('tree-select', { path: '/data/templates/file.txt', isdir: '0' });
await waitForHtml('Group id: 101', 'fresh file read');
click('use-as-file-example');
click('use-spec');
await waitForHtml('Folder to repair', 'fresh capture accepted after reconnect');
input('f-folder', '/data/projects');
const freshScanButton = findControl(main, 'start-scan');
ok('the fresh spec unlocks Scan again', freshScanButton && !freshScanButton.disabled);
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
lacks('Build no longer opens the example tree dialog', 'data-action="browse-tree"');
lacks('Build no longer has example path fields', 'id="f-dir"');
await markExamplesJourney();
click('use-spec');
await waitForHtml('Folder to repair', 'on the Scan screen');
focusIn(main, 'f-file'); // stale: the file field is not on this screen
click('browse-tree');
await waitForHtml('data-action="tree-crumb" data-path="/data"', 'the Scan tree roots at the export for its own field');
await waitForHtml('data-path="/data/ediscovery"', 'the Scan tree lists the export');
click('tree-select', { path: '/data/ediscovery', isdir: '1' });
await waitForHtml('data-path="/data/ediscovery/case-001"', 'the picked scan folder listed its children');
click('browse-choose');
await waitForHtml('id="f-folder" data-field="f-folder" type="text" value="/data/ediscovery"', 'on Scan, Choose fills Folder to repair');
click('back', { step: 'build' });
has('the marked Build folder still holds its own path', 'Folders copy from');
has('marked folder path', '/data/templates');
lacks('Build did not grow a hidden input', 'id="f-dir"');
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
await markExamplesJourney();
click('use-spec');
await waitForHtml('Folder to repair', 'Scan screen for folder Browse');
click('browse-tree');
has('a listing is pending', 'data-action="browse-choose" disabled');

focusIn(dialog, 'tree-filter');
const stops = dialog.querySelectorAll('button:not([disabled]), input:not([disabled])');
ok('the dialog has real tab stops', stops.length > 2);
// (The Go string here is RAW: this regex is written with ONE backslash. An
// earlier copy double-escaped it, so it matched no tag at all and the old
// condition-ignoring ok() hid the impossible check.)
ok('every tab stop is a button or input (no wrapper, no title)', Array.from(stops).every((p) => /^<(button|input)\b/.test(p.outerHTML)));
const first = stops[0];
const last = stops[stops.length - 1];
ok('the first real stop is the filter box', first.id === 'tree-filter');
ok('the last real stop is the dialog exit', last.dataset.action === 'browse-close');

// Tab from the LAST stop wraps to the first; Shift+Tab from the FIRST wraps
// to the last. Both while the listing is still in flight.
last.focus();
let ev = keyTab(false);
ok('Tab from the last stop wraps to the first', ev.__pd && document.activeElement && document.activeElement.id === first.id);
ev = keyTab(true);
ok('Shift+Tab from the first stop wraps to the last', ev.__pd && document.activeElement && document.activeElement.id === last.id);
// Focus the filter, position the caret, then let the pending listing LAND.
// Its re-render must hand focus and the caret straight back.
first.focus();
dialogInput('pro');
const fe = dialog.querySelector('[id="tree-filter"]');
fe.value = 'PRO';
fe.setSelectionRange(2, 2);
await waitForHtml('data-action="tree-select" data-kind=', 'the pending listing landed');
await sleep(30);
ok('the listing response kept focus in the filter box', document.activeElement && document.activeElement.id === 'tree-filter');
if (fe.sel && fe.sel[0] === 2 && fe.sel[1] === 2) ok('the caret survived the listing response', true);
else fail('caret after listing: ' + JSON.stringify(fe && fe.sel));
ok('the listing response did NOT grab focus for the heading', document.activeElement.id !== 'screen-heading');
`)
}

// TestFrontendReconnectDiscardsRead proves a reconnect ends the frontend
// proof, clears every cached panel baseline, and forces even an identical
// capture through the changed-values staging decision before acceptance.
func TestFrontendReconnectDiscardsRead(t *testing.T) {
	runReviewDriver(t, "reconnect_discards_read.mjs", `
await connectJourney();
await markExamplesJourney();
await m.api.mockEmitSessionLost({ reason: 'connection to the server was lost', gen: m.api.mockConnectGen() });
await waitForHtml('reconnect on the Connect screen', 'loss lands on Connect');
click('connect');
await waitForHtml('Build the spec', 'reconnected to Build');
await waitForHtml('data-path="/data/templates"', 'tree reloaded after reconnect');
has('old proof ended with the old selection', 'Choose a test folder to show permissions');
lacks('example marks cleared on reconnect', 'Folder example');
lacks('no old read chip survived', '>read<');
has('fresh examples are required after reconnect', 'data-action="use-spec" disabled');
lacks('no old connection capture can be accepted', 'These permissions changed since you viewed them.');
`)
}

// TestFrontendProbeDisplayLiveAndPaddedProbe preserves typed test-folder
// characters and sends a padded replacement through ProveReads so the old
// backend proof is retired before the padding refusal.
func TestFrontendProbeDisplayLiveAndPaddedProbe(t *testing.T) {
	runReviewDriver(t, "probe_live_padded.mjs", `
await connectJourney();
let proofs = 0;
const realProve = m.api.proveReads;
m.api.proveReads = (dir) => { proofs++; return realProve(dir); };
input('test-folder', '/data/scratch');
has('typed test folder stays exact before proof', 'value="/data/scratch"');
click('set-test-folder');
await waitForHtml('Safe reads proven', 'proof used complete value');
eq('one proof per typed-path action press', proofs, 1);
lacks('no obsolete probe field', 'id="f-probe"');

// Padded names still reach the backend, which drops the old proof before
// refusing the value; the UI proof fails on the same response.
input('test-folder', '/data/scratch /');
click('set-test-folder');
await waitForHtml('A folder name has a space at its start or end.', 'padded test folder refused');
eq('padded replacement made its proof request', proofs, 2);
lacks('padded replacement retired the old UI proof', 'Safe reads proven');
input('test-folder', '/data/scratch');
click('set-test-folder');
await waitForHtml('Safe reads proven', 'corrected folder proves');
eq('corrected folder makes one new proof', proofs, 3);
m.api.proveReads = realProve;
`)
}

// TestFrontendTreeProbeTarget pins review round 2, item 5: the full-tree
// browser takes the Probe folder as its target when that field was the
// last-focused field on the Build screen, and every open NAMES the field
// Choose will write. The probe field is not on the Scan screen, so there
// the remembered focus must fall back to Folder to repair.
func TestFrontendTreeProbeTarget(t *testing.T) {
	runReviewDriver(t, "tree_probe_target.mjs", `
await connectJourney();
lacks('Build has no probe field in the one-screen layout', 'id="f-probe"');
lacks('Build opens no example tree dialog', 'data-action="browse-tree"');

// The middle action proves the selected directory without marking an example.
click('tree-select', { path: '/data/projects', isdir: '1' });
click('use-as-test-folder');
await waitForHtml('Safe reads proven', 'selected-folder proof passed');
lacks('test-folder action does not mark the folder example', '>Folder example<');
await markExamplesJourney();
click('use-spec');
await waitForHtml('Folder to repair', 'on Scan');
focusIn(main, 'f-probe');
click('browse-tree');
has('Scan names only its visible folder target', 'Choosing a folder for: Folder to repair');
`)
}

// TestFrontendApplyScopeAfterEditFolder walks review round 2, item 6 end to
// end: after Apply+Verify on folder A, "Edit folder" re-points the scan at
// B. From that point every Apply screen labels B — the preview screen that
// replaces the old write's result screen ("Preview apply again" must show a
// PREVIEW, not A's finished-apply screen), and especially the Preview screen
// that opens with an EXPIRED id, where the old code fell through to
// S.applyLast and named the folder of the PREVIOUS run. applyLast belongs to
// the running/finished Apply screens only.
func TestFrontendApplyScopeAfterEditFolder(t *testing.T) {
	runReviewDriver(t, "apply_scope_edit_folder.mjs", `
await connectJourney();
await markExamplesJourney();
click('use-spec');
await waitForHtml('Folder to repair', 'on Scan');
input('f-folder', '/data/projects');
let scanDone = new Promise((res) => m.onScanDone(res));
click('start-scan'); await scanDone;
await waitForHtml('Some objects differ', 'scan A done');
click('to-step', { step: 'apply' });
await waitForHtml('Continue to confirm', 'preview A armed');
click('enter-confirm');
change('ack-recovery', true);
change('ack-canary', true);
const applyDoneA = new Promise((res) => m.onApplyDone(res));
click('apply-now'); await applyDoneA;
await waitForHtml('data-action="to-step" data-step="verify"', 'apply A finished');
click('to-step', { step: 'verify' });
await waitForHtml('Verify the repair', 'Verify ready');
const verifyDone = new Promise((res) => m.onScanDone(res));
click('start-verify'); await verifyDone;
await waitForHtml('Preview apply again', 'verify drift offers a new preview');

// A fresh preview replaces the finished write's screen.
click('preview-again');
await waitForHtml('Preview the apply', 'the new preview shows its own screen, not the old apply result');

// Edit folder to B, scan it, enter Apply: the scope on screen is B. Then
// let the minted id age out (Date.now jumps past the deadline) — the
// expired-id Preview screen is where the old frozen-apply scope leaked.
click('back', { step: 'scan' });
await waitForHtml('Some objects differ', 'back on the scan result');
click('edit-folder');
input('f-folder', '/data/ediscovery');
scanDone = new Promise((res) => m.onScanDone(res));
click('start-scan'); await scanDone;
await waitForHtml('Some objects differ', 'scan B done');
click('to-step', { step: 'apply' });
await waitForHtml('Continue to confirm', 'preview B armed');
const realNow = Date.now;
Date.now = () => realNow() + 16 * 60 * 60 * 1000;
click('enter-confirm');
await waitForHtml('This preview expired', 'the expired preview routes back to the Preview screen');
Date.now = realNow;
has('the Preview screen names the NEW folder', '<dt class="target__label">Folder</dt><dd class="target__value"><code>/data/ediscovery</code></dd>');
lacks('the Preview screen never names the previous run folder', '<dt class="target__label">Folder</dt><dd class="target__value"><code>/data/projects</code></dd>');
`)
}

// TestFrontendEditFolderBackRetarget pins review round 2, item 7: from a
// finished Verify, "Edit folder" opens the pre-scan inputs and Back exits to
// the Verify result. Typing a new path invalidates that result — and the
// Back button must retarget ON THAT KEYSTROKE, so the next click (the first
// one after the edit) leaves for good instead of dying against a step that
// is no longer enterable.
func TestFrontendEditFolderBackRetarget(t *testing.T) {
	runReviewDriver(t, "edit_folder_back_retarget.mjs", `
await connectJourney();
await markExamplesJourney();
click('use-spec');
await waitForHtml('Folder to repair', 'on Scan');
input('f-folder', '/data/projects');
const scanDone = new Promise((res) => m.onScanDone(res));
click('start-scan'); await scanDone;
await waitForHtml('Some objects differ', 'scan done');
click('to-step', { step: 'apply' });
await waitForHtml('Continue to confirm', 'preview armed');
click('enter-confirm');
change('ack-recovery', true);
change('ack-canary', true);
const applyDone = new Promise((res) => m.onApplyDone(res));
click('apply-now'); await applyDone;
await waitForHtml('data-action="to-step" data-step="verify"', 'apply finished');
click('to-step', { step: 'verify' });
const verifyDone = new Promise((res) => m.onScanDone(res));
click('start-verify'); await verifyDone;
await waitForHtml('data-action="edit-folder"', 'Verify finished; Edit folder offered');

click('edit-folder');
has('Back leads to Apply while that result stands', 'data-action="back" data-step="apply"');

input('f-folder', '/data/ediscovery');
has('the folder keystroke re-targeted Back to Build', 'data-action="back" data-step="build"');
lacks('the dead Verify is not a Back target anymore', 'data-action="back" data-step="verify"');
click('back', { step: 'build' });
await waitForHtml('Build the spec', 'the FIRST Back click after the edit lands on Build');
`)
}

// TestFrontendTreeFocusKeys pins review round 2, item 8: the tree dialog's
// rows, twists and breadcrumbs carry stable focus keys, and expanding a
// folder, selecting a row or navigating keeps keyboard focus on the SAME
// control across the dialog's re-renders — through the loading render AND
// the completion render — instead of dropping to the dialog wrapper.
func TestFrontendTreeFocusKeys(t *testing.T) {
	runReviewDriver(t, "tree_focus_keys.mjs", `
await connectJourney();
await markExamplesJourney();
click('use-spec');
await waitForHtml('Folder to repair', 'Scan folder Browse opener');
click('browse-tree');
await waitForHtml('data-path="/data/projects"', 'the export root listed');

// Stable focus keys on every interactive tree control.
has('breadcrumb focus key', 'id="crumb-%2Fdata"');
has('twist focus key', 'id="twist-%2Fdata%2Fprojects"');
has('row focus key', 'id="row-%2Fdata%2Fprojects"');

// Expand /data/projects with the twist focused: focus stays on the twist
// through the loading render and the child-listing render.
const tw = findControl(dialog, 'tree-toggle', { path: '/data/projects' });
fire(tw, { type: 'focusin' });
tw.focus();
click('tree-toggle', { path: '/data/projects' });
if (document.activeElement && document.activeElement.id === 'twist-%2Fdata%2Fprojects') ok('the expand click kept focus on the twist through the loading render');
else fail('focus after expand (loading): ' + JSON.stringify(document.activeElement && document.activeElement.id));
await waitForHtml('data-path="/data/projects/alpha"', 'the child listing landed');
await sleep(30);
if (document.activeElement && document.activeElement.id === 'twist-%2Fdata%2Fprojects') ok('the child listing kept focus on the same twist');
else fail('focus after expand (completion): ' + JSON.stringify(document.activeElement && document.activeElement.id));

// Selecting a row re-renders it (selection mark + expansion); focus stays.
const row = findControl(dialog, 'tree-select', { path: '/data/ediscovery', isdir: '1' });
fire(row, { type: 'focusin' });
row.focus();
click('tree-select', { path: '/data/ediscovery', isdir: '1' });
if (document.activeElement && document.activeElement.id === 'row-%2Fdata%2Fediscovery') ok('selecting a row kept focus on the row control');
else fail('focus after row select: ' + JSON.stringify(document.activeElement && document.activeElement.id));

// A breadcrumb click rebuilds the crumb trail; focus stays on the crumb.
const cr = findControl(dialog, 'tree-crumb', { path: '/data' });
fire(cr, { type: 'focusin' });
cr.focus();
click('tree-crumb', { path: '/data' });
if (document.activeElement && document.activeElement.id === 'crumb-%2Fdata') ok('the breadcrumb click kept focus on the crumb');
else fail('focus after crumb click: ' + JSON.stringify(document.activeElement && document.activeElement.id));
await sleep(260); // a late listing response must not steal it either
if (document.activeElement && document.activeElement.id === 'crumb-%2Fdata') ok('a late listing kept focus on the crumb too');
else fail('focus after late listing: ' + JSON.stringify(document.activeElement && document.activeElement.id));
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
	if !strings.Contains(appGo, "Capture(string, string, speccapture.Options, func())") {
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
	// Review round 2, item 4: the PROBE is refused under the same rule — the
	// safe-read proof must never create and remove its folder under a padded
	// name the operator did not write.
	if _, err := a.BuildSpec(BuildRequest{Folder: "/data/projects", File: "/data/projects/f", ProbeDir: "/data/scratch /"}); err == nil || err.Error() != want {
		t.Errorf("padded probe (trailing, before slash): err = %v, want the padded-name refusal", err)
	}
	if _, err := a.BuildSpec(BuildRequest{Folder: "/data/projects", File: "/data/projects/f", ProbeDir: " /p"}); err == nil || err.Error() != want {
		t.Errorf("padded probe (leading space): err = %v, want the padded-name refusal", err)
	}
	if fake.gotDir != "" || fake.gotFile != "" {
		t.Errorf("Capture must not run for a padded exemplar or probe: gotDir=%q gotFile=%q", fake.gotDir, fake.gotFile)
	}
	// Clean paths still reach the session (the refusal is narrow) — including
	// a probe whose name merely contains an interior space.
	if _, err := a.BuildSpec(BuildRequest{Folder: "/data/my projects", File: "/data/my projects/f", ProbeDir: "/data/my probe"}); err != nil {
		t.Errorf("clean exemplars: err = %v, want nil", err)
	}
	if fake.gotDir != "/data/my projects" || fake.gotOpts.ProbeDir != "/data/my probe" {
		t.Errorf("clean paths must arrive byte-exact: gotDir = %q, probe = %q", fake.gotDir, fake.gotOpts.ProbeDir)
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

func TestFrontendWholeExportRootSentencePinned(t *testing.T) {
	folderJS := readFrontendOrFail(t, "folder.mjs")
	scanGo := readFileOrFail(t, "scan.go")
	const want = `To scan everything, tick "Repair the whole export".`
	if !strings.Contains(folderJS, want) {
		t.Error("folder.mjs must carry the bare-root whole-export sentence verbatim")
	}
	if !strings.Contains(scanGo, want) {
		t.Error("scan.go's wholeExportRootMessage must be the same sentence, byte for byte")
	}
}
