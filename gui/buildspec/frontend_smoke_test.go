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
//	connect -> build (proof -> per-selection reads -> examples -> audited
//	refusal -> restore accepted marks)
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

class El {
  constructor(id) { this.id = id; this._html = ''; this.handlers = {}; this.cap = {}; this.attrs = {}; this.__parent = null; this.scrollTop = 0; this.dataset = {}; return strictNode(this); }
  getBoundingClientRect() { return { top: 0, left: 0, right: 0, bottom: this.clientHeight, height: this.clientHeight }; }
  get disabled() { return false; }
  get hidden() { return false; }
  get classList() { return { contains: () => false }; }
  closest() { return null; }
  scrollIntoView() {}
  get children() { return fakeNodeList([]); }
  get childNodes() { return fakeNodeList([]); }
  set innerHTML(v) { this._html = v; }
  get innerHTML() { return this._html; }
  addEventListener(type, fn, capture) { (this.handlers[type] ||= []).push(fn); (this.cap[type] ||= []).push(!!capture); }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  removeAttribute(k) { delete this.attrs[k]; }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  focus() {}
  contains() { return false; }
  querySelectorAll(sel) {
    const selector = /^\[data-action(?:="([^"]+)")?\]$/.exec(sel);
    if (!selector) return [];
    const wantedAction = selector[1];
    const out = [];
    const re = /<button[^>]*>/g;
    let tag;
    while ((tag = re.exec(this._html))) {
      const dataset = {};
      const attrs = /\sdata-([\w-]+)="([^"]*)"/g;
      let attr;
      while ((attr = attrs.exec(tag[0]))) dataset[attr[1].replace(/-([a-z])/g, (m, c) => c.toUpperCase())] = attr[2];
      if (wantedAction && dataset.action !== wantedAction) continue;
      const proxy = this.querySelector('[data-action="' + dataset.action + '"]');
      if (!proxy) continue;
      proxy.tag = tag[0];
      proxy.dataset = dataset;
      proxy.scrollTop = 0;
      proxy.clientHeight = undefined;
      const locate = () => {
        const id = /\sid="([^"]+)"/.exec(proxy.tag);
        if (id) {
          const at = this._html.indexOf(' id="' + id[1] + '"');
          const start = this._html.lastIndexOf('<', at);
          const end = this._html.indexOf('>', at) + 1;
          return this._html.slice(start, end);
        }
        return proxy.tag;
      };
      proxy.getAttribute = (name) => {
        const match = new RegExp('\\s' + name + '(?:="([^"]*)")?').exec(locate());
        return match ? (match[1] || '') : null;
      };
      proxy.setAttribute = (name, value) => {
        const raw = locate();
        const replacement = ' ' + name + '="' + value + '"';
        const start = this._html.indexOf(raw);
        const end = start + raw.length;
        this._html = this._html.slice(0, start) + raw.replace('>', replacement + '>') + this._html.slice(end);
        proxy.tag = raw.replace('>', replacement + '>');
      };
      proxy.removeAttribute = (name) => {
        const raw = locate();
        const start = this._html.indexOf(raw);
        const end = start + raw.length;
        this._html = this._html.slice(0, start) + raw.replace(new RegExp('\\s' + name + '(?:="[^"]*")?'), '') + this._html.slice(end);
        proxy.tag = raw.replace(new RegExp('\\s' + name + '(?:="[^"]*")?'), '');
      };
      out.push(strictNode(proxy));
    }
    return fakeNodeList(out);
  }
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
      const scrollTop = 0;
      return strictNode({
        get disabled() { return /\sdisabled(\s|>|$)/.test(self._html.slice(start, end)); },
        scrollTop,
        get handlers() { return {}; },
        get cap() { return {}; },
        set disabled(v) { self._html = setDisabledOnTag(self._html, start, end, !!v); },
        getAttribute(name) {
          const match = new RegExp('\\s' + name + '(?:="([^"]*)")?').exec(self._html.slice(start, end));
          return match ? (match[1] || '') : null;
        },
        getBoundingClientRect() { return { top: 0, left: 0, right: 0, bottom: 20, height: 20 }; },
        get hidden() { return this.__hiddenActive === undefined ? /\shidden(\s|>|=)/.test(self._html.slice(start, end)) : this.__hiddenActive; },
        set hidden(value) { this.__hiddenActive = !!value; },
        get classList() {
          return {
            contains(name) {
              const raw = self._html.slice(start, end);
              const match = /\sclass="([^"]*)"/.exec(raw);
              return (match ? match[1] : '').split(/\s+/).includes(name);
            },
          };
        },
        setAttribute(name, value) {
          const raw = self._html.slice(start, end);
          self._html = self._html.slice(0, start) + raw.replace('>', ' ' + name + '="' + value + '">') + self._html.slice(end);
        },
        removeAttribute(name) {
          const raw = self._html.slice(start, end);
          self._html = self._html.slice(0, start) + raw.replace(new RegExp('\\s' + name + '(?:="[^"]*")?'), '') + self._html.slice(end);
        },
        focus() {},
        closest() { return null; },
        scrollIntoView() {},
      });
    }
    return null;
  }
}
const els = {};
globalThis.document = strictNode({
  getElementById(id) { return (els[id] ||= new El(id)); },
  querySelector() { return null; },
  querySelectorAll() { return fakeNodeList([]); },
  addEventListener() {},
  activeElement: null,
  hidden: false,
  defaultView: null,
});
globalThis.location = { search: '?mock=1' };
globalThis.window = strictNode({ go: null, runtime: null, addEventListener() {}, hidden: false });

const m = await import(%q); // the api module app.js shares (same resolved URL)
await import(%q);           // the controller under test: boots, renders Connect

setTimeout(() => { console.error('FAIL: smoke driver watchdog — the journey hung'); process.exit(1); }, 90000);

const main = els.main;
const dialog = els['dialog-host'];
failed = 0;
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
      if (ex.which !== undefined && !tag.includes('data-which="' + ex.which + '"')) match = false;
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
has('test folder starts empty after Connect', 'id="test-folder" data-field="test-folder" type="text" value=""');
// The Connect result line (identity + warnings, review item 25) lives on the
// Connect screen: step back to it, assert, and reconnect the same target.
click('back', { step: 'connect' });
has('connect result names the identity', 'Running as uid 1000, gid 1000, no extra groups');
has('connect warnings block shown', 'Warnings (1)');
has('connect result names the committed target', 'Connected to <code>fb.example</code> export <code>/data</code>');
click('connect');
await waitForHtml('Build the spec', 'reconnect keeps Build (no spec yet)');

// ---- 2 Build: permanent tree, per-selection reads, examples on one screen ----
await waitForHtml('data-path="/data/templates"', 'Build lists the tree without a proof');
has('no-proof copy', 'Choose a test folder to show permissions');
lacks('old exemplar fields removed', 'id="f-dir"');
lacks('Build example Browse dialog opener removed', 'data-action="browse-tree"');
input('test-folder', '/data/scratch');
click('set-test-folder');
await waitForHtml('Safe reads proven', 'one proof for selections');
click('tree-select', { path: '/data/templates', isdir: '1' });
await waitForHtml('Owner id: 1000', 'clicked folder read at once');
has('SMB-only inheritance note on ACL view', 'SMB-only state (protected, auto-inherit) is not visible over NFS; inherited flags are shown per entry.');
has('folder mode as read', 'mode 0770 (rwxrwx---); Owner id');
has('principal labels in plain words', 'Owner (owner@)');
click('use-as-folder-example');
has('folder example tagged', 'Folder example');
await waitForHtml('data-path="/data/templates/file.txt"', 'selected folder expanded');
click('tree-select', { path: '/data/templates/file.txt', isdir: '0' });
await waitForHtml('Group id: 101', 'clicked file read at once');
has('file owner name state shown', 'Owner: a name, not a numeric id');
click('use-as-file-example');
has('file example tagged', 'File example');
has('both example slots', 'Folders copy from');
lacks('selection and marking do not advance', 'Folder to repair');
has('CLI equivalent behind Details', 'build-spec');
has('CLI line labelled POSIX sh', 'CLI equivalent — POSIX sh');
has('CLI line labelled PowerShell', 'CLI equivalent — PowerShell');
click('use-spec');
await waitForHtml('Folder to repair', 'Use This Spec lands on Scan');

// A changed, audited capture stages and saves its OWN bytes, never accepted
// DACL bytes from the earlier successful capture.
{
  click('back', { step: 'build' });
  await waitForHtml('Continue to Scan', 'accepted spec offers Continue');
  click('tree-toggle', { path: '/data/ediscovery' });
  await waitForHtml('data-path="/data/ediscovery/case-001"', 'audited folder listed');
  click('tree-select', { path: '/data/ediscovery/case-001', isdir: '1' });
  await waitForHtml('Audit entries (1)', 'audited folder flagged');
  click('use-as-folder-example');
  await waitForHtml('data-path="/data/ediscovery/case-001/exhibit.pdf"', 'audited file listed');
  click('tree-select', { path: '/data/ediscovery/case-001/exhibit.pdf', isdir: '0' });
  await waitForHtml('Audit entries (1)', 'audited file flagged');
  click('use-as-file-example');
  const origBuild = m.api.buildSpec;
  let refusedYaml = null;
  m.api.buildSpec = (req) => origBuild(req).then((build) => { refusedYaml = build.yaml; return build; });
  const origSave = m.api.saveSpec;
  let savedYaml = null;
  m.api.saveSpec = (yaml, name) => { savedYaml = String(yaml); return origSave(yaml, name); };
  click('use-spec');
  await waitForHtml('These examples carry audit (SACL) entries, which this flow cannot scan or apply.', 'audited capture refusal explained');
  has('refusal tells operator to save or choose different exemplars', 'Save the spec and use the command line, or choose different exemplars.');
  lacks('audited refusal is not labeled an ordinary change', 'These permissions changed since you viewed them.');
  has('refusal: Save spec for CLI', 'Save spec for CLI');
  has('refusal disables acceptance', 'data-action="use-spec" disabled');
  click('save-spec');
  await waitForHtml('Saved to', 'save reports a path');
  ok('saved text is exactly the refused SACL YAML from this capture', savedYaml !== null && savedYaml === refusedYaml && savedYaml.indexOf('U:fdS') >= 0 && savedYaml.indexOf('A:fd:OWNER@') < 0);
  m.api.saveSpec = origSave;
  m.api.buildSpec = origBuild;
  click('clear-example', { which: 'dir' });
  click('clear-example', { which: 'file' });
  click('tree-toggle', { path: '/data/templates' });
  click('tree-select', { path: '/data/templates', isdir: '1' });
  await waitForHtml('Owner id: 1000', 'original folder re-read');
  click('use-as-folder-example');
  await waitForHtml('data-path="/data/templates/file.txt"', 'original file visible');
  click('tree-select', { path: '/data/templates/file.txt', isdir: '0' });
  await waitForHtml('Group id: 101', 'original file re-read');
  click('use-as-file-example');
  click('use-spec');
  await waitForHtml('Folder to repair', 'restored marks need and accept a fresh capture');
}

// ---- 3 Scan (design 13.1: the folder to repair is chosen HERE) ----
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

// ---- Items 12/13: session loss, fresh reconnect state, stale events ----
{
  const liveGen = m.api.mockConnectGen();
  await m.api.mockEmitSessionLost({ reason: 'connection to the server was lost', gen: liveGen });
  await waitForHtml('reconnect on the Connect screen', 'current session:lost honored');
  has('session loss lands on Connect', 'Connect to your FlashBlade');
  click('connect');
  await waitForHtml('Build the spec', 'same-target reconnect starts fresh at Build');
  lacks('old Scan result does not survive reconnect', 'Some objects differ');
  lacks('old Preview authorization does not survive reconnect', 'Preview apply');
  await m.api.mockEmitSessionLost({ reason: 'connection to the server was lost', gen: m.api.mockConnectGen() - 1 });
  has('stale session:lost ignored', 'Build the spec');
  lacks('stale session:lost prints no banner', 'reconnect on the Connect screen');
  await m.api.mockEmitSessionLost({ reason: 'connection to the server was lost', gen: m.api.mockConnectGen() });
  await waitForHtml('reconnect on the Connect screen', 'the new session:current generation is honored too');
  click('connect');
  await waitForHtml('Build the spec', 'fresh reconnect starts at Build again');
  await waitForHtml('data-path="/data/templates"', 'fresh Build tree loaded');
  // New generation needs a new proof, examples and accepted capture.
  input('test-folder', '/data/scratch');
  click('set-test-folder');
  await waitForHtml('Safe reads proven', 'fresh proof after reconnect');
  click('tree-select', { path: '/data/templates', isdir: '1' });
  await waitForHtml('Owner id: 1000', 'fresh folder read');
  click('use-as-folder-example');
  await waitForHtml('data-path="/data/templates/file.txt"', 'fresh file listed');
  click('tree-select', { path: '/data/templates/file.txt', isdir: '0' });
  await waitForHtml('Group id: 101', 'fresh file read');
  click('use-as-file-example');
  click('use-spec');
  await waitForHtml('Folder to repair', 'fresh post-reconnect capture accepted');
  input('f-folder', '/data/projects');
  const scanDone = nextScanDone();
  click('start-scan');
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
  lacks('no Stop or Cancel while applying', 'data-action="cancel-scan"');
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
  has('the edit view names Apply result', 'data-action="back" data-step="apply">Apply result');
  click('back', { step: 'apply' });
  click('to-step', { step: 'verify' });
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
  await waitForHtml('Folder to repair', 'scope edit voids the scan result');
  lacks('scope edit removes Apply navigation', 'data-step="apply"');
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
	let smokeLogLines = ['before run'];
	const realSmokeLogs = m.api.logs;
	m.api.logs = () => Promise.resolve(smokeLogLines.slice());
	has('Details carries the Logs disclosure', 'data-logs');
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
	await waitForHtml('before run', 'opening Details > Logs fetched the session log');
	has('Logs renders the bounded monospace block', '<pre class="logs__pre">');
	click('logs-refresh'); // strict click: enabled and dispatched
	has('Refresh re-enters its loading state', 'data-action="logs-refresh" disabled');
	await waitForHtml('data-action="logs-refresh"><svg', 'Refresh re-enables after the refetch');
	fireToggle(false); // the same non-bubbling dispatch closes it
	has('closing repaints the disclosure closed', '<details class="logs" data-logs>');
	smokeLogLines = ['after run'];
	fireToggle(true);
	await waitForHtml('after run', 'reopening Logs after a run refetches instead of showing stale lines');
	m.api.logs = realSmokeLogs;
	fireToggle(false);
}
{
	click('back', { step: 'scan' });
	await waitForHtml('Some objects differ', 'back on the scan result');
	click('back', { step: 'build' });
	await waitForHtml('Build the spec', 'back on the one-screen Build step');
	lacks('Build example tree dialog is gone', 'aria-modal="true"');
	has('permanent Build tree filter', 'id="build-tree-filter"');
	has('breadcrumb on the permanent tree', 'data-action="tree-crumb" data-path="/data"');
	await waitForHtml('data-path="/data/templates"', 'Build tree reloaded');
has('expandable rows on the permanent tree', 'data-action="tree-toggle" data-path="/data/templates"');
	click('tree-select', { path: '/data/templates', isdir: '1' });
	await waitForHtml('data-path="/data/templates/readme.md"', 'selecting expands and lists');
	input('build-tree-filter', 'READ');
	has('Build filter keeps the case-insensitive match', 'readme.md');
	ok('Build filter hides non-matches without deleting row nodes', /data-path="\/data\/templates\/legacy-smb.dat"[^>]*\shidden/.test(main._html));
	has('Build filter leaves the root listing', 'projects');
	input('build-tree-filter', '');
	ok('clearing Build filter unhides entries', !/data-path="\/data\/templates\/legacy-smb.dat"[^>]*\shidden/.test(main._html));
	has('fixed Build footer read-only line', 'Permissions are only read here. The read check creates 1 temporary folder in the test folder and then deletes it.');
}

if (/is not a function|undefined|Cannot read|\[object/.test(main._html + (dialog ? dialog._html : ''))) { failed++; console.error('FAIL suspicious rendered error/object text'); }
if (failed) process.exit(1);
console.log('SMOKE OK');
process.exit(0);
`, apiURL, appURL)
	runNodeDriver(t, "smoke_flow.mjs", driver)
}
