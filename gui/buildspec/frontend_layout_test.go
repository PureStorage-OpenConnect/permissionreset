package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// TestFrontendBuildLayout evaluates the real stylesheet with a small CSS
// cascade parser at viewport widths around the responsive breakpoint. It also
// checks the rendered Build markup: the stacked reading order starts with the
// Test folder controls, and the footer is outside the grid's scrolling panes.
func TestFrontendBuildLayout(t *testing.T) {
	css, err := os.ReadFile(filepath.Join("frontend", "app.css"))
	if err != nil {
		t.Fatal(err)
	}
	screensURL := frontendModuleURL(t, "screens.mjs")
	driver := fmt.Sprintf(nodeHarness+`
import { renderBuild } from %q;
const css = %q;
const rules = [];
const source = css.replace(/\/\*[\s\S]*?\*\//g, '');

function parseRange(lo, hi, media) {
  let i = lo;
  while (i < hi) {
    const open = source.indexOf('{', i);
    const semi = source.indexOf(';', i);
    if (open < 0 || open >= hi || (semi >= 0 && semi < open)) {
      i = semi >= 0 ? semi + 1 : hi;
      continue;
    }
    const head = source.slice(i, open).trim();
    let depth = 1, quote = '', close = open + 1;
    for (; close < hi && depth; close++) {
      const ch = source[close];
      if (quote) {
        if (ch === '\\') close++;
        else if (ch === quote) quote = '';
      } else if (ch === '"' || ch === "'") quote = ch;
      else if (ch === '{') depth++;
      else if (ch === '}') depth--;
    }
    if (depth) throw new Error('unclosed CSS block at ' + open);
    const body = source.slice(open + 1, close - 1);
    if (head.startsWith('@media ')) parseRange(open + 1, close - 1, head.slice(7).trim());
    else if (!head.startsWith('@')) {
      const declarations = {};
      for (const part of body.split(';')) {
        const colon = part.indexOf(':');
        if (colon < 0) continue;
        declarations[part.slice(0, colon).trim()] = part.slice(colon + 1).trim();
      }
      for (const selector of head.split(',')) rules.push({ selector: selector.trim(), media, declarations });
    }
    i = close;
  }
}
parseRange(0, source.length, '');

function mediaMatches(media, width) {
  if (!media) return true;
  let widthQuery = false;
  for (const match of media.matchAll(/max-width\s*:\s*(\d+)px/g)) {
    widthQuery = true;
    if (width > Number(match[1])) return false;
  }
  for (const match of media.matchAll(/min-width\s*:\s*(\d+)px/g)) {
    widthQuery = true;
    if (width < Number(match[1])) return false;
  }
  return widthQuery; // non-width queries, such as dark mode, do not apply here
}
function styleAt(width, selectors) {
  const out = {};
  for (const rule of rules) {
    if (!mediaMatches(rule.media, width) || !selectors.includes(rule.selector)) continue;
    Object.assign(out, rule.declarations);
  }
  return out;
}
function tracks(value) { return String(value || '').trim().split(/\s+/).filter(Boolean); }

for (const width of [800, 1000, 1100, 1400]) {
  const grid = styleAt(width, ['.build-grid']);
  const one = styleAt(width, ['.build-one-screen']);
  const footer = styleAt(width, ['.build-footer']);
  const pane = styleAt(width, ['.pane__scroll', '.build-grid .pane__scroll']);
  const columns = tracks(grid['grid-template-columns']);
  eq(width + ': three pane columns', columns.length, 3);
  eq(width + ': tree resolved area', styleAt(width, ['.build-grid > .build-tree'])['grid-area'], 'tree');
  eq(width + ': object resolved area', styleAt(width, ['.build-grid > .build-object'])['grid-area'], 'object');
  eq(width + ': sections resolved area', styleAt(width, ['.build-grid > .build-sections'])['grid-area'], 'sections');
  ok(width + ': tree track shrinks', /^(?:clamp|minmax)\(/.test(columns[0] || ''));
  ok(width + ': sections track shrinks', /^(?:clamp|minmax)\(/.test(columns[2] || ''));
  ok(width + ': pane scrolls vertically', ['auto', 'scroll'].includes(pane['overflow-y']));
  ok(width + ': fixed-height parent owns flex-basis zero', one.height !== 'auto');
  ok(width + ': footer stays in flow', !['absolute', 'fixed'].includes(footer.position || 'static'));
}
for (const width of [799, 600]) {
  const grid = styleAt(width, ['.build-grid']);
  const one = styleAt(width, ['.build-one-screen']);
  const footer = styleAt(width, ['.build-footer']);
  const pane = styleAt(width, ['.pane__scroll', '.build-grid .pane__scroll']);
  eq(width + ': one stacked column', tracks(grid['grid-template-columns']).length, 1);
  eq(width + ': stacked track order', tracks(grid['grid-template-areas']), ['"sections"', '"tree"', '"object"']);
  eq(width + ': stacked tree resolved area', styleAt(width, ['.build-grid > .build-tree'])['grid-area'], 'tree');
  eq(width + ': stacked object resolved area', styleAt(width, ['.build-grid > .build-object'])['grid-area'], 'object');
  eq(width + ': stacked sections resolved area', styleAt(width, ['.build-grid > .build-sections'])['grid-area'], 'sections');
  eq(width + ': auto-height parent', one.height, 'auto');
  eq(width + ': grid keeps content height', grid.flex, 'none');
  ok(width + ': grid does not spill over footer', grid.overflow !== 'visible');
  ok(width + ': stacked pane scrolls vertically', ['auto', 'scroll'].includes(pane['overflow-y']));
  eq(width + ': stacked pane height is content-driven', pane.height, 'auto');
  ok(width + ': footer stays in flow', !['absolute', 'fixed'].includes(footer.position || 'static'));
}
{
  const html = renderBuild({ browse: {}, tree: { root: '/data', nodes: {} } });
  const sectionOne = html.indexOf(' Test folder</h2>');
  const objectPane = html.indexOf('<div class="build-object">');
  const treePane = html.indexOf('<div class="build-tree">');
  ok('stacked reading order starts with section 1', sectionOne >= 0 && sectionOne < objectPane && sectionOne < treePane);
  const gridStart = html.indexOf('<div class="build-grid">');
  const tokens = /<div\b[^>]*>|<\/div>/g;
  tokens.lastIndex = gridStart;
  let depth = 0, gridEnd = -1, token;
  while ((token = tokens.exec(html))) {
    depth += token[0] === '</div>' ? -1 : 1;
    if (depth === 0) { gridEnd = tokens.lastIndex; break; }
  }
  const footer = html.indexOf('<footer class="build-footer">');
  ok('footer is outside scrolling grid', gridStart >= 0 && gridEnd > gridStart && footer >= gridEnd);
}
report();
`, screensURL, string(css))
	runNodeDriver(t, "build_layout.mjs", driver)
}

// TestFrontendBuildObjectFactsOnce renders one server read and counts each
// identity fact in its object panel, rather than checking only the presence of
// the summary. The old three-line rendering fails these counts.
func TestFrontendBuildObjectFactsOnce(t *testing.T) {
	screensURL := frontendModuleURL(t, "screens.mjs")
	driver := fmt.Sprintf(nodeHarness+`
import { renderBuild } from %q;
const panel = {
  path: '/data/example', kind: 'dir', mode: 0o775,
  owner: { uid: '1000', gid: '100', uidState: 'ok', gidState: 'ok' },
  dacl: ['A::OWNER@:r'], sacl: [],
};
const html = renderBuild({
  tree: { root: '/data', nodes: {} },
  browse: { proof: { state: 'proven', dir: '/data' }, selected: { path: panel.path, kind: 'dir' }, panel },
});
function count(pattern) { return (html.match(pattern) || []).length; }
eq('selected object mode appears once', count(/\bmode 0775 \(rwxrwxr-x\)/gi), 1);
eq('selected object owner appears once', count(/Owner id: 1000/g), 1);
eq('selected object group appears once', count(/Group id: 100/g), 1);
eq('fact source appears once', count(/Read from the server\./g), 1);
ok('one explicit object summary', count(/class="object-panel__summary"/g) === 1);
report();
`, screensURL)
	runNodeDriver(t, "build_object_once.mjs", driver)
}

// TestFrontendConnectBusyClears drives the real app.js controller with the
// same fake-DOM technique as the smoke flow. It holds each Connect promise so
// the in-progress step-bar spinner is observable, then settles it by success,
// failure, cancellation, and session detach. It also sends a real mock busy
// transition to idle while a separate Connect reply is still outstanding.
func TestFrontendConnectBusyClears(t *testing.T) {
	appURL := frontendModuleURL(t, "app.js")
	apiURL := frontendModuleURL(t, "api.js")
	driver := fmt.Sprintf(`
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
  querySelector(sel) {
    const m = /^\[([\w-]+)(?:="([^"]*)")?\]$/.exec(sel);
    if (!m) return null;
    const attr = m[1], want = m[2];
    const re = /<[a-zA-Z][^>]*>/g;
    let tagMatch;
    while ((tagMatch = re.exec(this._html))) {
      const tag = tagMatch[0];
      const matches = want === undefined
        ? new RegExp('\\s' + attr + '(=|[\\s>])').test(tag)
        : tag.includes(' ' + attr + '="' + want + '"');
      if (!matches) continue;
      const self = this, start = tagMatch.index, end = start + tag.length;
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
const m = await import(%q);
await import(%q);
setTimeout(() => { console.error('FAIL: Connect busy watchdog'); process.exit(1); }, 10000);
const main = els.main;
const cases = [];
function eq(name, got, want) { cases.push([name, JSON.stringify(got), JSON.stringify(want)]); }
function nav() { return (main._html.match(/<nav class="steps">[\s\S]*?<\/nav>/) || [''])[0]; }
function spinnerPresent() { return nav().includes('steps__spinner'); }
function button(action, extra) {
  for (const match of main._html.matchAll(/<button[^>]*>/g)) {
    const tag = match[0];
    if (!tag.includes('data-action="' + action + '"')) continue;
    if (extra && extra.step !== undefined && !tag.includes('data-step="' + extra.step + '"')) continue;
    return tag;
  }
  return '';
}
function click(action, extra) {
  const tag = button(action, extra);
  if (!tag) throw new Error('missing button ' + action);
  if (/\sdisabled(\s|>)/.test(tag)) throw new Error('disabled button ' + action);
  const target = { dataset: Object.assign({ action }, extra || {}), closest(sel) { return sel === '[data-action]' ? this : null; } };
  for (const fn of main.handlers.click || []) fn({ target });
}
function input(id, value) {
  for (const fn of main.handlers.input || []) fn({ target: { id, value, checked: false, dataset: {} } });
}
async function waitFor(predicate, what) {
  for (let i = 0; i < 400; i++) {
    if (predicate()) return;
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  throw new Error('timed out: ' + what);
}
function deferred() {
  let resolve, reject;
  const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}
async function startDeferredConnect(name, pending) {
  let called = false;
  m.api.connect = () => { called = true; return pending.promise; };
  if (/\sdisabled(\s|>)/.test(button('connect'))) throw new Error(name + ': Connect is disabled before click: ' + button('connect') + '; inputs=' + (main.handlers.input || []).length);
  click('connect');
  await waitFor(() => called, name + ' backend call');
  eq(name + ': spinner shown while pending', spinnerPresent(), true);
}
async function expectSettled(name, needle) {
  await waitFor(() => main._html.includes(needle), name + ' settlement');
  eq(name + ': spinner removed', spinnerPresent(), false);
}
input('f-server', 'fb.example');
input('f-export', '/data');
input('f-uid', '1000');
input('f-gid', '1000');
{
  const pending = deferred();
  const realListDir = m.api.listDir;
  m.api.listDir = () => new Promise(() => {}); // keep listing busy from masking a Connect leak
  await startDeferredConnect('success', pending);
  pending.resolve({ root: '/data', warnings: [], gen: 1, identity: 'uid 1000' });
  await expectSettled('success', 'Build the spec');
  m.api.listDir = realListDir;
}
{
  click('back', { step: 'connect' });
  const pending = deferred();
  await startDeferredConnect('failure', pending);
  pending.reject(new Error('Connect failed'));
  await expectSettled('failure', 'Back to Connect');
  click('dismiss-error');
}
{
  const pending = deferred();
  await startDeferredConnect('cancel', pending);
  const cancelled = new Error('Connect cancelled');
  cancelled.name = 'AbortError';
  pending.reject(cancelled);
  await expectSettled('cancel', 'Back to Connect');
  click('dismiss-error');
}
{
  const pending = deferred();
  await startDeferredConnect('detach', pending);
  await m.api.mockEmitSessionLost({ reason: 'Connect cancelled: session detached' });
  await waitFor(() => main._html.includes('Connect to your FlashBlade'), 'detach screen');
  eq('detach: spinner removed before promise settles', spinnerPresent(), false);
  eq('detach: Connect controls unlock', /\sdisabled(\s|>)/.test(button('connect')), false);
  pending.reject(new Error('detached request ended'));
  await new Promise((resolve) => setTimeout(resolve, 20));
  eq('detach settlement: stale error stays silent', main._html.includes('detached request ended'), false);
  eq('detach settlement: spinner stays removed', spinnerPresent(), false);
}
{
  const first = deferred();
  await startDeferredConnect('overlap first', first);
  await m.api.mockEmitSessionLost({ reason: 'first connection detached' });
  await waitFor(() => !/\sdisabled(\s|>)/.test(button('connect')), 'overlap first detach unlock');
  const second = deferred();
  await startDeferredConnect('overlap second', second);
  first.reject(new Error('first attempt must stay silent'));
  await new Promise((resolve) => setTimeout(resolve, 20));
  eq('overlap: first settlement keeps second spinner', spinnerPresent(), true);
  eq('overlap: first settlement shows no error', main._html.includes('first attempt must stay silent'), false);
  eq('overlap: first settlement keeps second controls locked', /\sdisabled(\s|>)/.test(button('connect')), true);
  second.resolve({ root: '/data', warnings: [], gen: 2, identity: 'uid 1000' });
  await expectSettled('overlap second settlement', 'Build the spec');
  click('back', { step: 'connect' });
}
{
  const pending = deferred();
  await startDeferredConnect('idle', pending);
  await m.api.listDir('/data'); // an unrelated backend busy transition
  eq('idle: unrelated event keeps owning attempt spinner', spinnerPresent(), true);
  pending.reject(new Error('idle-path request ended'));
  await expectSettled('idle settlement', 'Back to Connect');
}
let failed = 0;
for (const [name, got, want] of cases) {
  if (got !== want) { failed++; console.error(name + ': got ' + got + ', want ' + want); }
}
if (failed) process.exit(1);
console.log('ok');
process.exit(0);
`, apiURL, appURL)
	runNodeDriver(t, "connect_busy.mjs", driver)
}
