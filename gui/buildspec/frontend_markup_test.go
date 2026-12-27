package main

import (
	"fmt"
	"testing"
)

// htmlTreeBuilder is a small fragment parser for the linear-flow markup. The
// offline Go module does not provide golang.org/x/net/html. It applies the
// HTML implied-end-tag rules that can move a rendered pane out of its parent:
// a new li closes an open li, block elements close p, dd/dt close each other,
// option closes option, and table rows/cells close their predecessors. This is
// deliberately not a general HTML parser or a substitute for browser testing.
const htmlTreeBuilder = `
function parseHTML(html) {
  const root = { tag: '#root', attrs: {}, children: [], parent: null };
  const stack = [root];
  const voidTags = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr']);
  const pClosers = new Set(['address', 'article', 'aside', 'blockquote', 'details', 'dialog', 'div', 'dl', 'fieldset', 'figcaption', 'figure', 'footer', 'form', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'header', 'hgroup', 'hr', 'main', 'menu', 'nav', 'ol', 'p', 'pre', 'section', 'table', 'ul']);
  const scopeStops = new Set(['applet', 'caption', 'html', 'table', 'td', 'th', 'marquee', 'object', 'template', '#root']);
  function current() { return stack[stack.length - 1]; }
  function openIndex(tag) {
    for (let i = stack.length - 1; i > 0; i--) {
      if (scopeStops.has(stack[i].tag)) return -1;
      if (stack[i].tag === tag) return i;
    }
    return -1;
  }
  function closeAt(index) { stack.length = index; }
  function closeListItem() {
    const listItemStops = new Set([...scopeStops, 'ul', 'ol', 'menu', 'dir']);
    for (let i = stack.length - 1; i > 0; i--) {
      if (listItemStops.has(stack[i].tag)) return;
      if (stack[i].tag === 'li') { closeAt(i); return; }
    }
  }
  function closeTag(tag) {
    const index = openIndex(tag);
    if (index >= 0) closeAt(index);
  }
  function closeOneOf(tags) {
    for (let i = stack.length - 1; i > 0; i--) {
      if (scopeStops.has(stack[i].tag)) return;
      if (tags.has(stack[i].tag)) { closeAt(i); return; }
    }
  }
  for (const match of String(html).matchAll(/<!--[\s\S]*?-->|<![^>]*>|<\/?[A-Za-z][^>]*>/g)) {
    const token = match[0];
    if (token.startsWith('<!--') || token.startsWith('<!')) continue;
    const closing = token.startsWith('</');
    const nameMatch = /^<\/?\s*([^\s/>]+)/.exec(token);
    if (!nameMatch) continue;
    const tag = nameMatch[1].toLowerCase();
    if (closing) {
      if (tag === 'li') closeListItem();
      else if (tag === 'dd' || tag === 'dt') closeTag(tag);
      else if (tag === 'td' || tag === 'th') closeTag(tag);
      else closeTag(tag);
      continue;
    }
    if (tag === 'li') closeListItem();
    if (tag === 'p' || pClosers.has(tag)) closeTag('p');
    if (tag === 'dd' || tag === 'dt') closeOneOf(new Set(['dd', 'dt']));
    if (tag === 'option' && current().tag === 'option') stack.pop();
    if (tag === 'tr') closeTag('tr');
    if (tag === 'td' || tag === 'th') closeOneOf(new Set(['td', 'th']));
    const attrs = {};
    const body = token.slice(nameMatch[0].length, token.length - 1);
    for (const attr of body.matchAll(/([:\w-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/g)) {
      attrs[attr[1].toLowerCase()] = attr[2] ?? attr[3] ?? attr[4] ?? '';
    }
    const node = { tag, attrs, children: [], parent: current() };
    current().children.push(node);
    if (!voidTags.has(tag) && !token.endsWith('/>')) stack.push(node);
  }
  return root;
}
function elements(root) {
  const out = [];
  function walk(node) {
    for (const child of node.children) { out.push(child); walk(child); }
  }
  walk(root);
  return out;
}
function classes(node) { return String(node.attrs.class || '').split(/\s+/).filter(Boolean); }
function hasClass(node, name) { return classes(node).includes(name); }
function oneClass(root, name) {
  const found = elements(root).filter((node) => hasClass(node, name));
  eq('exactly one .' + name, found.length, 1);
  return found[0];
}
function ancestor(node, predicate) {
  for (let p = node && node.parent; p; p = p.parent) if (predicate(p)) return p;
  return null;
}
`

// TestFrontendBuildTreeHTMLStructure renders the real Build screen with two
// expanded directory levels and checks the tree produced by HTML's implied
// end-tag rules. A div containing bare li children closes the parent li in a
// browser; merely matching opening and closing strings misses that relocation.
func TestFrontendBuildTreeHTMLStructure(t *testing.T) {
	screensURL := frontendModuleURL(t, "screens.mjs")
	driver := fmt.Sprintf(nodeHarness+htmlTreeBuilder+`
import { renderBuild } from %q;
const tree = { root: '/data', path: '/data', nodes: {
  '/data': { expanded: true, entries: [
    { name: 'A', path: '/data/A', isDir: true },
    { name: 'root-file.txt', path: '/data/root-file.txt', isDir: false },
  ] },
  '/data/A': { expanded: true, entries: [
    { name: 'B', path: '/data/A/B', isDir: true },
    { name: 'a-file.txt', path: '/data/A/a-file.txt', isDir: false },
  ] },
  '/data/A/B': { expanded: true, entries: [
    { name: 'C', path: '/data/A/B/C', isDir: true },
    { name: 'b-file.txt', path: '/data/A/B/b-file.txt', isDir: false },
  ] },
  '/data/A/B/C': { expanded: false, entries: [] },
} };
const root = parseHTML(renderBuild({ tree, browse: {} }));
const grid = oneClass(root, 'build-grid');
ok('Build grid exists', !!grid);
if (grid) {
  eq('grid has exactly tree, object and sections element children',
    grid.children.map((node) => classes(node).find((name) => ['build-tree', 'build-object', 'build-sections'].includes(name))).sort(),
    ['build-object', 'build-sections', 'build-tree']);
  const object = oneClass(root, 'build-object');
  const sections = oneClass(root, 'build-sections');
  eq('object pane remains a direct grid child', !!(object && object.parent === grid), true);
  eq('sections remain a direct grid child', !!(sections && sections.parent === grid), true);
}
for (const li of elements(root).filter((node) => node.tag === 'li')) {
  ok('every li has a ul or ol parent', li.parent && ['ul', 'ol'].includes(li.parent.tag));
}
for (const path of ['/data/A/B', '/data/A/B/C', '/data/A/B/b-file.txt']) {
  const control = elements(root).find((node) => node.attrs['data-action'] === 'tree-select' && node.attrs['data-path'] === path);
  const li = ancestor(control, (node) => node.tag === 'li');
  const list = li && li.parent;
  ok(path + ' row is inside a nested tree ul', !!list && list.tag === 'ul' && hasClass(list, 'browlist') && hasClass(list, 'browlist--tree') && hasClass(list.parent, 'browerow__kids'));
}
report();
`, screensURL)
	runNodeDriver(t, "build_tree_html_structure.mjs", driver)
}

// TestFrontendIconViewBoxes checks the icon instances across every result and
// working screen, plus both Connect step-bar states. All sprite paths use the
// same 24-unit coordinate system declared by the icon set in index.html.
func TestFrontendIconViewBoxes(t *testing.T) {
	screensURL := frontendModuleURL(t, "screens.mjs")
	flowURL := frontendModuleURL(t, "flow.mjs")
	driver := fmt.Sprintf(nodeHarness+`
import { renderBuild, renderConnect, renderStepBar, renderScan, renderApply, renderVerify } from %q;
import { initialFlow } from %q;
const target = { server: 'fb.example', export: '/data', folder: '/data/projects' };
const tree = { root: '/data', nodes: {
  '/data': { expanded: true, entries: [{ name: 'A', path: '/data/A', isDir: true }, { name: 'file.txt', path: '/data/file.txt', isDir: false }] },
  '/data/A': { expanded: true, entries: [] },
} };
const panel = { path: '/data/A', kind: 'dir', mode: 0o770, dacl: ['A::OWNER@:r'], sacl: [], owner: { uid: '1000', gid: '100', uidState: 'ok', gidState: 'ok' } };
const matched = { verdict: 'all match', complete: true, counts: { matched: 2 } };
const screens = {
  connect: renderConnect({ server: 'fb.example', export: '/data', uid: '1000', gid: '1000', canConnect: true }),
  build: renderBuild({ tree, browse: {} }),
  'build-selected': renderBuild({ tree, browse: { selected: { path: panel.path, kind: panel.kind }, panel } }),
  scan: renderScan({ phase: 'result', target, report: { verdict: 'mismatches', complete: true, counts: { mismatched: 1 } } }),
  apply: renderApply({ phase: 'result', target, report: { verdict: 'applied', counts: { written: 1 } } }),
  verify: renderVerify({ phase: 'result', target, report: { verdict: 'mismatches', complete: true, counts: { mismatched: 1 } } }),
  done: renderVerify({ phase: 'result', target, report: matched, finished: true }),
};
const idleBar = renderStepBar(initialFlow());
const busyBar = renderStepBar(initialFlow(), { connecting: true });
screens['stepbar-idle'] = idleBar;
screens['stepbar-connecting'] = busyBar;
ok('Connect spinner appears only while busy', !idleBar.includes('steps__spinner') && busyBar.includes('steps__spinner'));
let iconCount = 0;
for (const [name, html] of Object.entries(screens)) {
  for (const match of html.matchAll(/<svg\b[^>]*\bclass="icon(?:\s[^"]*)?"[^>]*>/g)) {
    iconCount++;
    ok(name + ' icon uses the 24-unit sprite viewBox', /\bviewBox="0 0 24 24"/.test(match[0]));
  }
}
ok('fixtures rendered icons', iconCount > 0);
report();
`, screensURL, flowURL)
	runNodeDriver(t, "icon_view_boxes.mjs", driver)
}
