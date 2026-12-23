package main

import (
	"fmt"
	"strings"
	"testing"
)

// TestFrontendRenderKeepUnit drives the render-state boundary with a small
// destructive fake DOM. Nodes replaced between capture and restore have new
// identities, exactly as they do after innerHTML. Only focus, caret, scroll,
// disclosure state and explicit reveal calls are modeled.
func TestFrontendRenderKeepUnit(t *testing.T) {
	url := frontendModuleURL(t, "renderkeep.mjs")
	driver := fmt.Sprintf(nodeHarness+`
import { captureRenderState, restoreRenderState, renderScreenKey } from %q;

function node(id, extra) {
  return Object.assign({
    id,
    attrs: {},
    value: '',
    selectionStart: 0,
    selectionEnd: 0,
    selectionDirection: 'none',
    scrollTop: 0,
    focusCalls: [],
    revealCalls: [],
    disabled: false,
    hidden: false,
    tagName: 'BUTTON',
    parentElement: null,
    closedDetails: null,
    classList: { contains: (name) => !!(extra && extra.selected && name === 'is-selected') },
    focus(options) {
      this.focusCalls.push(options);
      if (this.disabled || this.hidden) return false;
      const closed = this.closest('details:not([open])');
      if (closed && !(this.tagName === 'SUMMARY' && this.parentElement === closed)) return false;
      doc.activeElement = this;
      return true;
    },
    setSelectionRange(start, end, direction) {
      this.selectionStart = start;
      this.selectionEnd = end;
      this.selectionDirection = direction;
      this.sel = [start, end, direction];
    },
    scrollIntoView(options) { this.revealCalls.push(options); },
    getAttribute(name) {
      if (name === 'data-keep') return this.keep || null;
      if (name === 'data-scroll') return this.scrollName || null;
      if (name === 'data-focus-pane') return this.pane || null;
      return this.attrs[name] || null;
    },
    setAttribute(name, value) { this.attrs[name] = value; if (name === 'open') this.open = true; },
    removeAttribute(name) { delete this.attrs[name]; if (name === 'open') this.open = false; },
    closest(selector) {
      if (selector === '[data-focus-pane]' && this.pane) return this;
      if (selector === '[data-scroll]' && this.scrollName) return this;
      if (selector === 'details:not([open])') return this.closedDetails;
      if (selector === '[data-action]' && this.action) return this;
      if (selector === 'details:not([open])') return this.closedDetails;
      return null;
    },
  }, extra || {});
}
function root(nodes, panes, disclosures) {
  return {
    nodes,
    panes,
    disclosures,
    contains(n) { return nodes.includes(n) || panes.includes(n) || disclosures.includes(n); },
    querySelectorAll(selector) {
      if (selector === '[data-scroll]') return panes;
      if (selector === 'details[data-keep]:not([data-logs])') return disclosures;
      if (selector === '[data-action="tree-select"]') return nodes.filter((n) => n.action === 'tree-select');
      return nodes.filter((n) => !n.disabled && (n.control || n.summary));
    },
    querySelector(selector) {
      if (selector === '[tabindex="-1"]') return nodes.find((n) => n.programmatic) || null;
      return this.querySelectorAll(selector)[0] || null;
    },
  };
}
const win = {
  pageXOffset: 0,
  pageYOffset: 125,
  scrollCalls: [],
  scrollTo(x, y) { this.scrollCalls.push([x, y]); this.pageXOffset = x; this.pageYOffset = y; },
};
const doc = {
  activeElement: null,
  defaultView: win,
  roots: [],
  getElementById(id) {
    for (const r of this.roots) {
      const found = r.nodes.find((n) => n.id === id);
      if (found) return found;
    }
    return null;
  },
};

// Same-screen replacement: every interaction dimension has a fresh node.
const oldField = node('editor', { control: true, pane: 'tree', value: 'typed', });
oldField.setSelectionRange(1, 3, 'backward');
const oldTree = node('', { scrollName: 'tree', scrollTop: 80 });
const oldOther = node('', { scrollName: 'other', scrollTop: 240 });
const oldRaw = node('', { keep: 'raw-acl:/data/a', open: true });
const beforeRoots = [root([oldField], [oldTree, oldOther], [oldRaw]), root([], [], [])];
doc.roots = beforeRoots;
doc.activeElement = oldField;
const snap = captureRenderState(beforeRoots, doc);

const newField = node('editor', { control: true, pane: 'tree', value: 'x' });
const newTree = node('', { scrollName: 'tree' });
const newOther = node('', { scrollName: 'other' });
const newRawA = node('', { keep: 'raw-acl:/data/a', open: false });
const newRawB = node('', { keep: 'raw-acl:/data/b', open: false });
const selected = node('row-a', { control: true, action: 'tree-select', selected: true, pane: 'tree', scrollTop: 0 });
const heading = node('screen-heading', { programmatic: true });
const afterRoots = [root([newField, selected, heading], [newTree, newOther], [newRawA, newRawB]), root([], [], [])];
doc.roots = afterRoots;
doc.activeElement = null;
restoreRenderState(snap, afterRoots, doc, { screenChanged: false });
eq('same control keeps focus', doc.activeElement, newField);
eq('rendered value is authoritative over the old DOM value', newField.value, 'x');
eq('selection is clamped to the rendered value', newField.sel, [1, 1, 'backward']);
eq('each pane restores scroll by name', [newTree.scrollTop, newOther.scrollTop], [80, 240]);
eq('window scroll restored explicitly', win.scrollCalls.at(-1), [0, 125]);
ok('Raw ACL for the same path stays open', newRawA.open);
ok('Raw ACL for another path stays closed', !newRawB.open);
ok('focus restoration never scrolls', newField.focusCalls.every((options) => options && options.preventScroll === true));
restoreRenderState(snap, afterRoots, doc, { screenChanged: true, viewChanged: true });
eq('screen transition beats same-screen fallback targets', doc.activeElement, heading);

// Heading focus belongs to a screen-key transition, not to every redraw.
const blankRoots = [root([heading], [], []), root([], [], [])];
doc.roots = blankRoots;
doc.activeElement = null;
const blank = captureRenderState(blankRoots, doc);
heading.focusCalls = [];
restoreRenderState(blank, blankRoots, doc, { screenChanged: false });
eq('same screen does not focus heading', heading.focusCalls.length, 0);
restoreRenderState(blank, blankRoots, doc, { screenChanged: true, viewChanged: true });
eq('screen transition focuses heading once', heading.focusCalls.length, 1);

// Only dialog changes retain main/window scroll. A real view change starts
// with rendered scroll positions and lets heading focus reveal the heading.
newTree.scrollTop = 0;
newOther.scrollTop = 0;
const scrollCallsBeforeView = win.scrollCalls.length;
heading.focusCalls = [];
doc.activeElement = null;
restoreRenderState(snap, afterRoots, doc, { screenChanged: true, viewChanged: true });
eq('view change does not restore old pane scroll', [newTree.scrollTop, newOther.scrollTop], [0, 0]);
eq('view change does not restore old window scroll', win.scrollCalls.length, scrollCallsBeforeView);
eq('view-change heading focus may scroll', heading.focusCalls.at(-1), undefined);
newTree.scrollTop = 0;
newOther.scrollTop = 0;
heading.focusCalls = [];
doc.activeElement = null;
restoreRenderState(snap, afterRoots, doc, { screenChanged: true, viewChanged: false });
eq('dialog transition keeps main pane scroll', [newTree.scrollTop, newOther.scrollTop], [80, 240]);
ok('dialog transition keeps focus non-scrolling', heading.focusCalls.at(-1).preventScroll === true);

// Missing focused node: selected row wins, then a control in the same pane,
// then the heading. Every branch uses preventScroll.
function vanished_case(mode, pane) {
  const old = node('gone', { control: true, pane: pane || 'editors' });
  const rs = [root([old], [], []), root([], [], [])];
  doc.roots = rs;
  doc.activeElement = old;
  const state = captureRenderState(rs, doc);
  const h = node('screen-heading', { programmatic: true });
  const row = node('row-selected', { control: true, action: 'tree-select', selected: true, pane: 'build-tree' });
  const near = node('near', { control: true, pane: pane || 'editors' });
  const elsewhere = node('elsewhere', { control: true, pane: 'other' });
  const nodes = mode === 'selected' ? [h, row, near, elsewhere] : mode === 'pane' ? [h, near, elsewhere] : [h, elsewhere];
  const next = [root(nodes, [], []), root([], [], [])];
  doc.roots = next;
  doc.activeElement = null;
  restoreRenderState(state, next, doc, { screenChanged: false });
  return { active: doc.activeElement, h, row, near };
}
const selectedFallback = vanished_case('selected', 'build-tree');
eq('vanished Build-tree control falls back to selected row', selectedFallback.active, selectedFallback.row);
const nonTreeSelected = vanished_case('selected');
eq('selected row is not a fallback outside the Build tree', nonTreeSelected.active, nonTreeSelected.near);
const paneFallback = vanished_case('pane');
eq('then falls back within the same pane', paneFallback.active, paneFallback.near);
const headingFallback = vanished_case('heading');
eq('final fallback is the heading', headingFallback.active, headingFallback.h);
ok('fallback focus never scrolls', headingFallback.h.focusCalls[0].preventScroll === true);

for (const mode of ['disabled', 'hidden', 'closed-details']) {
  const old = node('field', { control: true, pane: 'editors' });
  const rs = [root([old], [], []), root([], [], [])];
  doc.roots = rs;
  doc.activeElement = old;
  const state = captureRenderState(rs, doc);
  const closed = node('', { open: false });
  const replacement = node('field', {
    control: true,
    pane: 'editors',
    disabled: mode === 'disabled',
    hidden: mode === 'hidden',
    closedDetails: mode === 'closed-details' ? closed : null,
  });
  const near = node('near', { control: true, pane: 'editors' });
  const next = [root([replacement, near], [], []), root([], [], [])];
  doc.roots = next;
  doc.activeElement = null;
  restoreRenderState(state, next, doc, { screenChanged: false });
  eq(mode + ' target is rejected in favor of a visible pane control', doc.activeElement, near);
}

// Each Build action keeps focus by stable id after its checked text redraws.
// If that action becomes disabled, focus stays inside the object pane.
for (const id of ['use-as-test-folder', 'use-as-folder-example', 'use-as-file-example']) {
  const oldAction = node(id, { control: true, pane: 'build-object' });
  const oldRoots = [root([oldAction], [], []), root([], [], [])];
  doc.roots = oldRoots;
  doc.activeElement = oldAction;
  const actionSnapshot = captureRenderState(oldRoots, doc);
  const checkedAction = node(id, { control: true, pane: 'build-object', checked: true });
  const checkedRoots = [root([checkedAction], [], []), root([], [], [])];
  doc.roots = checkedRoots;
  doc.activeElement = null;
  restoreRenderState(actionSnapshot, checkedRoots, doc, { screenChanged: false });
  eq(id + ' checked redraw preserves focus', doc.activeElement, checkedAction);

  const disabledAction = node(id, { control: true, pane: 'build-object', disabled: true });
  const paneFallback = node('object-pane-fallback', { control: true, pane: 'build-object' });
  const disabledRoots = [root([disabledAction, paneFallback], [], []), root([], [], [])];
  doc.roots = disabledRoots;
  doc.activeElement = null;
  restoreRenderState(actionSnapshot, disabledRoots, doc, { screenChanged: false });
  eq(id + ' disabled redraw falls back within its pane', doc.activeElement, paneFallback);
}
{
  const oldSummary = node('logs-summary', { summary: true, tagName: 'SUMMARY', pane: 'sections' });
  const rs = [root([oldSummary], [], []), root([], [], [])];
  doc.roots = rs;
  doc.activeElement = oldSummary;
  const state = captureRenderState(rs, doc);
  const closed = node('', { open: false });
  const summary = node('logs-summary', { summary: true, tagName: 'SUMMARY', pane: 'sections', closedDetails: closed, parentElement: closed });
  const next = [root([summary], [], []), root([], [], [])];
  doc.roots = next;
  doc.activeElement = null;
  restoreRenderState(state, next, doc, { screenChanged: false });
  eq('closed disclosure summary remains a valid focus target', doc.activeElement, summary);
}

// Reveal is an explicit one-shot request on the selected row.
const revealRoots = [root([selected, heading], [], []), root([], [], [])];
doc.roots = revealRoots;
doc.activeElement = null;
const revealSnap = captureRenderState(revealRoots, doc);
restoreRenderState(revealSnap, revealRoots, doc, { screenChanged: false, revealSelected: false });
eq('unrelated redraw does not reveal selection', selected.revealCalls.length, 0);
restoreRenderState(revealSnap, revealRoots, doc, { screenChanged: false, revealSelected: true });
eq('requested reveal uses nearest block', selected.revealCalls, [{ block: 'nearest' }]);

// A reveal owns its pane and the window viewport. The second scroll pass may
// repair unrelated panes only; restoring the old window offset undoes reveal.
const oldRevealRow = node('reveal-row', { selected: true, action: 'tree-select', scrollName: 'build-tree' });
const oldRevealPane = node('', { scrollName: 'build-tree', scrollTop: 40 });
const oldUnrelatedPane = node('', { scrollName: 'build-sections', scrollTop: 90 });
const revealBefore = [root([oldRevealRow], [oldRevealPane, oldUnrelatedPane], []), root([], [], [])];
doc.roots = revealBefore;
doc.activeElement = null;
const viewportSnapshot = captureRenderState(revealBefore, doc);
const newRevealRow = node('reveal-row', { selected: true, action: 'tree-select', scrollName: 'build-tree' });
const newRevealPane = node('', { scrollName: 'build-tree', scrollTop: 0 });
const newUnrelatedPane = node('', { scrollName: 'build-sections', scrollTop: 0 });
const revealAfter = [root([newRevealRow], [newRevealPane, newUnrelatedPane], []), root([], [], [])];
doc.roots = revealAfter;
win.scrollCalls = [];
restoreRenderState(viewportSnapshot, revealAfter, doc, { screenChanged: false, revealSelected: false });
eq('no reveal still restores the old window offset', win.scrollCalls.at(-1), [0, 125]);
newRevealPane.scrollTop = 0;
newUnrelatedPane.scrollTop = 0;
newRevealRow.scrollIntoView = (options) => {
  newRevealRow.revealCalls.push(options);
  newRevealPane.scrollTop = 5;
};
win.scrollCalls = [];
restoreRenderState(viewportSnapshot, revealAfter, doc, { screenChanged: false, revealSelected: true });
eq('reveal keeps its own pane position', newRevealPane.scrollTop, 5);
eq('reveal still repairs unrelated pane scroll', newUnrelatedPane.scrollTop, 90);
eq('second pass does not restore the old window offset after reveal', win.scrollCalls, [[0, 125]]);

// The screen key includes each mode that changes its focus destination.
const keyBase = { flow: { current: 'build' }, scanEdit: false, applySub: 'summary', err: null, dialog: null };
eq('same logical screen has the same key', renderScreenKey(keyBase), renderScreenKey({ ...keyBase, busyPhase: 'listing' }));
for (const changed of [
  { ...keyBase, flow: { current: 'scan' } },
  { ...keyBase, scanEdit: true },
  { ...keyBase, applySub: 'confirm' },
  { ...keyBase, err: { stage: 'build' } },
  { ...keyBase, dialog: { tree: true, field: 'f-folder', kind: 'folder', root: '/data' } },
]) {
  ok('screen mode changes key: ' + JSON.stringify(changed), renderScreenKey(changed) !== renderScreenKey(keyBase));
}
report();
`, url)
	runNodeDriver(t, "render_keep_unit.mjs", driver)
}

func TestFrontendSameScreenRenderState(t *testing.T) {
	runReviewDriver(t, "same_screen_render_state.mjs", `
await connectJourney();
input('test-folder', '/data/scratch');
const field = main.querySelector('[id="test-folder"]');
field.value = '/data/scratch';
field.focus();
field.setSelectionRange(2, 6, 'backward');
const pane = main.querySelector('[data-scroll="build-tree"]');
ok('Build tree has a named scroll key', !!pane);
if (pane) pane.scrollTop = 170;
click('tree-toggle', { path: '/data/ediscovery' });
await sleep(30);
eq('same-screen data redraw keeps focus', document.activeElement && document.activeElement.id, 'test-folder');
const kept = document.activeElement;
eq('same-screen redraw keeps full caret selection', kept && kept.sel, [2, 6, 'backward']);
const newPane = main.querySelector('[data-scroll="build-tree"]');
eq('same-screen redraw keeps pane scroll', newPane && newPane.scrollTop, 170);
has('typed field text remains rendered', 'value="/data/scratch"');
`)
}

func TestFrontendBuildFilterMiddleEditKeepsCaret(t *testing.T) {
	runReviewDriver(t, "build_filter_middle_caret.mjs", `
await connectJourney();
const field = main.querySelector('[id="build-tree-filter"]');
field.value = 'abcd';
field.focus();
field.setSelectionRange(2, 2, 'backward');
field.value = 'abXcd';
field.setSelectionRange(3, 3, 'backward');
fire(field, { type: 'input' });
const kept = document.activeElement;
eq('Build filter keeps the middle-edit caret and direction', kept && [kept.id, kept.value, kept.selectionStart, kept.selectionEnd, kept.selectionDirection], ['build-tree-filter', 'abXcd', 3, 3, 'backward']);
`)
}

func TestFrontendDialogFilterMiddleEditKeepsCaret(t *testing.T) {
	runReviewDriver(t, "dialog_filter_middle_caret.mjs", `
await connectJourney();
await markExamplesJourney();
click('use-spec');
await waitForHtml('Folder to repair', 'Scan ready');
click('browse-tree');
await waitForHtml('data-action="tree-select" data-kind=', 'dialog listing');
const field = dialog.querySelector('[id="tree-filter"]');
field.value = 'abcd';
field.focus();
field.setSelectionRange(2, 2, 'backward');
field.value = 'abXcd';
field.setSelectionRange(3, 3, 'backward');
fire(field, { type: 'input' });
const kept = document.activeElement;
eq('dialog filter keeps the middle-edit caret and direction', kept && [kept.id, kept.value, kept.selectionStart, kept.selectionEnd, kept.selectionDirection], ['tree-filter', 'abXcd', 3, 3, 'backward']);
`)
}

func TestFrontendSelectedRowReveal(t *testing.T) {
	runReviewDriver(t, "selected_row_reveal.mjs", `
await connectJourney();
await proveJourney();
click('tree-select', { path: '/data/templates', isdir: '1' });
let row = findControl(main, 'tree-select', { path: '/data/templates' });
eq('row click reveals the selected row once', row && row.revealCalls, [{ block: 'nearest' }]);
await waitForHtml('Owner id: 1000', 'selection read completed');
row = findControl(main, 'tree-select', { path: '/data/templates' });
eq('the read reply does not reveal again', revealLog, [{ block: 'nearest' }]);
input('build-tree-path', '/data/projects');
click('tree-open');
row = findControl(main, 'tree-select', { path: '/data/projects' });
eq('Open also reveals its selected row', row && row.revealCalls, [{ block: 'nearest' }]);
`)
}

func TestFrontendBuildSectionsScrollSurvivesSelection(t *testing.T) {
	runReviewDriver(t, "build_sections_scroll_selection.mjs", `
await connectJourney();
await proveJourney();
const sections = main.querySelector('[data-scroll="build-sections"]');
const tree = main.querySelector('[data-scroll="build-tree"]');
const object = main.querySelector('[data-scroll="build-object"]');
ok('Build sections has a named scroll container', !!sections);
sections.scrollTop = 230;
tree.scrollTop = 40;
object.scrollTop = 70;
// Native reveal moves the selected row's scroller to keep that row visible;
// the same pass must repair unrelated panes without undoing this new position.
const originalReveal = ProxyEl.prototype.scrollIntoView;
ProxyEl.prototype.scrollIntoView = function(options) {
  const currentTree = main.querySelector('[data-scroll="build-tree"]');
  const currentSections = main.querySelector('[data-scroll="build-sections"]');
  if (currentTree) currentTree.scrollTop = 120;
  if (currentSections) currentSections.scrollTop = 0;
  originalReveal.call(this, options);
};
click('tree-select', { path: '/data/templates', isdir: '1' });
let keptTree = main.querySelector('[data-scroll="build-tree"]');
let keptSections = main.querySelector('[data-scroll="build-sections"]');
let keptObject = main.querySelector('[data-scroll="build-object"]');
eq('selected-row reveal keeps the new tree position', keptTree && keptTree.scrollTop, 120);
eq('selected-row reveal restores the sections pane', keptSections && keptSections.scrollTop, 230);
eq('selected-row reveal restores the object pane', keptObject && keptObject.scrollTop, 70);
await waitForHtml('Owner id: 1000', 'selection read completed');
keptTree = main.querySelector('[data-scroll="build-tree"]');
keptSections = main.querySelector('[data-scroll="build-sections"]');
keptObject = main.querySelector('[data-scroll="build-object"]');
eq('no-reveal redraw keeps every saved tree position', keptTree && keptTree.scrollTop, 120);
eq('no-reveal redraw keeps every saved sections position', keptSections && keptSections.scrollTop, 230);
eq('no-reveal redraw keeps every saved object position', keptObject && keptObject.scrollTop, 70);
`)
}

func TestFrontendBusyPhasePaints(t *testing.T) {
	runReviewDriver(t, "busy_phase_paints.mjs", `
await connectJourney();
const htmlAccessor = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(main), 'innerHTML');
let paints = 0;
Object.defineProperty(main, 'innerHTML', {
  configurable: true,
  get() { return htmlAccessor.get.call(this); },
  set(value) { paints++; htmlAccessor.set.call(this, value); },
});
const request = m.api.listDir('/data', 500);
eq('listing busy phase does not repaint', paints, 0);
await request;
eq('busy clear after listing does not repaint', paints, 0);
`)
}

func TestFrontendLogsToggleAlreadyOpen(t *testing.T) {
	runReviewDriver(t, "logs_toggle_already_open.mjs", `
await connectJourney();
let calls = 0;
const originalLogs = m.api.logs;
m.api.logs = () => { calls++; return originalLogs(); };
const opened = main.querySelector('[data-logs]');
opened.dataset.logs = '';
opened.setAttribute('open', '');
fire(opened, { type: 'toggle', bubbles: false });
await sleep(100);
eq('closed-to-open fetches once', calls, 1);
const recreated = main.querySelector('[data-logs]');
ok('recreated disclosure is open', recreated && recreated.open);
recreated.dataset.logs = '';
fire(recreated, { type: 'toggle', bubbles: false });
await sleep(100);
eq('toggle on an already-open disclosure does not refetch', calls, 1);
`)
}

func TestFrontendExcludesEditRenderState(t *testing.T) {
	runReviewDriver(t, "excludes_edit_render_state.mjs", `
await connectJourney();
await markExamplesJourney();
click('use-spec');
await waitForHtml('Folder to repair', 'ready for excludes edit');
const htmlAccessor = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(main), 'innerHTML');
let paints = 0;
Object.defineProperty(main, 'innerHTML', {
  configurable: true,
  get() { return htmlAccessor.get.call(this); },
  set(value) { paints++; htmlAccessor.set.call(this, value); },
});
const field = main.querySelector('[id="excludes-text"]');
field.value = 'one\ntwo';
field.focus();
field.setSelectionRange(1, 4, 'forward');
fire(field, { type: 'input' });
eq('unchanged ready view keeps excludes mounted without repaint', paints, 0);
eq('ready excludes edit keeps focus', document.activeElement && document.activeElement.id, 'excludes-text');
eq('ready excludes edit keeps caret', document.activeElement && document.activeElement.sel, [1, 4, 'forward']);
`)
}

func TestFrontendExcludesResultTypingAndComposition(t *testing.T) {
	runReviewDriver(t, "excludes_result_typing_composition.mjs", `
await connectJourney();
await markExamplesJourney();
click('use-spec');
await waitForHtml('Folder to repair', 'folder ready');
input('f-folder', '/data/projects');
const originalStart = m.api.startScan;
const scanRequests = [];
m.api.startScan = (req) => { scanRequests.push(req); return originalStart(req); };
let completed = new Promise((resolve) => m.onScanDone(resolve));
click('start-scan');
await completed;
await waitForHtml('Some objects differ', 'result ready for excludes');
let disclosure = main.querySelector('details[data-keep]');
disclosure.setAttribute('open', '');
const htmlAccessor = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(main), 'innerHTML');
let paints = 0;
Object.defineProperty(main, 'innerHTML', {
  configurable: true,
  get() { return htmlAccessor.get.call(this); },
  set(value) { paints++; htmlAccessor.set.call(this, value); },
});
let field = main.querySelector('[id="excludes-text"]');
field.focus();
field.value = 'a';
field.setSelectionRange(1, 1);
fire(field, { type: 'input' });
eq('first result edit does not repaint during input', paints, 0);
await sleep(1);
eq('next timer turn performs the one structural repaint', paints, 1);
disclosure = main.querySelector('details[data-keep]');
ok('stable Scan disclosure stays open', disclosure && disclosure.open);
eq('first result keystroke keeps focus', document.activeElement && document.activeElement.id, 'excludes-text');
field = main.querySelector('[id="excludes-text"]');
field.focus();
field.value = 'ab';
field.setSelectionRange(2, 2);
fire(field, { type: 'input' });
eq('second keystroke keeps the ready view mounted', paints, 1);
eq('second keystroke keeps focus and caret', document.activeElement && [document.activeElement.id, document.activeElement.sel], ['excludes-text', [2, 2, 'none']]);
completed = new Promise((resolve) => m.onScanDone(resolve));
click('start-scan');
eq('both consecutive keystrokes reached the scan model', scanRequests.at(-1) && scanRequests.at(-1).excludes, ['ab']);
await completed;
await waitForHtml('Some objects differ', 'second result for composition');
disclosure = main.querySelector('details[data-keep]');
disclosure.setAttribute('open', '');
field = main.querySelector('[id="excludes-text"]');
field.focus();
paints = 0;
fire(field, { type: 'compositionstart' });
field.value = 'ime';
field.setSelectionRange(3, 3);
fire(field, { type: 'input' });
eq('composition input does not repaint', paints, 0);
fire(field, { type: 'compositionend' });
await sleep(1);
eq('composition end repaints once on the next timer turn', paints, 1);
eq('composition end restores focus and caret', document.activeElement && [document.activeElement.id, document.activeElement.sel], ['excludes-text', [3, 3, 'none']]);
`)
}

func TestFrontendConnectingSpinnerPaints(t *testing.T) {
	runReviewDriver(t, "connecting_spinner_paints.mjs", `
await connectJourney();
click('back', { step: 'connect' });
const htmlAccessor = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(main), 'innerHTML');
let paints = 0;
Object.defineProperty(main, 'innerHTML', {
  configurable: true,
  get() { return htmlAccessor.get.call(this); },
  set(value) { paints++; htmlAccessor.set.call(this, value); },
});
click('connect');
eq('one paint when projected spinner becomes active', paints, 1);
await waitForHtml('Build the spec', 'connect settled');
eq('view settlement plus spinner clear adds two paints', paints, 3);
`)
}

func TestFrontendLogsEscapeCloseDuringFetch(t *testing.T) {
	runReviewDriver(t, "logs_escape_close_during_fetch.mjs", `
await connectJourney();
const replies = [];
m.api.logs = () => new Promise((resolve) => replies.push(resolve));
let disclosure = main.querySelector('[data-logs]');
disclosure.dataset.logs = '';
disclosure.setAttribute('open', '');
fire(disclosure, { type: 'toggle', bubbles: false });
eq('initial open starts one fetch', replies.length, 1);
fire(docRoot, { type: 'keydown', key: 'Escape' });
disclosure = main.querySelector('[data-logs]');
disclosure.dataset.logs = '';
disclosure.setAttribute('open', '');
fire(disclosure, { type: 'toggle', bubbles: false });
eq('reopen after Escape during fetch starts a fresh fetch', replies.length, 2);
if (replies[1]) replies[1](['new lines']);
await sleep(20);
has('fresh response is shown', 'new lines');
if (replies[0]) replies[0](['stale lines']);
await sleep(20);
lacks('closed request cannot overwrite the fresh response', 'stale lines');
`)
}

func TestFrontendRawACLOpenSurvivesRedraw(t *testing.T) {
	runReviewDriver(t, "raw_acl_open_survives_redraw.mjs", `
await connectJourney();
await proveJourney();
click('tree-select', { path: '/data/templates', isdir: '1' });
await waitForHtml('Owner id: 1000', 'ACL panel');
let raw = main.querySelector('[data-keep="raw-acl:/data/templates"]');
raw.setAttribute('open', '');
click('tree-toggle', { path: '/data/ediscovery' });
await sleep(20);
raw = main.querySelector('[data-keep="raw-acl:/data/templates"]');
ok('Raw ACL stays open through redraw with getter-only fake open state', raw && raw.open);
`)
}

func TestFrontendDialogTreeClickFocus(t *testing.T) {
	runReviewDriver(t, "dialog_tree_click_focus.mjs", `
await connectJourney();
await markExamplesJourney();
click('use-spec');
await waitForHtml('Folder to repair', 'folder screen');
click('browse-tree');
await waitForHtml('data-action="tree-select" data-kind=', 'dialog listing');
click('tree-select', { path: '/data/ediscovery', isdir: '1' });
eq('tree-select click preserves focus without a focusin event', document.activeElement && document.activeElement.id, 'row-%2Fdata%2Fediscovery');
`)
}

func TestFrontendRovingTabindexMarkup(t *testing.T) {
	url := frontendModuleURL(t, "screens.mjs")
	driver := fmt.Sprintf(nodeHarness+`
import { renderBuild, renderTreeDialog } from %q;
const tree = {
  root: '/data', path: '/data/b', pathIsDir: true, kind: 'folder', filter: '', filterAt: '/data',
  nodes: { '/data': { expanded: true, loading: false, error: '', truncated: false, entries: [
    { name: 'a', isDir: true, isSymlink: false, path: '/data/a' },
    { name: 'b', isDir: true, isSymlink: false, path: '/data/b' },
  ] } },
};
const buildHtml = renderBuild({ tree, browse: {} });
const buildNames = [...buildHtml.matchAll(/<button\b[^>]*class="browerow__name[^>]*>/g)].map((m) => m[0]);
eq('Build tree has exactly one active name button', buildNames.filter((tag) => /tabindex="0"/.test(tag)).length, 1);
eq('Build tree removes other names from Tab order', buildNames.filter((tag) => /tabindex="-1"/.test(tag)).length, buildNames.length - 1);
ok('Build selected row owns the zero stop', /id="row-%%2Fdata%%2Fb"[^>]*tabindex="0"/.test(buildHtml));
eq('Build only active twist stays tabbable', (buildHtml.match(/browerow__twist"[^>]*tabindex="0"/g) || []).length, 1);
const rowLines = [...buildHtml.matchAll(/<div class="browerow__line">([\s\S]*?)<\/div>/g)].map((match) => match[1]);
eq('Build rows contain only name and twist buttons', rowLines.map((line) => (line.match(/<button\b/g) || []).length), [2, 2]);
const dialogHtml = renderTreeDialog(tree);
const dialogNames = [...dialogHtml.matchAll(/<button\b[^>]*class="browerow__name[^>]*>/g)].map((m) => m[0]);
eq('dialog keeps every enabled row tabbable', dialogNames.filter((tag) => !/tabindex=/.test(tag)).length, dialogNames.length);
eq('dialog keeps every twist tabbable', (dialogHtml.match(/browerow__twist"[^>]*tabindex=/g) || []).length, 0);
const symlinkTree = {
  ...tree,
  path: '/data/link',
  nodes: { '/data': { expanded: true, entries: [
    { name: 'link', isDir: false, isSymlink: true, path: '/data/link' },
    { name: 'b', isDir: true, isSymlink: false, path: '/data/b' },
  ] } },
};
const enabledHtml = renderBuild({ tree: symlinkTree, browse: {} });
ok('active row skips a selected symlink for the first enabled row', /id="row-%%2Fdata%%2Fb"[^>]*tabindex="0"/.test(enabledHtml));
eq('a tree with one enabled row still has one active stop', (enabledHtml.match(/browerow__name[^>]*tabindex="0"/g) || []).length, 1);
report();
`, url)
	runNodeDriver(t, "roving_tabindex_markup.mjs", driver)
}

func TestFrontendRawACLDisclosureKey(t *testing.T) {
	url := frontendModuleURL(t, "screens.mjs")
	driver := fmt.Sprintf(nodeHarness+`
import { renderBuild } from %q;
function rawFor(path) {
  return renderBuild({
    tree: { root: '/data', path: '', nodes: { '/data': { entries: [], expanded: true } } },
    browse: { proof: { state: 'proven', dir: '/data' }, selected: { path, kind: 'file' }, panel: { path, kind: 'file', dacl: [], sacl: [], owner: null } },
  });
}
ok('Raw ACL disclosure is keyed by selected path', rawFor('/data/a').includes('data-keep="raw-acl:/data/a"'));
ok('a different object gets a different Raw ACL key', rawFor('/data/b').includes('data-keep="raw-acl:/data/b"'));
report();
`, url)
	runNodeDriver(t, "raw_acl_disclosure_key.mjs", driver)
}

func TestFrontendStableDisclosureFocusMarkup(t *testing.T) {
	url := frontendModuleURL(t, "screens.mjs")
	driver := fmt.Sprintf(nodeHarness+`
import { renderScan, renderBrowseDialog } from %q;
const result = renderScan({ phase: 'result', target: {}, report: { verdict: 'all match', complete: true, counts: {} } });
const ready = renderScan({ phase: 'ready', target: {}, folderCheck: { ok: false, message: 'choose' } });
const resultKey = /<details class="details" data-keep="([^"]+)"/.exec(result);
const readyKey = /<details class="details" data-keep="([^"]+)"/.exec(ready);
ok('Scan result and ready disclosures both have keys', resultKey && readyKey);
eq('Scan disclosure key is stable across invalidation', resultKey && resultKey[1], readyKey && readyKey[1]);
ok('Logs summary has a stable focus id', /data-logs[^>]*>\s*<summary[^>]*id="logs-summary"/.test(ready));
ok('dialog wrapper has a stable focus id', renderBrowseDialog({ entries: [], loading: false }).includes('id="dialog-window"'));
report();
`, url)
	runNodeDriver(t, "stable_disclosure_focus_markup.mjs", driver)
}

func TestFrontendProgrammaticFocusCSS(t *testing.T) {
	css := readFrontendOrFail(t, "app.css")
	compact := strings.Join(strings.Fields(css), " ")
	for _, selector := range []string{"#screen-heading:focus", ".dialog__title:focus", ".dialog:focus"} {
		at := strings.Index(compact, selector)
		if at < 0 {
			t.Errorf("programmatic focus rule missing for %s", selector)
			continue
		}
		end := strings.Index(compact[at:], "}")
		if end < 0 || !strings.Contains(compact[at:at+end], "outline: none") {
			t.Errorf("programmatic focus rule for %s does not suppress the control focus frame", selector)
		}
	}
	if !strings.Contains(compact, ":focus-visible { outline: 3px solid") {
		t.Error("real controls lost their visible keyboard focus ring")
	}
}
