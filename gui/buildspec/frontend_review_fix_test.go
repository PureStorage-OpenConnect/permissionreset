package main

import (
	"fmt"
	"testing"
)

// reviewFixScreenFixtures builds a valid one-screen view with two marked
// examples. Individual tests change one captured field at a time so their
// assertions cannot pass because of an unrelated difference.
const reviewFixScreenFixtures = `
function reviewView(path, kind) {
  return {
    path, kind, mode: kind === 'dir' ? 0o770 : 0o660,
    dacl: [kind === 'dir' ? 'A:fd:OWNER@:r' : 'A::OWNER@:r'],
    sacl: [],
    owner: kind === 'dir'
      ? { uid: '1000', gid: '100', uidState: 'ok', gidState: 'ok' }
      : { uid: '', gid: '101', uidState: 'name', gidState: 'ok' },
  };
}
function reviewBrowse(dirView, fileView) {
  return {
    proof: { state: 'proven', dir: '/data/scratch', error: '', attempt: 0 },
    proofAttempt: 0, selected: null, seq: 0, panel: null, cache: {},
    examples: {
      dir: { path: dirView.path, view: dirView },
      file: { path: fileView.path, view: fileView },
    },
    staged: null, lastDir: '/data/scratch',
  };
}
function reviewBuild(dirView, fileView) {
  return {
    yaml: 'protocol: nfsv4\n', dir: dirView.path, file: fileView.path,
    dirMode: dirView.mode, fileMode: fileView.mode,
    dirAces: dirView.dacl.slice(), fileAces: fileView.dacl.slice(),
    dirSacl: dirView.sacl.slice(), fileSacl: fileView.sacl.slice(),
    dirOwner: { ...dirView.owner }, fileOwner: { ...fileView.owner },
    daclOnly: true, refusal: '', error: '',
  };
}
function reviewVm(browse) {
  const tree = { root: '/data', path: '/data', nodes: {
    '/data': { entries: [], expanded: true, loading: false },
  } };
  return { browse, tree, testFolderInput: '/data/scratch' };
}
function capturedBlock(html, heading) {
  const start = html.indexOf('<section class="captured-change"><h3>' + heading + '</h3>');
  if (start < 0) return '';
  return html.slice(start, html.indexOf('</section>', start) + '</section>'.length);
}
`

func TestFrontendCapturedChangeDetails(t *testing.T) {
	url := frontendModuleURL(t, "screens.mjs")
	driver := fmt.Sprintf(nodeHarness+`
import { renderBuild } from %q;
`+reviewFixScreenFixtures+`
const dir = reviewView('/data/templates', 'dir');
const file = reviewView('/data/templates/file.txt', 'file');

// An owner-only difference still names both owner and group, without
// inventing an ACE addition or removal.
{
  const built = reviewBuild(dir, file);
  built.dirOwner = { ...dir.owner, uid: '2000' };
  const browse = reviewBrowse(dir, file);
  browse.staged = built;
  const block = capturedBlock(renderBuild(reviewVm(browse)), 'Folders copy from');
  ok('owner-only change renders a block', block.length > 0);
  ok('changed owner id shown', block.includes('Owner id: 2000'));
  ok('captured group id shown too', block.includes('Group id: 100'));
  ok('owner-only change has no new ACE marker', !block.includes('new A:'));
  ok('owner-only change has no removed ACE marker', !block.includes('removed A:'));
}

// An audit-only difference displays the SACL and marks its new entry.
{
  const built = reviewBuild(dir, file);
  built.dirSacl = ['U:fdS:EVERYONE@:wadD'];
  const browse = reviewBrowse(dir, file);
  browse.staged = built;
  const block = capturedBlock(renderBuild(reviewVm(browse)), 'Folders copy from');
  ok('audit lines have their own section', block.includes('Audit entries (SACL)'));
  ok('new audit entry shown and marked', block.includes('new U:fdS:EVERYONE@:wadD'));
  ok('audit-only change does not mark the DACL', !block.includes('new A:'));
}

// Both sides of a DACL difference are visible: additions and viewed lines
// which disappeared. Comparison is against example.view, not another capture.
{
  const viewed = { ...dir, dacl: ['A:fd:OLD@:r', 'A:fd:KEEP@:r'] };
  const built = reviewBuild(viewed, file);
  built.dirAces = ['A:fd:KEEP@:r', 'A:fd:NEW@:r'];
  const browse = reviewBrowse(viewed, file);
  browse.staged = built;
  const block = capturedBlock(renderBuild(reviewVm(browse)), 'Folders copy from');
  ok('new DACL ACE marked', block.includes('new A:fd:NEW@:r'));
  ok('removed viewed DACL ACE marked', block.includes('removed A:fd:OLD@:r'));
  ok('unchanged DACL ACE not marked new', !block.includes('new A:fd:KEEP@:r'));
}

// proofEnded deliberately leaves no comparison baseline. Values are shown,
// but it is impossible to call any of them new or removed.
{
  const browse = reviewBrowse(dir, file);
  browse.examples.dir.view = null;
  browse.staged = reviewBuild(dir, file);
  const block = capturedBlock(renderBuild(reviewVm(browse)), 'Folders copy from');
  ok('proof-ended capture lists DACL', block.includes('A:fd:OWNER@:r'));
  ok('null baseline has no new markers', !block.includes('new '));
  ok('null baseline has no removed markers', !block.includes('removed '));
}
report();
`, url)
	runNodeDriver(t, "captured_change_details.mjs", driver)
}

func TestFrontendSaclRefusalAndInheritanceNote(t *testing.T) {
	url := frontendModuleURL(t, "screens.mjs")
	driver := fmt.Sprintf(nodeHarness+`
import { renderBuild } from %q;
`+reviewFixScreenFixtures+`
const dir = reviewView('/data/ediscovery/case-001', 'dir');
const file = reviewView('/data/ediscovery/case-001/exhibit.pdf', 'file');
const browse = reviewBrowse(dir, file);
browse.staged = reviewBuild(dir, file);
browse.staged.dirSacl = ['U:fdS:EVERYONE@:wadD'];
browse.staged.fileSacl = ['U:SF:EVERYONE@:rwadDxtTcCoy'];
browse.staged.error = 'These examples carry audit entries (SACL). Applying audit entries is not supported in the app yet: choose different examples, or save the spec and use the command line.';
const html = renderBuild(reviewVm(browse));
ok('SACL refusal explanation shown', html.includes('These examples carry audit (SACL) entries, which this flow cannot scan or apply.'));
ok('SACL refusal action shown', html.includes('Save the spec and use the command line, or choose different exemplars.'));
ok('SACL refusal is not mislabeled as an ordinary change', !html.includes('These permissions changed since you viewed them.'));
ok('Use This Spec remains disabled', /data-action="use-spec"[^>]*disabled/.test(html));
const refusalAt = html.indexOf('<div class="verdict verdict--bad">');
const saveAt = html.indexOf('data-action="save-spec"', refusalAt);
const beforeSave = html.slice(0, saveAt);
const lastDetailsOpen = beforeSave.lastIndexOf('<details');
const lastDetailsClose = beforeSave.lastIndexOf('</details>');
ok('Save spec for CLI is visible outside Details', refusalAt >= 0 && saveAt > refusalAt && lastDetailsClose > lastDetailsOpen && html.includes('Save spec for CLI'));

const viewed = reviewView('/data/templates/file.txt', 'file');
const panelBrowse = reviewBrowse(viewed, file);
panelBrowse.selected = { path: viewed.path, kind: viewed.kind };
panelBrowse.panel = viewed;
const panelHtml = renderBuild(reviewVm(panelBrowse));
ok('ACL view retains SMB-only inheritance note', panelHtml.includes('SMB-only state (protected, auto-inherit) is not visible over NFS; inherited flags are shown per entry.'));
report();
`, url)
	runNodeDriver(t, "sacl_refusal_inheritance_note.mjs", driver)
}

func TestFrontendRawACLServerOrder(t *testing.T) {
	url := frontendModuleURL(t, "screens.mjs")
	driver := fmt.Sprintf(nodeHarness+`
import { renderBuild } from %q;
`+reviewFixScreenFixtures+`
const dir = reviewView('/data/templates', 'dir');
const file = reviewView('/data/templates/file.txt', 'file');
file.dacl = ['D:I:EVERYONE@:r', 'A::OWNER@:rwaTcCoy'];
const browse = reviewBrowse(dir, file);
browse.selected = { path: file.path, kind: 'file' };
browse.panel = file;
const html = renderBuild(reviewVm(browse));
const raw = /<details class="object-panel__raw"[^>]*><summary[^>]*>Raw ACL \(nfs4_getfacl form\)<\/summary><pre class="pre--raw">([\s\S]*?)<\/pre><\/details>/.exec(html);
eq('raw view found', !!raw, true);
eq('raw view keeps server DACL order', raw && raw[1], 'D:I:EVERYONE@:r\nA::OWNER@:rwaTcCoy');
const ownAt = html.indexOf('<section class="acl-group"><h3>Own entries (1)</h3>');
const inheritedAt = html.indexOf('<section class="acl-group"><h3>Marked inherited (1)</h3>');
ok('grouped display still puts own before inherited', ownAt >= 0 && inheritedAt > ownAt);
report();
`, url)
	runNodeDriver(t, "raw_acl_server_order.mjs", driver)
}

func TestFrontendAttributeControlEscaping(t *testing.T) {
	url := frontendModuleURL(t, "screens.mjs")
	driver := fmt.Sprintf(nodeHarness+`
import { escAttr, renderBuild, renderBrowseDialog, renderTreeDialog } from %q;
`+reviewFixScreenFixtures+`
eq('C0 and DEL controls use numeric references', escAttr('/a\rb\nc\td\u0000e\u000bf\u007fg'), '/a&#13;b&#10;c&#9;d&#0;e&#11;f&#127;g');
eq('attribute escaping still handles five specials', escAttr('<>&"\''), '&lt;&gt;&amp;&quot;&#39;');
const path = '/data/a\rb\nc\td';
const listed = renderBrowseDialog({ kind: 'file', path: '/data', loading: false, entries: [{ name: 'a\rb\nc\td', isDir: false, path }] });
ok('browse data-path encodes controls', listed.includes('data-path="/data/a&#13;b&#10;c&#9;d"'));
ok('browse data-path has no literal controls', !listed.includes('data-path="/data/a\rb\nc\td"'));
const rootDialog = renderTreeDialog({ root: path, path, kind: 'folder', nodes: {} });
ok('breadcrumb root data-path encodes controls', rootDialog.includes('data-path="/data/a&#13;b&#10;c&#9;d"'));
const dir = reviewView('/data/templates', 'dir');
const file = reviewView('/data/templates/file.txt', 'file');
const vm = reviewVm(reviewBrowse(dir, file));
vm.tree = { root: '/data', path, nodes: {
  '/data': { entries: [{ name: 'a\rb\nc\td', isDir: false, path }], expanded: true, loading: false },
} };
const tree = renderBuild(vm);
ok('Build tree select data-path encodes controls', tree.includes('data-action="tree-select" data-kind="file" data-isdir="0" data-path="/data/a&#13;b&#10;c&#9;d"'));
const asDir = renderBuild(Object.assign({}, vm, { tree: { root: '/data', path, nodes: {
  '/data': { entries: [{ name: 'a\rb\nc\td', isDir: true, path }], expanded: true, loading: false },
} } }));
ok('toggle data-path encodes controls', asDir.includes('data-action="tree-toggle" data-path="/data/a&#13;b&#10;c&#9;d"'));
ok('Build directory select data-path encodes controls', asDir.includes('data-action="tree-select" data-kind="dir" data-isdir="1" data-path="/data/a&#13;b&#10;c&#9;d"'));
report();
`, url)
	runNodeDriver(t, "attribute_control_escaping.mjs", driver)
}

func TestFrontendStaleReadDoesNotEndNewProof(t *testing.T) {
	runReviewDriver(t, "stale_read_new_proof.mjs", `
await connectJourney();
await proveJourney('/data/templates');
const realRead = m.api.readObject;
const readRejecters = [];
m.api.readObject = () => new Promise((resolve, reject) => { readRejecters.push(reject); });
click('tree-select', { path: '/data/index.json', isdir: '0' });

// Replacing the attempt while its read is in flight must not let that read's
// eventual no-proof rejection tear down the newer successful proof.
input('test-folder', '/data/projects');
click('set-test-folder');
await waitForHtml('Safe reads proven', 'replacement proof passes');
eq('winning replacement also reads the current selection', readRejecters.length, 2);
readRejecters[0](new Error('no safe-read proof for this connection: choose a test folder'));
await sleep(50);
has('stale no-proof rejection leaves newer proof live', 'Safe reads proven');
lacks('stale rejection does not return to no-proof state', 'No safe-read proof.');
m.api.readObject = realRead;
`)
}

func TestFrontendArrowTimerEndsWithSession(t *testing.T) {
	runReviewDriver(t, "arrow_timer_session_end.mjs", `
const realRead = m.api.readObject;
const readPaths = [];
m.api.readObject = (path) => { readPaths.push(path); return realRead(path); };
const treeTarget = () => findControl(main, 'tree-select', { path: '/data/templates' });

await connectJourney();
await proveJourney('/data/projects');
fire(treeTarget(), { type: 'keydown', key: 'ArrowDown' });
click('back', { step: 'connect' });
const realConnect = m.api.connect;
let releaseConnect;
m.api.connect = (req) => new Promise((resolve, reject) => {
  releaseConnect = () => realConnect(req).then(resolve, reject);
});
click('connect');
await sleep(300);
eq('Connect cancels arrow settle before the call succeeds', readPaths.length, 0);
releaseConnect();
await waitForHtml('Build the spec', 'delayed Connect finishes');
m.api.connect = realConnect;

await proveJourney('/data/projects');
const beforeDisconnectArrow = readPaths.length;
fire(treeTarget(), { type: 'keydown', key: 'ArrowDown' });
click('back', { step: 'connect' });
const realDisconnect = m.api.disconnect;
let releaseDisconnect;
m.api.disconnect = () => new Promise((resolve, reject) => {
  releaseDisconnect = () => realDisconnect().then(resolve, reject);
});
const disconnectButton = {
  dataset: { action: 'disconnect' }, disabled: false, __parent: main,
  closest(sel) { return sel === '[data-action]' ? this : null; },
};
fire(disconnectButton, { type: 'click' });
await sleep(300);
eq('Disconnect adds no arrow-settle read after the proof-selection read', readPaths.length, beforeDisconnectArrow);
releaseDisconnect();
await waitForHtml('Disconnected.', 'Disconnect finishes');
m.api.disconnect = realDisconnect;
click('connect');
await waitForHtml('Build the spec', 'connected for session-loss case');

await proveJourney('/data/projects');
const beforeLossArrow = readPaths.length;
fire(treeTarget(), { type: 'keydown', key: 'ArrowDown' });
await m.api.mockEmitSessionLost({ reason: 'connection to the server was lost', gen: m.api.mockConnectGen() });
await sleep(300);
eq('session loss adds no arrow-settle read after the proof-selection read', readPaths.length, beforeLossArrow);
`)
}

func TestFrontendCaptureCompletesAfterExampleEdit(t *testing.T) {
	runReviewDriver(t, "capture_completes_after_example_edit.mjs", `
await connectJourney();
await markExamplesJourney();
const realBuild = m.api.buildSpec;
let releaseBuild;
m.api.buildSpec = (req) => new Promise((resolve, reject) => {
  releaseBuild = () => realBuild(req).then(resolve, reject);
});
click('use-spec');
has('capture disables Use This Spec', 'data-action="use-spec" disabled');
click('clear-example', { which: 'file' });
click('use-as-file-example');
releaseBuild();
await sleep(450);
const button = findControl(main, 'use-spec');
ok('stale-input completion releases Use This Spec', button && !button.disabled);
lacks('stale-input result is discarded, not staged', 'These permissions changed since you viewed them.');
lacks('stale-input result does not advance to Scan', 'Folder to repair');
let freshCalls = 0;
m.api.buildSpec = (req) => { freshCalls++; return realBuild(req); };
click('use-spec');
await waitForHtml('Folder to repair', 'fresh capture starts and succeeds after stale completion');
eq('fresh capture called buildSpec once', freshCalls, 1);
`)
}

func TestFrontendAcceptConsumesStagedCapture(t *testing.T) {
	runReviewDriver(t, "accept_consumes_staged_capture.mjs", `
await connectJourney();
await markExamplesJourney();
const realBuild = m.api.buildSpec;
m.api.buildSpec = (req) => realBuild(req).then((b) => ({ ...b, dirMode: 0o700 }));
click('use-spec');
await waitForHtml('These permissions changed since you viewed them.', 'changed capture staged');
click('use-spec');
await waitForHtml('Folder to repair', 'staged capture accepted');
click('back', { step: 'build' });
await waitForHtml('Use This Spec', 'back on Build after accepting');

// A fresh server read supplies a new comparison baseline. Accepting the old
// staged YAML here would skip capture even though the operator moved past it.
const freshFile = {
  path: '/data/templates/file.txt', kind: 'file', mode: 0o660,
  dacl: ['A::99999:w'], sacl: [],
  owner: { uid: '', gid: '101', uidState: 'name', gidState: 'ok' },
};
m.api.readObject = (path) => path === freshFile.path ? Promise.resolve(freshFile) : Promise.reject(new Error('unexpected path ' + path));
// Count renders rather than waiting for an ACE string: accepting a staged
// capture still lets its captured values overlay the selected object's panel.
const htmlAccessor = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(main), 'innerHTML');
let renders = 0;
Object.defineProperty(main, 'innerHTML', {
  configurable: true,
  get() { return htmlAccessor.get.call(this); },
  set(value) { renders++; htmlAccessor.set.call(this, value); },
});
click('tree-select', { path: freshFile.path, isdir: '0' });
for (let i = 0; i < 100 && renders < 2; i++) await sleep(10);
eq('fresh read completed and rendered', renders >= 2, true);
await waitForHtml('The examples changed since this spec was accepted', 'differing fresh read retires the accepted spec');
click('dismiss-error');
let freshCalls = 0;
m.api.buildSpec = () => { freshCalls++; return Promise.resolve({
  yaml: 'protocol: nfsv4\\n',
  dirAces: [
    'A:fd:OWNER@:rwaDxtTcCoy', 'A:fdg:GROUP@:rxtncy',
    'A:fdg:storage-admins@testdrive.local:rxtncy', 'A:fd:10010:rwaDxtTcCoy', 'D:fd:EVERYONE@:waDdo',
  ],
  fileAces: freshFile.dacl, dirMode: 0o770, fileMode: 0o660,
  dirSacl: [], fileSacl: [],
  dirOwner: { uid: '1000', gid: '100', uidState: 'ok', gidState: 'ok' },
  fileOwner: freshFile.owner, daclOnly: true, refusal: '',
}); };
click('use-spec');
eq('accepted staged capture cannot suppress a fresh buildSpec call', freshCalls, 1);
await waitForHtml('Folder to repair', 'fresh capture accepted after reread');
`)
}

func TestFrontendStagedCaptureDropsOnReconnect(t *testing.T) {
	runReviewDriver(t, "staged_capture_reconnect.mjs", `
await connectJourney();
await markExamplesJourney();
const realBuild = m.api.buildSpec;
m.api.buildSpec = (req) => realBuild(req).then((b) => ({ ...b, dirMode: 0o700 }));
click('use-spec');
await waitForHtml('These permissions changed since you viewed them.', 'changed capture staged');
click('back', { step: 'connect' });
click('connect');
await waitForHtml('Build the spec', 'reconnected');
lacks('reconnect drops the staged changed-capture review', 'These permissions changed since you viewed them.');
`)
}

func TestFrontendTreeKeyboardScope(t *testing.T) {
	runReviewDriver(t, "tree_keyboard_scope.mjs", `
await connectJourney();
await markExamplesJourney();
function selectedPath() {
  for (const control of main.querySelectorAll('[data-action="tree-select"]')) {
    if (/\sis-selected(?:\s|")/.test(control.tag)) return control.dataset.path;
  }
  return null;
}
eq('file selected before outside ArrowLeft', selectedPath(), '/data/templates/file.txt');
const textField = { id: 'test-folder', value: '/data/scratch', dataset: {}, __parent: main, closest: () => null };
const arrow = fire(textField, { type: 'keydown', key: 'ArrowLeft' });
eq('ArrowLeft in test-folder field does not change selection', selectedPath(), '/data/templates/file.txt');
eq('ArrowLeft in text field is not prevented', arrow.__pd, false);

// Enter on an outside-tree button keeps native activation. In particular the
// tree handler must not expand the selected folder and re-render mid-keydown.
click('tree-select', { path: '/data/templates', isdir: '1' });
await waitForHtml('Owner id: 1000', 'folder selected for Enter case');
const useSpec = findControl(main, 'use-spec');
const mapBefore = main._pmap;
const enter = fire(useSpec, { type: 'keydown', key: 'Enter' });
eq('Enter on Use This Spec is not default-prevented', enter.__pd, false);
eq('Enter on Use This Spec does not re-render during keydown', main._pmap === mapBefore, true);
const treeRow = findControl(main, 'tree-select', { path: '/data/templates' });
const treeArrow = fire(treeRow, { type: 'keydown', key: 'ArrowDown' });
eq('ArrowDown on a real tree row remains handled', treeArrow.__pd, true);
`)
}

// TestFrontendRebuildInvalidatesAcceptedSpec proves that starting another
// capture retires the old acceptance even when the two example paths are
// unchanged. A staged, refused or failed result cannot authorize Continue or
// a direct Scan launch with the previous capture's YAML.
func TestFrontendRebuildInvalidatesAcceptedSpec(t *testing.T) {
	cases := []struct {
		name    string
		arrange string
		settled string
	}{
		{
			name:    "changed_acl_staged",
			arrange: `m.api.buildSpec = (req) => realBuild(req).then((b) => ({ ...b, dirMode: 0o700 }));`,
			settled: "These permissions changed since you viewed them.",
		},
		{
			name:    "audit_refusal",
			arrange: `m.api.buildSpec = (req) => realBuild(req).then((b) => ({ ...b, daclOnly: false, refusal: 'These examples carry audit entries (SACL). Applying audit entries is not supported in the app yet: choose different examples, or save the spec and use the command line.' }));`,
			settled: "These examples carry audit (SACL) entries, which this flow cannot scan or apply.",
		},
		{
			name:    "capture_failure",
			arrange: `m.api.buildSpec = () => Promise.reject(new Error('capture failed for test'));`,
			settled: "capture failed for test",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`
await connectJourney();
await markExamplesJourney();
const realBuild = m.api.buildSpec;
click('use-spec');
await waitForHtml('Folder to repair', 'original capture accepted');
click('back', { step: 'build' });
await waitForHtml('Continue to Scan', 'original acceptance enables Continue');
%s
click('use-spec');
await waitForHtml(%q, 'recapture settled');
lacks('recapture leaves no Continue from the old acceptance', 'data-action="continue-scan"');

// Drive the delegated action directly so this checks the launch guard, not
// merely the disabled Scan button rendered after the guard refuses.
let launches = 0;
const realStart = m.api.startScan;
m.api.startScan = (req) => { launches++; return realStart(req); };
input('f-folder', '/data/projects');
const scanStep = {
  dataset: { action: 'to-step', step: 'scan' }, disabled: false, __parent: main,
  closest(sel) { return sel === '[data-action]' ? this : null; },
};
fire(scanStep, { type: 'click' });
await sleep(80);
eq('scan launch guard refuses the old accepted YAML', launches, 0);
has('scan guard explains that the examples must be read again', 'The examples changed since this spec was accepted');
`, tc.arrange, tc.settled)
			runReviewDriver(t, tc.name+".mjs", body)
		})
	}
}

func TestFrontendUnchangedRecaptureAccepts(t *testing.T) {
	runReviewDriver(t, "unchanged_recapture_accepts.mjs", `
await connectJourney();
await markExamplesJourney();
click('use-spec');
await waitForHtml('Folder to repair', 'original capture accepted');
click('back', { step: 'build' });
await waitForHtml('Continue to Scan', 'original acceptance enables Continue');
click('use-spec');
await waitForHtml('Folder to repair', 'unchanged recapture accepts');
click('back', { step: 'build' });
await waitForHtml('Continue to Scan', 'new acceptance enables Continue');
click('continue-scan');
await waitForHtml('Folder to repair', 'Continue enters Scan');
input('f-folder', '/data/projects');
let launches = 0;
const realStart = m.api.startScan;
m.api.startScan = (req) => { launches++; return realStart(req); };
click('start-scan');
eq('new acceptance permits scan launch', launches, 1);
`)
}

// TestFrontendCaptureProofFailureEndsProof proves a failed capture proof also
// retires the UI proof, so a later object click cannot issue another read.
func TestFrontendCaptureProofFailureEndsProof(t *testing.T) {
	runReviewDriver(t, "capture_proof_failure_ends_proof.mjs", `
await connectJourney();
await markExamplesJourney();
m.api.buildSpec = () => Promise.reject(new Error("preflight: audit (SACL) ACE write was refused -- the running identity lacks the array's audit bypass"));
click('use-spec');
await waitForHtml('The identity you connected as is not allowed to write audit entries on this export.', 'capture-proof failure details are visible');
const dismiss = findControl(main, 'dismiss-error');
if (!dismiss) fail('error dismissal not rendered');
else fire(dismiss, { type: 'click' });
lacks('capture-proof failure ends the UI proof', 'Safe reads proven.');
let reads = 0;
m.api.readObject = () => { reads++; return Promise.reject(new Error('read must not reach the API')); };
click('tree-select', { path: '/data/templates', isdir: '1' });
await sleep(350);
eq('click after capture-proof failure issues no readObject', reads, 0);
`)
}

func TestFrontendBuildSpecNoProofEndsProof(t *testing.T) {
	runReviewDriver(t, "buildspec_no_proof_ends_proof.mjs", `
await connectJourney();
await markExamplesJourney();
m.api.buildSpec = () => Promise.reject(new Error('no safe-read proof for this connection: choose a test folder'));
click('use-spec');
await waitForHtml('Choose a test folder to show permissions', 'revoked-proof error is visible');
const dismiss = findControl(main, 'dismiss-error');
if (!dismiss) fail('error dismissal not rendered');
else fire(dismiss, { type: 'click' });
lacks('BuildSpec errNoProof ends the UI proof', 'Safe reads proven.');
let reads = 0;
m.api.readObject = () => { reads++; return Promise.reject(new Error('read must not reach the API')); };
click('tree-select', { path: '/data/templates', isdir: '1' });
await sleep(350);
eq('click after BuildSpec errNoProof issues no readObject', reads, 0);
`)
}

// TestFrontendRejectedReplacementProofRetiresOldProof covers a padded path,
// which is nonblank and must reach ProveReads so its backend refusal retires
// the old proof. A blank field has a different contract: it cannot start a
// replacement proof at all, so the old proof stays intact.
func TestFrontendRejectedReplacementProofRetiresOldProof(t *testing.T) {
	cases := []struct {
		name  string
		value string
		err   string
	}{
		{name: "padded", value: "/data/scratch /", err: "A folder name has a space at its start or end."},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`
await connectJourney();
await proveJourney('/data/projects');
const realProve = m.api.proveReads;
const proofCalls = [];
m.api.proveReads = (dir) => {
  proofCalls.push(dir);
  if (dir === %q) return Promise.reject(new Error(%q));
  return realProve(dir);
};
input('test-folder', %q);
click('set-test-folder');
await waitForHtml(%q, 'replacement proof failure is visible');
eq('rejected replacement reached ProveReads', proofCalls, [%q]);
lacks('old proof is no longer proven', 'Safe reads proven.');
const dismiss = findControl(main, 'dismiss-error');
if (dismiss) fire(dismiss, { type: 'click' });
let reads = 0;
m.api.readObject = () => { reads++; return Promise.reject(new Error('read should not reach the mock')); };
click('tree-select', { path: '/data/templates', isdir: '1' });
await sleep(80);
eq('failed replacement blocks readObject client-side', reads, 0);
`, tc.value, tc.err, tc.value, tc.err, tc.value)
			runReviewDriver(t, "replacement_proof_"+tc.name+".mjs", body)
		})
	}
}

func TestFrontendBlankTestFolderDoesNotReplaceProof(t *testing.T) {
	runReviewDriver(t, "blank_test_folder_preserves_proof.mjs", `
await connectJourney();
await proveJourney('/data/projects');
const proofCalls = [];
m.api.proveReads = (dir) => { proofCalls.push(dir); return Promise.reject(new Error('blank path must not reach the API')); };
input('test-folder', '');
ok('blank field disables proof action', findControl(main, 'set-test-folder').disabled);
fire(findControl(main, 'set-test-folder'), { type: 'click' });
await sleep(0);
eq('blank draft never reaches ProveReads', proofCalls, []);
has('old proof survives a blank field', 'Safe reads proven.');
has('old proven folder remains distinct from the draft', 'Proven folder: <code>/data/projects</code>');
has('blank draft is not presented as proven', 'Field is not proven yet.');
`)
}

// TestFrontendBuildObjectActionsKeepFocus pins the three stable middle-pane
// action ids through the real controller's checked-state redraws.
func TestFrontendBuildObjectActionsKeepFocus(t *testing.T) {
	runReviewDriver(t, "build_object_actions_keep_focus.mjs", `
await connectJourney();
click('tree-select', { path: '/data/templates', isdir: '1' });
findControl(main, 'use-as-test-folder').focus();
click('use-as-test-folder');
await waitForHtml('Safe reads proven', 'middle action proof passed');
eq('pending proof disables the action and moves focus to the heading', document.activeElement && document.activeElement.id, 'screen-heading');

click('tree-select', { path: '/data/templates', isdir: '1' });
await waitForHtml('Owner id: 1000', 'folder read for focus case');
findControl(main, 'use-as-folder-example').focus();
click('use-as-folder-example');
eq('folder-example action keeps focus after becoming checked', document.activeElement && document.activeElement.id, 'use-as-folder-example');

await waitForHtml('data-path="/data/templates/file.txt"', 'file listed for focus case');
click('tree-select', { path: '/data/templates/file.txt', isdir: '0' });
await waitForHtml('Group id: 101', 'file read for focus case');
findControl(main, 'use-as-file-example').focus();
click('use-as-file-example');
eq('file-example action keeps focus after becoming checked', document.activeElement && document.activeElement.id, 'use-as-file-example');
`)
}

// TestFrontendProofSuccessReadsSelection fills the object selected before the
// proof. Only the winning proof attempt may start that read.
func TestFrontendProofSuccessReadsSelection(t *testing.T) {
	runReviewDriver(t, "proof_success_reads_selection.mjs", `
await connectJourney();
const proofs = [];
const reads = [];
m.api.readObject = (path) => {
  reads.push(path);
  return Promise.resolve({
    path, kind: 'dir', mode: 0o770, dacl: ['A:fd:OWNER@:r'], sacl: [],
    owner: { uid: '1000', gid: '100', uidState: 'ok', gidState: 'ok' },
  });
};
m.api.proveReads = (dir) => new Promise((resolve, reject) => { proofs.push({ dir, resolve, reject }); });
click('tree-select', { path: '/data/templates', isdir: '1' });
click('use-as-test-folder');
input('test-folder', '/data/scratch');
fire(findControl(main, 'set-test-folder'), { type: 'click' });
eq('second proof waits for first settlement', proofs.length, 1);
proofs[0].resolve({ probeDir: '/data/templates' });
await waitForHtml('Safe reads proven', 'first proof settles');
reads.length = 0;
click('set-test-folder');
eq('settled proof permits a new attempt', proofs.length, 2);
proofs[1].resolve({ probeDir: '/data/scratch' });
await waitForHtml('Owner id: 1000', 'winning proof reads the current selection');
eq('winning proof starts exactly one selection read', reads, ['/data/templates']);
await sleep(40);
eq('older proof completion starts no further read', reads, ['/data/templates']);
`)
}

// TestFrontendOpenPathRequiresDirectoryListing pins typed Open separately from
// rows: only a successful directory listing can enable the middle proof action.
func TestFrontendOpenPathRequiresDirectoryListing(t *testing.T) {
	runReviewDriver(t, "open_path_requires_directory_listing.mjs", `
await connectJourney();
const realList = m.api.listDir;
let finishDirectory;
m.api.listDir = (path, limit) => path === '/data/templates'
  ? new Promise((resolve) => { finishDirectory = () => resolve({ entries: [], truncated: false }); })
  : realList(path, limit);
input('build-tree-path', '/data/templates');
click('tree-open');
const loadingAction = findControl(main, 'use-as-test-folder');
ok('typed Open disables proof while listing is pending', loadingAction && loadingAction.disabled);
has('typed Open explains pending listing', 'Opening this path…');
finishDirectory();
await sleep(40);
const listedAction = findControl(main, 'use-as-test-folder');
ok('successful directory listing enables proof', listedAction && !listedAction.disabled);

let rejectFileListing;
m.api.listDir = (path, limit) => path === '/data/index.json'
  ? new Promise((resolve, reject) => { rejectFileListing = () => reject(new Error('typed path is not a directory')); })
  : realList(path, limit);
input('build-tree-path', '/data/index.json');
click('tree-open');
const fileAction = findControl(main, 'use-as-test-folder');
ok('typed file keeps the proof action disabled', fileAction && fileAction.disabled);
rejectFileListing();
await waitForHtml('typed path is not a directory', 'listing error is shown in the middle pane');
const failedAction = findControl(main, 'use-as-test-folder');
ok('failed listing never enables the proof action', failedAction && failedAction.disabled);
m.api.listDir = realList;
`)
}

// TestFrontendBuildTextFieldsKeepNativeHotkeys keeps navigation and Enter off
// caret-bearing fields inside the tree pane.
func TestFrontendBuildTextFieldsKeepNativeHotkeys(t *testing.T) {
	runReviewDriver(t, "build_text_fields_native_hotkeys.mjs", `
await connectJourney();
await proveJourney('/data/projects');
click('tree-select', { path: '/data/templates', isdir: '1' });
await waitForHtml('Owner id: 1000', 'selection settled before input hotkeys');
const realRead = m.api.readObject;
let reads = 0;
m.api.readObject = (path) => { reads++; return realRead(path); };
function selectedPath() {
  const row = Array.from(main.querySelectorAll('[data-action="tree-select"]')).find((item) => /\sis-selected(?:\s|")/.test(item.tag));
  return row && row.dataset.path;
}
const before = selectedPath();
for (const key of ['ArrowDown', 'ArrowUp', 'ArrowLeft', 'ArrowRight', 'Enter']) {
  const field = main.querySelector('[id="build-tree-path"]');
  const event = fire(field, { type: 'keydown', key });
  eq(key + ' keeps native default in Go to path', event.__pd, false);
  eq(key + ' does not change tree selection from the input', selectedPath(), before);
}
await sleep(300);
eq('text-field hotkeys issue no object read', reads, 0);
m.api.readObject = realRead;
`)
}
