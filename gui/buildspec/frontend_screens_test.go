package main

import (
	"fmt"
	"testing"
)

// TestFrontendScreens exercises frontend/screens.mjs — the module holding ALL
// markup of the linear-flow UI — and frontend/cli.mjs (the CLI-equivalent
// line), with node, the way frontend_flow_test.go drives the pure modules.
// The rules asserted here are the ones the browser would otherwise have to
// qualify by hand (docs/design-gui-linear-flow.md sections 3-10):
//
//   - every screen renders with exactly ONE .btn--primary (the apply-running
//     screen is the one honest zero: no Stop exists in this version);
//   - the step bar is an <ol> carrying exactly one aria-current="step";
//   - EVERY interpolation point HTML-escapes hostile input (server names,
//     paths, spec text, error details, warnings) — no raw '<img' ever
//     reaches the output;
//   - the confirm screen carries the two recovery sentences, both boxes, the
//     whole-export box only for an export-root target, and Apply disabled
//     until the gate says so;
//   - the apply-running screen has no Stop/Cancel control and says why;
//   - verdicts show the design wording and the next action for each verdict;
//   - the error screen shows sentence + action with the raw text ONLY inside
//     the Details disclosure;
//   - an audited Build result stages its changed values and offers
//     "Save spec for CLI" without enabling acceptance;
//   - no screen says "Remaining", "Read without proof" or "SACL plan";
//   - cli.mjs quotes POSIX and Windows variants and uses the real flags,
//     marked as an approximation.
//
// Skips (like the other frontend tests) when node is absent.
func TestFrontendScreens(t *testing.T) {
	screensURL := frontendModuleURL(t, "screens.mjs")
	cliURL := frontendModuleURL(t, "cli.mjs")
	flowURL := frontendModuleURL(t, "flow.mjs")
	browseURL := frontendModuleURL(t, "browse.mjs")
	driver := fmt.Sprintf(nodeHarness+`
import { esc, renderStepBar, renderNotice, renderConnect, renderBuild, renderScan, renderApply, renderVerify, renderError, renderBrowseDialog, renderTreeDialog, renderFatalBackend } from %q;
import { cliLine, cliBlock, quotePosix, quotePowerShell, APPROXIMATION_NOTE } from %q;
import { initialFlow, reduce } from %q;
import { initialBrowse, browseReduce } from %q;

const H = '<img src=x onerror=alert(1)>';
let failed = 0;
function bad(name) { failed++; console.error('FAILED: ' + name); }
function contains(name, hay, needle) { if (String(hay).indexOf(needle) < 0) bad(name + ': missing ' + JSON.stringify(needle)); }
function containsAnyCase(name, hay, needle) { if (String(hay).toLowerCase().indexOf(String(needle).toLowerCase()) < 0) bad(name + ': missing (any case) ' + JSON.stringify(needle)); }
function notContains(name, hay, needle) { if (String(hay).indexOf(needle) >= 0) bad(name + ': must not contain ' + JSON.stringify(needle)); }
function primaries(html) { return (String(html).match(/btn--primary/g) || []).length; }
function escapedSomewhere(name, html) {
  notContains(name + ' (raw markup)', html, H);
  contains(name + ' (escaped)', html, '&lt;img');
}

// ---------- esc ----------
eq('esc escapes all five specials', esc('<>&"\''), '&lt;&gt;&amp;&quot;&#39;');
eq('esc null/undefined are empty', [esc(null), esc(undefined)], ['', '']);
eq('esc numbers pass through', esc(7), '7');

// ---------- step bar ----------
let fs = initialFlow();
fs = reduce(fs, { type: 'connected', server: 'a.example', export: '/data' });
fs = reduce(fs, { type: 'specBuilt', specYaml: 'protocol: nfsv4' });
fs = reduce(fs, { type: 'enter', step: 'scan' });
const flowMismatch = reduce(fs, { type: 'scanDone', report: { verdict: 'mismatches', complete: true, counts: { mismatched: 3, matched: 4 } } });
const bar = renderStepBar(flowMismatch);
contains('step bar is an ol', bar, '<ol');
eq('one aria-current', (bar.match(/aria-current="step"/g) || []).length, 1);
contains('current is scan', bar, 'steps__item--current" aria-current="step"><span class="steps__num">3</span><span class="steps__label">Scan');
contains('apply locked word', renderStepBar(fs), 'steps__item--locked');
notContains('step bar never renders raw server', renderStepBar(flowMismatch), 'a.example'); // labels only, no inputs

// ---------- one primary per screen ----------
const target = { server: 'fb.example', export: '/data', folder: '/data/projects', wholeExport: false, excludes: ['.snapshot', 'tmp'] };
const cliObj = { command: 'permissionreset --spec spec.yaml --validate /data/projects', note: APPROXIMATION_NOTE };
const countsMismatch = { enumerated: 10, matched: 4, mismatched: 3, noConstraint: 2, unreadableDirs: 1, objectErrors: 0 };
const repMismatch = { verdict: 'mismatches', complete: true, counts: countsMismatch, warnings: [], problems: [] };

const screens = {
  'connect': renderConnect({ server: 'fb.example', export: '/data', uid: '1000', gid: '1000', canConnect: true }),
  'connect-busy': renderConnect({ server: '', export: '', uid: '', gid: '', canConnect: false }),
  'build-idle': renderBuild(oneScreenVm()),
  'build-file': renderBuild(oneScreenVm(withPanel(objectView()))),
  'build-ready': renderBuild(Object.assign(oneScreenVm(), { specReady: true, specText: 'protocol: nfsv4', cli: cliObj })),
  'scan-ready': renderScan({ phase: 'ready', target, folder: '/data/projects', wholeExport: false, folderCheck: { ok: true }, canRun: true, cli: cliObj }),
  'scan-running': renderScan({ phase: 'running', target, progress: { enumerated: 12480 } }),
  'scan-result': renderScan({ phase: 'result', target, report: repMismatch, cli: cliObj }),
  'apply-preview-running': renderApply({ phase: 'preview-running', target, progress: { enumerated: 5 } }),
  'apply-preview': renderApply({ phase: 'preview', target, report: { verdict: 'preview', counts: { candidates: 3 } }, differedAtLastScan: { mismatched: 3, at: '2026-12-18T09:12:00' }, canConfirm: true, cli: cliObj }),
  'apply-confirm': renderApply({ phase: 'confirm', target, previewId: 'p1', acks: {}, previewExpired: false, cli: cliObj }),
  'apply-running': renderApply({ phase: 'running', target, progress: { enumerated: 3210 } }),
  'apply-result': renderApply({ phase: 'result', target, report: { verdict: 'applied', counts: { written: 3, alreadyCorrect: 4 } }, cli: cliObj }),
  'verify-ready': renderVerify({ phase: 'ready', target, cli: cliObj }),
  'verify-running': renderVerify({ phase: 'running', target, progress: { enumerated: 9 } }),
  'verify-result': renderVerify({ phase: 'result', target, report: { verdict: 'all match', complete: true, counts: { matched: 7, noConstraint: 2 } } }),
  'error': renderError({ error: { sentence: 'Can\'t write audit permissions', action: 'Ask the administrator.', details: 'raw text' }, stage: 'scan', action: { id: 'dismiss-error', label: 'Back to Scan' } }),
  'dialog': renderBrowseDialog({ kind: 'folder', path: '/data', entries: [{ name: 'x', isDir: true, path: '/data/x' }], loading: false }),
  'dialog-loading': renderBrowseDialog({ kind: 'folder', path: '/data', entries: [], loading: true }),
  'dialog-error': renderBrowseDialog({ kind: 'folder', path: '/data', entries: [], loading: false, error: 'no active session; connect first' }),
};
for (const [name, html] of Object.entries(screens)) {
  if (name === 'apply-running') { if (primaries(html) !== 0) bad(name + ': running apply must offer NO button'); }
  else eq(name + ' has one primary', primaries(html), 1);
}

// ---------- HTML-escaping at every interpolation point ----------
const hostileTarget = { server: H, export: H, folder: H, wholeExport: false, excludes: [H] };
const hostileRep = { verdict: 'mismatches', complete: true, counts: countsMismatch, warnings: [H], problems: [H], incomplete: [H] };
escapedSomewhere('connect server/export', renderConnect({ server: H, export: H, uid: '1', gid: '1', canConnect: false }));
escapedSomewhere('scan ready folder field + feedback', renderScan({ phase: 'ready', target: hostileTarget, folder: H, wholeExport: false, folderCheck: { ok: false, message: H }, canRun: false, excludesText: H, cli: { command: H, note: H } }));
escapedSomewhere('build paths + object ACL', renderBuild(oneScreenVm(withPanel(objectView({ path: H, dacl: ['A::OWNER@:' + H], owner: { uid: H, gid: H, uidState: 'ok', gidState: 'ok' } })))));
escapedSomewhere('build tree listing', renderBuild(Object.assign(oneScreenVm(), { savedPath: H, specText: H, tree: { root: H, path: H, nodes: { [H]: { entries: [{ name: H, path: H, isDir: false, isSymlink: false }], expanded: true } } } })));
escapedSomewhere('scan result paths/warnings/errors', renderScan({ phase: 'result', target: hostileTarget, report: hostileRep, errorText: H, saveError: H, excludesText: H, cli: { command: H, note: H } }));
escapedSomewhere('scan running headline', renderScan({ phase: 'running', target: hostileTarget, progress: { enumerated: 1 } }));
escapedSomewhere('apply preview sample paths', renderApply({ phase: 'preview', target: hostileTarget, report: { verdict: 'preview', counts: { candidates: 1 }, sample: [H] }, canConfirm: false }));
escapedSomewhere('apply confirm target', renderApply({ phase: 'confirm', target: hostileTarget, previewId: H, acks: {} }));
escapedSomewhere('apply running headline', renderApply({ phase: 'running', target: hostileTarget, progress: { enumerated: 1 } }));
escapedSomewhere('apply result warnings', renderApply({ phase: 'result', target: hostileTarget, report: { verdict: 'applied', counts: { written: 1 }, warnings: [H] }, saveError: H }));
escapedSomewhere('verify result', renderVerify({ phase: 'result', target: hostileTarget, report: { verdict: 'all match', complete: true, counts: { matched: 1 }, warnings: [H] }, saveError: H }));
escapedSomewhere('error details', renderError({ error: { sentence: 'plain sentence', action: 'plain action', details: H }, stage: H, action: { id: 'dismiss-error', label: 'Back' } }));
escapedSomewhere('browse dialog entries', renderBrowseDialog({ kind: 'file', path: H, entries: [{ name: H, isDir: false, isSymlink: false, path: H }], error: H, loading: false }));
escapedSomewhere('notices', renderNotice({ items: [{ text: H, kind: 'warn' }] }));

// ---------- warnings under EVERY verdict, with the warn class ----------
const leftover = 'WARNING: probe directory /.permissionreset-probe-0f0f may have been left behind';
for (const verdict of ['all match', 'nothing-compared', 'mismatches', 'cancelled', 'incomplete']) {
  const out = renderScan({ phase: 'result', target, report: { verdict, complete: verdict === 'mismatches' || verdict === 'all match' || verdict === 'nothing-compared', counts: countsMismatch, warnings: [leftover] } });
  contains('scan ' + verdict + ' warns in the warn class', out, 'warnings__item--warn');
  contains('scan ' + verdict + ' shows the warning text', out, 'probe directory');
}
{
  const out = renderApply({ phase: 'result', target, report: { verdict: 'applied', counts: { written: 1 }, warnings: [leftover] } });
  contains('apply result warns in the warn class', out, 'warnings__item--warn');
}

// ---------- confirm screen content and gating ----------
{
  const ackBoxLabels = ['I have a verified snapshot or other recovery point for this file system.', 'I ran a canary subtree and checked it from a client.'];
  const confirmHtml = renderApply({ phase: 'confirm', target, previewId: 'p1', acks: { ackRecovery: false, ackCanary: false }, previewExpired: false });
  contains('confirm undo sentence', confirmHtml, 'This app cannot undo writes. Written objects can lose SMB inheritance.');
  containsAnyCase('confirm other-client sentence', confirmHtml, 'another client can still write to this folder');
  for (const l of ackBoxLabels) contains('confirm box label', confirmHtml, l);
  contains('apply button text', confirmHtml, '>Apply to this folder</button>');
  contains('apply disabled without acks', confirmHtml, 'data-reason-target="confirm-unmet-reasons" disabled');
  notContains('no whole-export box for a subtree', confirmHtml, 'ack-whole');
  const acked = renderApply({ phase: 'confirm', target, previewId: 'p1', acks: { ackRecovery: true, ackCanary: true } });
  notContains('apply enabled with both acks', acked, 'data-reason-target="confirm-unmet-reasons" disabled');
  const whole = renderApply({ phase: 'confirm', target: Object.assign({}, target, { folder: '/data' }), previewId: 'p1', acks: { ackRecovery: true, ackCanary: true } });
  contains('whole-export box appears at the export root', whole, 'id="ack-whole"');
  contains('whole-export still gates Apply', whole, 'data-reason-target="confirm-unmet-reasons" disabled');
  const wholeAcked = renderApply({ phase: 'confirm', target: Object.assign({}, target, { folder: '/data' }), previewId: 'p1', acks: { ackRecovery: true, ackCanary: true, ackWholeExport: true } });
  notContains('whole export lit with its own ack', wholeAcked, 'data-reason-target="confirm-unmet-reasons" disabled');
  const noId = renderApply({ phase: 'confirm', target, previewId: '', acks: { ackRecovery: true, ackCanary: true } });
  contains('no preview id keeps Apply disabled', noId, 'data-reason-target="confirm-unmet-reasons" disabled');
}

// ---------- apply running: no Stop, honest wording ----------
{
  const out = renderApply({ phase: 'running', target, progress: { enumerated: 3210 } });
  notContains('no buttons at all', out, '<button');
  contains('stop unavailable sentence', out, 'Stop is not available in this version');
  contains('window-closed sentence', out, 'window cannot be closed until this apply finishes');
  contains('not-rolled-back line', out, 'A completed ACL write is not rolled back by Stop.');
}

// ---------- verdict wording and next actions ----------
{
  contains('preview candidates line', screens['apply-preview'], 'Candidates seen: 3.');
  contains('preview upper bound', screens['apply-preview'], 'most that could change, not a write set');
  contains('preview differed line', screens['apply-preview'], 'Differed at last scan: 3');
  contains('preview primary', screens['apply-preview'], '>Continue to confirm</button>');
  const noId = renderApply({ phase: 'preview', target, report: { verdict: 'preview', counts: { candidates: 1 } }, canConfirm: false, errorText: 'the preview was cancelled before its apply id was issued' });
  contains('no-id preview offers Preview again', noId, '>Preview again</button>');

  contains('mismatches primary preview apply', screens['scan-result'], '>Preview apply</button>');
  const inc = renderScan({ phase: 'result', target, report: { verdict: 'incomplete', complete: false, counts: countsMismatch, warnings: [] } });
  contains('incomplete primary scans again', inc, '>Scan again</button>');
  notContains('incomplete never offers apply', inc, 'Preview apply');
  const allm = renderScan({ phase: 'result', target, report: { verdict: 'all match', complete: true, counts: { matched: 9 }, warnings: [] } });
  notContains('all match offers no apply', allm, 'Preview apply');
  contains('all match scans again', allm, '>Scan again</button>');

  const vOk = renderVerify({ phase: 'result', target, report: { verdict: 'all match', complete: true, counts: { matched: 7 } } });
  contains('verify headline', vOk, 'All compared objects matched');
  contains('verify Done primary', vOk, '>Done</button>');
  const vDrift = renderVerify({ phase: 'result', target, report: { verdict: 'mismatches', complete: true, counts: { mismatched: 2, matched: 5 } } });
  contains('verify drift previews again', vDrift, '>Preview apply again</button>');

  const refused = renderApply({ phase: 'result', target, report: { verdict: '', counts: {} }, errorText: 'repair: spec is not ACL-only' });
  contains('apply no-verdict is not green', refused, 'verdict--bad');
}

// ---------- Build: one-screen details, ACE formatting and refusal ----------
{
  const dirView = objectView({
    path: '/data/projects', kind: 'dir', mode: 0o770,
    dacl: ['A:fd:OWNER@:rwaDxtTcCoy', 'A:fdg:GROUP@:rxtncy', 'A:fdInI:10010:r'],
  });
  const fileView = objectView({
    path: '/data/projects/plan.xlsx', mode: 0o660,
    dacl: ['A::OWNER@:rwaTcCoy', 'D::EVERYONE@:waDdo'],
    owner: { uid: '', gid: '101', uidState: 'name', gidState: 'ok' },
  });
  const dirOut = renderBuild(oneScreenVm(withPanel(dirView)));
  const out = renderBuild(oneScreenVm(withPanel(fileView)));
  contains('one-screen heading', dirOut, 'Build the spec');
  contains('folder example path', dirOut, '/data/projects</code>');
  contains('file example path', out, '/data/projects/plan.xlsx</code>');
  contains('folder mode read from server', dirOut, 'mode 0770 (rwxrwx---); Owner id');
  contains('file mode read from server', out, 'mode 0660 (rw-rw----); Owner:');
  contains('owner label', dirOut, 'Owner (owner@)');
  contains('group label', dirOut, 'Group (group@)');
  contains('everyone label', out, 'Everyone (everyone@)');
  contains('numeric shown as stored', dirOut, '10010');
  contains('g-flag entry applies here and down', dirOut, 'applies to: this folder; also inherited by: files, subfolders');
  contains('inherited entry marked', dirOut, '(inherited)');
  contains('deny type shown', out, 'Deny');
  contains('numbered entries list', out, 'aclpanel__aces');
  contains('folder owner ids numeric', dirOut, 'Owner id: 1000; Group id: 100');
  contains('file owner stated as a name', out, 'Owner: a name, not a numeric id');
  contains('file group numeric beside name owner', out, 'Group id: 101');
  notContains('the -1 sentinel never shows as an id', out, 'id: -1');
  contains('one primary', out, 'btn--primary" id="use-spec" data-action="use-spec"');
  eq('one primary on object view', primaries(out), 1);
  contains('raw ACE lines present under closed Details', dirOut, 'A:fd:OWNER@:rwaDxtTcCoy');

  zeroModeCase: {
    const zero = objectView({ mode: 0 });
    const zeroMode = renderBuild(oneScreenVm(withPanel(zero)));
    contains('mode 0 renders as 0000', zeroMode, 'mode 0000 (---------);');
    notContains('mode 0 is never shown as missing', zeroMode, 'mode not available');
    const noMode = renderBuild(oneScreenVm(withPanel(objectView({ mode: null }))));
    contains('missing mode says not available', noMode, 'mode not available');
    notContains('missing mode invents no 0000', noMode, '0000 (---------)');
  }
  const badLine = renderBuild(oneScreenVm(withPanel(objectView({ dacl: ['total-garbage'] }))));
  contains('garbage line shown raw', badLine, '<code>total-garbage</code>');
  contains('garbage line is escaped in unknown class', badLine, 'ace ace--unknown');
  const hostileWho = renderBuild(oneScreenVm(withPanel(objectView({ dacl: ['A:g:' + H + ':w'] }))));
  notContains('hostile who never raw', hostileWho, H);
  contains('hostile who with g flag still prefixed Group', hostileWho, 'Group &lt;img');
  const noOwner = renderBuild(oneScreenVm(withPanel(objectView({ owner: null }))));
  contains('missing owner data says not available', noOwner, 'Owner id: not available; Group id: not available');
  const hostileOwner = renderBuild(oneScreenVm(withPanel(objectView({
    owner: { uid: H, gid: 2 ** 60, uidState: 'ok' + H, gidState: 'ok' },
  }))));
  notContains('hostile owner state never raw', hostileOwner, H);
  contains('hostile owner fields refused', hostileOwner, 'Owner id: not available; Group id: not available');
  notContains('number-shaped gid never rendered', hostileOwner, '1152921504606846976');

  let refused = withPanel(fileView);
  refused = browseReduce(refused, { type: 'useForFiles' });
  refused = browseReduce(refused, { type: 'selected', path: '/data/projects', kind: 'dir' });
  refused = browseReduce(refused, { type: 'readDone', seq: refused.seq, result: dirView });
  refused = browseReduce(refused, { type: 'useForFolders' });
  refused = browseReduce(refused, { type: 'staged', build: {
    dir: '/data/projects', file: '/data/projects/plan.xlsx', yaml: 'protocol: nfsv4',
    dirAces: dirView.dacl, fileAces: fileView.dacl, dirMode: dirView.mode, fileMode: fileView.mode,
    dirOwner: dirView.owner, fileOwner: fileView.owner, error: 'audit entries refused',
  } });
  const refusal = renderBuild(oneScreenVm(refused));
  contains('refusal offers save for CLI', refusal, 'Save spec for CLI');
  notContains('refusal is not mislabeled as an ordinary permission change', refusal, 'These permissions changed since you viewed them.');
  contains('refusal still shows ACL entries', refusal, 'aclpanel');
  eq('refusal screen has one primary', primaries(refusal), 1);
}

// ---------- error screen: sentence + action, raw ONLY inside Details ----------
{
  const out = renderError({ error: { sentence: 'Can\'t write audit permissions', action: 'Ask your FlashBlade administrator to grant audit access, then reconnect.', details: 'RAWONLY ' + H }, stage: 'build', action: { id: 'dismiss-error', label: 'Back to Build spec' } });
  contains('error sentence', out, 'Can&#39;t write audit permissions');
  contains('error action line', out, 'Ask your FlashBlade administrator');
  contains('error primary', out, '>Back to Build spec</button>');
  const openDetails = out.indexOf('<details');
  const rawPos = out.indexOf('RAWONLY');
  ok('raw text present (escaped)', rawPos > 0);
  ok('raw text only inside Details', openDetails >= 0 && rawPos > openDetails);
  notContains('raw never unescaped', out, H);
}

// ---------- focusability + live regions ----------
contains('heading focusable', screens['connect'], 'id="screen-heading" tabindex="-1"');
contains('verdict live region', screens['scan-result'], 'aria-live="polite"');
contains('every screen tone carries a word', screens['scan-result'], '<span class="verdict__tone">Attention</span>');

// ---------- Build revision 4: one screen, three panes ----------
function oneScreenTree() {
  return {
    root: '/data', path: '', pathIsDir: true, filter: '', filterAt: '/data',
    nodes: {
      '/data': {
        expanded: true, loading: false, error: '', truncated: false,
        entries: [
          { name: 'projects', isDir: true, isSymlink: false, path: '/data/projects' },
          { name: 'file.txt', isDir: false, isSymlink: false, path: '/data/file.txt' },
          { name: 'shortcut', isDir: false, isSymlink: true, path: '/data/shortcut' },
        ],
      },
    },
  };
}
function objectView(overrides) {
  return Object.assign({
    path: '/data/file.txt', kind: 'file', mode: 0o660,
    dacl: ['A::OWNER@:rwaTcCoy', 'A:g:GROUP@:r'], sacl: [],
    owner: { uid: '1000', gid: '100', uidState: 'ok', gidState: 'ok' },
  }, overrides || {});
}
function withPanel(view) {
  let browse = initialBrowse();
  browse = browseReduce(browse, { type: 'proofStarted', dir: '/data/projects' });
  browse = browseReduce(browse, { type: 'proofPassed', dir: '/data/projects', attempt: browse.proof.attempt });
  browse = browseReduce(browse, { type: 'selected', path: view.path, kind: view.kind });
  return browseReduce(browse, { type: 'readDone', seq: browse.seq, result: view });
}
function oneScreenVm(browse) {
  return { browse: browse || initialBrowse(), tree: oneScreenTree() };
}
{
  const vmNoProof = oneScreenVm();
  const noProof = renderBuild(vmNoProof);
  eq('no proof: middle pane copy', noProof.includes('Choose a test folder to show permissions'), true);
  eq('no proof: primary disabled', /data-action="use-spec"[^>]*disabled/.test(noProof) && noProof.includes('Use This Spec'), true);
  eq('no proof: footer line', noProof.includes('Needs a folder example and a file example.'), true);
  eq('no proof: no middle-pane actions yet', noProof.includes('id="use-as-test-folder"'), false);
  eq('no proof: exact read-only footer copy', noProof.includes('Permissions are only read here. The read check creates 1 temporary folder in the test folder and then deletes it.'), true);
  const lastDirOnly = oneScreenVm(Object.assign(initialBrowse(), { lastDir: '/data/projects' }));
  eq('test folder field ignores lastDir without shared draft', renderBuild(lastDirOnly).includes('value="/data/projects"'), false);
  eq('test folder field uses explicit shared draft', renderBuild(Object.assign(lastDirOnly, { testFolderInput: '/data/projects' })).includes('value="/data/projects"'), true);

  const unprovenDir = browseReduce(initialBrowse(), { type: 'selected', path: '/data/projects', kind: 'dir' });
  const beforeProof = renderBuild(oneScreenVm(unprovenDir));
  contains('before proof: selected folder name', beforeProof, '<h2>projects</h2>');
  contains('before proof: exact temporary-folder explanation', beforeProof, 'The app creates 1 temporary folder here to check that it can read permissions, then deletes it.');
  eq('before proof: one middle action enabled', /<button[^>]*id="use-as-test-folder"[^>]*>/.test(beforeProof) && !/id="use-as-test-folder"[^>]*disabled/.test(beforeProof), true);
  eq('before proof: no example actions rendered', /id="use-as-(?:folder|file)-example"/.test(beforeProof), false);
  const unprovenFile = browseReduce(initialBrowse(), { type: 'selected', path: '/data/file.txt', kind: 'file' });
  const fileBeforeProof = renderBuild(oneScreenVm(unprovenFile));
  contains('file before proof: exact instruction', fileBeforeProof, 'Select a folder first. The test folder must be a folder, not a file.');
  eq('file before proof: no middle actions rendered', /id="use-as-(?:test-folder|folder-example|file-example)"/.test(fileBeforeProof), false);

  const vmTree = oneScreenVm();
  eq('symlink row', renderBuild(vmTree).includes('link, not followed'), true);
  ok('symlink row cannot select for read', !/<button[^>]*data-action="tree-select"[^>]*data-path="\/data\/shortcut"/.test(renderBuild(vmTree)));

  const vmFile = oneScreenVm(withPanel(objectView()));
  const file = renderBuild(vmFile);
  eq('file selected: test-folder action disabled', /data-action="use-as-test-folder"[^>]*disabled/.test(file), true);
  eq('file selected: folder-example action disabled', /data-action="use-as-folder-example"[^>]*disabled/.test(file), true);
  ok('file selected: file-example action enabled', /data-action="use-as-file-example"[^>]*>/.test(file) && !/data-action="use-as-file-example"[^>]*disabled/.test(file));
  eq('raw ACL closed', /<details[^>]*>\s*<summary[^>]*>Raw ACL \(nfs4_getfacl form\)/.test(file), true);
  eq('read chip', file.includes('>read<'), true);
  eq('only the read row carries a read chip', (file.match(/<span class="browerow__tag">read</g) || []).length, 1);

  const vmFileInherited = oneScreenVm(withPanel(objectView({ dacl: ['A::OWNER@:r', 'A:I:10010:r'] })));
  eq('inherited group', renderBuild(vmFileInherited).includes('Marked inherited (1)'), true);
  eq('own group', renderBuild(vmFileInherited).includes('Own entries (1)'), true);

  const vmAudit = oneScreenVm(withPanel(objectView({ sacl: ['U::EVERYONE@:r'] })));
  eq('audit tag', renderBuild(vmAudit).includes('Audit entries (1)'), true);
  eq('audit chip', renderBuild(vmAudit).includes('>audited<'), true);

  let marked = withPanel(objectView({ path: '/data/projects', kind: 'dir', mode: 0o770, dacl: ['A::OWNER@:r'] }));
  marked = browseReduce(marked, { type: 'useForFolders' });
  marked = browseReduce(marked, { type: 'selected', path: '/data/file.txt', kind: 'file' });
  marked = browseReduce(marked, { type: 'readDone', seq: marked.seq, result: objectView() });
  marked = browseReduce(marked, { type: 'useForFiles' });
  const vmMarked = oneScreenVm(marked);
  const markedHtml = renderBuild(vmMarked);
  eq('slots', markedHtml.includes('Folders copy from') && markedHtml.includes('Files copy from'), true);
  eq('marked paths in slots', markedHtml.includes('/data/projects') && markedHtml.includes('/data/file.txt'), true);
  eq('example tags use title case', markedHtml.includes('Folder example') && markedHtml.includes('File example'), true);
  eq('row carries both test-folder and folder-example tags', /<span class="browerow__tag">Test folder<\/span> <span class="browerow__tag">Folder example<\/span>/.test(markedHtml), true);
  eq('test/example tags are visible text', /<span(?![^>]*aria-hidden)[^>]*class="browerow__tag">(?:Test folder|Folder example|File example)<\/span>/.test(markedHtml), true);
  const useSpecTag = /<button[^>]*data-action="use-spec"[^>]*>/.exec(markedHtml);
  ok('Use This Spec tag exists with both examples and no staging', !!useSpecTag);
  eq('Use This Spec enabled with both examples and no staging', !!useSpecTag && !/\sdisabled(?:\s|>)/.test(useSpecTag[0]), true);
  const missingFile = renderBuild(oneScreenVm(browseReduce(marked, { type: 'clearExample', which: 'file' })));
  eq('Use This Spec disabled with one example missing', /data-action="use-spec"[^>]*disabled/.test(missingFile), true);
  const busyMarked = renderBuild(Object.assign(oneScreenVm(marked), { busy: true }));
  eq('Use This Spec disabled while busy', /data-action="use-spec"[^>]*disabled/.test(busyMarked), true);

  const vmStaged = oneScreenVm(Object.assign({}, marked, { staged: { yaml: 'protocol: nfsv4', dir: '/data/projects', file: '/data/file.txt', dirAces: ['A::OWNER@:rw'], fileAces: objectView().dacl } }));
  eq('changed banner', renderBuild(vmStaged).includes('These permissions changed since you viewed them.'), true);
  eq('no path fields in main view', markedHtml.includes('id="browse-'), false);
  eq('typed-path action uses common words', markedHtml.includes('id="set-test-folder" data-action="set-test-folder">Use as test folder</button>'), true);
  const markedDirOnly = browseReduce(withPanel(objectView({ path: '/data/projects', kind: 'dir' })), { type: 'useForFolders' });
  const markedDirHtml = renderBuild(oneScreenVm(markedDirOnly));
  eq('proven test-folder action is checked', /id="use-as-test-folder"[^>]*>✓ Use as test folder<\/button>/.test(markedDirHtml), true);
  const aliasedDir = { ...markedDirOnly, proof: { ...markedDirOnly.proof, dir: '/data/projects/' } };
  const aliasedDirHtml = renderBuild(oneScreenVm(aliasedDir));
  eq('test-folder check compares canonical path aliases', /id="use-as-test-folder"[^>]*>✓ Use as test folder<\/button>/.test(aliasedDirHtml), true);
  eq('typed proof alias remains visible', aliasedDirHtml.includes('<code>/data/projects/</code>'), true);
  eq('file-example action is checked when chosen', /id="use-as-file-example"[^>]*>✓ Use as file example<\/button>/.test(markedHtml), true);
  eq('folder-example action is checked when chosen', /id="use-as-folder-example"[^>]*>✓ Use as folder example<\/button>/.test(markedDirHtml), true);
  const fullTreeDialog = renderTreeDialog(oneScreenTree());
  eq('full-tree dialog keeps its own Choose action', fullTreeDialog.includes('id="browse-choose"') && fullTreeDialog.includes('data-action="browse-choose"'), true);
  eq('full-tree dialog has no test-folder action', fullTreeDialog.includes('data-action="use-as-test-folder"'), false);
}

// ---------- banned wording ----------
const allHtml = Object.values(screens).join('') + renderStepBar(flowMismatch) + renderTreeDialog(oneScreenTree());
const legacyFolderWords = 'Set ' + 'Folder';
const legacyTypedFolderWords = 'Set Test ' + 'Folder';
const legacyFolderExampleWords = 'Use for ' + 'Folders';
const legacyFileExampleWords = 'Use for ' + 'Files';
for (const banned of ['Remaining', 'Read without proof', 'SACL plan', legacyFolderWords, legacyTypedFolderWords, legacyFolderExampleWords, legacyFileExampleWords]) {
  notContains('banned wording: ' + banned, allHtml, banned);
}

// ---------- cli.mjs (review items 23/24) ----------
{
  // POSIX: single-quoted values, embedded quotes escaped '\\''; a backslash
  // inside single quotes is literal (safe), which is what the guard-legal
  // backslash NFS names need.
  eq('posix quote-all', quotePosix('/data/projects'), "'/data/projects'");
  eq('posix apostrophe', quotePosix("it's"), "'it'\\''s'");
  eq('posix backslash literal', quotePosix('a\\\\b'), "'a\\\\b'");
  // PowerShell: single-quoted literals with doubled quotes.
  eq('ps quote-all', quotePowerShell('/data/projects'), "'/data/projects'");
  eq('ps apostrophe doubled', quotePowerShell("it's"), "'it''s'");

  const vm = {
    server: 'fb.example', export: '/data', folder: '/data/my projects', uid: 1000, gid: 1000,
    excludes: ['.snapshot', 'tmp'], file: '/data/templates/file.txt', dir: '/data/templates',
    probeDir: '/data/scratch',
  };
  const scan = cliLine('scan', vm, 'posix');
  contains('scan --validate', scan, "'--validate'");
  contains('scan --one-filesystem (the GUI forces it)', scan, "'--one-filesystem'");
  contains('scan transport', scan, '--transport=userspace');
  contains('scan server', scan, "'fb.example'");
  contains('scan export', scan, "'/data'");
  contains('scan auth', scan, "'--auth-uid' '1000' '--auth-gid' '1000'");
  contains('scan excludes', scan, "'--exclude' '.snapshot' '--exclude' 'tmp'");
  contains('scan spec placeholder', scan, "'spec.yaml'");
  contains('scan quotes the space path', scan, "'/data/my projects'");
  notContains('scan not apply', scan, "'--apply'");
  const psScan = cliLine('scan', vm, 'powershell');
  contains('powershell line too', psScan, "'--one-filesystem'");
  notContains('powershell has no backslash escapes', psScan, "\\'");

  const app = cliLine('apply', vm, 'posix');
  contains('apply flags', app, "'--apply' '--compare'");
  contains('apply one-filesystem', app, "'--one-filesystem'");
  notContains('apply not validate', app, "'--validate'");

  // The build line names the EXEMPLARS and the probe, never the repair target.
  const build = cliLine('build', vm, 'posix');
  contains('build uses build-spec', build, "'build-spec'");
  contains('build output name', build, "'--output' 'spec.yaml'");
  contains('build probe flag', build, "'--probe-dir' '/data/scratch'");
  contains('build exemplar folder', build, "'/data/templates'");
  contains('build exemplar file', build, "'/data/templates/file.txt'");
  notContains('build does not carry the repair target', build, "'/data/my projects'");
  notContains('build is not a repair run', build, "'--apply'");

  const block = cliBlock('scan', vm);
  eq('block note', block.note, APPROXIMATION_NOTE);
  ok('block has both shells', block.posix.startsWith("'permissionreset'") && block.powershell.startsWith("'permissionreset'"));
  const quoteVm = { server: "it's", export: '/d', folder: '/d/x', uid: 1, gid: 1 };
  ok('shells differ on an apostrophe server', cliLine('scan', quoteVm, 'posix') !== cliLine('scan', quoteVm, 'powershell'));
  contains('posix escapes the apostrophe', cliLine('scan', quoteVm, 'posix'), "'it'\\''s'");
  contains('powershell doubles the apostrophe', cliLine('scan', quoteVm, 'powershell'), "'it''s'");
  const rendered = renderScan({ phase: 'ready', target: { server: 'fb.example', export: '/data', folder: '/data/x', excludes: [] }, canRun: true, cli: block });
  contains('screens label POSIX sh', rendered, 'CLI equivalent — POSIX sh');
  contains('screens label PowerShell', rendered, 'CLI equivalent — PowerShell');
  notContains('no cmd.exe form', rendered.toLowerCase(), 'cmd.exe');
  contains('approximation note rendered', rendered, 'Approximate');
}

// ---------- browse dialog: success listing and error case SEPARATELY ----------
// (review item 31: one render that carries both the error text and the entry
// rows proved nothing, because an errored listing renders no rows at all.)
{
  const nasty = 'it\'s "quoted" <img src=x onerror=alert(1)>';
  const nastyPath = '/data/' + nasty;
  const success = renderBrowseDialog({
    kind: 'folder', path: '/data', loading: false,
    entries: [
      { name: nasty, isDir: true, path: nastyPath },
      { name: 'plain', isDir: false, path: '/data/plain' },
    ],
  });
  notContains('browse success: no raw markup', success, '<img src=x onerror=alert(1)>');
  contains('browse success: name text escaped', success, '&lt;img src=x onerror=alert(1)&gt;');
  contains('browse success: apostrophe escaped in text', success, '&#39;');
  contains('browse success: quote escaped in the data-path attribute', success, 'data-path="/data/it&#39;s &quot;quoted&quot; &lt;img src=x onerror=alert(1)&gt;"');
  notContains('browse success: no unescaped quote closes the attribute', success, 'data-path="/data/it\'s');
  const successErr = renderBrowseDialog({ kind: 'folder', path: nasty, loading: false, entries: [] });
  notContains('browse path: hostile path escaped', successErr, '<img src=x onerror=alert(1)>');
  contains('browse path: escaped in the path line', successErr, '&lt;img');
  const failed = renderBrowseDialog({ kind: 'folder', path: '/data', loading: false, error: nasty });
  notContains('browse error: message escaped', failed, '<img src=x onerror=alert(1)>');
  contains('browse error: message shown escaped', failed, '&lt;img src=x onerror=alert(1)&gt;');
  contains('browse error: Choose disabled', failed, 'data-action="browse-choose" disabled');
  notContains('browse error: Cancel stays live', failed, 'data-action="browse-close" disabled');
}

// ---------- browse dialog: loading state (item 19) ----------
{
  const loading = screens['dialog-loading'];
  contains('loading shows the loading line', loading, 'Loading');
  contains('loading disables Choose', loading, 'data-action="browse-choose" disabled');
  contains('loading disables Up', loading, 'data-action="browse-up" disabled');
  ok('loading keeps Cancel enabled', /data-action="browse-close"[^>]*>/.test(loading) && !/data-action="browse-close"[^>]*disabled/.test(loading));
}

// ---------- Connect result: committed target, identity, warnings (item 25) ----------
{
  const out = renderConnect({
    server: 'fb.example', export: '/data', uid: '1001', gid: '1001',
    canConnect: true, busy: false,
    connected: true, committedServer: 'fb.example', committedExport: '/data',
    identity: 'uid 1001, gid 1001, no extra groups',
    warnings: ['WARNING: auxiliary group list is unavailable on Windows.'],
  });
  contains('connect result names the identity', out, 'Running as uid 1001, gid 1001, no extra groups');
  contains('connect result names the committed target', out, 'Connected to <code>fb.example</code> export <code>/data</code>');
  contains('connect warnings block appears', out, 'Warnings (1)');
  contains('connect warning text', out, 'auxiliary group list is unavailable on Windows');
  const hostile = renderConnect({
    server: 's', export: '/data', uid: '1', gid: '1', canConnect: true,
    connected: true, committedServer: H, committedExport: H, identity: H, warnings: [H],
  });
  escapedSomewhere('connect result fields', hostile);
}

// ---------- Connect inputs freeze during the handshake (item 2) ----------
{
  const busy = renderConnect({ server: 's', export: '/data', uid: '1', gid: '1', canConnect: true, busy: true });
  ok('server frozen while connecting', /id="f-server"[^>]*disabled/.test(busy));
  ok('gids frozen while connecting', /id="f-gids"[^>]*disabled/.test(busy));
  contains('connect button disabled mid-handshake', busy, 'data-action="connect" disabled');
}

// ---------- Connect carries NO folder (design section 13.1) ----------
{
  const out = renderConnect({ server: 'fb.example', export: '/data', uid: '1', gid: '1', canConnect: true });
  notContains('connect has no folder field', out, 'Folder to repair');
  notContains('connect has no folder input at all', out, 'f-folder');
  notContains('connect has no whole-export box', out, 'Repair the whole export');
  notContains('connect has no f-whole box', out, 'f-whole');
  // The Connect button opens on server/export/uid/gid alone — no folder check.
  ok('connect primary enabled with no folder anywhere', /data-action="connect">Connect<\/button>/.test(out));
}

// ---------- Scan pre-scan screen: the folder field, Browse, and the gate ----------
{
  const off = renderScan({
    phase: 'ready', target, folder: '', wholeExport: false,
    folderCheck: { ok: false, code: 'empty', message: 'choose the folder to repair' },
    canRun: false, folderAttempted: true,
  });
  contains('scan asks for the folder to repair', off, 'Folder to repair');
  contains('scan folder field carries the typed value', off, 'id="f-folder" data-field="f-folder"');
  contains('scan folder has a Browse button', off, 'data-action="browse" data-field-target="f-folder"');
  contains('scan shows the field refusal', off, 'choose the folder to repair');
  contains('scan is locked until the folder is valid', off, 'data-action="start-scan" disabled');
  contains('whole-export box wording', off, 'Repair the whole export (needs an extra confirm at Apply)');
  const on = renderScan({ phase: 'ready', target, folder: '/data/projects', folderCheck: { ok: true, clean: '/data/projects' }, canRun: true });
  ok('scan enables once the folder passes', /data-action="start-scan">Scan<\/button>/.test(on) && !/data-action="start-scan" disabled/.test(on));
  ok('no refusal line once valid', !/is-bad/.test(on));
  const atRoot = renderScan({ phase: 'ready', target, folder: '/data', folderCheck: { ok: false, code: 'whole-export', message: 'repairing the whole export needs its own confirmation' }, canRun: false, folderAttempted: true });
  contains('whole-export refusal shown at the root', atRoot, 'repairing the whole export needs its own confirmation');
  contains('whole-export root keeps Scan locked', atRoot, 'data-action="start-scan" disabled');
}

// ---------- whole-export checkbox is a property of the CANONICAL root (item 14) ----------
{
  const sub = renderScan({ phase: 'ready', target, folder: '/data/projects', wholeExport: false, folderCheck: { ok: true, clean: '/data/projects' }, wholeExportAvailable: false, canRun: true });
  contains('checkbox disabled when the folder is not the export root', sub, 'id="f-whole" data-field="f-whole" disabled');
  contains('checkbox explains availability', sub, 'Available when the folder to repair is the export root itself');
  const root = renderScan({ phase: 'ready', target, folder: '/data', wholeExport: true, folderCheck: { ok: true, clean: '/data' }, wholeExportAvailable: true, canRun: true });
  ok('checkbox live at the export root', /id="f-whole"[^>]*checked/.test(root) && !/id="f-whole"[^>]*disabled/.test(root));
  const busy = renderScan({ phase: 'ready', target, folder: '/data/projects', folderCheck: { ok: true, clean: '/data/projects' }, canRun: false, busy: true });
  ok('scan folder frozen mid-rebuild', /id="f-folder"[^>]*disabled/.test(busy) && /id="browse-f-folder"[^>]*disabled/.test(busy));
  // A checkbox flag pointed at a subfolder must NOT raise the whole-export ack.
  const confirm = renderApply({ phase: 'confirm', target: { server: 's', export: '/data', folder: '/data/projects', wholeExport: true, excludes: [] }, previewId: 'p1', acks: { ackRecovery: true, ackCanary: true } });
  notContains('no ack-whole box for a subfolder flagged whole-export', confirm, 'ack-whole');
  ok('subfolder confirm is lit', !/data-reason-target="confirm-unmet-reasons" disabled/.test(confirm));
}

// ---------- Build: capture busy and proof states ----------
{
  let busyBrowse = withPanel(objectView({ path: '/data/projects', kind: 'dir' }));
  busyBrowse = browseReduce(busyBrowse, { type: 'useForFolders' });
  busyBrowse = browseReduce(busyBrowse, { type: 'selected', path: '/data/file.txt', kind: 'file' });
  busyBrowse = browseReduce(busyBrowse, { type: 'readDone', seq: busyBrowse.seq, result: objectView() });
  busyBrowse = browseReduce(busyBrowse, { type: 'useForFiles' });
  const building = renderBuild(Object.assign(oneScreenVm(busyBrowse), { busy: true }));
  contains('Use This Spec disabled while capture runs', building, 'data-action="use-spec" disabled');
  const proving = renderBuild(oneScreenVm(browseReduce(initialBrowse(), { type: 'proofStarted', dir: '/data/projects' })));
  contains('proving state', proving, 'Proving safe reads…');
  let failedBrowse = initialBrowse();
  failedBrowse = browseReduce(failedBrowse, { type: 'proofStarted', dir: '/data/projects' });
  failedBrowse = browseReduce(failedBrowse, { type: 'proofFailed', dir: '/data/projects', attempt: failedBrowse.proof.attempt, error: 'probe failed exactly' });
  const failedProof = renderBuild(oneScreenVm(failedBrowse));
  contains('proof failure carried verbatim', failedProof, 'probe failed exactly');
}

// ---------- Preview/Confirm warnings and carried-forward lines (item 27) ----------
{
  const leftover = 'WARNING: probe directory /data/.permissionreset-probe-0f0f may have been left behind';
  const prev = renderApply({
    phase: 'preview', target,
    report: { verdict: 'preview', counts: { candidates: 2 }, warnings: [leftover], incomplete: ['could not read /data/x: permission denied'] },
    canConfirm: true,
  });
  contains('preview shows the warnings block', prev, 'warnings__item--warn');
  contains('preview shows the warning text', prev, 'probe directory');
  contains('preview shows incomplete reasons as words', prev, 'could not read /data/x: permission denied');
  const confirm = renderApply({
    phase: 'confirm', target, previewId: 'p1', acks: { ackRecovery: true, ackCanary: true },
    warningsReport: { warnings: [leftover], incomplete: [] },
  });
  contains('confirm carries the preview warning forward', confirm, 'warnings__item--warn');
  contains('confirm names the leftover probe', confirm, 'probe directory');
}

// ---------- Verify: its own destinations (item 21) ----------
{
  const nothing = renderVerify({ phase: 'result', target, report: { verdict: 'nothing-compared', complete: true, counts: { enumerated: 3, noConstraint: 3 } } });
  contains('verify nothing-compared reviews scope', nothing, '>Review scope</button>');
  ok('review scope goes to the scan step (Build is locked post-apply)', /data-action="to-step" data-step="scan"/.test(nothing.replace(' class="btn btn--primary"', '')) || /data-step="scan"/.test(nothing));
  notContains('nothing-compared never routes to locked Build', nothing, 'data-step="build"');
  const inc = renderVerify({ phase: 'result', target, report: { verdict: 'incomplete', complete: false, counts: { unreadableDirs: 2 } } });
  contains('verify incomplete re-runs VERIFY', inc, '>Verify again</button>');
  ok('verify again is the verify action', /data-action="start-verify"/.test(inc));
  const canc = renderVerify({ phase: 'result', target, report: { verdict: 'cancelled', complete: false, counts: {} } });
  contains('verify cancelled re-runs VERIFY too', canc, '>Verify again</button>');
}

// ---------- Scan result: the secondary action is a real control (item 7) ----------
{
  const mism = renderScan({ phase: 'result', target, report: repMismatch, cli: cliObj });
  contains('mismatches screen offers Preview apply', mism, '>Preview apply</button>');
  contains('mismatches screen also offers Scan again', mism, '>Scan again</button>');
  eq('still exactly one primary', (mism.match(/btn--primary/g) || []).length, 1);
}

// ---------- Review item 5: every verdict screen offers "Edit folder" ----------
// It routes back to the pre-scan inputs (app.js launches nothing); the button
// itself is a ghost, so the one-primary rule survives on every verdict.
{
  const verdicts = {
    mismatch: { verdict: 'mismatches', complete: true, counts: countsMismatch, warnings: [], problems: [] },
    incomplete: { verdict: 'incomplete', complete: false, counts: countsMismatch, warnings: [] },
    'nothing-compared': { verdict: 'nothing-compared', complete: true, counts: { enumerated: 3, noConstraint: 3 }, warnings: [] },
    'all match': { verdict: 'all match', complete: true, counts: { matched: 5 }, warnings: [] },
    cancelled: { verdict: 'cancelled', complete: false, counts: { enumerated: 9 }, warnings: [] },
  };
  for (const [name, rep] of Object.entries(verdicts)) {
    const out = renderScan({ phase: 'result', target, report: rep });
    contains('scan ' + name + ' screen offers Edit folder', out, 'data-action="edit-folder">Edit folder');
    eq('scan ' + name + ' screen keeps one primary', primaries(out), 1);
    const vout = renderVerify({ phase: 'result', target, report: rep });
    contains('verify ' + name + ' screen offers Edit folder', vout, 'data-action="edit-folder">Edit folder');
    eq('verify ' + name + ' screen keeps one primary', primaries(vout), 1);
  }
  // The pre-scan and running screens do NOT grow the button (it is a result-
  // screen escape, and the running screen stays button-honest).
  notContains('scan ready has no Edit folder', renderScan({ phase: 'ready', target, folder: '/data/projects', folderCheck: { ok: true }, canRun: true }), 'edit-folder');
  notContains('verify ready has no Edit folder', renderVerify({ phase: 'ready', target }), 'edit-folder');
}

// ---------- Review item 1: result screens name the BACKEND's actual root ----------
{
  const rep = { verdict: 'mismatches', complete: true, root: '/data/projects /keep-me', server: 'srv.actual', export: '/data', counts: countsMismatch, warnings: [], problems: [] };
  const staleTarget = { server: 'old.host', export: '/old', folder: '/something/else', wholeExport: false, excludes: [] };
  const out = renderScan({ phase: 'result', target: staleTarget, report: rep });
  contains('scan result names the scanned root, not the form', out, '<code>/data/projects /keep-me</code>');
  contains('scan result names the scanned server', out, '<code>srv.actual</code>');
  notContains('scan result drops the drifted form folder', out, '/something/else');
  const vout = renderVerify({ phase: 'result', target: staleTarget, report: rep });
  contains('verify result names the scanned root', vout, '<code>/data/projects /keep-me</code>');
  // No report root (a refused run): fall back to the committed target.
  const noRoot = renderScan({ phase: 'result', target, report: { verdict: 'incomplete', complete: false, counts: {} } });
  contains('no report.root falls back to the form folder', noRoot, '<code>/data/projects</code>');
}

// ---------- Fatal backend screen (item 18) ----------
{
  const fatal = renderFatalBackend({ detail: 'The app could not load its backend' });
  contains('fatal heading', fatal, 'The app could not load its backend');
  contains('fatal advice', fatal, 'Close this window and start the app again');
  eq('fatal screen offers no action buttons', (fatal.match(/<button/g) || []).length, 0);
}

ok('every string check passed', failed === 0);
report();
`, screensURL, cliURL, flowURL, browseURL)
	runNodeDriver(t, "screens.mjs", driver)
}
