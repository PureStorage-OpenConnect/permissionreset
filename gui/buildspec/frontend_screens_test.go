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
//   - a Build refusal offers both "Choose different examples" and
//     "Save spec for CLI";
//   - no screen says "Remaining", "Read without proof" or "SACL plan";
//   - cli.mjs quotes POSIX and Windows variants and uses the real flags,
//     marked as an approximation.
//
// Skips (like the other frontend tests) when node is absent.
func TestFrontendScreens(t *testing.T) {
	screensURL := frontendModuleURL(t, "screens.mjs")
	cliURL := frontendModuleURL(t, "cli.mjs")
	flowURL := frontendModuleURL(t, "flow.mjs")
	driver := fmt.Sprintf(nodeHarness+`
import { esc, renderStepBar, renderNotice, renderConnect, renderBuild, renderScan, renderApply, renderVerify, renderError, renderBrowseDialog, renderFatalBackend } from %q;
import { cliLine, cliBlock, quotePosix, quotePowerShell, APPROXIMATION_NOTE } from %q;
import { initialFlow, reduce } from %q;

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
  'build-idle': renderBuild({ dir: '', file: '', probeDir: '', canBuild: false, specReady: false }),
  'build-refusal': renderBuild({
    dir: '/x', file: '/x/y', probeDir: '/x',
    read: { dir: '/x', file: '/x/y', dirAces: ['A:fd:OWNER@:rwaDxtTcCoy'], fileAces: ['A::OWNER@:rwaTcCoy'], dirMode: 0o770, fileMode: 0o660, yaml: 'protocol: nfsv4' },
    refusal: { sentence: 'nope', action: 'choose other', details: 'raw' },
  }),
  'build-ready': renderBuild({ dir: '/x', file: '/x/y', probeDir: '/x', specReady: true, specText: 'protocol: nfsv4', cli: cliObj }),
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
escapedSomewhere('build paths + spec text', renderBuild({ dir: H, file: H, probeDir: H, specReady: true, specText: H, savedPath: H, cli: cliObj }));
escapedSomewhere('build refusal text', renderBuild({ dir: H, file: H, probeDir: H, read: { dir: H, file: H, dirAces: ['A:fd:OWNER@:rwaDxtTcCoy'], fileAces: ['A::OWNER@:rwaTcCoy'], dirMode: 0o770, fileMode: 0o660, yaml: H }, refusal: { sentence: H, action: H, details: H } }));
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
  contains('apply disabled without acks', confirmHtml, 'data-action="apply-now" disabled');
  notContains('no whole-export box for a subtree', confirmHtml, 'ack-whole');
  const acked = renderApply({ phase: 'confirm', target, previewId: 'p1', acks: { ackRecovery: true, ackCanary: true } });
  notContains('apply enabled with both acks', acked, 'data-action="apply-now" disabled');
  const whole = renderApply({ phase: 'confirm', target: Object.assign({}, target, { folder: '/data' }), previewId: 'p1', acks: { ackRecovery: true, ackCanary: true } });
  contains('whole-export box appears at the export root', whole, 'id="ack-whole"');
  contains('whole-export still gates Apply', whole, 'data-action="apply-now" disabled');
  const wholeAcked = renderApply({ phase: 'confirm', target: Object.assign({}, target, { folder: '/data' }), previewId: 'p1', acks: { ackRecovery: true, ackCanary: true, ackWholeExport: true } });
  notContains('whole export lit with its own ack', wholeAcked, 'data-action="apply-now" disabled');
  const noId = renderApply({ phase: 'confirm', target, previewId: '', acks: { ackRecovery: true, ackCanary: true } });
  contains('no preview id keeps Apply disabled', noId, 'data-action="apply-now" disabled');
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

// ---------- Build phase 1: the read form ----------
{
  const out = renderBuild({ dir: '/x', file: '/x/y', probeDir: '/x', canBuild: true, specReady: false });
  contains('phase 1 primary is Read examples', out, '>Read examples</button>');
  notContains('phase 1 has no Use this spec', out, 'Use this spec');
  notContains('phase 1 shows no ACL panels', out, 'aclpanel');
  contains('phase 1 marks only, says read-only', out, 'This step only reads.');
  // Design 13.3: the DACL switch is back behind Details, disabled, with the
  // reason, and never rendered checked.
  contains('DACL switch disabled under Details', out, 'id="f-dacl" disabled');
  contains('DACL switch carries the reason', out, 'Audit entries are not supported in this version, so this switch is off.');
  contains('DACL switch label is the restored wording', out, '>Also write the DACL</label>');
  ok('DACL switch never checked', !/id="f-dacl"[^>]*checked/.test(out));
  // The probe field moved under Details (design 13.2).
  const probeAt = out.indexOf('Probe folder');
  const detailsAt = out.indexOf('<details');
  ok('probe lives inside Details', probeAt > detailsAt && detailsAt >= 0);
}

// ---------- Build phase 2: the ACLs are shown before anything continues ----------
{
  const read = {
    dir: '/data/projects', file: '/data/projects/plan.xlsx',
    dirAces: ['A:fd:OWNER@:rwaDxtTcCoy', 'A:fdg:GROUP@:rxtncy', 'A:fdInI:10010:r'],
    fileAces: ['A::OWNER@:rwaTcCoy', 'D::EVERYONE@:waDdo'],
    dirMode: 0o770, fileMode: 0o660, yaml: 'protocol: nfsv4\n',
    dirOwner: { uid: '1000', gid: '100', uidState: 'ok', gidState: 'ok' },
    fileOwner: { uid: '', gid: '101', uidState: 'name', gidState: 'ok' },
  };
  const out = renderBuild({ dir: read.dir, file: read.file, probeDir: read.dir, read });
  contains('phase 2 heading is the marked permissions', out, 'These are the permissions you marked');
  contains('phase 2 nothing-written line', out, 'Nothing was written to either example.');
  contains('folder example path', out, '/data/projects</code>');
  contains('file example path', out, '/data/projects/plan.xlsx</code>');
  contains('folder mode read from server', out, 'Mode 0770 (rwxrwx---) (read from the server)');
  contains('file mode read from server', out, 'Mode 0660 (rw-rw----) (read from the server)');
  contains('owner label', out, 'Owner (owner@)');
  contains('group label', out, 'Group (group@)');
  contains('everyone label', out, 'Everyone (everyone@)');
  contains('numeric shown as stored', out, '10010');
  // An f/d entry applies to the exemplar object itself too, then passes down
  // (review item 11: two parts, never the inheritance half alone).
  contains('g-flag entry applies here and down', out, 'applies to: this folder; also inherited by: files, subfolders');
  contains('g-flag entry names inheritance', out, 'also inherited by: files, subfolders');
  contains('inherited entry marked', out, '(inherited)');
  contains('deny type shown', out, 'Deny');
  contains('numbered entries list', out, 'aclpanel__aces');
  // The resulting rules and the remaining "cannot show" note. The ids
  // disclaimer left when the panels began reading owner ids; pinning its
  // absence so it cannot come back next to real ids.
  contains('spec will apply heading', out, 'The spec will apply:');
  contains('folder rule', out, 'Every folder under the folder to repair gets the folder permissions (3 entries).');
  contains('file rule', out, 'Every file gets the file permissions (2 entries).');
  notContains('no owner/group ids-not-read note', out, 'Owner and group ids are not read');
  contains('SMB-only note', out, 'SMB-only state (protected, auto-inherit) is not visible over NFS');
  // Owner lines: folder numeric on both fields, file owner is a server-side
  // name while its group is numeric — the three per-field states, one panel
  // apart. Ids arrive as decimal strings ('' on a name field), and the old
  // -1 sentinel never renders as an id.
  contains('folder owner ids numeric', out, 'Owner id: 1000   Group id: 100');
  contains('file owner stated as a name', out, 'Owner: a name, not a numeric id');
  contains('file group numeric beside name owner', out, 'Group id: 101');
  // (The sentinel must not surface as an id: the only "id:" words on the
  // panels are 1000/100/101, asserted above; this pins the two raw forms
  // a leak would take, in owner-line context.)
  notContains('the -1 sentinel never shows as an id', out, 'id: -1');
  notContains('no negative id renders on an owner line', out, 'Owner id: -');
  // Phase 2 actions: Use this spec is the single primary; Choose is the ghost.
  contains('use this spec primary', out, 'btn--primary" data-action="use-spec">Use this spec');
  contains('choose different examples ghost', out, 'data-action="reset-examples">Choose different examples');
  eq('phase 2 has one primary', primaries(out), 1);
  notContains('phase 2 offers no Continue yet', out, 'Continue to Scan');
  // Raw ACE lines under Details (design 13.2 "ACE lines as stored").
  contains('raw ACE lines present', out, 'A:fd:OWNER@:rwaDxtTcCoy');
  const rawAt = out.indexOf('A:fd:OWNER@:rwaDxtTcCoy');
  const detAt = out.indexOf('<details');
  ok('raw ACE lines are inside Details', detAt >= 0 && rawAt > detAt);
  // Review item 12: 0000 is a real mode ("nobody may do anything") and
  // renders in full; only MISSING data gets the not-available line.
  const zeroMode = renderBuild({ read: { dir: '/d', file: '/d/f', dirAces: ['A::OWNER@:r'], fileAces: [], dirMode: 0, fileMode: 0, yaml: 'x' } });
  contains('mode 0 renders as 0000', zeroMode, 'Mode 0000 (---------) (read from the server)');
  notContains('mode 0 is never shown as missing', zeroMode, 'Mode not available');
  const noMode = renderBuild({ read: { dir: '/d', file: '/d/f', dirAces: ['A::OWNER@:r'], fileAces: [], dirMode: null, fileMode: undefined, yaml: 'x' } });
  contains('missing mode says not available', noMode, 'Mode not available');
  notContains('missing mode invents no 0000', noMode, '0000 (---------)');
  // An unparseable ACE line shows its raw text, never a fabricated row.
  const badLine = renderBuild({ read: { dir: '/d', file: '/d/f', dirAces: ['total-garbage'], fileAces: ['A::OWNER@:r'], dirMode: 0o700, fileMode: 0o600, yaml: 'x' } });
  contains('garbage line shown raw', badLine, '<code>total-garbage</code>');
  contains('garbage line is escaped in unknown class', badLine, 'ace ace--unknown');
  // A hostile principal never reaches the DOM as markup.
  const hostileWho = renderBuild({ read: { dir: '/d', file: '/d/f', dirAces: ['A::' + H + ':r'], fileAces: ['A:g:' + H + ':w'], dirMode: 0o700, fileMode: 0o600, yaml: 'x' } });
  notContains('hostile who never raw', hostileWho, H);
  contains('hostile who escaped in folder panel', hostileWho, '&lt;img src=x onerror=alert(1)&gt;');
  contains('hostile who with g flag still prefixed Group', hostileWho, 'Group &lt;img');
  eq('hostile-who screen has one primary', primaries(hostileWho), 1);
  // Owner states with no data at all (an older read result, or a capture
  // whose reader could not ask): every field says "not available", and no
  // number is invented.
  const noOwner = renderBuild({ read: { dir: '/d', file: '/d/f', dirAces: ['A::OWNER@:r'], fileAces: [], dirMode: 0o700, fileMode: 0o600, yaml: 'x' } });
  contains('missing owner data says not available', noOwner, 'Owner id: not available   Group id: not available');
  // A hostile owner payload: markup in the state words or the id fields can
  // neither render (states outside ok/name are unavailable words, values
  // that are not decimal strings are refused) nor escape into the DOM raw.
  const hostileOwner = renderBuild({ read: { dir: '/d', file: '/d/f', dirAces: [], fileAces: [], yaml: 'x',
    dirOwner: { uid: H, gid: '5', uidState: 'ok' + H, gidState: 'ok' },
    fileOwner: { uid: '1000', gid: 2 ** 60, uidState: 'ok', gidState: 'ok' } } });
  notContains('hostile owner state never raw', hostileOwner, H);
  contains('hostile uid under a corrupt ok state refused', hostileOwner, 'Owner id: not available   Group id: 5');
  contains('hostile gid word refused beside numeric uid', hostileOwner, 'Owner id: 1000   Group id: not available');
  // A JSON NUMBER id is refused outright, never coerced: 2**60 exceeds
  // 2^53, and by the time JS holds a number the exact server id may already
  // be gone — the screen prints nothing rather than a possibly-rounded claim.
  contains('file uid string renders beside refused number', hostileOwner, 'Owner id: 1000');
  notContains('number-shaped gid never rendered', hostileOwner, '1152921504606846976');
}

// ---------- Build refusal offers both actions (phase 2, no Use button) ----------
{
  const out = renderBuild({
    dir: '/x', file: '/x/y', probeDir: '/x',
    read: { dir: '/x', file: '/x/y', dirAces: ['A:fd:OWNER@:rwaDxtTcCoy'], fileAces: ['A::OWNER@:rwaTcCoy'], dirMode: 0o770, fileMode: 0o660, yaml: 'protocol: nfsv4' },
    refusal: { sentence: 'These examples carry audit (SACL) entries, which this flow cannot scan or apply.', action: 'Save the spec and use the command line, or choose different exemplars.', details: 'raw' },
  });
  contains('refusal offers different examples', out, 'Choose different examples');
  contains('refusal offers save for CLI', out, 'Save spec for CLI');
  contains('refusal primary is choose-examples', out, 'btn--primary" data-action="reset-examples"');
  notContains('refusal has no Use this spec', out, 'Use this spec');
  // Design 13.2: the refusal is shown alongside the same ACL view.
  contains('refusal still shows the ACL panels', out, 'aclpanel');
  eq('refusal screen has one primary', primaries(out), 1);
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

// ---------- banned wording ----------
const allHtml = Object.values(screens).join('') + renderStepBar(flowMismatch);
for (const banned of ['Remaining', 'Read without proof', 'SACL plan']) {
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
    canRun: false,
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
  const atRoot = renderScan({ phase: 'ready', target, folder: '/data', folderCheck: { ok: false, code: 'whole-export', message: 'repairing the whole export needs its own confirmation' }, canRun: false });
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
  ok('subfolder confirm is lit', !/data-action="apply-now" disabled/.test(confirm));
}

// ---------- Build: frozen while building; probe never defaults to the root (items 3/15) ----------
{
  const building = renderBuild({ dir: '/d', file: '/d/f', probeDir: '/d', busy: true, canBuild: false, specReady: false });
  contains('reading label', building, 'Reading');
  notContains('old Build spec label gone', building, '>Build spec</button>');
  contains('build button disabled mid-run', building, 'data-action="build" disabled');
  ok('inputs frozen mid-run', /id="f-dir"[^>]*disabled/.test(building) && /id="f-probe"[^>]*disabled/.test(building));
  const blocked = renderBuild({ dir: '', file: '', probeDir: '', canBuild: false, specReady: false, probeBlocked: true });
  contains('export-root probe refused in the hint', blocked, 'The export root itself cannot hold the probe');
  contains('export-root probe asks for a folder', blocked, 'Choose a probe folder');
  // Design section 13.1: the probe defaults to the FOLDER EXAMPLE, not the
  // folder to repair, and the hint says so.
  const plain = renderBuild({ dir: '/d', file: '/d/f', probeDir: '/d', canBuild: true, specReady: false });
  contains('probe hint names the example default', plain, 'Defaults to the folder example');
  notContains('probe hint no longer points at the repair folder', plain, 'Defaults to the folder to repair');
  const atRoot = renderBuild({ dir: '/data', file: '/data/f', probeDir: '/data', canBuild: true, specReady: false, probeBlocked: true });
  contains('export-root probe edit line when the default landed on the root', atRoot, 'The export root cannot hold the probe; choose a different folder here.');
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
`, screensURL, cliURL, flowURL)
	runNodeDriver(t, "screens.mjs", driver)
}
