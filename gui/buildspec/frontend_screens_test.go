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
import { esc, renderStepBar, renderNotice, renderConnect, renderBuild, renderScan, renderApply, renderVerify, renderError, renderBrowseDialog } from %q;
import { cliLine, quotePosix, quoteWindows, APPROXIMATION_NOTE } from %q;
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
fs = reduce(fs, { type: 'connected', server: 'a.example', export: '/data', folder: '/data/projects' });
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
  'connect': renderConnect({ server: 'fb.example', export: '/data', uid: '1000', gid: '1000', folder: '/data/projects', folderCheck: { ok: true }, canConnect: true }),
  'connect-busy': renderConnect({ server: '', export: '', uid: '', gid: '', folder: '', folderCheck: { ok: false, message: 'choose the folder to repair' }, canConnect: false }),
  'build-idle': renderBuild({ dir: '', file: '', probeDir: '', canBuild: false, specReady: false }),
  'build-refusal': renderBuild({ dir: '/x', file: '/x/y', probeDir: '/x', refusal: { sentence: 'nope', action: 'choose other', details: 'raw' } }),
  'build-ready': renderBuild({ dir: '/x', file: '/x/y', probeDir: '/x', specReady: true, specText: 'protocol: nfsv4', cli: cliObj }),
  'scan-ready': renderScan({ phase: 'ready', target, canRun: true, cli: cliObj }),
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
};
for (const [name, html] of Object.entries(screens)) {
  if (name === 'apply-running') { if (primaries(html) !== 0) bad(name + ': running apply must offer NO button'); }
  else eq(name + ' has one primary', primaries(html), 1);
}

// ---------- HTML-escaping at every interpolation point ----------
const hostileTarget = { server: H, export: H, folder: H, wholeExport: false, excludes: [H] };
const hostileRep = { verdict: 'mismatches', complete: true, counts: countsMismatch, warnings: [H], problems: [H], incomplete: [H] };
escapedSomewhere('connect server/folder', renderConnect({ server: H, export: H, uid: '1', gid: '1', folder: H, folderCheck: { ok: false, message: H }, canConnect: false }));
escapedSomewhere('build paths + spec text', renderBuild({ dir: H, file: H, probeDir: H, specReady: true, specText: H, savedPath: H, cli: cliObj }));
escapedSomewhere('build refusal text', renderBuild({ dir: H, file: H, probeDir: H, refusal: { sentence: H, action: H, details: H } }));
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

// ---------- Build refusal offers both actions ----------
{
  const out = renderBuild({ dir: '/x', file: '/x/y', probeDir: '/x', refusal: { sentence: 'These examples carry audit (SACL) entries, which this flow cannot scan or apply.', action: 'Save the spec and use the command line, or choose different exemplars.', details: 'raw' } });
  contains('refusal offers different examples', out, 'Choose different examples');
  contains('refusal offers save for CLI', out, 'Save spec for CLI');
  contains('refusal primary is choose-examples', out, 'btn--primary" data-action="reset-examples"');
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

// ---------- cli.mjs ----------
{
  eq('posix apostrophe', quotePosix("it's"), "'it'\\''s'");
  eq('posix plain untouched', quotePosix('/data/projects'), '/data/projects');
  eq('windows space quoted', quoteWindows('my folder'), '"my folder"');
  eq('windows plain untouched', quoteWindows('spec.yaml'), 'spec.yaml');
  const vm = { server: 'fb.example', export: '/data', folder: '/data/my projects', uid: 1000, gid: 1000, excludes: ['.snapshot', 'tmp'], file: '/data/a file' };
  const scan = cliLine('scan', Object.assign({ windows: false }, vm));
  contains('scan --validate', scan, '--validate');
  contains('scan transport', scan, '--transport=userspace');
  contains('scan server', scan, '--server');
  contains('scan export', scan, '--export');
  contains('scan auth', scan, '--auth-uid 1000 --auth-gid 1000');
  contains('scan excludes', scan, '--exclude .snapshot --exclude tmp');
  contains('scan spec placeholder', scan, "spec.yaml");
  contains('scan posix quotes space path', scan, "'/data/my projects'");
  notContains('scan not apply', scan, '--apply');
  const app = cliLine('apply', Object.assign({ windows: false }, vm));
  contains('apply flags', app, '--apply --compare');
  notContains('apply not validate', app, '--validate');
  const win = cliLine('scan', Object.assign({ windows: true }, vm));
  contains('windows quotes', win, '"/data/my projects"');
  notContains('windows no single quotes', win, "'/data/my projects'");
  const build = cliLine('build', Object.assign({ windows: false }, vm));
  contains('build uses build-spec', build, 'build-spec');
  contains('build output name', build, "spec.yaml");
  contains('build approx note in screens', screens['scan-ready'], 'Approximate');
}

ok('every string check passed', failed === 0);
report();
`, screensURL, cliURL, flowURL)
	runNodeDriver(t, "screens.mjs", driver)
}
