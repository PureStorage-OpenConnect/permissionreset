package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Stage 3a of the linear-flow GUI (docs/design-gui-linear-flow.md): the pure,
// node-testable logic — the flow state machine, the verdict wording, the
// plain-sentence error map, the folder-field checks and the confirm gate —
// plus the api.js bindings. No DOM: these tests drive the modules with node
// exactly the way frontend_test.go drives scanid.mjs, and skip when node is
// absent.
//
// Manual check without node: open the mock UI (index.html?mock=1), walk
// Connect -> Build spec -> Scan -> Preview apply -> confirm -> Apply -> Verify,
// and confirm every unlock/lock rule described in flow.mjs's header comment.

// frontendModuleURL returns the file:// URL a node driver imports one
// frontend module from.
func frontendModuleURL(t *testing.T, name string) string {
	t.Helper()
	frontend, err := filepath.Abs("frontend")
	if err != nil {
		t.Fatal(err)
	}
	return "file:///" + filepath.ToSlash(filepath.Join(frontend, name))
}

// runNodeDriver writes a driver to a temp file and runs it with node, from
// the frontend directory so relative imports inside the modules resolve. It
// skips (like frontend_test.go) when node is not installed.
func runNodeDriver(t *testing.T, name, driver string) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed; run the manual mock-UI check described in this file's package comment")
	}
	frontend, err := filepath.Abs("frontend")
	if err != nil {
		t.Fatal(err)
	}
	driverPath := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(driverPath, []byte(driver), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, driverPath)
	cmd.Dir = frontend
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s: %v\n%s", name, err, out)
	}
}

// nodeHarness is the JS case collector every driver below shares: eq()
// records a JSON-compared expectation, report() prints failures and exits
// nonzero, matching frontend_test.go's style.
const nodeHarness = `
const cases = [];
function eq(name, got, want) { cases.push([name, JSON.stringify(got), JSON.stringify(want)]); }
function ok(name, v) { cases.push([name, !!v, true]); }
function report() {
  let failed = 0;
  for (const [name, got, want] of cases) {
    if (got !== want) {
      failed++;
      console.error(name + ': got ' + got + ', want ' + want);
    }
  }
  if (failed) process.exit(1);
  console.log('ok');
}
`

// TestFrontendFlowMachine drives flow.mjs — the step machine's every
// transition rule from design section 4: unlock rules, invalidation,
// historical reports, the Build lock, and Back/Redo semantics.
func TestFrontendFlowMachine(t *testing.T) {
	url := frontendModuleURL(t, "flow.mjs")
	driver := fmt.Sprintf(nodeHarness+`
import { STEPS, initialFlow, reduce, canEnter, canPreview, stepStatus } from %q;

const mismatch = { verdict: 'mismatches', complete: true, counts: { mismatched: 3, matched: 4 } };

// fresh: on Connect, everything after it locked.
let s = initialFlow();
eq('STEPS order', STEPS.map((x) => x.key), ['connect','build','scan','apply','verify']);
eq('fresh indicator', Object.keys(stepStatus(s)).map((k) => stepStatus(s)[k].status), ['current','locked','locked','locked','locked']);
eq('fresh apply locked', canEnter(s, 'apply'), false);
eq('connect always enterable', canEnter(s, 'connect'), true);

// Connect success lands on Build spec. Design section 13.1: the connected
// event carries NO folder — Connect's target is the server/export pair only,
// and the folder to repair is scan input the machine never sees.
s = reduce(s, { type: 'connected', server: 'a.example', export: '/data' });
eq('connect lands on build', s.current, 'build');
eq('connect target is {server, export}', Object.keys(s.target).sort(), ['export', 'server']);
eq('connect carries no folder', s.target.folder, undefined);
eq('connect done', stepStatus(s).connect.status, 'done');
eq('scan locked without a spec', canEnter(s, 'scan'), false);
eq('apply locked without a scan', canEnter(s, 'apply'), false);
eq('verify locked', canEnter(s, 'verify'), false);

// Scan opens with a spec; Apply does NOT.
s = reduce(s, { type: 'specBuilt', specYaml: 'protocol: nfsv4', specDigest: 'abc' });
eq('scan available after spec', canEnter(s, 'scan'), true);
eq('spec digest kept', s.spec.specDigest, 'abc');
eq('apply still locked after spec', canEnter(s, 'apply'), false);

// Only a complete mismatches verdict unlocks Apply. The live run is on Scan;
// a separate Round 5 review case covers completion after leaving that screen.
s = reduce(s, { type: 'enter', step: 'scan' });
let sm = reduce(s, { type: 'scanDone', report: mismatch });
eq('scan result is the current screen', stepStatus(sm).scan.status, 'current');
eq('mismatches unlock apply', canPreview(sm), true);
eq('mismatches apply enterable', canEnter(sm, 'apply'), true);
const notUnlocks = [
  ['all match', { verdict: 'all match', complete: true, counts: { matched: 10 } }, 'done with nothing to apply'],
  ['nothing-compared', { verdict: 'nothing-compared', complete: true }, 'review scope'],
  ['incomplete', { verdict: 'incomplete', complete: false, counts: { mismatched: 3, unreadableDirs: 1 } }, 'scan again'],
  ['cancelled', { verdict: 'cancelled', complete: false }, 'scan again'],
  ['mismatches but incomplete', { verdict: 'mismatches', complete: false, counts: { mismatched: 3 } }, 'scan again'],
];
for (const [name, rep] of notUnlocks) {
  const sv = reduce(s, { type: 'scanDone', report: rep });
  eq(name + ' never unlocks apply', canPreview(sv), false);
  eq(name + ' never makes apply enterable', canEnter(sv, 'apply'), false);
}
// Known mismatches stay visible on an incomplete run without unlocking.
const inc = reduce(s, { type: 'scanDone', report: { verdict: 'incomplete', complete: false, counts: { mismatched: 3, unreadableDirs: 1 } } });
eq('incomplete report keeps known mismatch count visible', inc.scan.report.counts.mismatched, 3);
eq('incomplete still no unlock', canPreview(inc), false);

// A persisted report is history, never authorization.
const hist = reduce(s, { type: 'scanDone', report: mismatch, historical: true });
eq('historical report never unlocks apply', canPreview(hist), false);
eq('historical report still shows', hist.scan.historical, true);

// Preview -> confirm -> apply -> verify cycle.
let c = reduce(sm, { type: 'enter', step: 'apply' });
c = reduce(c, { type: 'previewDone', previewId: 'p1', report: { mode: 'preview', verdict: 'preview', counts: { candidates: 3 } }, differedAtLastScan: { mismatched: 3, at: '2026-12-18T09:12:00' } });
eq('preview id live', c.preview && c.preview.previewId, 'p1');
eq('preview keeps differed line', c.preview && c.preview.differedAtLastScan.mismatched, 3);
c = reduce(c, { type: 'previewInvalidated' });
eq('invalidated drops the id', c.preview, null);
eq('invalidated keeps the report viewable', c.previewReport !== null, true);
c = reduce(c, { type: 'previewDone', previewId: 'p2', report: { mode: 'preview', verdict: 'preview' } });
c = reduce(c, { type: 'back', to: 'scan' });
eq('back from confirm drops the id', c.preview, null);
eq('back keeps the scan result', c.scan && c.scan.report.verdict, 'mismatches');
eq('back keeps the apply unlock', canPreview(c), true);
c = reduce(c, { type: 'enter', step: 'apply' });
c = reduce(c, { type: 'previewDone', previewId: 'p3', report: {} });
c = reduce(c, { type: 'applyStarted' });
eq('apply start consumes the preview', c.preview, null);
eq('apply running', c.applyRunning, true);
c = reduce(c, { type: 'applyDone', report: { mode: 'apply', verdict: 'applied', counts: { written: 3, alreadyCorrect: 4 } } });
eq('apply finished', c.applyFinished, true);
eq('finished apply closes the unlock (new scan needed)', canPreview(c), false);
eq('apply result stays readable', canEnter(c, 'apply'), true);
eq('verify unlocked after apply', canEnter(c, 'verify'), true);
eq('completed apply locks build', canEnter(c, 'build'), false);
eq('locked build status', stepStatus(c).build.status, 'locked');
eq('enter build refused', reduce(c, { type: 'enter', step: 'build' }).current, 'apply');
c = reduce(c, { type: 'enter', step: 'verify' });
c = reduce(c, { type: 'verifyDone', report: { verdict: 'all match', complete: true, counts: { matched: 7 } } });
eq('verify current', stepStatus(c).verify.status, 'current');
eq('clean verify opens no preview', canPreview(c), false);
c = reduce(c, { type: 'verifyDone', report: mismatch });
eq('verify drift reopens a preview cycle', canPreview(c), true);
eq('drift keeps build locked', canEnter(c, 'build'), false);
c = reduce(c, { type: 'back', to: 'apply' });
eq('back keeps the apply result', c.apply && c.apply.report.verdict, 'applied');
eq('back keeps the verify result', c.verify && c.verify.report.verdict, 'mismatches');

// Redo re-runs a read, never a write.
let r = reduce(sm, { type: 'enter', step: 'apply' });
r = reduce(r, { type: 'previewDone', previewId: 'p9', report: {} });
r = reduce(r, { type: 'redo' });
eq('apply redo drops the old preview', r.preview, null);
eq('apply redo never starts a write', r.applyRunning, false);
eq('apply redo keeps the unlock for re-preview', canPreview(r), true);
r = reduce(r, { type: 'back', to: 'scan' });
r = reduce(r, { type: 'redo' });
eq('scan redo clears the gate', r.scanAuthorized, false);
eq('scan redo clears the preview', r.preview, null);
eq('scan redo keeps the old report until replaced', r.scan !== null, true);

// Invalidation: editing the spec or changing the folder throws the
// downstream results away; Back alone never does.
let iv = reduce(sm, { type: 'enter', step: 'apply' });
iv = reduce(iv, { type: 'previewDone', previewId: 'pA', report: {} });
iv = reduce(iv, { type: 'specChanged' });
eq('spec change clears scan', iv.scan, null);
eq('spec change clears preview', iv.preview, null);
eq('spec change closes apply', canEnter(iv, 'apply'), false);
eq('spec change keeps the spec to rescan with', iv.spec && iv.spec.specYaml, 'protocol: nfsv4');
eq('spec change flags the edit', iv.spec.changed, true);
eq('spec change lands back on scan', iv.current, 'scan');
iv = reduce(iv, { type:'specBuilt', specYaml: 'protocol: nfsv4 v2' });
eq('rebuild clears the changed flag', iv.spec.changed, false);
// The folder to repair is scan input (design section 13.1): editing it
// invalidates scan/preview/apply/verify and clears NEITHER the spec NOR the
// session — the machine keeps both, and the folder itself never enters the
// connection target.
let fb = reduce(sm, { type: 'enter', step: 'apply' });
fb = reduce(fb, { type: 'previewDone', previewId: 'pB', report: {} });
fb = reduce(fb, { type: 'applyStarted' });
fb = reduce(fb, { type: 'applyDone', report: { verdict: 'applied' } });
fb = reduce(fb, { type: 'folderChanged', folder: '/data/other' });
eq('folder change clears the apply result', fb.apply, null);
eq('folder change clears the scan', fb.scan, null);
eq('folder change clears the preview', fb.preview, null);
eq('folder change releases the build lock', canEnter(fb, 'build'), true);
eq('folder change keeps the spec', fb.spec && fb.spec.specYaml, 'protocol: nfsv4');
eq('folder change keeps the session', fb.connected, true);
eq('folder change keeps the connected server/export', [fb.target.server, fb.target.export], ['a.example', '/data']);
eq('folder change lands on the scan step to rescan', fb.current, 'scan');

// Session loss keeps results only until the next successful Connect. Every
// new connection generation, same or different target, starts fresh at Build.
let sess = reduce(sm, { type: 'sessionLost' });
eq('session lost drops the unlock', sess.scanAuthorized, false);
eq('session lost clamps to connect', sess.current, 'connect');
eq('session lost keeps the spec', sess.spec && sess.spec.specYaml, 'protocol: nfsv4');
eq('session lost keeps the scan report', sess.scan && sess.scan.report.verdict, 'mismatches');
sess = reduce(sess, { type: 'connected', server: 'a.example', export: '/data' });
eq('same-target reconnect clears the scan report', sess.scan, null);
eq('same-target reconnect clears the accepted spec', sess.spec, null);
eq('same-target reconnect lands on Build', sess.current, 'build');
eq('same-target reconnect does not unlock apply', canPreview(sess), false);
let disc = reduce(sm, { type: 'disconnected' });
eq('disconnect behaves like a session loss for the unlock', disc.scanAuthorized, false);
let other = reduce(sm, { type: 'connected', server: 'b.example', export: '/data' });
eq('different server clears the spec', other.spec, null);
eq('different server clears the scan', other.scan, null);
eq('different server clears apply and verify', [other.apply, other.verify], [null, null]);
eq('different server releases the build lock', canEnter(other, 'build'), true);
let otherExp = reduce(sm, { type: 'connected', server: 'a.example', export: '/other' });
eq('different export clears the spec', otherExp.spec, null);
eq('different export clears the scan', otherExp.scan, null);
eq('different export lands back on build', otherExp.current, 'build');

// A historical apply never locks Build and never unlocks Verify.
let ha = reduce(sm, { type: 'applyDone', report: { verdict: 'applied' }, historical: true });
eq('historical apply does not lock build', canEnter(ha, 'build'), true);
eq('historical apply does not unlock verify', canEnter(ha, 'verify'), false);

// Robustness: unknown events and unknown steps change nothing.
eq('unknown event is a no-op', reduce(sm, { type: 'exploded' }), sm);
eq('unknown step is locked', canEnter(sm, 'nowhere'), false);

// --- review item 1: a scope edit (excludes, folder, export, whole-export)
// voids the finished scan's authorization AND the preview. The spec survives.
let sc = reduce(sm, { type: 'enter', step: 'apply' });
sc = reduce(sc, { type: 'previewDone', previewId: 'pS', report: {} });
sc = reduce(sc, { type: 'scopeChanged' });
eq('scope change clears the scan', sc.scan, null);
eq('scope change clears the unlock', sc.scanAuthorized, false);
eq('scope change clears the preview', sc.preview, null);
eq('scope change keeps the spec', sc.spec && sc.spec.specYaml, 'protocol: nfsv4');
eq('scope change closes apply', canEnter(sc, 'apply'), false);

// --- review item 10: a refused StartApply clears the running flag ---
let af = reduce(sm, { type: 'enter', step: 'apply' });
af = reduce(af, { type: 'previewDone', previewId: 'pF', report: {} });
af = reduce(af, { type: 'applyStarted' });
eq('apply running before the refusal', af.applyRunning, true);
af = reduce(af, { type: 'applyFailed' });
eq('applyFailed clears the running flag', af.applyRunning, false);
eq('applyFailed invents no apply result', af.apply, null);
eq('applyFailed never finished', af.applyFinished, false);
// The refusal was a refusal to WRITE — the scan's authorization survives a
// lock-contention refusal (the backend says so too: the id was not burned),
// so the operator can Preview again immediately; Apply is enterable but the
// consumed id is not resurrected.
eq('applyFailed keeps the scan unlock for a re-preview', canPreview(af), true);
eq('applyFailed keeps apply enterable', canEnter(af, 'apply'), true);

// --- review items 9/1: previewDone carries the backend's frozen scope ---
let fz = reduce(sm, { type: 'enter', step: 'apply' });
fz = reduce(fz, {
  type: 'previewDone', previewId: 'pZ',
  report: { mode: 'preview', verdict: 'preview', root: '/data/projects', server: 'a.example', export: '/data' },
  excludes: ['.snapshot', 'tmp'], expiresAt: '2026-12-18T10:00:00Z',
});
eq('preview keeps the frozen excludes', fz.preview.excludes, ['.snapshot', 'tmp']);
eq('preview keeps the backend expiry', fz.preview.expiresAt, '2026-12-18T10:00:00Z');
eq('preview keeps the frozen report root', fz.preview.report.root, '/data/projects');
fz = reduce(fz, { type: 'previewDone', previewId: '', report: { mode: 'preview' } });
eq('a failed preview stores no frozen scope', [fz.preview, fz.previewReport !== null], [null, true]);

// --- review item 12: same-target reconnect lands on a valid non-write step ---
let rl = reduce(sm, { type: 'sessionLost' });
eq('session loss clamps to connect', rl.current, 'connect');
rl = reduce(rl, { type: 'connected', server: 'a.example', export: '/data' });
eq('same-target reconnect moves to Build with no old spec', rl.current, 'build');
eq('reconnect does not restore the unlock', canPreview(rl), false);
eq('reconnect keeps Apply locked', canEnter(rl, 'apply'), false);
const rl2 = reduce({ ...rl, spec: null, current: 'connect' }, { type: 'connected', server: 'a.example', export: '/data' });
eq('reconnect without a spec moves to Build', rl2.current, 'build');

report();
`, url)
	runNodeDriver(t, "flow_machine.mjs", driver)
}

// TestFrontendOpEventGuard drives scanid.mjs's preview/apply guards — the
// stale-event drops the preview and apply event streams need, with exactly
// the scan stream's semantics.
func TestFrontendOpEventGuard(t *testing.T) {
	url := frontendModuleURL(t, "scanid.mjs")
	driver := fmt.Sprintf(nodeHarness+`
import { opEventIsCurrent, opReplyIsCurrent } from %q;

eq('preview event for the tracked op passes', opEventIsCurrent(7, 7), true);
eq('preview event for an older op is dropped', opEventIsCurrent(8, 7), false);
eq('untagged live event is dropped', opEventIsCurrent(7, undefined), false);
eq('event before launch reply is not accepted by a wildcard', opEventIsCurrent(null, 5), false);
eq('reply of the latest launch applies', opReplyIsCurrent(2, 2), true);
eq('reply after a newer launch is dropped', opReplyIsCurrent(1, 2), false);

report();
`, url)
	runNodeDriver(t, "op_event_guard.mjs", driver)
}

// TestFrontendVerdicts drives verdicts.mjs: the five scan headlines, the four
// apply headlines ("Remaining" must appear nowhere), the preview wording, and
// the single warnings block.
func TestFrontendVerdicts(t *testing.T) {
	url := frontendModuleURL(t, "verdicts.mjs")
	driver := fmt.Sprintf(nodeHarness+`
import { scanHeadline, applyHeadline, previewSummary, warningsBlock } from %q;

// --- the five scan verdicts, wording from design sections 5-6.
const allMatch = scanHeadline({ verdict: 'all match', complete: true, counts: { enumerated: 12740, matched: 12480, noConstraint: 260 } });
eq('all match headline', allMatch.headline, 'All compared objects matched.');
eq('all match tone', allMatch.tone, 'ok');
eq('all match shows matched AND not compared', allMatch.counts, [{ label: 'Matched', value: 12480 }, { label: 'Not compared', value: 260 }]);
eq('all match has no primary action (nothing to apply)', allMatch.primaryAction, null);
const allMatchClean = scanHeadline({ verdict: 'all match', complete: true, counts: { matched: 5, noConstraint: 0 } });
eq('not-compared hidden when zero', allMatchClean.counts.length, 1);
eq('never says every object matched', allMatch.headline.indexOf('every object matched') < 0, true);

const mism = scanHeadline({ verdict: 'mismatches', complete: true, counts: { mismatched: 8120, matched: 4360, noConstraint: 260 } });
eq('mismatches headline', mism.headline, 'Some objects differ.');
eq('mismatches tone', mism.tone, 'bad');
eq('mismatches counts', mism.counts.slice(0, 2), [{ label: 'Mismatched', value: 8120 }, { label: 'Matched', value: 4360 }]);
eq('mismatches primary opens the preview', mism.primaryAction, { label: 'Preview apply', step: 'apply' });

const nothing = scanHeadline({ verdict: 'nothing-compared', complete: true, counts: { enumerated: 90, noConstraint: 90 } });
eq('nothing-compared headline', nothing.headline, 'Nothing was checked against the spec.');
eq('nothing-compared is a warning never green', nothing.tone, 'warn');
eq('nothing-compared primary reviews scope', nothing.primaryAction, { label: 'Review spec', step: 'build' });

const inc = scanHeadline({ verdict: 'incomplete', complete: false, counts: { unreadableDirs: 1, objectErrors: 2, mismatched: 8120 } });
eq('incomplete headline', inc.headline, 'Could not check everything.');
eq('incomplete names the unreadable dir count first', inc.counts[0], { label: 'Unreadable dirs', value: 1 });
eq('incomplete line singular', inc.line, '1 directory could not be read, so its contents were not checked.');
eq('incomplete known mismatches stay visible', inc.counts.some((x) => x.label === 'Known mismatches' && x.value === 8120), true);
eq('incomplete never offers apply', (inc.primaryAction && inc.primaryAction.step) === 'apply', false);
eq('incomplete plural line', scanHeadline({ verdict: 'incomplete', counts: { unreadableDirs: 3 } }).line, '3 directories could not be read, so their contents were not checked.');

const cancelled = scanHeadline({ verdict: 'cancelled', complete: false, counts: { enumerated: 120 } });
eq('cancelled headline', cancelled.headline, 'Scan stopped.');
eq('cancelled found so far', cancelled.counts, [{ label: 'Found so far', value: 120 }]);
eq('cancelled primary scans again', cancelled.primaryAction.step, 'scan');
eq('refused run has no counts', scanHeadline({ verdict: '' }).counts.length, 0);
eq('null report is handled', scanHeadline(null).key, 'no-result');

// --- the four apply verdicts. Written / Already correct / No rule / Errors,
// NEVER "Remaining N" — so test the whole JSON for that word.
const counts = { written: 5, alreadyCorrect: 4, noRule: 2, errors: 1, candidates: 9 };
const seenVerdicts = [];
for (const v of ['applied', 'partly-applied', 'nothing-to-change', 'interrupted']) {
  const h = applyHeadline({ verdict: v, counts });
  seenVerdicts.push(v + '|' + h.headline);
  ok(v + ' never says Remaining', JSON.stringify(h).indexOf('Remaining') < 0);
}
eq('apply headlines', seenVerdicts, [
  'applied|Objects updated.',
  'partly-applied|Applied, with errors.',
  'nothing-to-change|Already correct.',
  'interrupted|Stopped partway — scan again.',
]);
eq('applied counts use Written', applyHeadline({ verdict: 'applied', counts }).counts[0], { label: 'Written', value: 5 });
eq('applied primary verifies', applyHeadline({ verdict: 'applied', counts }).primaryAction, { label: 'Verify', step: 'verify' });
eq('partly-applied shows errors', applyHeadline({ verdict: 'partly-applied', counts }).counts.some((x) => x.label === 'Errors'), true);
eq('partly-applied scans again', applyHeadline({ verdict: 'partly-applied', counts }).primaryAction.step, 'scan');
eq('nothing-to-change counts already correct', applyHeadline({ verdict: 'nothing-to-change', counts }).counts[0], { label: 'Already correct', value: 4 });
eq('interrupted counts written only', applyHeadline({ verdict: 'interrupted', counts }).counts, [{ label: 'Written', value: 5 }]);
eq('interrupted scans again', applyHeadline({ verdict: 'interrupted', counts }).primaryAction.step, 'scan');
eq('no-verdict apply is not green', applyHeadline({ verdict: '' }).tone, 'bad');

// --- preview wording: candidates as an upper bound, differed-at-scan on its
// own line.
const ps = previewSummary({ mode: 'preview', verdict: 'preview', counts: { candidates: 8120 } }, { mismatched: 8120, at: '2026-12-18T09:12:00' });
eq('candidates seen line', ps.candidatesLine, 'Candidates seen: 8,120.');
ok('upper bound wording', ps.upperBound.indexOf('most that could change, not a write set') >= 0);
ok('drift disclosed', ps.driftNote.indexOf('new or changed objects since the scan may be written') >= 0);
ok('differed line separate', ps.differedLine !== null && ps.differedLine.indexOf('Differed at last scan: 8,120 at ') === 0);
ok('preview summary never says Remaining', JSON.stringify(ps).indexOf('Remaining') < 0);
eq('no gate, no differed line', previewSummary({ counts: { candidates: 3 } }, null).differedLine, null);

// --- warnings: ONE list, probe-leftover warnings first, under EVERY verdict
// including green, reusing reportlines.mjs.
const leftover = 'WARNING: probe directory /.permissionreset-probe-0f0f may have been left behind by an interrupted probe';
for (const verdict of ['all match', 'nothing-compared', 'mismatches', 'cancelled', 'incomplete']) {
  const w = warningsBlock({ verdict, warnings: [leftover] }, null);
  ok(verdict + ': warning shows under this verdict too', w.length === 1 && w[0].warn === true);
  eq(verdict + ': text kept exact', w[0].text, leftover);
}
const mixed = warningsBlock({ verdict: 'incomplete', warnings: [leftover], incomplete: ['could not read /data/locked: permission denied'] }, 'connection lost');
eq('warnings lead the one list', mixed.map((l) => l.warn), [true, false, false]);
eq('green verdict with no warnings is empty', warningsBlock({ verdict: 'all match', counts: { matched: 3 } }, '').length, 0);
eq('null report is handled', warningsBlock(null, null).length, 0);

report();
`, url)
	runNodeDriver(t, "verdicts.mjs", driver)
}

// TestFrontendPlainError drives errors.mjs against the EXACT Go error texts
// from build.go, scan.go, apply.go, app.go, internal/repair/guards.go,
// internal/cmdflags/target.go, internal/speccapture and internal/session.
// Every mapping needs a sentence, an action, and the raw text kept in
// details; unknown text falls back to the generic pair — never dropping the
// raw message.
func TestFrontendPlainError(t *testing.T) {
	url := frontendModuleURL(t, "errors.mjs")
	driver := fmt.Sprintf(nodeHarness+`
import { plainError } from %q;

function mapped(name, raw, wantSentence, ctx) {
  const e = plainError(raw, ctx);
  eq(name + ' sentence', e.sentence, wantSentence);
  ok(name + ' has an action', typeof e.action === 'string' && e.action.length > 0);
  eq(name + ' keeps the raw text', e.details, raw);
}

// build.go errProbeRequired and the speccapture probe stages (design 8.1).
mapped('probe required', 'pick a probe folder: an existing folder on the export where a temporary test folder can be created and removed',
  'The app needs a probe folder before it can build the spec.');
mapped('probe create failed', 'create probe directory under "/data/scratch": NFS4ERR_ACCESS',
  'The app could not create its test folder in the probe folder.');
mapped('audit bypass refused', "write of the captured audit (U) ACEs was refused -- the running identity lacks the array's audit bypass; run --verify-write as root over AUTH_SYS with root squash off, or as an AD identity the array grants the bypass (Domain Admins membership is not enough)",
  'The identity you connected as is not allowed to write audit entries on this export.');
const auditAction = plainError("the running identity lacks the array's audit bypass").action;
ok('audit remedy is the server-side grant', auditAction.indexOf('Ask the storage administrator to grant the audit bypass to this identity on the export') === 0);
mapped('audit accepted then dropped', "the server kept 1 of the directory exemplar's 2 audit (U) ACEs on its probe; --verify-write with audit ACEs needs the array's audit bypass",
  'The array accepted the test audit entry and then did not keep it.');
mapped('unproven read', 'reading the exemplar ACLs needs a proven audit bypass first: give a probe directory where a disposable object can be created and removed, or explicitly accept an unproven read',
  'The app will not read the examples before it proves it can write audit entries safely.');

// session expiry and transport losses (design 8.2, 8.3).
mapped('session expired', 'session: expired after idle timeout', 'The connection closed after sitting idle.');
mapped('idle timeout reason', 'idle timeout', 'The connection closed after sitting idle.');
mapped('connection closed mid-run', 'nfs41: connection closed', 'The server stopped answering mid-run.');
const unreach = plainError('dial tcp 192.0.2.50:2049: connect: connection refused', { server: 'fb.example' });
eq('unreachable names the server', unreach.sentence, 'fb.example did not answer.');
eq('unreachable keeps the raw dial text', unreach.details.indexOf('connect: connection refused') > 0, true);
mapped('timeout without a server', 'context deadline exceeded', 'The server did not answer.');
mapped('not a FlashBlade', '--transport=userspace requires a FlashBlade; refusing to continue',
  'This server is not a FlashBlade, and this app only works with FlashBlade.');

// scan outcomes (design 8.4, 8.5).
mapped('unreadable directory', 'unreadable directories: 3 directories could not be read; their subtrees were not checked',
  'One or more directories could not be read, so their contents were not checked.');
mapped('nothing compared', 'No objects were compared: no rule in the spec applied to anything that was scanned; a command line validate of this would exit 4',
  'No object matched a rule, so nothing was checked.');

// build refusal (design 8.7) and the apply guard refusals.
mapped('sacl exemplars', 'These examples carry audit entries (SACL). Applying audit entries is not supported in the app yet: choose different examples, or save the spec and use the command line.',
  'These examples carry audit (SACL) entries, which this flow cannot scan or apply.');
mapped('whole export unconfirmed (GUI)', 'repairing the whole export needs its own confirmation',
  'Repairing the whole export needs its own confirmation.');
mapped('whole export unconfirmed (engine)', 'repair: whole-export repair not confirmed',
  'Repairing the whole export needs its own confirmation.');
mapped('whole export ack (apply)', 'this repairs the whole export; tick the whole-export confirmation to continue',
  'Repairing the whole export needs its own confirmation.');
// the padded-name refusal (scan.go/build.go paddedPathMessage == folder.mjs):
// the sentence is already plain, so screen and raw agree.
mapped('padded folder name', 'A folder name has a space at its start or end. Remove it so the right folder is scanned.',
  'A folder name has a space at its start or end. Remove it so the right folder is scanned.');
mapped('no folder (GUI)', 'choose the folder to repair', 'No folder is chosen to repair.');
mapped('no folder (engine)', 'repair: no folder chosen', 'No folder is chosen to repair.');
mapped('spec not ACL-only', 'repair: spec is not ACL-only',
  'This app applies ACL rules only, and this spec sets more than that.');
mapped('server root (engine)', 'refusing to operate on the entire server root export (TARGET / with --export /)',
  'That folder is the server itself, not a folder inside an export.');
mapped('server root (GUI)', 'this would repair the server itself, not a folder in an export; choose a folder under an export',
  'That folder is the server itself, not a folder inside an export.');
mapped('not absolute (engine)', 'TARGET must be an absolute server-side path with --transport=userspace: "projects"',
  'The folder must be an absolute server-side path.');
mapped('not absolute (GUI)', 'the folder must be an absolute server-side path',
  'The folder must be an absolute server-side path.');

// the apply handshake and the slot.
mapped('preview invalid', 'this preview is no longer valid: preview again', 'This preview is no longer valid.');
mapped('apply in another process', 'another permissionreset apply is running on this machine',
  'Another apply is already running on this machine.');
mapped('no preview gate', 'scan first: only a complete scan that finds differences can be previewed',
  'No finished scan has authorized an apply yet.');
mapped('gate stale', 'the connection changed after the scan; scan again before previewing',
  'The connection changed after the scan.');
mapped('acks required', 'confirm both acknowledgements before applying: a verified recovery point for this file system, and a canary you ran and checked from a client',
  'Both confirmations are needed before applying.');
mapped('stop not during apply', 'Stop is not available while applying in this version',
  'Stop is not available while applying in this version.');
mapped('apply running (connect refused)', 'an apply is running; wait for it to finish',
  'An apply is running and cannot be stopped in this version.');
mapped('apply running (close blocked)', 'an apply is running; the window stays open until it finishes',
  'An apply is running and cannot be stopped in this version.');
mapped('apply running (busy)', 'an apply is already running; wait for it to finish',
  'An apply is running and cannot be stopped in this version.');
mapped('preview running', 'a preview is already running; wait for it or cancel it', 'A preview is already running.');
mapped('scan running', 'a scan is already running; wait for it or cancel it', 'A scan is already running.');
mapped('no scan running', 'no scan is running', 'There is no scan to stop.');
mapped('scan finishing', 'scan is already finishing', 'There is no scan to stop.');
mapped('userspace only', 'scan needs the userspace transport: the kernel transport has no server endpoint for a background scan',
  'This step needs the direct (userspace) connection.');
mapped('scan needs spec', 'scan needs a spec: capture one in this window or load a spec file',
  'The scan has no spec to check against.');
mapped('connection changed starting', 'the connection changed while the scan was starting; connect again and retry',
  'The connection changed while the scan was starting.');
mapped('no session', 'no active session; connect first', 'You are not connected.');
mapped('never overwrites', 'refusing to overwrite existing file /home/op/spec.yaml: build-spec never overwrites',
  'That file already exists, and this app never overwrites files.');

// review item 26: the EXACT production texts, copied from the Go source.
mapped('disposable probe refused (nfs41 client.go)', 'nfs41: create disposable probe in /data/scratch: NFS4ERR_ACCESS (disposable probing is required; refusing to fall back to a live object)',
  'The app could not create its test folder in the probe folder.');
mapped('audit not retained (auditproof)', 'preflight: audit (SACL) ACEs were accepted but the array did not retain them',
  'The array accepted the test audit entry and then did not keep it.');
mapped('session lost (session.go)', 'session: connection to the server was lost',
  'The server stopped answering mid-run.');
mapped('flasharray file (nfs41 client.go)', '--transport=userspace does not support FlashArray File; use the default kernel transport',
  'This export is a FlashArray File share, which this app cannot work with.');

// unknown text: generic sentence and action, raw kept whole in details.
const unknown = plainError('some future engine refusal nobody mapped yet');
eq('unknown sentence', unknown.sentence, 'Something went wrong.');
eq('unknown action', unknown.action, 'Try again; open Details for the full message.');
eq('unknown keeps raw', unknown.details, 'some future engine refusal nobody mapped yet');
eq('empty raw is generic', plainError('').sentence, 'Something went wrong.');
eq('null raw is generic', plainError(null).details, '');
eq('undefined raw is generic', plainError(undefined).details, '');
const multi = plainError("capture: probe failed\nsecond line -- the running identity lacks the array's audit bypass\nthird line");
eq('multiline keeps everything', multi.details, "capture: probe failed\nsecond line -- the running identity lacks the array's audit bypass\nthird line");
eq('multiline maps on the known fragment', multi.sentence, 'The identity you connected as is not allowed to write audit entries on this export.');

report();
`, url)
	runNodeDriver(t, "plain_error.mjs", driver)
}

// TestFrontendFolderField drives folder.mjs — the instant mirrors of the Go
// guards (the backend stays authoritative).
func TestFrontendFolderField(t *testing.T) {
	url := frontendModuleURL(t, "folder.mjs")
	driver := fmt.Sprintf(nodeHarness+`
import { validateFolder } from %q;

const empty = validateFolder('', '/data', false);
eq('blank refused', empty.code, 'empty');
eq('blank message matches the guard', empty.message, 'choose the folder to repair');
eq('whitespace is blank', validateFolder('   ', '/data', false).code, 'empty');
eq('relative refused', validateFolder('data/projects', '/data', false).code, 'not-absolute');
eq('windows path refused', validateFolder('C:\\projects', '/data', false).code, 'not-absolute');
eq('root under root export refused', validateFolder('/', '/', false).code, 'whole-export-root');
eq('root under root export stays refused when ticked', validateFolder('/', '/', true).code, 'whole-export-root');
eq('root under another export names the whole-export box', validateFolder('/', '/data', false).code, 'whole-export-root');
eq('root message matches the backend', validateFolder('/', '/data', false).message, 'To scan everything, tick "Repair the whole export".');
eq('canonical root is refused too', validateFolder('/data/..', '/data', false).message, 'To scan everything, tick "Repair the whole export".');
eq('outside the export refused', validateFolder('/other/x', '/data', false).code, 'outside-export');
eq('export sibling refused', validateFolder('/database/x', '/data', false).code, 'outside-export');
const we = validateFolder('/data', '/data', false);
eq('export root needs the confirmation', we.code, 'whole-export');
eq('export root message matches the guard', we.message, 'repairing the whole export needs its own confirmation');
eq('export root ok when ticked', validateFolder('/data', '/data', true).ok, true);
eq('deep inside ok', validateFolder('/data/projects/alpha', '/data', false).ok, true);
const cleaned = validateFolder('/data//projects/../projects/', '/data', false);
eq('cleaned path', cleaned, { ok: true, code: null, message: '', clean: '/data/projects', cleaned: true });
eq('clean already', validateFolder('/data/projects', '/data', false).cleaned, false);
eq('dot-dot escape refused after cleaning', validateFolder('/data/projects/../../other', '/data', false).code, 'outside-export');
eq('subfolder of root export ok', validateFolder('/projects', '/', false), { ok: true, code: null, message: '', clean: '/projects', cleaned: false });
eq('no export given: only structural checks', validateFolder('/x', '', false).ok, true);
eq('null folder is blank', validateFolder(null, '/data', false).code, 'empty');

// review item 17, widened by the sibling-path review: NO segment may start
// or end with whitespace — "/data/projects /" ends in '/', so a whole-string
// test misses it, yet cleaning drops the slash and leaves the segment
// "projects " (a different object). Every padded name is refused with one
// plain sentence; a clean path keeps its exact bytes.
eq('leading space refused', validateFolder(' /data/projects', '/data', false).code, 'padded-path');
eq('trailing space refused', validateFolder('/data/projects ', '/data', false).code, 'padded-path');
eq('trailing tab refused', validateFolder('/data/projects\t', '/data', false).code, 'padded-path');
eq('padded segment mid-path refused', validateFolder('/data /projects', '/data', false).code, 'padded-path');
eq('padded name before trailing slash refused', validateFolder('/data/projects /', '/data', false).code, 'padded-path');
eq('padded name mid-path before slash refused', validateFolder('/data/projects /alpha', '/data', false).code, 'padded-path');
const padMsg = validateFolder('/data/projects /', '/data', false).message;
eq('padding message is the plain sentence', padMsg, 'A folder name has a space at its start or end. Remove it so the right folder is scanned.');
eq('unpadded path keeps its bytes', validateFolder('/data/projects', '/data', false).clean, '/data/projects');
eq('internal space stays legal', validateFolder('/data/my projects', '/data', false), { ok: true, code: null, message: '', clean: '/data/my projects', cleaned: false });

report();
`, url)
	runNodeDriver(t, "folder_field.mjs", driver)
}

// TestFrontendConfirmGate drives apply-gate-ui.mjs: the Apply button's enable
// rules and the per-preview acknowledgement reset.
func TestFrontendConfirmGate(t *testing.T) {
	url := frontendModuleURL(t, "apply-gate-ui.mjs")
	driver := fmt.Sprintf(nodeHarness+`
import { confirmState, ackKey, acksFor, emptyAcks } from %q;

const noId = confirmState({ previewId: '', ackRecovery: true, ackCanary: true });
eq('no backend id, no apply', noId.canApply, false);
ok('reason names the preview', noId.reasons[0].indexOf('preview') >= 0);
const expired = confirmState({ previewId: 'p', ackRecovery: true, ackCanary: true, previewExpired: true });
eq('expired id, no apply', expired.canApply, false);
ok('expired reason says re-preview', expired.reasons[0].toLowerCase().indexOf('expired') >= 0);
eq('missing recovery ack', confirmState({ previewId: 'p', ackRecovery: false, ackCanary: true }).canApply, false);
eq('missing canary ack', confirmState({ previewId: 'p', ackRecovery: true, ackCanary: false }).canApply, false);
eq('both acks light it', confirmState({ previewId: 'p', ackRecovery: true, ackCanary: true }).canApply, true);
eq('whole export needs its own ack', confirmState({ previewId: 'p', ackRecovery: true, ackCanary: true, wholeExportRoot: true }).canApply, false);
eq('whole export with its ack lights it', confirmState({ previewId: 'p', ackRecovery: true, ackCanary: true, wholeExportRoot: true, ackWholeExport: true }).canApply, true);
eq('no input at all', confirmState().canApply, false);
eq('reasons count all unmet', confirmState({ previewId: '', ackRecovery: false, ackCanary: false, wholeExportRoot: true, ackWholeExport: false }).reasons.length, 4);
eq('no reasons when lit', confirmState({ previewId: 'p', ackRecovery: true, ackCanary: true }).reasons.length, 0);

eq('ack key', ackKey('abc'), 'abc');
eq('empty key', ackKey(null), '');
const stored = { key: 'p1', ackRecovery: true, ackCanary: true, ackWholeExport: true };
eq('acks kept for the same preview', acksFor(stored, 'p1'), { ackRecovery: true, ackCanary: true, ackWholeExport: true });
eq('acks reset on a new preview id', acksFor(stored, 'p2'), emptyAcks());
eq('acks reset when the id is gone', acksFor(stored, ''), emptyAcks());
eq('nothing stored yet', acksFor(null, 'p1'), emptyAcks());

report();
`, url)
	runNodeDriver(t, "confirm_gate.mjs", driver)
}

// TestFrontendAPIBindings drives api.js under stub location/window objects:
// no Go bindings and no ?mock=1 must reject every call with the clear
// BACKEND_MISSING error (design section 11: production fails visibly, never
// silently mocks); ?mock=1 must answer every new call with plausible data;
// stub Go bindings must be reached by their exact names.
func TestFrontendAPIBindings(t *testing.T) {
	url := frontendModuleURL(t, "api.js")
	driver := fmt.Sprintf(`
const cases = [];
function eq(name, got, want) { cases.push([name, JSON.stringify(got), JSON.stringify(want)]); }
function ok(name, v) { cases.push([name, !!v, true]); }
function report() {
  let failed = 0;
  for (const [name, got, want] of cases) {
    if (got !== want) {
      failed++;
      console.error(name + ': got ' + got + ', want ' + want);
    }
  }
  if (failed) process.exit(1);
  console.log('ok');
}
const BACKEND_MISSING = 'The app could not load its backend';

// 1) plain browser preview, no ?mock: visible failure on every call.
globalThis.location = { search: '' };
globalThis.window = {};
{
  const m = await import(%q + '?nostub');
  eq('isMock true without bindings', m.isMock, true);
  const calls = ['capabilities','connect','exports','listDir','proveReads','readObject','buildSpec','saveSpec','saclPlan','savePlan','chooseScratch','chooseSpec','startScan','cancelScan','lastScan','previewApply','invalidatePreview','startApply','lastApply','logs','disconnect'];
  for (const fn of calls) {
    ok('api.' + fn + ' exists', typeof m.api[fn] === 'function');
    let msg = 'NO-REJECT';
    try { await m.api[fn]({}); } catch (e) { msg = e.message; }
    eq('no bindings: ' + fn + ' rejects visibly', msg, BACKEND_MISSING);
  }
  // The legacy unproven-capture bindings are gone from the surface: no
  // api.capture / api.verify on ANY transport (BuildSpec is the only path).
  eq('api.capture is gone', m.api.capture, undefined);
  eq('api.verify is gone', m.api.verify, undefined);
}

// 1b) bindings WITHOUT the event runtime: the app is as dead as without the
// bridge (review item 18) — backendMissing names it, calls reject visibly.
globalThis.location = { search: '' };
{
  globalThis.window = { go: { main: { App: { StartScan: () => Promise.resolve({ id: 1 }) } } } }; // NO runtime
  const m = await import(%q + '?noevents');
  eq('backendMissing with bindings but no event runtime', m.backendMissing, BACKEND_MISSING);
  let msg = 'NO-REJECT';
  try { await m.api.lastScan(); } catch (e) { msg = e.message; }
  eq('no runtime: calls reject visibly', msg, BACKEND_MISSING);
}

// 2) ?mock=1: every new call answers with plausible data.
globalThis.location = { search: '?mock=1' };
{
  const m = await import(%q + '?mock=1');
  await m.api.connect({ transport: 'userspace', server: '192.0.2.50', export: '/data', authUid: 1000, authGid: 1000 });
  eq('mock api.capture is gone with the binding', m.api.capture, undefined);
  eq('mock api.verify is gone with the binding', m.api.verify, undefined);
  // The mock refuses a padded exemplar with production's exact sentence
  // (build.go's exemplar guard), never reading the sibling object.
  let msg = '';
  await m.api.proveReads('/data/projects');
  const reconnecting = m.api.connect({ transport: 'userspace', server: '192.0.2.50', export: '/data', authUid: 1000, authGid: 1000 });
  try { await m.api.readObject('/data/projects/alpha/notes.txt'); msg = 'NO-REJECT'; } catch (e) { msg = e.message; }
  eq('mock reconnect clears proof before its delay', msg, 'no safe-read proof for this connection: choose a test folder');
  await reconnecting;
  await m.api.proveReads('/data/projects');
  msg = '';
  try { await m.api.proveReads('/data/index.json'); msg = 'NO-REJECT'; } catch (e) { msg = e.message; }
  eq('mock refuses a file as proof directory', msg, 'probe directory "/data/index.json" is not a directory');
  await m.api.proveReads('/data/projects');
  msg = '';
  try { await m.api.readObject('/data/shortcut-to-projects'); msg = 'NO-REJECT'; } catch (e) { msg = e.message; }
  eq('mock refuses a symlink object read', msg, 'object "/data/shortcut-to-projects" is a symlink, which is never read');
  try { await m.api.buildSpec({ folder: '/data/templates /', file: '/data/templates/file.txt', probeDir: '/data/scratch' }); msg = 'NO-REJECT'; } catch (e) { msg = e.message; }
  eq('mock refuses a padded exemplar', msg, 'A folder name has a space at its start or end. Remove it so the right folder is scanned.');
  try { await m.api.buildSpec({ folder: '/data/templates', file: '/data/templates/file.txt', probeDir: '' }); } catch (e) { msg = e.message; }
  ok('mock buildSpec needs the probe', msg.indexOf('pick a probe folder') === 0);
  const b = await m.api.buildSpec({ folder: '/data/templates', file: '/data/templates/file.txt', probeDir: '/data/scratch' });
  ok('mock buildSpec DACL-only', b.daclOnly === true && b.refusal === '' && b.yaml.indexOf('protocol: nfsv4') >= 0);
  const bs = await m.api.buildSpec({ folder: '/data/ediscovery/case-001', file: '/data/ediscovery/case-001/exhibit.pdf', probeDir: '/data/scratch' });
  ok('mock buildSpec SACL refusal', bs.daclOnly === false && bs.refusal.indexOf('audit entries (SACL)') >= 0);
  msg = '';
  try { await m.api.previewApply({}); } catch (e) { msg = e.message; }
  ok('mock preview needs the scan gate', msg.indexOf('scan first:') === 0);
  const la0 = await m.api.lastApply();
  eq('mock lastApply starts empty', [la0.found, la0.historical], [false, false]);

  // Design 13.3: the mock answers api.logs() with a bounded, oldest-first
  // session log, and records what happened (the connect just ran).
  const lg0 = await m.api.logs();
  ok('mock logs is an array of strings', Array.isArray(lg0) && lg0.length > 0 && lg0.every((x) => typeof x === 'string'));
  ok('mock logs bounded to 200', lg0.length <= 200);
  ok('mock logs recorded the connect', lg0.some((x) => String(x).indexOf('connect:') === 0));

  // scan -> preview -> apply -> lastApply, ids echoing like the backend.
  const scanDone = new Promise((res) => m.onScanDone(res));
  const sr = await m.api.startScan({ specYaml: 'protocol: nfsv4', root: '/data/projects', total: 105 });
  const sd = await scanDone;
  eq('mock scan echoes its id', sd.id, sr.id);
  const prevDone = new Promise((res) => m.onApplyPreviewDone(res));
  m.onApplyPreviewProgress(() => {});
  const pr = await m.api.previewApply({ wholeExport: false });
  const pd = await prevDone;
  eq('mock preview echoes its id', pd.id, pr.id);
  ok('mock preview mints a one-time id', typeof pd.previewId === 'string' && pd.previewId.length === 32);
  ok('mock preview carries differed-at-scan', pd.differedAtLastScan && pd.differedAtLastScan.mismatched === 3);
  ok('mock preview report shape', pd.report.mode === 'preview' && pd.report.counts.candidates > 0);
  msg = '';
  try { await m.api.startApply({ previewId: 'wrong', ackRecovery: true, ackCanary: true }); } catch (e) { msg = e.message; }
  ok('mock rejects a wrong preview id', msg.indexOf('this preview is no longer valid') === 0);
  msg = '';
  try { await m.api.startApply({ previewId: pd.previewId, ackRecovery: true, ackCanary: false }); } catch (e) { msg = e.message; }
  ok('mock enforces both acks', msg.indexOf('confirm both acknowledgements') === 0);
  // invalidatePreview ("back from confirm" / input edit) drops the issued id,
  // and a fresh preview reissues one (mirrors apply.go's InvalidatePreview).
  await m.api.invalidatePreview();
  msg = '';
  try { await m.api.startApply({ previewId: pd.previewId, ackRecovery: true, ackCanary: true }); } catch (e) { msg = e.message; }
  ok('mock invalidatePreview drops the outstanding id', msg.indexOf('this preview is no longer valid') === 0);
  const prevDone2 = new Promise((res) => m.onApplyPreviewDone(res));
  await m.api.previewApply({ wholeExport: false });
  const pd2 = await prevDone2;
  ok('mock re-preview mints a fresh id', typeof pd2.previewId === 'string' && pd2.previewId.length === 32);
  const applyDone = new Promise((res) => m.onApplyDone(res));
  m.onApplyProgress(() => {});
  const ar = await m.api.startApply({ previewId: pd2.previewId, ackRecovery: true, ackCanary: true });
  const ad = await applyDone;
  eq('mock apply echoes its id', ad.id, ar.id);
  ok('mock apply report', ad.report.verdict === 'applied' && ad.report.counts.written > 0);
  msg = '';
  try { await m.api.startApply({ previewId: pd2.previewId, ackRecovery: true, ackCanary: true }); } catch (e) { msg = e.message; }
  ok('mock preview id is single use', msg.indexOf('this preview is no longer valid') === 0);
  msg = '';
  try { await m.api.previewApply({}); } catch (e) { msg = e.message; }
  ok('the apply consumed the scan gate', msg.indexOf('scan first:') === 0);
  const la = await m.api.lastApply();
  eq('mock lastApply is always historical', [la.found, la.historical], [true, true]);
  ok('mock lastApply carries the report', la.report && la.report.counts.written > 0);

  // Item 9: the mock's preview-done carries the MINT's deadline (ISO string),
  // like the backend's PreviewDone.expiresAt.
  ok('mock preview carries expiresAt', typeof pd.expiresAt === 'string' && !isNaN(new Date(pd.expiresAt).getTime()));

  // Items 14/15/23: the mock enforces the SAME canonical whole-export rule,
  // the same probe-root refusal, and previews the SUBFOLDER (not /data).
  eq('mock previews the scanned subfolder', pd.report.root, '/data/projects');
  msg = '';
  try { await m.api.buildSpec({ folder: '/data/templates', file: '/data/templates/file.txt', probeDir: '/data' }); } catch (e) { msg = e.message; }
  ok('mock refuses a probe at the export root', msg.indexOf('is the session root') > 0);
  msg = '';
  try { await m.api.startScan({ specYaml: 'protocol: nfsv4', root: '/data', total: 105 }); msg = 'NO-REJECT'; } catch (e) { msg = e.message; }
  ok('mock whole-export scan needs the confirmation', msg === 'repairing the whole export needs its own confirmation');
  const weDone = new Promise((res) => m.onScanDone(res));
  await m.api.startScan({ specYaml: 'protocol: nfsv4', root: '/data', wholeExport: true, total: 105 });
  await weDone;
  const wePrevDone = new Promise((res) => m.onApplyPreviewDone(res));
  const wePr = await m.api.previewApply({ wholeExport: true });
  const wePd = await wePrevDone;
  eq('mock whole-export preview walks /data', wePd.report.root, '/data');
  msg = '';
  try { await m.api.startApply({ previewId: wePd.previewId, ackRecovery: true, ackCanary: true }); } catch (e) { msg = e.message; }
  ok('mock enforces the whole-export ack', msg.indexOf('this repairs the whole export') === 0);
  const weApplyDone = new Promise((res) => m.onApplyDone(res));
  await m.api.startApply({ previewId: wePd.previewId, ackRecovery: true, ackCanary: true, ackWholeExport: true });
  const weAd = await weApplyDone;
  eq('mock whole-export apply reports the frozen root', weAd.report.root, '/data');

  for (const hook of ['onSessionLost','onBusy','onScanProgress','onScanDone','onApplyPreviewProgress','onApplyPreviewDone','onApplyProgress','onApplyDone','onCloseBlocked']) {
    ok(hook + ' exported', typeof m[hook] === 'function');
  }
}

// 3) stub bindings: the real transport reaches the exact Go names and hooks
// the five new events.
globalThis.location = { search: '' };
{
  const calls = [];
  const events = [];
  const handlers = {};
  const App = {};
  for (const go of ['BuildSpec','ProveReads','ReadObject','PreviewApply','InvalidatePreview','StartApply','LastApply','StartScan']) {
    App[go] = (req) => { calls.push([go, req]); return Promise.resolve({ id: 42 }); };
  }
  // Connect answers with the real ConnectResult shape (root, warnings, gen,
  // identity) so the controller's session-generation bookkeeping is testable.
  // Logs mirrors Go App.Logs() []string (app.go): pass-through of the ring.
  App.Logs = () => { calls.push(['Logs', null]); return Promise.resolve(['connect: x export /data', 'scan: finished']); };
  let stubGen = 0;
  App.Connect = (req) => {
    calls.push(['Connect', req]);
    stubGen++;
    const aux = req.authGids ? String(req.authGids) : '';
    return Promise.resolve({
      root: '/x', warnings: [], gen: stubGen,
      identity: 'uid ' + req.authUid + ', gid ' + req.authGid + ', ' + (aux ? 'extra groups ' + aux : 'no extra groups'),
    });
  };
  globalThis.window = { go: { main: { App } }, runtime: { EventsOn: (name, cb) => { events.push(name); handlers[name] = cb; } } };
  const m = await import(%q + '?stub');
  eq('isMock false with bindings', m.isMock, false);
  eq('no backendMissing flag when bridge+runtime exist', m.backendMissing, '');
  {
    // Item 13: the session:lost payload passes through WHOLE ({reason, gen}).
    let lost = null;
    m.onSessionLost((p) => { lost = p; });
    handlers['session:lost']({ reason: 'connection to the server was lost', gen: 7 });
    eq('session:lost payload passes through', lost && [lost.reason, lost.gen], ['connection to the server was lost', 7]);
  }
  {
    // Item 13 (real transport): Connect's result reaches the controller with
    // the generation + effective identity the Go side builds.
    const c = await m.api.connect({ transport: 'userspace', server: 'x', export: '/data', authUid: 1001, authGid: 1001 });
    eq('stub connect returns the gen', c.gen, 1);
    eq('stub connect identity (no aux groups typed)', c.identity, 'uid 1001, gid 1001, no extra groups');
    ok('App.Connect called with the form', calls.some((x) => x[0] === 'Connect' && x[1].authUid === 1001));
  }
  for (const name of ['session:lost','busy','scan:progress','scan:done','apply:preview-progress','apply:preview-done','apply:progress','apply:done','app:close-blocked']) {
    ok('hooks event ' + name, events.indexOf(name) >= 0);
  }
  eq('BuildSpec binding name and request', (await m.api.buildSpec({ folder: '/f', file: '/f/g', probeDir: '/p' })).id, 42);
  ok('App.BuildSpec called with the form', calls.some((c) => c[0] === 'BuildSpec' && c[1].probeDir === '/p'));
  eq('ProveReads binding reaches real Wails stub', (await m.api.proveReads('/proof')).id, 42);
  ok('App.ProveReads forwarding name and argument', calls.some((c) => c[0] === 'ProveReads' && c[1] === '/proof'));
  eq('ReadObject binding reaches real Wails stub', (await m.api.readObject('/proof/file')).id, 42);
  ok('App.ReadObject forwarding name and argument', calls.some((c) => c[0] === 'ReadObject' && c[1] === '/proof/file'));
  await m.api.previewApply({ wholeExport: true });
  ok('App.PreviewApply called', calls.some((c) => c[0] === 'PreviewApply' && c[1].wholeExport === true));
  await m.api.invalidatePreview();
  ok('App.InvalidatePreview called', calls.some((c) => c[0] === 'InvalidatePreview'));
  await m.api.startApply({ previewId: 'p', ackRecovery: true, ackCanary: true, ackWholeExport: true });
  ok('App.StartApply called', calls.some((c) => c[0] === 'StartApply' && c[1].previewId === 'p' && c[1].ackRecovery === true && c[1].ackCanary === true && c[1].ackWholeExport === true));
  await m.api.lastApply();
  ok('App.LastApply called', calls.some((c) => c[0] === 'LastApply'));
  eq('logs binding reaches App.Logs', (await m.api.logs()).length, 2);
  ok('App.Logs called by name', calls.some((c) => c[0] === 'Logs'));
  await m.api.startScan({ specYaml: 'x', root: '/r', wholeExport: true });
  ok('App.StartScan carries wholeExport', calls.some((c) => c[0] === 'StartScan' && c[1].wholeExport === true));
}

report();
`, url, url, url, url)
	runNodeDriver(t, "api_bindings.mjs", driver)
}

// TestFrontendFlowOneScreenReads drives proof attempts, latest-selection-wins,
// symlinks and the 250 ms arrow-key settle against the real app controller.
func TestFrontendFlowOneScreenReads(t *testing.T) {
	runReviewDriver(t, "one_screen_reads.mjs", `
await connectJourney();
await waitForHtml('data-path="/data/templates"', 'Build tree lists immediately');
has('no-proof middle-pane copy', 'Choose a test folder to show permissions');
ok('no example actions render before proof', !/id="use-as-(?:folder|file)-example"/.test(main._html));
ok('symlink row is not readable', !/<button[^>]*data-action="tree-select"[^>]*data-path="\/data\/shortcut-to-projects"/.test(main._html));
has('symlink says not followed', 'link, not followed');

// Selecting a row never proves or captures. Only the explicit middle-pane
// action starts a proof, and only the NEWEST proof may settle the state.
const realReadBeforeProof = m.api.readObject;
let preProofReads = 0;
m.api.readObject = (path) => { preProofReads++; return realReadBeforeProof(path); };
const realBuildBeforeProof = m.api.buildSpec;
let preProofCaptures = 0;
m.api.buildSpec = (req) => { preProofCaptures++; return realBuildBeforeProof(req); };
const realProve = m.api.proveReads;
const pendingProofs = [];
m.api.proveReads = (dir) => new Promise((resolve, reject) => { pendingProofs.push({ dir, resolve, reject }); });
click('tree-select', { path: '/data/templates', isdir: '1' });
await sleep(30);
eq('row click starts no proof', pendingProofs.length, 0);
eq('row click starts no ACL read before proof', preProofReads, 0);
eq('row click starts no capture', preProofCaptures, 0);
click('use-as-test-folder');
input('test-folder', '/data/scratch');
fire(findControl(main, 'set-test-folder'), { type: 'click' });
ok('rapid replacement is blocked while a proof runs', pendingProofs.length === 1);
// The custom read must precede the reply because this test bypasses the mock
// backend's proof record. Its ordinary read would otherwise end the new proof.
m.api.readObject = (path) => Promise.resolve(result(path, path === '/data/templates' ? 'dir' : 'file'));
pendingProofs[0].resolve({ probeDir: '/data/templates' });
await waitForHtml('Safe reads proven', 'first proof completes');
click('set-test-folder');
ok('a new proof is allowed after settlement', pendingProofs.length === 2 && pendingProofs[1].dir === '/data/scratch');
pendingProofs[1].resolve({ probeDir: '/data/scratch' });
await waitForHtml('Safe reads proven', 'new proof passes');
await sleep(30);
has('completed proofs do not replace the latest attempt', 'Safe reads proven');
// The explicit pre-proof selection expanded its folder; collapse it so the
// later toggle still exercises the expansion path used by this read test.
click('tree-toggle', { path: '/data/templates' });

// Fast reselect: the earlier read resolves last and must not draw.
const realRead = m.api.readObject;
const readReplies = [];
m.api.readObject = (path) => new Promise((resolve, reject) => { readReplies.push({ path, resolve, reject }); });
function result(path, kind) {
  return { path, kind: kind || (path === '/data/templates' ? 'dir' : 'file'), mode: kind === 'dir' ? 0o770 : 0o660,
    dacl: [kind === 'dir' ? 'A:fd:OWNER@:r' : 'A::OWNER@:r'], sacl: [],
    owner: { uid: '1000', gid: '100', uidState: 'ok', gidState: 'ok' } };
}
click('tree-select', { path: '/data/index.json', isdir: '0' });
click('tree-toggle', { path: '/data/templates' });
await waitForHtml('data-path="/data/templates/file.txt"', 'second folder listed');
click('tree-select', { path: '/data/templates/file.txt', isdir: '0' });
ok('one read per clicked selection', readReplies.length === 2 && readReplies[0].path === '/data/index.json' && readReplies[1].path === '/data/templates/file.txt');
readReplies[1].resolve(result('/data/templates/file.txt', 'file'));
await waitForHtml('/data/templates/file.txt', 'newest selection drawn');
readReplies[0].resolve(result('/data/index.json', 'file'));
await sleep(30);
ok('stale read reply after fast reselect does not draw', main._html.includes('class="object-panel__path"><code>/data/templates/file.txt</code>') && !main._html.includes('class="object-panel__path"><code>/data/index.json</code>'));

// Arrow keys move immediately, but only the last still selection is read.
function selectedTreeRow() {
  return Array.from(main.querySelectorAll('[data-action="tree-select"]')).find((row) => /\sis-selected(?:\s|")/.test(row.tag)) || null;
}
function selectedTreePath() {
  const row = selectedTreeRow();
  return row && row.dataset.path;
}
let arrowReads = 0;
m.api.readObject = (path) => { arrowReads++; return new Promise(() => {}); };
fire(selectedTreeRow(), { type: 'keydown', key: 'ArrowDown' });
fire(selectedTreeRow(), { type: 'keydown', key: 'ArrowDown' });
fire(selectedTreeRow(), { type: 'keydown', key: 'ArrowUp' });
eq('arrow keys selected the expected path', selectedTreePath(), '/data/templates/readme.md');
eq('no read per arrow key', arrowReads, 0);
await sleep(300);
eq('read fires once after 250ms of stillness', arrowReads, 1);

// A click reads its own selection immediately and cancels the arrow timer's
// older selection. Only the click path may reach ReadObject.
const readPaths = [];
m.api.readObject = (path) => { readPaths.push(path); return new Promise(() => {}); };
fire(selectedTreeRow(), { type: 'keydown', key: 'ArrowDown' });
click('tree-select', { path: '/data/templates', isdir: '1' });
await sleep(300);
eq('click cancels the pending arrow read', readPaths, ['/data/templates']);

// Ending the proof also cancels the settle timer before it can issue a read.
fire(selectedTreeRow(), { type: 'keydown', key: 'ArrowDown' });
await m.api.mockEmitSessionLost({ reason: 'connection to the server was lost', gen: m.api.mockConnectGen() });
await sleep(300);
eq('proof end cancels the pending arrow read', readPaths, ['/data/templates']);
m.api.readObject = realRead;
m.api.proveReads = realProve;
`)
}

// TestFrontendFlowOneScreenSpec covers unchanged acceptance, changed staging,
// the no-second-capture press, and proof-end baselines becoming changed.
func TestFrontendFlowOneScreenSpec(t *testing.T) {
	runReviewDriver(t, "one_screen_spec.mjs", `
await connectJourney();
await waitForHtml('data-path="/data/templates"', 'Build tree listed');
input('test-folder', '/data/scratch');
click('set-test-folder');
await waitForHtml('Safe reads proven', 'proof passed');
click('tree-select', { path: '/data/templates', isdir: '1' });
await waitForHtml('Owner id: 1000', 'folder read');
click('use-as-folder-example');
has('folder example tag', 'Folder example');
await waitForHtml('data-path="/data/templates/file.txt"', 'file listed after folder select');
click('tree-select', { path: '/data/templates/file.txt', isdir: '0' });
await waitForHtml('Group id: 101', 'file read');
click('use-as-file-example');
has('file example tag', 'File example');
has('both slots filled', 'Folders copy from');
has('file slot filled', 'Files copy from');

let calls = 0;
const realBuild = m.api.buildSpec;
m.api.buildSpec = (req) => { calls++; return realBuild(req); };
click('use-spec');
await waitForHtml('Folder to repair', 'identical capture accepts directly');
eq('one buildSpec for unchanged examples', calls, 1);
click('back', { step: 'build' });
await waitForHtml('Use This Spec', 'marks survive Back');

// A changed capture stays on Build; the second press accepts that staged
// result and makes no new capture.
m.api.buildSpec = (req) => { calls++; return realBuild(req).then((b) => ({ ...b, dirMode: 0o700 })); };
click('use-spec');
await waitForHtml('These permissions changed since you viewed them.', 'changed values staged with exact banner');
eq('changed banner copy visible', main._html.includes('These permissions changed since you viewed them.'), true);
has('captured changed mode visible', 'Mode 0700');
click('use-spec');
await waitForHtml('Folder to repair', 'second press accepts staged build');
eq('second staged press makes no new buildSpec call', calls, 2);
`)
}

// TestFrontendFlowOneScreenProofEnd proves null baselines stage after proof
// end, and a no-proof read reply returns the middle pane to proof selection.
func TestFrontendFlowOneScreenProofEnd(t *testing.T) {
	runReviewDriver(t, "one_screen_proof_end.mjs", `
await connectJourney();
await waitForHtml('data-path="/data/templates"', 'Build tree listed');
input('test-folder', '/data/scratch');
click('set-test-folder');
await waitForHtml('Safe reads proven', 'proof passed');
click('tree-select', { path: '/data/templates', isdir: '1' });
await waitForHtml('Owner id: 1000', 'folder read');
click('use-as-folder-example');
await waitForHtml('data-path="/data/templates/file.txt"', 'file listed');
click('tree-select', { path: '/data/templates/file.txt', isdir: '0' });
await waitForHtml('Group id: 101', 'file read');
click('use-as-file-example');

// End proof at the backend, then force a selection read. App maps the exact
// no-proof sentence to proofEnded and drops both comparison baselines.
await m.api.proveReads('/data/projects');
await m.api.readObject('/data/templates/file.txt').catch(() => {});
const realRead = m.api.readObject;
m.api.readObject = (path) => realRead(path);
click('tree-select', { path: '/data/templates/readme.md', isdir: '0' });
await waitForHtml('Owner: a name, not a numeric id', 'new proof read is visible');
await m.api.proveReads('/data/scratch');
const oldRead = m.api.readObject;
m.api.readObject = () => Promise.reject(new Error('no safe-read proof for this connection: choose a test folder'));
click('tree-select', { path: '/data/templates/file.txt', isdir: '0' });
await waitForHtml('Select a folder first. The test folder must be a folder, not a file.', 'no-proof read ends proof in UI');
m.api.readObject = oldRead;

let calls = 0;
m.api.buildSpec = (req) => { calls++; return Promise.resolve({
  yaml: 'protocol: nfsv4\\n',
  // Exactly the two panel reads made before proof end. This can stage only
  // because proofEnded cleared both comparison baselines, not because an ACE
  // differs between this payload and what the operator viewed.
  dirAces: [
    'A:fd:OWNER@:rwaDxtTcCoy', 'A:fdg:GROUP@:rxtncy',
    'A:fdg:storage-admins@testdrive.local:rxtncy', 'A:fd:10010:rwaDxtTcCoy', 'D:fd:EVERYONE@:waDdo',
  ],
  fileAces: [
    'A::OWNER@:rwaTcCoy', 'A:g:GROUP@:rncy', 'A:g:storage-admins@testdrive.local:rncy',
    'A::10010:rwaTcCoy', 'D::EVERYONE@:waDdo',
  ],
  dirMode: 0o770, fileMode: 0o660, dirSacl: [], fileSacl: [],
  dirOwner: { uid: '1000', gid: '100', uidState: 'ok', gidState: 'ok' },
  fileOwner: { uid: '', gid: '101', uidState: 'name', gidState: 'ok' }, daclOnly: true, refusal: '',
}); };
click('use-spec');
await waitForHtml('These permissions changed since you viewed them.', 'proof-ended examples stage rather than accept');
eq('stage after proof end still calls capture once', calls, 1);
ok('does not accept directly into Scan', !main._html.includes('Folder to repair'));
click('use-spec');
await waitForHtml('Folder to repair', 'second press accepts staged capture after proof end');
eq('second press still one buildSpec call', calls, 1);
`)
}
