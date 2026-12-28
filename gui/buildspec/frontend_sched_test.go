package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// scheduledHarness installs a deterministic clock, deferred API replies and a
// queued Wails event stream before app.js is imported. The DOM and strict click
// helpers are the same ones used by frontend_review_test.go.
const scheduledHarness = `
let clockNow = 0;
let clockSeq = 0;
const clockTimers = new Map();
Date.now = () => clockNow;
globalThis.setTimeout = (fn, delay, ...args) => {
  const id = ++clockSeq;
  clockTimers.set(id, { id, at: clockNow + Math.max(0, Number(delay) || 0), fn: () => fn(...args), interval: 0 });
  return id;
};
globalThis.setInterval = (fn, delay, ...args) => {
  const id = ++clockSeq;
  const every = Math.max(1, Number(delay) || 1);
  clockTimers.set(id, { id, at: clockNow + every, fn: () => fn(...args), interval: every });
  return id;
};
globalThis.clearTimeout = globalThis.clearInterval = (id) => { clockTimers.delete(id); };

const scheduledEvents = [];
const scheduledApiCalls = [];
const scheduledBackendCalls = [];
let scheduledCallSeq = 0;
let mainRepaints = 0;
let dialogRepaints = 0;
globalThis.__scheduleWails = (deliver, name, payload) => {
  scheduledEvents.push({ deliver, name, payload });
};
async function drain() {
  // Promise jobs can enqueue further jobs. Twenty turns is deliberately far
  // beyond the controller's longest promise chain and is still deterministic.
  for (let i = 0; i < 20; i++) await Promise.resolve();
}
async function advance(ms) {
  const target = clockNow + ms;
  for (let guard = 0; guard < 1000; guard++) {
    let next = null;
    for (const timer of clockTimers.values()) {
      if (timer.at <= target && (!next || timer.at < next.at || (timer.at === next.at && timer.id < next.id))) next = timer;
    }
    if (!next) break;
    clockNow = Math.max(clockNow, next.at);
    if (next.interval) next.at = clockNow + next.interval;
    else clockTimers.delete(next.id);
    next.fn();
    await drain();
  }
  clockNow = target;
  await drain();
}
async function fireNextEvent() {
  const event = scheduledEvents.shift();
  if (!event) throw new Error('no queued Wails event');
  event.deliver();
  await drain();
}
function queueWails(name, payload) {
  globalThis.__queueWailsEvent(name, payload);
}
async function flushWails() {
  while (scheduledEvents.length) await fireNextEvent();
}
function instrumentApi() {
  for (const name of Object.keys(m.api)) {
    if (typeof m.api[name] !== 'function') continue;
    const original = m.api[name];
    m.api[name] = (...args) => {
      scheduledBackendCalls.push({ name, args });
      return original(...args);
    };
  }
}
function holdApi(name) {
  const original = m.api[name];
  m.api[name] = (...args) => {
    let resolve, reject;
    const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
    scheduledBackendCalls.push({ name, args });
    scheduledApiCalls.push({ seq: ++scheduledCallSeq, name, args, resolve, reject, original });
    return promise;
  };
}
function backendCallCount() { return scheduledBackendCalls.length; }
function apiCalls(name) {
  return scheduledApiCalls.filter((call) => !name || call.name === name);
}
async function replyApi(call, value) {
  if (!call) throw new Error('missing deferred API call');
  call.resolve(value);
  await drain();
}
async function rejectApi(call, message) {
  if (!call) throw new Error('missing deferred API call');
  call.reject(new Error(message));
  await drain();
}
function unchanged(label, html, repaints, backendCalls) {
  ok(label + ': no screen state change', main._html === html);
  eq(label + ': no repaint', mainRepaints, repaints);
  eq(label + ': no backend call', scheduledBackendCalls.length, backendCalls);
}
function control(action, extra) {
  return findControl(main, action, extra) || findControl(dialog, action, extra);
}
function assertScreen(label, headline) {
  has(label + ': headline', headline);
  has(label + ': step bar', 'class="steps"');
}
function directAction(action, extra) {
  const target = {
    dataset: Object.assign({ action }, extra || {}), disabled: false, __parent: main,
    closest(sel) { return sel === '[data-action]' ? this : null; },
  };
  fire(target, { type: 'click' });
}
async function bootReady() {
  await advance(1000);
  await flushWails();
  assertScreen('boot', 'Connect to your FlashBlade');
}
async function connectFlow(server, exportPath) {
  input('f-server', server || 'fb.example');
  input('f-export', exportPath || '/data');
  input('f-uid', '1000');
  input('f-gid', '1000');
  click('connect');
  await drain();
  await advance(300);
  await flushWails();
  await advance(200);
  await flushWails();
}
async function proveAndMark() {
  input('test-folder', '/data/scratch');
  click('set-test-folder');
  await advance(200);
  await flushWails();
  click('tree-select', { path: '/data/templates', isdir: '1' });
  await advance(200);
  await flushWails();
  click('use-as-folder-example');
  click('tree-select', { path: '/data/templates/file.txt', isdir: '0' });
  await advance(120);
  await flushWails();
  click('use-as-file-example');
}
async function acceptSpec() {
  click('use-spec');
  await advance(350);
  await flushWails();
  assertScreen('accepted spec', 'Folder to repair');
}
async function buildToScan() {
  await connectFlow();
  await proveAndMark();
  await acceptSpec();
  input('f-folder', '/data/projects');
}
async function finishMockScan(label) {
  await drain();
  await advance(1400);
  await flushWails();
  assertScreen(label, 'Some objects differ');
}
async function scanToMismatch() {
  click('start-scan');
  await finishMockScan('scan');
}
async function previewToSummary() {
  click('to-step', { step: 'apply' });
  await drain();
  await advance(600);
  await flushWails();
  assertScreen('preview', 'Candidates seen');
}
async function applyToResult() {
  await previewToSummary();
  click('enter-confirm');
  change('ack-recovery', true);
  change('ack-canary', true);
  click('apply-now');
  await drain();
  await advance(600);
  await flushWails();
  assertScreen('apply', 'Objects updated');
}
async function fullApplyJourney() {
  await buildToScan();
  await scanToMismatch();
  await applyToResult();
}
function scanReport(id, root, verdict) {
  return {
    id,
    report: {
      startedAt: '2026-01-01T00:00:00Z', finishedAt: '2026-01-01T00:00:04Z',
      elapsedNs: 4000000000, root, server: '192.0.2.50', export: '/data',
      counts: { enumerated: 9, matched: 6, mismatched: verdict === 'mismatches' ? 3 : 0, noConstraint: 0 },
      complete: true, verdict: verdict || 'mismatches', problems: ['MISMATCH: ' + root + '/marker'], warnings: [],
    },
    error: '', saveError: '',
  };
}
function previewDone(id, previewId) {
  return {
    id, previewId,
    report: { mode: 'preview', root: '/data/projects', verdict: 'preview', complete: true, counts: { candidates: 7 } },
    differedAtLastScan: { mismatched: 3, at: '2026-01-01T00:00:04Z' },
    expiresAt: new Date(clockNow + 900000).toISOString(), excludes: [], error: '',
  };
}
function applyDone(id) {
  return {
    id,
    report: { mode: 'apply', root: '/data/projects', verdict: 'applied', complete: true, counts: { candidates: 7, written: 7 } },
    error: '', saveError: '',
  };
}
`

// scheduledFrontend copies the frontend into a test temporary directory and
// instruments only its event dispatch: events are queued until the test fires
// them. app.js and every other production module remain byte-for-byte intact.
func scheduledFrontend(t *testing.T) (apiURL, appURL string) {
	t.Helper()
	source, err := filepath.Abs("frontend")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	entries, err := os.ReadDir(source)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(source, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if entry.Name() == "app.js" {
			data = append(data, []byte(`
// Test-only inspection of the copied controller; production app.js is unchanged.
globalThis.__sessionProbeCount = () => sessionStatusProbes.size;
globalThis.__sessionGenFloor = () => S.sessionGenFloor;
globalThis.__pendingSessionLossCount = () => S.pendingSessionLosses ? S.pendingSessionLosses.size : 0;
`)...)
		}
		if entry.Name() == "api.js" {
			text := string(data)
			replacements := [][2]string{
				{"for (const cb of sessionLostHandlers) cb(reason);", "globalThis.__scheduleWails(() => { for (const cb of sessionLostHandlers) cb(reason); }, 'session:lost', reason);"},
				{"for (const cb of busyHandlers) cb(phase);", "globalThis.__scheduleWails(() => { for (const cb of busyHandlers) cb(phase); }, 'busy', phase);"},
				{"for (const cb of scanProgressHandlers) cb(p);", "globalThis.__scheduleWails(() => { for (const cb of scanProgressHandlers) cb(p); }, 'scan:progress', p);"},
				{"for (const cb of scanDoneHandlers) cb(d);", "globalThis.__scheduleWails(() => { for (const cb of scanDoneHandlers) cb(d); }, 'scan:done', d);"},
				{"for (const cb of applyPreviewProgressHandlers) cb(p);", "globalThis.__scheduleWails(() => { for (const cb of applyPreviewProgressHandlers) cb(p); }, 'apply:preview-progress', p);"},
				{"for (const cb of applyPreviewDoneHandlers) cb(d);", "globalThis.__scheduleWails(() => { for (const cb of applyPreviewDoneHandlers) cb(d); }, 'apply:preview-done', d);"},
				{"for (const cb of applyProgressHandlers) cb(p);", "globalThis.__scheduleWails(() => { for (const cb of applyProgressHandlers) cb(p); }, 'apply:progress', p);"},
				{"for (const cb of applyDoneHandlers) cb(d);", "globalThis.__scheduleWails(() => { for (const cb of applyDoneHandlers) cb(d); }, 'apply:done', d);"},
				{"for (const cb of closeBlockedHandlers) cb(reason);", "globalThis.__scheduleWails(() => { for (const cb of closeBlockedHandlers) cb(reason); }, 'app:close-blocked', reason);"},
			}
			for _, replacement := range replacements {
				if !strings.Contains(text, replacement[0]) {
					t.Fatalf("scheduler cannot instrument api.js event %q", replacement[0])
				}
				text = strings.Replace(text, replacement[0], replacement[1], 1)
			}
			text += `
globalThis.__queueWailsEvent = (name, payload) => {
  const fire = {
    'session:lost': fireSessionLost,
    'busy': fireBusy,
    'scan:progress': fireScanProgress,
    'scan:done': fireScanDone,
    'apply:preview-progress': fireApplyPreviewProgress,
    'apply:preview-done': fireApplyPreviewDone,
    'apply:progress': fireApplyProgress,
    'apply:done': fireApplyDone,
    'app:close-blocked': fireCloseBlocked,
  }[name];
  if (!fire) throw new Error('unknown Wails event ' + name);
  fire(payload);
};
`
			data = []byte(text)
		}
		if err := os.WriteFile(filepath.Join(dir, entry.Name()), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return "file://" + filepath.ToSlash(filepath.Join(dir, "api.js")), "file://" + filepath.ToSlash(filepath.Join(dir, "app.js"))
}

func runScheduledDriver(t *testing.T, name, setup, body string) {
	t.Helper()
	apiURL, appURL := scheduledFrontend(t)
	harness := strings.Replace(reviewHarness, "set innerHTML(v) { this._html = v; this._pmap = new Map(); }", "set innerHTML(v) { this._html = v; this._pmap = new Map(); if (this.id === 'main' && typeof mainRepaints === 'number') mainRepaints++; if (this.id === 'dialog-host' && typeof dialogRepaints === 'number') dialogRepaints++; }", 1)
	imports := "const m = await import(\"__API__\"); // the api module app.js shares (same resolved URL)\nawait import(\"__APP__\");           // the controller under test: boots, renders Connect"
	scheduledImports := scheduledHarness + "\nconst m = await import(\"__API__\");\ninstrumentApi();\n" + setup + "\nawait import(\"__APP__\"); // boot happens after the scheduler is installed"
	if !strings.Contains(harness, imports) {
		t.Fatal("scheduler cannot locate review harness imports")
	}
	harness = strings.Replace(harness, imports, scheduledImports, 1)
	driver := strings.NewReplacer(
		"__API__", apiURL,
		"__APP__", appURL,
		"/*BODY*/", body,
	).Replace(harness)
	runNodeDriver(t, name, driver)
}

func TestScheduledHarnessClockDeferredReplyAndEarlyBoot(t *testing.T) {
	runScheduledDriver(t, "scheduler_contract.mjs", `
holdApi('lastScan');
holdApi('lastApply');
`, `
const history = apiCalls('lastScan');
eq('boot called LastScan after scheduler installation', history.length, 1);
eq('LastApply waits for LastScan', apiCalls('lastApply').length, 0);
queueWails('busy', 'connecting');
eq('event queue does not deliver by itself', scheduledEvents.length, 1);
await fireNextEvent();
await replyApi(history[0], { found: false });
await replyApi(apiCalls('lastApply')[0], { found: false });
await advance(0);
ok('scheduler boots the real controller after installation', main._html.includes('Connect to your FlashBlade'));
`)
}

func TestPostApplyNavigationR2(t *testing.T) {
	runScheduledDriver(t, "post_apply_navigation_r2.mjs", "", `
await bootReady();
await fullApplyJourney();
assertScreen('Apply result', 'Objects updated');
ok('Apply result offers Verify', !!control('to-step', { step: 'verify' }));
ok('Apply result offers Back to Scan', !!control('back', { step: 'scan' }));
click('to-step', { step: 'verify' });
assertScreen('Verify ready after Apply', 'Verify the repair');
ok('Verify offers its run action', !!control('start-verify') && !control('start-verify').disabled);
ok('Verify offers Back to Apply', !!control('back', { step: 'apply' }));
click('start-verify');
await finishMockScan('post-Apply Verify');
ok('Verify offers Preview apply again for drift', !!control('preview-again'));
click('back', { step: 'apply' });
assertScreen('Back to Apply restores the post-Apply report', 'Objects updated');
click('back', { step: 'scan' });
assertScreen('Back to Scan', 'Some objects differ');
has('pre-Apply report is explicitly outdated', 'From before Apply. Scan again to see the current state.');
lacks('outdated report offers no Preview apply', 'Preview apply');
ok('outdated report offers Verify', !!control('to-step', { step: 'verify' }));
ok('outdated report Back targets the reachable Apply result', !!control('back', { step: 'apply' }));
click('back', { step: 'apply' });
assertScreen('Back from outdated Scan reaches Apply', 'Objects updated');
click('new-spec');
assertScreen('Start a new spec unlocks Build', 'Build the spec');
lacks('Start a new spec clears old Apply result', 'Objects updated');
`)
}

func TestStartNewSpecFromVerify(t *testing.T) {
	runScheduledDriver(t, "start_new_spec_from_verify.mjs", "", `
await bootReady();
await fullApplyJourney();
click('to-step', { step: 'verify' });
click('start-verify');
await finishMockScan('Verify result');
ok('Verify result offers Start a new spec', !!control('new-spec') && !control('new-spec').disabled);
click('new-spec');
assertScreen('Verify Start a new spec unlocks Build', 'Build the spec');
lacks('new spec clears Verify result', 'Preview apply again');
lacks('new spec clears old pre-Apply Scan', 'From before Apply.');
`)
}

func TestReconnectClearsOldResultR3(t *testing.T) {
	for _, mode := range []string{"same-target", "different-target", "session-lost"} {
		t.Run(mode, func(t *testing.T) {
			body := fmt.Sprintf(`
await bootReady();
if (%q === 'session-lost') {
  await fullApplyJourney();
  assertScreen('Apply completed before reconnect', 'Objects updated');
} else {
  await buildToScan();
  await scanToMismatch();
}
if (%q === 'session-lost') {
  queueWails('session:lost', { reason: 'connection to the server was lost', gen: m.api.mockConnectGen() });
  await flushWails();
  assertScreen('session loss', 'Connect to your FlashBlade');
} else {
  click('back', { step: 'build' });
  click('back', { step: 'connect' });
}
if (%q === 'different-target') input('f-server', 'other.example');
click('connect');
await drain();
await advance(300);
await flushWails();
await advance(200);
await flushWails();
// Expected rule: every new connection generation starts with no result from
// the previous generation. The old report may be reopened only as history.
assertScreen('new connection starts without old Scan result', 'Build the spec');
lacks('old pre-reconnect mismatch headline is not current', 'Some objects differ');
lacks('old report cannot offer Preview apply', 'Preview apply');
if (control('back', { step: 'build' })) click('back', { step: 'build' });
if (control('back', { step: 'connect' })) click('back', { step: 'connect' });
assertScreen('Back to Connect remains reachable', 'Connect to your FlashBlade');
lacks('Back to Connect does not reveal the old report', 'Some objects differ');
`, mode, mode, mode)
			runScheduledDriver(t, "reconnect_clears_old_result_"+mode+".mjs", "", body)
		})
	}
}
