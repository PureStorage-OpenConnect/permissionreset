package main

import (
	"fmt"
	"strings"
	"testing"
)

// The shared fake DOM logs uncaught exceptions without forcing a nonzero exit.
// Wrap these journeys so a missing new control or backend binding cannot turn
// an asynchronous exception into a vacuous pass before the final assertions.
func round5ScheduledDriver(t *testing.T, name, body string) {
	t.Helper()
	runScheduledDriver(t, name, "", "try {\n"+body+"\n} catch (e) { console.error(e && e.stack || e); process.exit(1); }\n")
}

func TestRound5RateCountAndElapsedFormatting(t *testing.T) {
	url := frontendModuleURL(t, "rate.mjs")
	driver := fmt.Sprintf(`
import { formatCount, formatRate, formatElapsed, rateLines } from %q;
const cases = [
  ['large rate', formatRate(27391.4), '27,391'],
  ['below threshold rounding', formatRate(99.94), '99.9'],
  ['above threshold rounding', formatRate(100.4), '100'],
  ['small positive rate', formatRate(0.04), '<0.1'],
  ['zero rate', formatRate(0), '0'],
  ['grouped object count', formatCount(1234567), '1,234,567'],
  ['one decimal elapsed', formatElapsed(12.34), '12.3'],
];
for (const [name, got, want] of cases) {
  if (got !== want) throw new Error(name + ': got ' + JSON.stringify(got) + ', want ' + JSON.stringify(want));
}
const live = rateLines({ progress: { enumerated: 1234567, elapsedMs: 1000 } })[0];
if (live !== '1,234,567 objects seen · 1 s elapsed · 1,234,567 objects/s average') {
  throw new Error('live line did not use shared formatting: ' + live);
}
const report = rateLines({ report: { elapsedNs: 12340000000, complete: true, counts: { enumerated: 1234567, written: 100000 } }, apply: true });
if (report[0] !== 'Total time: 12.3 s · Objects seen per second: 100,046') throw new Error('report rate: ' + report[0]);
if (report[1] !== 'Objects written per second: 8,104') throw new Error('written rate: ' + report[1]);
console.log('ROUND 5 RATE FORMATTING OK');
`, url)
	runNodeDriver(t, "round5_rate_formatting.mjs", driver)
}

func TestRound5EveryResultSentenceGroupsCounts(t *testing.T) {
	url := frontendModuleURL(t, "verdicts.mjs")
	driver := fmt.Sprintf(`
import { scanHeadline, applyHeadline, previewSummary } from %q;
const scan = scanHeadline({ verdict: 'mismatches', counts: { mismatched: 1234567, matched: 2 } });
if (scan.line !== '1,234,567 objects differ from the spec.') throw new Error('scan sentence: ' + scan.line);
const apply = applyHeadline({ verdict: 'applied', counts: { written: 1234567, alreadyCorrect: 2000000 } });
if (apply.line !== '1,234,567 objects written. 2,000,000 already matched and were left alone.') throw new Error('apply sentence: ' + apply.line);
const preview = previewSummary({ counts: { candidates: 1234567 } }, { mismatched: 2000000 });
if (preview.candidatesLine !== 'Candidates seen: 1,234,567.') throw new Error('preview candidates: ' + preview.candidatesLine);
if (!preview.differedLine.startsWith('Differed at last scan: 2,000,000')) throw new Error('differed line: ' + preview.differedLine);
console.log('ROUND 5 RESULT COUNTS OK');
`, url)
	runNodeDriver(t, "round5_result_counts.mjs", driver)
}

func TestRound5StepBarMarkupAndLockReasons(t *testing.T) {
	url := frontendModuleURL(t, "screens.mjs")
	driver := fmt.Sprintf(`
import { renderStepBar } from %q;
const html = renderStepBar({
  current: 'build', connected: true, spec: { specYaml: 'x' },
  scan: null, scanAuthorized: false, applyRunning: false, applyFinished: false,
});
if (!/<button[^>]+data-action="enter-connect"/.test(html)) throw new Error('enterable Connect is not a real button: ' + html);
if (!/<button[^>]+data-action="enter-scan"/.test(html)) throw new Error('enterable Scan is not a real button: ' + html);
if (/data-action="enter-build"/.test(html)) throw new Error('current Build must do nothing');
if (!/aria-current="step"/.test(html)) throw new Error('current step lost aria-current');
if (/<button[^>]+data-action="enter-apply"/.test(html)) throw new Error('locked Apply is a button');
if (!html.includes('title="Complete a Scan with differences before Apply."')) throw new Error('locked Apply lacks its plain reason: ' + html);
if (/<button[^>]+data-action="enter-verify"/.test(html)) throw new Error('locked Verify is a button');
if (!html.includes('title="Finish Apply before Verify."')) throw new Error('locked Verify lacks its plain reason: ' + html);
console.log('ROUND 5 STEP MARKUP OK');
`, url)
	runNodeDriver(t, "round5_step_markup.mjs", driver)
}

func TestRound5StepButtonFocusStyle(t *testing.T) {
	css := readFrontendOrFail(t, "app.css")
	if !strings.Contains(css, ".steps__button:focus-visible") {
		t.Fatal("app.css has no explicit visible focus ring for step buttons")
	}
}

func TestRound5StepBarClickEnterAndSpace(t *testing.T) {
	round5ScheduledDriver(t, "round5_step_keyboard.mjs", `
await bootReady();
await connectFlow();
await advance(1000);
await flushWails();
const calls = backendCallCount();
const connectButton = control('enter-connect');
ok('done Connect step is a button', connectButton && connectButton.tag.startsWith('<button') && connectButton.getAttribute('type') === 'button');
click('enter-connect');
assertScreen('click enters Connect without disconnecting', 'Connect to your FlashBlade');
eq('step click starts no backend operation', backendCallCount(), calls);
ok('current Connect has no enter action', !control('enter-connect'));
ok('locked Apply is not actionable', !control('enter-apply'));
has('locked Apply states its reason', 'Complete a Scan with differences before Apply.');
const buildButton = control('enter-build');
const enterEvent = fire(buildButton, { type: 'keydown', key: 'Enter' });
assertScreen('Enter activates Build step', 'Build the spec');
ok('Enter prevents duplicate native activation', enterEvent.__pd);
eq('Enter starts no Scan or capture', backendCallCount(), calls);
click('enter-connect');
const spaceEvent = fire(control('enter-build'), { type: 'keydown', key: ' ' });
assertScreen('Space activates Build step', 'Build the spec');
ok('Space prevents page scroll and duplicate activation', spaceEvent.__pd);
eq('Space starts no Scan or capture', backendCallCount(), calls);
`)
}

func TestRound5StepBarNavigationOnlyAndConfirmBackRules(t *testing.T) {
	round5ScheduledDriver(t, "round5_step_navigation_only.mjs", `
await bootReady();
await buildToScan();
await scanToMismatch();
await previewToSummary();
click('enter-confirm');
change('ack-recovery', true);
change('ack-canary', true);
const scans = scheduledBackendCalls.filter((call) => call.name === 'startScan').length;
const previews = scheduledBackendCalls.filter((call) => call.name === 'previewApply').length;
const invalidated = scheduledBackendCalls.filter((call) => call.name === 'invalidatePreview').length;
click('enter-scan');
await drain();
assertScreen('step navigation returns to the existing Scan result', 'Some objects differ');
eq('step navigation does not start another Scan', scheduledBackendCalls.filter((call) => call.name === 'startScan').length, scans);
eq('leaving Confirm invalidates its preview once', scheduledBackendCalls.filter((call) => call.name === 'invalidatePreview').length, invalidated + 1);
click('enter-apply');
await drain();
assertScreen('re-entering Apply shows Preview without launching it', 'Preview the apply');
eq('re-entering Apply does not revive or rerun Preview', scheduledBackendCalls.filter((call) => call.name === 'previewApply').length, previews);
lacks('old preview id cannot return on navigation', 'Continue to confirm');
`)
}

func TestRound5StepBarCannotLeaveRunningApply(t *testing.T) {
	round5ScheduledDriver(t, "round5_step_apply_lock.mjs", `
await bootReady();
await buildToScan();
await scanToMismatch();
await previewToSummary();
click('enter-confirm');
change('ack-recovery', true);
change('ack-canary', true);
holdApi('startApply');
click('apply-now');
await replyApi(apiCalls('startApply')[0], { id: 93 });
const scanStep = control('enter-scan');
ok('denied Scan is not a button during Apply', !scanStep);
has('Apply navigation lock uses the existing reason', 'Apply is writing. Wait for it to finish.');
directAction('enter-scan', { step: 'scan' });
assertScreen('direct click cannot leave running Apply', 'Applying to /data/projects');
`)
}

func TestRound5CancelPassesItsOperationID(t *testing.T) {
	round5ScheduledDriver(t, "round5_cancel_id.mjs", `
await bootReady();
await buildToScan();
holdApi('startScan');
holdApi('cancelScanForGeneration');
holdApi('cancelScan');
click('start-scan');
click('cancel-scan');
eq('pending preflight uses the legacy cancellation path', apiCalls('cancelScanForGeneration').length, 1);
eq('id-scoped cancel waits until an id exists', apiCalls('cancelScan').length, 0);
await rejectApi(apiCalls('cancelScanForGeneration')[0], 'no scan is running');
await replyApi(apiCalls('startScan')[0], { id: 91 });
eq('legacy refusal leaves cancellation pending for the launch id', apiCalls('cancelScan').length, 1);
eq('cancel sends the launching Scan id', apiCalls('cancelScan')[0].args, [91]);
await replyApi(apiCalls('cancelScan')[0], {});
`)
}

func TestRound5SessionStatusOnFocusAndVisibility(t *testing.T) {
	for _, eventName := range []string{"focus", "visibilitychange"} {
		t.Run(eventName, func(t *testing.T) {
			trigger := `fire(docRoot, { type: 'visibilitychange' });`
			if eventName == "focus" {
				trigger = `window.handlers = {}; window.cap = {}; window.__parent = docRoot; fire(window, { type: 'focus' });`
			}
			body := fmt.Sprintf(`
await bootReady();
await connectFlow();
holdApi('sessionStatus');
const before = main._html;
%s
eq('return event checks session status once', apiCalls('sessionStatus').length, 1);
await replyApi(apiCalls('sessionStatus')[0], { connected: true, gen: m.api.mockConnectGen() });
eq('live session leaves screen untouched', main._html, before);
%s
eq('next return checks again', apiCalls('sessionStatus').length, 2);
await replyApi(apiCalls('sessionStatus')[1], { connected: false, gen: m.api.mockConnectGen() + 1 });
assertScreen('dead session follows session:lost path to Connect', 'Connect to your FlashBlade');
has('dead session is visibly disconnected', 'The session is no longer connected. Your fields are still filled in; reconnect on the Connect screen.');
`, trigger, trigger)
			round5ScheduledDriver(t, "round5_session_"+eventName+".mjs", body)
		})
	}
}

func TestRound5SessionDependentFailureChecksStatus(t *testing.T) {
	round5ScheduledDriver(t, "round5_failed_action_status.mjs", `
await bootReady();
await buildToScan();
holdApi('startScan');
holdApi('sessionStatus');
click('start-scan');
await rejectApi(apiCalls('startScan')[0], 'session: connection to the server was lost');
eq('failed session action checks the backend status', apiCalls('sessionStatus').length, 1);
await replyApi(apiCalls('sessionStatus')[0], { connected: false, gen: m.api.mockConnectGen() + 1 });
assertScreen('missed session:lost cannot leave dead session connected', 'Connect to your FlashBlade');
`)
}

func TestRound5CloseBlockedAcceptsObjectAndLegacyString(t *testing.T) {
	round5ScheduledDriver(t, "round5_close_payload.mjs", `
await bootReady();
await buildToScan();
await scanToMismatch();
await previewToSummary();
click('enter-confirm');
change('ack-recovery', true);
change('ack-canary', true);
holdApi('startApply');
click('apply-now');
await replyApi(apiCalls('startApply')[0], { id: 71 });
queueWails('app:close-blocked', { id: 70, reason: 'an apply is running; the window stays open until it finishes' });
await flushWails();
lacks('close notice for another Apply id is ignored', 'An apply is running and cannot be stopped in this version.');
queueWails('app:close-blocked', { id: 71, reason: 'an apply is running; the window stays open until it finishes' });
await flushWails();
has('matching object close reason uses the normal plain sentence', 'An apply is running and cannot be stopped in this version. The window stays open until it finishes.');
lacks('object payload never renders as object text', '[object Object]');
queueWails('app:close-blocked', 'an apply is running; the window stays open until it finishes');
await flushWails();
has('legacy string close reason is accepted while Apply runs', 'An apply is running and cannot be stopped in this version. The window stays open until it finishes.');
queueWails('apply:done', applyDone(71));
await flushWails();
assertScreen('Apply result owns the screen before late close events', 'Objects updated');
queueWails('app:close-blocked', { id: 71, reason: 'an apply is running; the window stays open until it finishes' });
queueWails('app:close-blocked', 'an apply is running; the window stays open until it finishes');
await flushWails();
lacks('late object close event cannot restore a permanent banner', 'An apply is running and cannot be stopped in this version.');
lacks('late legacy close event is ignored too', 'The window stays open until it finishes.');
`)
}

func TestRound5RealAPIStatusAndCancelBindings(t *testing.T) {
	url := frontendModuleURL(t, "api.js")
	driver := fmt.Sprintf(`
globalThis.location = { search: '' };
const calls = [];
const App = {
  CancelScanByID: (id) => { calls.push(['by-id', id]); return Promise.resolve(); },
  CancelScan: () => { calls.push(['legacy']); return Promise.resolve(); },
};
globalThis.window = {
  go: { main: { App } },
  runtime: { EventsOn: () => {} },
};
const { api } = await import(%q);
const missing = await api.sessionStatus();
if (missing !== null) throw new Error('missing SessionStatus binding was not tolerated: ' + JSON.stringify(missing));
App.SessionStatus = () => Promise.resolve({ connected: true, gen: 17 });
const live = await api.sessionStatus();
if (!live || live.connected !== true || live.gen !== 17) throw new Error('SessionStatus binding not used: ' + JSON.stringify(live));
await api.cancelScan(23);
const missingGeneration = await api.cancelScanForGeneration(4);
if (missingGeneration !== null || calls.some((call) => call[0] === 'legacy')) {
  throw new Error('missing generation binding fell back to unscoped CancelScan');
}
App.CancelScanForGeneration = (gen) => { calls.push(['generation', gen]); return Promise.resolve(); };
await api.cancelScanForGeneration(4);
if (JSON.stringify(calls) !== JSON.stringify([['by-id', 23], ['generation', 4]])) throw new Error('generation binding was not used: ' + JSON.stringify(calls));
console.log('ROUND 5 REAL BINDINGS OK');
`, url)
	runNodeDriver(t, "round5_real_bindings.mjs", driver)
}
