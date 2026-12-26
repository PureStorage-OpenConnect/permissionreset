package main

import (
	"fmt"
	"testing"
)

func TestRound5ReviewM2QueuedSessionProbe(t *testing.T) {
	round5ScheduledDriver(t, "round5_review_m2_status_queue.mjs", `
await bootReady();
await buildToScan();
holdApi('startScan');
holdApi('sessionStatus');
window.handlers = {};
window.cap = {};
window.__parent = docRoot;
fire(window, { type: 'focus' });
eq('focus starts the first status probe', apiCalls('sessionStatus').length, 1);
click('start-scan');
await rejectApi(apiCalls('startScan')[0], 'session: connection to the server was lost');
eq('failure during the probe queues without a concurrent second call', apiCalls('sessionStatus').length, 1);
await replyApi(apiCalls('sessionStatus')[0], { connected: true, gen: m.api.mockConnectGen() });
eq('settling the stale connected answer runs one fresh probe', apiCalls('sessionStatus').length, 2);
await replyApi(apiCalls('sessionStatus')[1], { connected: false, gen: m.api.mockConnectGen() + 1 });
assertScreen('fresh status cannot hide the detached session', 'Connect to your FlashBlade');
has('disconnection follows the normal session-lost path', 'The session is no longer connected. Your fields are still filled in; reconnect on the Connect screen.');
`)
}

func TestRound5ReviewM4LeavingInflightPreviewInvalidatesIt(t *testing.T) {
	round5ScheduledDriver(t, "round5_review_m4_inflight_expiry.mjs", `
await bootReady();
await buildToScan();
await scanToMismatch();
click('to-step', { step: 'apply' });
await drain();
assertScreen('Preview is running before navigation', 'Previewing the apply');
click('enter-scan');
assertScreen('leave running Preview for the Scan result', 'Some objects differ');
await advance(600);
await flushWails();
for (const [id, timer] of clockTimers) if (timer.at === 60000) clockTimers.delete(id);
await advance(901000);
await flushWails();
click('enter-apply');
await drain();
assertScreen('return shows Preview summary after offscreen finish and expiry window', 'Preview the apply');
const again = control('preview');
ok('invalidated offscreen Preview offers Preview again', again && !again.disabled);
lacks('expired offscreen id cannot leave a disabled Continue', 'Continue to confirm');
lacks('no expired Preview remains', 'This preview expired. Run the preview again.');
`)
}

func TestRound5ReviewL1StepNavigationClearsStageError(t *testing.T) {
	round5ScheduledDriver(t, "round5_review_l1_error_navigation.mjs", `
await bootReady();
await buildToScan();
holdApi('startScan');
click('start-scan');
await rejectApi(apiCalls('startScan')[0], 'scan launch failed');
assertScreen('launch refusal has a stage error', 'Something went wrong');
click('enter-connect');
assertScreen('successful step navigation reaches Connect', 'Connect to your FlashBlade');
lacks('successful navigation clears the Scan stage error', 'Something went wrong');
lacks('old launch error does not remain on Connect', 'scan launch failed');
`)
}

func TestRound5ReviewL2CompletionDoesNotNavigateBack(t *testing.T) {
	url := frontendModuleURL(t, "flow.mjs")
	driver := fmt.Sprintf(`
import { initialFlow, reduce } from %q;
const report = { verdict: 'all match', complete: true, counts: { enumerated: 1, matched: 1 } };
const scanStart = { ...initialFlow(), connected: true, current: 'connect', spec: { specYaml: 'x' } };
const scanned = reduce(scanStart, { type: 'scanDone', report });
if (scanned.current !== 'connect') throw new Error('Scan Done pulled the operator back to ' + scanned.current);
if (!scanned.scan || scanned.scan.report !== report) throw new Error('Scan report was not stored offscreen');
const verifyStart = { ...initialFlow(), connected: true, current: 'connect', applyFinished: true };
const verified = reduce(verifyStart, { type: 'verifyDone', report });
if (verified.current !== 'connect') throw new Error('Verify Done pulled the operator back to ' + verified.current);
if (!verified.verify || verified.verify.report !== report) throw new Error('Verify report was not stored offscreen');
console.log('ROUND 5 REVIEW OFFSCREEN COMPLETION OK');
`, url)
	runNodeDriver(t, "round5_review_l2_offscreen_done.mjs", driver)
}

func TestRound5ReviewL4OnlyWindowFocusProbes(t *testing.T) {
	round5ScheduledDriver(t, "round5_review_l4_window_focus.mjs", `
await bootReady();
await connectFlow();
holdApi('sessionStatus');
fire(docRoot, { type: 'focus' });
eq('element focus does not trigger a status probe', apiCalls('sessionStatus').length, 0);
window.handlers = {};
window.cap = {};
window.__parent = docRoot;
fire(window, { type: 'focus' });
eq('window focus triggers one status probe', apiCalls('sessionStatus').length, 1);
await replyApi(apiCalls('sessionStatus')[0], { connected: true, gen: m.api.mockConnectGen() });
`)
}

func TestRound5ReviewL5LargeFiniteNumbersNeverUseExponent(t *testing.T) {
	url := frontendModuleURL(t, "rate.mjs")
	driver := fmt.Sprintf(`
import { formatCount, formatRate } from %q;
const cases = [
  ['large count', formatCount(1e21), '1,000,000,000,000,000,000,000'],
  ['large rate', formatRate(1e21), '1,000,000,000,000,000,000,000'],
  ['thousand grouping below exponent threshold', formatCount(1e15 + 0.5), '1,000,000,000,000,000'],
];
for (const [name, got, want] of cases) {
  if (got !== want) throw new Error(name + ': got ' + got + ', want ' + want);
  if (/e/i.test(got)) throw new Error(name + ' contains an exponent: ' + got);
}
console.log('ROUND 5 REVIEW LARGE NUMBERS OK');
`, url)
	runNodeDriver(t, "round5_review_l5_large_numbers.mjs", driver)
}
