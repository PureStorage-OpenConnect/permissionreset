package main

import (
	"fmt"
	"testing"
)

func TestStartCancellationErrorTextsMatchOnlyExactResults(t *testing.T) {
	url := frontendModuleURL(t, "errors.mjs")
	driver := fmt.Sprintf(`
import { plainError, isStartCancellation } from %q;
const exact = [
  'scan start was cancelled before the scan started',
  'the preview was cancelled before its apply id was issued',
];
for (const raw of exact) {
  const error = plainError(raw);
  if (!isStartCancellation(raw)) throw new Error('exact start cancellation was not recognized: ' + raw);
  if (error.sentence !== 'Stopped before it started.') throw new Error('wrong start-stop sentence: ' + error.sentence);
  if (error.action !== 'Nothing was changed.') throw new Error('wrong start-stop line: ' + error.action);
  if (error.details !== raw) throw new Error('raw text was lost');
}
const errors = [
  'scan start was cancelled before the scan started: permission denied',
  'the preview was cancelled before its apply id was issued: disk timeout',
  'permission denied during folder check',
  'scan start was cancelled during the folder check',
];
for (const raw of errors) {
  if (isStartCancellation(raw)) throw new Error('non-cancellation matched as start cancellation: ' + raw);
  if (plainError(raw).sentence !== 'Something went wrong.') throw new Error('real failure gained cancellation wording: ' + raw);
}
console.log('EXACT START-CANCELLATION TEXTS OK');
`, url)
	runNodeDriver(t, "exact_start_cancellation.mjs", driver)
}

func TestStartCancellationScanShowsReusableStopState(t *testing.T) {
	round5ScheduledDriver(t, "scan_start_cancel_stop_state.mjs", `
await bootReady();
await buildToScan();
holdApi('startScan');
click('start-scan');
click('cancel-scan');
await drain();
await rejectApi(apiCalls('startScan')[0], 'scan start was cancelled before the scan started');
assertScreen('preflight cancellation uses the existing stop result', 'Stopped before it started');
has('stop result states that nothing changed', 'Nothing was changed.');
lacks('cancelled preflight has no error screen', 'Something went wrong');
const again = control('to-step', { step: 'scan' });
ok('Scan again is usable after preflight cancellation', again && !again.disabled);
`)
}

func TestStartCancellationPreviewUsesReusableStopState(t *testing.T) {
	round5ScheduledDriver(t, "preview_start_cancel_stop_state.mjs", `
await bootReady();
await buildToScan();
await scanToMismatch();
holdApi('previewApply');
click('to-step', { step: 'apply' });
click('cancel-scan');
await drain();
queueWails('apply:preview-done', {
  id: 55,
  report: { mode: 'preview', verdict: '', complete: false, counts: {} },
  error: 'the preview was cancelled before its apply id was issued',
});
await flushWails();
await replyApi(apiCalls('previewApply')[0], { id: 55 });
await flushWails();
assertScreen('Preview start cancellation reuses Scan stop result', 'Stopped before it started');
has('Preview stop states that nothing changed', 'Nothing was changed.');
lacks('Preview start cancellation has no error screen', 'Something went wrong');
const again = control('to-step', { step: 'scan' });
ok('Scan again remains available after Preview stop', again && !again.disabled);
`)
}

func TestStartCancellationVerifyUsesReusableStopState(t *testing.T) {
	round5ScheduledDriver(t, "verify_start_cancel_stop_state.mjs", `
await bootReady();
await fullApplyJourney();
click('to-step', { step: 'verify' });
holdApi('startScan');
click('start-verify');
click('cancel-scan');
await drain();
await rejectApi(apiCalls('startScan')[0], 'scan start was cancelled before the scan started');
assertScreen('Verify start cancellation has plain stop text', 'Stopped before it started');
has('Verify stop states that nothing changed', 'Nothing was changed.');
lacks('Verify start cancellation has no error screen', 'Something went wrong');
const again = control('start-verify');
ok('Verify again is usable after start cancellation', again && !again.disabled);
`)
}

func TestRealStartFailuresKeepErrorScreen(t *testing.T) {
	for _, raw := range []string{
		"permission denied during folder check",
		"scan start was cancelled before the scan started: permission denied",
	} {
		t.Run(raw, func(t *testing.T) {
			body := fmt.Sprintf(`
await bootReady();
await buildToScan();
holdApi('startScan');
click('start-scan');
await rejectApi(apiCalls('startScan')[0], %q);
assertScreen('real preflight failure remains an error', 'Something went wrong');
lacks('real preflight failure is not rewritten as a stop', 'Stopped before it started');
lacks('real preflight failure does not claim nothing changed', 'Nothing was changed.');
`, raw)
			round5ScheduledDriver(t, "real_start_failure_not_cancellation.mjs", body)
		})
	}
}
