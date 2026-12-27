package main

import "testing"

func TestStartCancellationChecksSessionStatus(t *testing.T) {
	round5ScheduledDriver(t, "start_cancel_status_check.mjs", `
await bootReady();
await buildToScan();
holdApi('startScan');
holdApi('sessionStatus');
click('start-scan');
click('cancel-scan');
await drain();
await rejectApi(apiCalls('startScan')[0], 'scan start was cancelled before the scan started');
has('stop result renders before status settles', 'Stopped before it started');
eq('stop result checks whether the backend session is already gone', apiCalls('sessionStatus').length, 1);
await replyApi(apiCalls('sessionStatus')[0], { connected: false, gen: m.api.mockConnectGen() + 1 });
assertScreen('lost session replaces stop result through the normal path', 'Connect to your FlashBlade');
`)
}

func TestStartCancellationPreservesDifferentStepError(t *testing.T) {
	round5ScheduledDriver(t, "start_cancel_other_step_error.mjs", `
await bootReady();
await buildToScan();
holdApi('startScan');
click('start-scan');
click('cancel-scan');
await drain();
click('enter-connect');
input('f-gids', 'not-a-number');
directAction('connect');
assertScreen('invalid Connect fields have their own stage error', 'Something went wrong');
await rejectApi(apiCalls('startScan')[0], 'scan start was cancelled before the scan started');
assertScreen('old Scan stop cannot erase the Connect error', 'Something went wrong');
lacks('old Scan stop does not replace the selected Connect screen', 'Nothing was changed.');
`)
}

func TestPreviewCancellationHonoursRetirement(t *testing.T) {
	round5ScheduledDriver(t, "preview_cancel_retired_no_publish.mjs", `
await bootReady();
await buildToScan();
await scanToMismatch();
holdApi('previewApply');
click('to-step', { step: 'apply' });
await replyApi(apiCalls('previewApply')[0], { id: 55 });
click('enter-scan');
click('enter-apply');
await drain();
queueWails('apply:preview-done', {
  id: 55,
  report: { mode: 'preview', verdict: '', complete: false, counts: {} },
  error: 'the preview was cancelled before its apply id was issued',
});
await flushWails();
assertScreen('retired stop settles without publishing a Scan stop result', 'Preview the apply');
lacks('retired cancellation publishes no stop line', 'Nothing was changed.');
lacks('retired cancellation publishes no start-cancel headline', 'Preview stopped');
const again = control('preview');
ok('untouched scan gate can offer a new Preview', again && !again.disabled);
`)
}

func TestPreviewCancellationHonoursInputRevision(t *testing.T) {
	round5ScheduledDriver(t, "preview_cancel_revision_no_publish.mjs", `
await bootReady();
await buildToScan();
await scanToMismatch();
holdApi('previewApply');
click('to-step', { step: 'apply' });
await replyApi(apiCalls('previewApply')[0], { id: 55 });
click('enter-build');
await drain();
click('tree-select', { path: '/data/projects', isdir: '1' });
await advance(200);
await flushWails();
click('use-as-folder-example');
await drain();
queueWails('apply:preview-done', {
  id: 55,
  report: { mode: 'preview', verdict: '', complete: false, counts: {} },
  error: 'the preview was cancelled before its apply id was issued',
});
await flushWails();
assertScreen('changed input revision does not replace the chosen Build screen', 'Build the spec');
lacks('stale preview publishes no stop wording', 'Nothing was changed.');
lacks('stale preview publishes no Preview stop headline', 'Preview stopped');
`)
}
