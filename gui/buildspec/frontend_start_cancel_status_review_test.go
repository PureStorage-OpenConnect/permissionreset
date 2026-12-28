package main

import "testing"

func TestRetiredPreviewCancellationStillChecksStatus(t *testing.T) {
	round5ScheduledDriver(t, "retired_preview_cancel_status.mjs", `
await bootReady();
await buildToScan();
await scanToMismatch();
holdApi('previewApply');
holdApi('sessionStatus');
click('to-step', { step: 'apply' });
await replyApi(apiCalls('previewApply')[0], { id: 55 });
click('enter-scan');
queueWails('apply:preview-done', {
  id: 55,
  report: { mode: 'preview', verdict: '', complete: false, counts: {} },
  error: 'the preview was cancelled before its apply id was issued',
});
await flushWails();
eq('retired Preview cancellation still asks for session status', apiCalls('sessionStatus').length, 1);
await replyApi(apiCalls('sessionStatus')[0], { connected: false, gen: m.api.mockConnectGen() + 1 });
assertScreen('missed session loss after retired Preview stop disconnects', 'Connect to your FlashBlade');
`)
}

func TestPreviewCancellationClearsApplyOwnedError(t *testing.T) {
	round5ScheduledDriver(t, "preview_cancel_apply_error_owner.mjs", `
await bootReady();
await buildToScan();
await scanToMismatch();
holdApi('previewApply');
click('to-step', { step: 'apply' });
await rejectApi(apiCalls('previewApply')[0], 'injected Apply-stage preview error');
assertScreen('Apply error overlays screen before stop', 'Something went wrong');
directAction('to-step', { step: 'apply' });
await replyApi(apiCalls('previewApply')[1], { id: 55 });
queueWails('apply:preview-done', {
  id: 55,
  report: { mode: 'preview', verdict: '', complete: false, counts: {} },
  error: 'the preview was cancelled before its apply id was issued',
});
await flushWails();
assertScreen('fresh Preview stop clears its owning Apply error', 'Preview stopped');
has('fresh Preview stop requires fresh Scan', 'Nothing was changed. Scan again to preview.');
lacks('Apply error does not hide the Preview stop', 'Something went wrong');
`)
}
