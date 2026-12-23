package main

import "testing"

// Regression tests for the stage-3 follow-up review. Each test names the
// ownership or lifecycle rule it protects and fails on a7ff860.
func TestApplyUnknownLaunchReplyReplaysBufferedDone(t *testing.T) {
	runScheduledDriver(t, "apply_unknown_launch_replays_buffered_done.mjs", "", `
await bootReady();
await buildToScan();
await scanToMismatch();
await previewToSummary();
click('enter-confirm');
change('ack-recovery', true);
change('ack-canary', true);
holdApi('startApply');
click('apply-now');
queueWails('session:lost', { reason: 'connection to the server was lost', gen: m.api.mockConnectGen() });
await flushWails();
queueWails('apply:done', applyDone(61));
await fireNextEvent();
// Rule: unknown with no backend id keeps the early Done buffered. The same
// token's successful launch reply binds the id and replays Done exactly once.
await replyApi(apiCalls('startApply')[0], { id: 61 });
assertScreen('buffered Done settles after launch reply', 'Objects updated');
has('settled disconnected Apply is history', 'This report is history from a previous run.');
const html = main._html, repaints = mainRepaints, calls = backendCallCount();
queueWails('apply:done', applyDone(61));
await fireNextEvent();
unchanged('buffered Done is not settled twice', html, repaints, calls);
`)
}

func TestApplyUnknownLaunchReplyThenDone(t *testing.T) {
	runScheduledDriver(t, "apply_unknown_launch_reply_then_done.mjs", "", `
await bootReady();
await buildToScan();
await scanToMismatch();
await previewToSummary();
click('enter-confirm');
change('ack-recovery', true);
change('ack-canary', true);
holdApi('startApply');
click('apply-now');
queueWails('session:lost', { reason: 'connection to the server was lost', gen: m.api.mockConnectGen() });
await flushWails();
// Rule: loss before launch reply still permits this token's success to bind an
// id while unknown. A later Done with that id settles disconnected history.
await replyApi(apiCalls('startApply')[0], { id: 62 });
queueWails('apply:done', applyDone(62));
await fireNextEvent();
assertScreen('Done after unknown launch reply settles', 'Objects updated');
has('late Apply result remains history', 'This report is history from a previous run.');
`)
}

func TestApplyUnknownLaunchRejectionSettlesFailed(t *testing.T) {
	runScheduledDriver(t, "apply_unknown_launch_rejection.mjs", "", `
await bootReady();
await buildToScan();
await scanToMismatch();
await previewToSummary();
click('enter-confirm');
change('ack-recovery', true);
change('ack-canary', true);
holdApi('startApply');
click('apply-now');
queueWails('session:lost', { reason: 'connection to the server was lost', gen: m.api.mockConnectGen() });
await flushWails();
// Rule: a definite Go refusal proves no write launched. It settles applyFailed
// rather than leaving an outcome-unknown writer forever.
await rejectApi(apiCalls('startApply')[0], 'this preview is no longer valid: preview again');
lacks('refused Apply leaves no unknown state', 'The outcome is not known yet');
lacks('refused Apply leaves no running writer', 'Applying to /data/projects');
has('refusal is shown plainly', 'This preview is no longer valid');
`)
}

func TestSecondApplyClearsPriorCleanVerify(t *testing.T) {
	runScheduledDriver(t, "second_apply_clears_prior_clean_verify.mjs", "", `
await bootReady();
await fullApplyJourney();
click('to-step', { step: 'verify' });
const ordinaryStartScan = m.api.startScan;
m.api.startScan = (req) => ordinaryStartScan({ ...req, mockVerdict: 'all match' });
click('start-verify');
await drain();
await advance(1400);
await flushWails();
assertScreen('first Verify is clean', 'All compared objects matched');
m.api.startScan = ordinaryStartScan;
click('finish');
has('first clean Verify is marked Done', 'Finished. Disconnect or start a new spec when you are ready.');
click('back', { step: 'apply' });
click('back', { step: 'scan' });
click('to-step', { step: 'scan' });
await finishMockScan('drift Scan after clean Verify');
await applyToResult();
// Rule: accepted Apply B launch retires Verify A and its finished flag before
// Verify B is entered. A clean report from before B is never current.
click('to-step', { step: 'verify' });
assertScreen('Verify B must run', 'Verify the repair');
lacks('Verify A clean report is stale', 'All compared objects matched');
lacks('Verify A done flag does not survive Apply B', 'Finished. Disconnect or start a new spec when you are ready.');
`)
}

func TestScanWaitsForPreviewInvalidation(t *testing.T) {
	runScheduledDriver(t, "scan_waits_for_preview_invalidation.mjs", "", `
await bootReady();
await buildToScan();
await scanToMismatch();
await previewToSummary();
holdApi('invalidatePreview');
holdApi('startScan');
click('back', { step: 'scan' });
click('to-step', { step: 'scan' });
await drain();
// Rule: Back from a usable preview owns an in-flight Go revision change. The
// following Scan cannot claim the shared backend slot before that settles.
eq('Scan launch waits for invalidation', apiCalls('startScan').length, 0);
await replyApi(apiCalls('invalidatePreview')[0], {});
eq('Scan launches after invalidation resolves', apiCalls('startScan').length, 1);
`)
}

func TestPreviewWaitsForPreviewInvalidation(t *testing.T) {
	runScheduledDriver(t, "preview_waits_for_preview_invalidation.mjs", "", `
await bootReady();
await buildToScan();
await scanToMismatch();
await previewToSummary();
holdApi('invalidatePreview');
holdApi('previewApply');
click('back', { step: 'scan' });
click('to-step', { step: 'apply' });
await drain();
// Rule: a replacement Preview also waits for the previous id invalidation.
eq('Preview launch waits for invalidation', apiCalls('previewApply').length, 0);
await replyApi(apiCalls('invalidatePreview')[0], {});
eq('Preview launches after invalidation resolves', apiCalls('previewApply').length, 1);
`)
}
