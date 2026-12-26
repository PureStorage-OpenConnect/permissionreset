package main

import "testing"

func TestRound5FinalLaunchRechecksConnectAndGenerationAtDispatch(t *testing.T) {
	round5ScheduledDriver(t, "round5_final_dispatch_generation.mjs", `
await bootReady();
await buildToScan();
await scanToMismatch();
await previewToSummary();
holdApi('invalidatePreview');
click('enter-scan');
holdApi('startScan');
click('to-step', { step: 'scan' });
await drain();
eq('Scan A is held behind invalidation, not dispatched', apiCalls('startScan').length, 0);
click('enter-connect');
holdApi('connect');
click('connect');
await drain();
await replyApi(apiCalls('invalidatePreview')[0], {});
eq('invalidation release cannot dispatch Scan A during replacement Connect', apiCalls('startScan').length, 0);
await replyApi(apiCalls('connect')[0], { root: '/data', warnings: [], gen: m.api.mockConnectGen() + 1, identity: 'uid 1000, gid 1000, no extra groups' });
assertScreen('replacement session is not replaced by an offscreen Scan A result', 'Build the spec');
queueWails('scan:done', scanReport(41, '/data/projects', 'mismatches'));
queueWails('apply:preview-done', previewDone(41, 'scan-a-must-not-authorize-apply'));
await flushWails();
holdApi('previewApply');
directAction('preview');
eq('Preview cannot use Scan A gate or issue its Apply id', apiCalls('previewApply').length, 0);
lacks('Scan A cannot restore Confirm authorization', 'Continue to confirm');
lacks('aborted stale launch produced no error screen', 'Something went wrong');
`)
}
