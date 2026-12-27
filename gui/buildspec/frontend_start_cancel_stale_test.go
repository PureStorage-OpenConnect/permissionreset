package main

import "testing"

func TestStartCancellationAfterScopeEditOnlySettles(t *testing.T) {
	round5ScheduledDriver(t, "start_cancel_stale_scope_only_settles.mjs", `
await bootReady();
await buildToScan();
holdApi('startScan');
holdApi('sessionStatus');
click('start-scan');
click('cancel-scan');
await drain();
input('f-folder', '/data/ediscovery');
await rejectApi(apiCalls('startScan')[0], 'scan start was cancelled before the scan started');
assertScreen('scope-edited Scan keeps its current inputs, not old stop result', 'Folder to repair');
lacks('stale cancellation publishes no stop headline', 'Stopped before it started');
lacks('stale cancellation publishes no stop line', 'Nothing was changed.');
lacks('stale cancellation does not become an error', 'Something went wrong');
eq('settled stale cancellation still checks session status', apiCalls('sessionStatus').length, 1);
await replyApi(apiCalls('sessionStatus')[0], { connected: true, gen: m.api.mockConnectGen() });
`)
}

func TestStartCancellationPreservesOtherStageError(t *testing.T) {
	round5ScheduledDriver(t, "start_cancel_other_stage_error.mjs", `
await bootReady();
await buildToScan();
holdApi('startScan');
click('start-scan');
click('cancel-scan');
await drain();
holdApi('saveSpec');
directAction('save-spec');
await rejectApi(apiCalls('saveSpec')[0], 'Build-spec save failed on disk');
assertScreen('Build-spec failure is visible while Scan owns the current step', 'Something went wrong');
await rejectApi(apiCalls('startScan')[0], 'scan start was cancelled before the scan started');
assertScreen('old Scan stop cannot erase Build stage error', 'Something went wrong');
has('original Build-spec error reason survives', 'Build-spec save failed on disk');
lacks('old Scan stop does not replace unrelated stage error', 'Nothing was changed.');
`)
}
