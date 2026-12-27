package main

import "testing"

func TestRealScanStartErrorAfterCancelReleasesFrontend(t *testing.T) {
	round5ScheduledDriver(t, "real_scan_start_error_after_cancel.mjs", `
await bootReady();
await buildToScan();
holdApi('startScan');
holdApi('cancelScanForGeneration');
click('start-scan');
click('cancel-scan');
await rejectApi(apiCalls('startScan')[0], 'permission denied during folder check');
assertScreen('real StatDir error remains an error after Cancel', 'Something went wrong');
has('real StatDir error remains available in Details', 'permission denied during folder check');
lacks('real StatDir error is not rewritten as a stop', 'Stopped before it started');
lacks('real StatDir error does not claim nothing changed', 'Nothing was changed.');
await rejectApi(apiCalls('cancelScanForGeneration')[0], 'no scan is running');
click('dismiss-error');
click('start-scan');
eq('Cancel counter and pending launch state allow another Scan', apiCalls('startScan').length, 2);
`)
}

func TestRealVerifyStartErrorAfterCancelReleasesFrontend(t *testing.T) {
	round5ScheduledDriver(t, "real_verify_start_error_after_cancel.mjs", `
await bootReady();
await fullApplyJourney();
click('to-step', { step: 'verify' });
holdApi('startScan');
holdApi('cancelScanForGeneration');
click('start-verify');
click('cancel-scan');
await rejectApi(apiCalls('startScan')[0], 'permission denied during Verify folder check');
assertScreen('real Verify error remains an error after Cancel', 'Something went wrong');
has('real Verify error remains available in Details', 'permission denied during Verify folder check');
lacks('real Verify error is not rewritten as a stop', 'Stopped before it started');
await rejectApi(apiCalls('cancelScanForGeneration')[0], 'no scan is running');
click('dismiss-error');
click('start-verify');
eq('Verify can launch after the pending cancellation settles', apiCalls('startScan').length, 2);
`)
}

func TestSessionLostScanStartErrorAfterCancelChecksStatus(t *testing.T) {
	round5ScheduledDriver(t, "lost_scan_start_error_after_cancel.mjs", `
await bootReady();
await buildToScan();
holdApi('startScan');
holdApi('cancelScanForGeneration');
holdApi('sessionStatus');
click('start-scan');
click('cancel-scan');
await rejectApi(apiCalls('startScan')[0], 'session: connection to the server was lost');
eq('real session-lost launch failure still checks status', apiCalls('sessionStatus').length, 1);
await replyApi(apiCalls('sessionStatus')[0], { connected: false, gen: m.api.mockConnectGen() + 1 });
assertScreen('real session loss disconnects through the normal path', 'Connect to your FlashBlade');
lacks('session loss is not rewritten as a stopped Scan', 'Stopped before it started');
lacks('session loss does not claim a clean stop', 'Nothing was changed.');
await rejectApi(apiCalls('cancelScanForGeneration')[0], 'no scan is running');
`)
}
