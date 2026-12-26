package main

import (
	"fmt"
	"testing"
)

func TestRound5ThirdARetiredPreviewStillSettlesBeforeLaunch(t *testing.T) {
	round5ScheduledDriver(t, "round5_third_a_preview_settlement.mjs", `
await bootReady();
await buildToScan();
await scanToMismatch();
holdApi('previewApply');
click('to-step', { step: 'apply' });
await replyApi(apiCalls('previewApply')[0], { id: 55 });
click('enter-scan');
click('enter-apply');
await drain();
const launches = scheduledBackendCalls.filter((call) => call.name === 'previewApply').length;
const again = control('preview');
ok('unsettled earlier Preview offers no enabled Preview again', !again || again.disabled);
directAction('preview');
const scansBefore = scheduledBackendCalls.filter((call) => call.name === 'startScan').length;
directAction('start-scan');
eq('neither Preview nor Scan can overlap the earlier Preview', scheduledBackendCalls.filter((call) => call.name === 'previewApply').length, launches);
eq('direct Scan launch is refused too', scheduledBackendCalls.filter((call) => call.name === 'startScan').length, scansBefore);
has('launch refusal names the earlier Preview', 'Wait for the earlier preview to finish.');
queueWails('apply:preview-done', previewDone(55, 'retired-late-id'));
await flushWails();
const enabled = control('preview');
ok('late Done releases Preview again', enabled && !enabled.disabled);
lacks('retired Done restores no Continue', 'Continue to confirm');
lacks('retired Done restores no expiry sentence', 'This preview expired. Run the preview again.');
`)
}

func TestRound5ThirdBNewGenerationResetsOutstandingStop(t *testing.T) {
	round5ScheduledDriver(t, "round5_third_b_cancel_generation.mjs", `
await bootReady();
await buildToScan();
holdApi('startScan');
holdApi('cancelScan');
click('start-scan');
await replyApi(apiCalls('startScan')[0], { id: 91 });
click('cancel-scan');
click('disconnect');
await advance(80);
await flushWails();
await buildToScan();
click('start-scan');
eq('new connection can launch despite old unsettled Stop', apiCalls('startScan').length, 2);
await replyApi(apiCalls('startScan')[1], { id: 92 });
click('cancel-scan');
await replyApi(apiCalls('cancelScan')[0], {});
eq('new generation Stop is its own call', apiCalls('cancelScan').length, 2);
queueWails('scan:done', scanReport(92, '/data/projects', 'mismatches'));
await flushWails();
directAction('to-step', { step: 'scan' });
eq('old Stop settlement cannot underflow the new generation gate', apiCalls('startScan').length, 2);
has('new generation Stop remains enforced while outstanding', 'Wait for Stop to finish.');
`)
}

func TestRound5ThirdCPendingCloseNoticeKeepsHighestID(t *testing.T) {
	for _, ids := range [][]uint64{{81, 80}, {80, 81}} {
		name := fmt.Sprintf("%d_then_%d", ids[0], ids[1])
		t.Run(name, func(t *testing.T) {
			body := fmt.Sprintf(`
await bootReady();
await buildToScan();
await scanToMismatch();
await previewToSummary();
click('enter-confirm');
change('ack-recovery', true);
change('ack-canary', true);
holdApi('startApply');
click('apply-now');
queueWails('app:close-blocked', { id: %d, reason: 'an apply is running; the window stays open until it finishes' });
queueWails('app:close-blocked', { id: %d, reason: 'an apply is running; the window stays open until it finishes' });
await flushWails();
await replyApi(apiCalls('startApply')[0], { id: 81 });
has('highest pending close id wins', 'An apply is running and cannot be stopped in this version. The window stays open until it finishes.');
`, ids[0], ids[1])
			round5ScheduledDriver(t, "round5_third_c_"+name+".mjs", body)
		})
	}
}

func TestRound5ThirdDScanAndVerifyErrorsStaySeparate(t *testing.T) {
	round5ScheduledDriver(t, "round5_third_d_error_per_step.mjs", `
await bootReady();
await fullApplyJourney();
click('to-step', { step: 'verify' });
holdApi('startScan');
click('start-verify');
click('enter-scan');
await rejectApi(apiCalls('startScan')[0], 'verify launch failed');
assertScreen('offscreen Verify refusal leaves Scan result selected', 'Some objects differ');
lacks('Scan report cannot show Verify refusal', 'verify launch failed');
click('enter-verify');
assertScreen('origin Verify shows its own refusal on return', 'Verify the repair');
has('Verify refusal stays attached to Verify', 'verify launch failed');
`)
}
