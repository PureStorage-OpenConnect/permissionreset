package main

import "testing"

func TestRound5SecondM1OutstandingStopBlocksLaunches(t *testing.T) {
	round5ScheduledDriver(t, "round5_second_m1_stop_gate.mjs", `
await bootReady();
await buildToScan();
holdApi('startScan');
holdApi('cancelScan');
click('start-scan');
await replyApi(apiCalls('startScan')[0], { id: 91 });
click('cancel-scan');
queueWails('scan:done', scanReport(91, '/data/projects', 'mismatches'));
await flushWails();
assertScreen('Done can settle while the cancel call remains outstanding', 'Some objects differ');
eq('one Scan launched before Stop', scheduledBackendCalls.filter((call) => call.name === 'startScan').length, 1);
has('new launches state why they are unavailable', 'Wait for Stop to finish.');
directAction('to-step', { step: 'scan' });
directAction('start-scan');
eq('click and direct launch paths refuse while Stop is outstanding', scheduledBackendCalls.filter((call) => call.name === 'startScan').length, 1);
await replyApi(apiCalls('cancelScan')[0], {});
click('to-step', { step: 'scan' });
eq('settling Stop releases the launch gate', scheduledBackendCalls.filter((call) => call.name === 'startScan').length, 2);
`)
}

func TestRound5SecondM4LatePreviewDoneCannotRestoreID(t *testing.T) {
	round5ScheduledDriver(t, "round5_second_m4_late_preview_done.mjs", `
await bootReady();
await buildToScan();
await scanToMismatch();
holdApi('previewApply');
click('to-step', { step: 'apply' });
await replyApi(apiCalls('previewApply')[0], { id: 55 });
click('enter-scan');
queueWails('apply:preview-done', previewDone(55, 'late-preview-id'));
await flushWails();
for (const [id, timer] of clockTimers) if (timer.at === 60000) clockTimers.delete(id);
await advance(901000);
await flushWails();
click('enter-apply');
await drain();
assertScreen('late offscreen Done left ordinary Preview summary', 'Preview the apply');
const again = control('preview');
ok('retired launch offers Preview again after re-entry', again && !again.disabled);
lacks('late Preview Done cannot restore expired Continue', 'Continue to confirm');
lacks('late Preview Done cannot restore its expiry sentence', 'This preview expired. Run the preview again.');
`)
}

func TestRound5SecondM3CloseNoticeOrderingAndRejection(t *testing.T) {
	t.Run("tag before launch id", func(t *testing.T) {
		round5ScheduledDriver(t, "round5_second_m3_tag_before_id.mjs", `
await bootReady();
await buildToScan();
await scanToMismatch();
await previewToSummary();
click('enter-confirm');
change('ack-recovery', true);
change('ack-canary', true);
holdApi('startApply');
click('apply-now');
queueWails('app:close-blocked', { id: 81, reason: 'an apply is running; the window stays open until it finishes' });
await flushWails();
lacks('tag waits unshown while Apply id is unknown', 'An apply is running and cannot be stopped in this version.');
await replyApi(apiCalls('startApply')[0], { id: 81 });
has('binding the matching id releases the tagged notice', 'An apply is running and cannot be stopped in this version.');
`)
	})
	t.Run("legacy before rejected launch", func(t *testing.T) {
		round5ScheduledDriver(t, "round5_second_m3_legacy_rejection.mjs", `
await bootReady();
await buildToScan();
await scanToMismatch();
await previewToSummary();
click('enter-confirm');
change('ack-recovery', true);
change('ack-canary', true);
holdApi('startApply');
click('apply-now');
queueWails('app:close-blocked', 'an apply is running; the window stays open until it finishes');
await flushWails();
has('legacy close notice is visible while launch pends', 'An apply is running and cannot be stopped in this version.');
await rejectApi(apiCalls('startApply')[0], 'apply launch refused');
lacks('launch rejection clears the close notice', 'An apply is running and cannot be stopped in this version.');
lacks('rejection leaves no permanent window-close warning', 'The window stays open until it finishes.');
`)
	})
}

func TestRound5SecondL2aFreshScanClearsOldPreviewReport(t *testing.T) {
	round5ScheduledDriver(t, "round5_second_l2a_preview_report_reset.mjs", `
await bootReady();
await buildToScan();
await scanToMismatch();
await previewToSummary();
has('old Preview has candidates', 'Candidates seen: 7.');
has('old Preview has a sample', 'Sample paths');
click('enter-scan');
click('to-step', { step: 'scan' });
await finishMockScan('fresh Scan after Preview');
click('enter-apply');
await drain();
assertScreen('fresh Scan shows empty Preview step', 'Preview the apply');
lacks('old candidate count cannot leak into fresh Preview', 'Candidates seen: 7.');
lacks('old sample cannot leak into fresh Preview', 'Sample paths');
`)
}

func TestRound5SecondL2bOffscreenLaunchFailureStaysOnOrigin(t *testing.T) {
	round5ScheduledDriver(t, "round5_second_l2b_offscreen_failure.mjs", `
await bootReady();
await buildToScan();
holdApi('startScan');
click('start-scan');
click('enter-connect');
await rejectApi(apiCalls('startScan')[0], 'scan launch failed');
assertScreen('late Scan refusal leaves Connect selected', 'Connect to your FlashBlade');
lacks('offscreen refusal creates no global error screen', 'Something went wrong');
lacks('offscreen refusal text stays off Connect', 'scan launch failed');
click('enter-scan');
assertScreen('origin step returns to Scan', 'Folder to repair');
has('origin step keeps its own refusal inline', 'scan launch failed');
`)
}
