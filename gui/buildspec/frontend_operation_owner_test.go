package main

import "testing"

// Stage 3 rule: one generation-scoped owner settles each asynchronous
// operation. A reply or event from a retired owner changes no state, paints
// nothing and makes no backend call. These tests intentionally fail on guards
// that still accept a null current id as a wildcard.

func TestStage3AOldScanDoneDuringPendingLaunch(t *testing.T) {
	runScheduledDriver(t, "stage3_a_old_scan_done_pending_launch.mjs", "", `
await bootReady();
await buildToScan();
holdApi('startScan');
click('start-scan');
await replyApi(apiCalls('startScan')[0], { id: 41 });
queueWails('scan:done', scanReport(41, '/data/projects', 'mismatches'));
await fireNextEvent();
assertScreen('old scan result', 'Some objects differ');
click('to-step', { step: 'scan' });
await drain();
eq('replacement launch is pending', apiCalls('startScan').length, 2);
assertScreen('replacement launch', 'Scanning /data/projects');
const html = main._html, repaints = mainRepaints, calls = backendCallCount();
// Rule: scan 41 is retired. Its duplicate Done cannot settle pending scan 42.
queueWails('scan:done', scanReport(41, '/data/projects', 'mismatches'));
await fireNextEvent();
unchanged('old Done during pending replacement', html, repaints, calls);
assertScreen('new scan still owns the spinner', 'Scanning /data/projects');
ok('new scan still offers Cancel', !!control('cancel-scan') && !control('cancel-scan').disabled);
lacks('old report did not become current', 'Some objects differ');
`)
}

func TestStage3BOldDoneAfterSessionLossReconnect(t *testing.T) {
	runScheduledDriver(t, "stage3_b_old_done_after_reconnect.mjs", "", `
await bootReady();
await buildToScan();
holdApi('startScan');
click('start-scan');
await replyApi(apiCalls('startScan')[0], { id: 51 });
queueWails('session:lost', { reason: 'connection to the server was lost', gen: m.api.mockConnectGen() });
await flushWails();
await connectFlow();
assertScreen('new generation Build', 'Build the spec');
const html = main._html, repaints = mainRepaints, calls = backendCallCount();
// Rule: connection generation owns scan 51. Reconnect retires its Done even
// though the operation record's id was cleared while session loss was handled.
queueWails('scan:done', scanReport(51, '/old-connection', 'mismatches'));
await fireNextEvent();
unchanged('old-generation Done', html, repaints, calls);
lacks('old-generation report is not current', '/old-connection');
assertScreen('new generation remains on Build', 'Build the spec');
`)
}

func TestStage3CApplyLossOutcomeUnknownAndLateDone(t *testing.T) {
	runScheduledDriver(t, "stage3_c_apply_loss_and_late_done.mjs", "", `
await bootReady();
await buildToScan();
await scanToMismatch();
await previewToSummary();
click('enter-confirm');
change('ack-recovery', true);
change('ack-canary', true);
holdApi('startApply');
click('apply-now');
await replyApi(apiCalls('startApply')[0], { id: 61 });
assertScreen('Apply running', 'Applying to /data/projects');
queueWails('session:lost', { reason: 'connection to the server was lost', gen: m.api.mockConnectGen() });
await flushWails();
// Rule: a possibly running write is never abandoned silently. Until Go says
// Done or refuses a new Connect, the UI says its outcome is unknown.
has('session loss exposes Apply outcome unknown', 'The connection was lost while applying. The outcome is not known yet.');
lacks('session loss leaves no perpetual Applying spinner', 'Applying to /data/projects');
click('back', { step: 'connect' });
await connectFlow();
const html = main._html, repaints = mainRepaints, calls = backendCallCount();
// Rule: Apply 61 belongs to the dead generation. Its Done cannot mark the new
// generation applied, authorize Verify or lock the new generation's Build.
queueWails('apply:done', applyDone(61));
await fireNextEvent();
unchanged('late Apply Done after reconnect', html, repaints, calls);
lacks('late Apply Done does not show a new-generation result', 'Objects updated');
assertScreen('late Apply Done does not lock new Build', 'Build the spec');
`)
}

func TestStage3CUnknownApplyDoneBeforeReconnect(t *testing.T) {
	runScheduledDriver(t, "stage3_c_unknown_apply_done_before_reconnect.mjs", "", `
await bootReady();
await buildToScan();
await scanToMismatch();
await previewToSummary();
click('enter-confirm');
change('ack-recovery', true);
change('ack-canary', true);
holdApi('startApply');
click('apply-now');
await replyApi(apiCalls('startApply')[0], { id: 62 });
queueWails('session:lost', { reason: 'connection to the server was lost', gen: m.api.mockConnectGen() });
await flushWails();
has('unknown Apply waits on the Apply screen', 'The connection was lost while applying. The outcome is not known yet.');
queueWails('apply:done', applyDone(62));
await fireNextEvent();
// Rule: before any new connection, the old Apply's own Done may settle its
// unknown slot as disconnected history. It grants no live Verify or Build.
assertScreen('unknown Apply Done renders its report', 'Objects updated');
has('disconnected Apply report is history', 'This report is history from a previous run.');
ok('disconnected history offers Back to Connect', !!control('back', { step: 'connect' }));
ok('disconnected history offers no Verify', !control('to-step', { step: 'verify' }));
lacks('disconnected history offers no new spec', 'Start a new spec');
click('back', { step: 'connect' });
assertScreen('disconnected history Back reaches Connect', 'Connect to your FlashBlade');
`)
}

func TestStage3DPreviousGenerationLossDuringReconnect(t *testing.T) {
	runScheduledDriver(t, "stage3_d_previous_loss_during_reconnect.mjs", "", `
await bootReady();
await connectFlow();
click('back', { step: 'connect' });
holdApi('connect');
click('connect');
await drain();
eq('replacement Connect is pending', apiCalls('connect').length, 1);
const html = main._html, repaints = mainRepaints, calls = backendCallCount();
// Rule: generation 1 is the session being replaced. Its teardown cannot retire
// the pending generation-2 Connect attempt or clear that attempt's spinner.
queueWails('session:lost', { reason: 'old connection closed', gen: 1 });
await fireNextEvent();
unchanged('previous-generation session loss', html, repaints, calls);
await replyApi(apiCalls('connect')[0], { root: '/data', warnings: [], gen: 2, identity: 'uid 1000, gid 1000' });
await advance(200);
await flushWails();
assertScreen('pending reconnect still settles', 'Build the spec');
lacks('reconnect spinner is not stuck', 'Connecting');
`)
}

func TestStage3EOldCaptureFailureAfterExampleEdit(t *testing.T) {
	runScheduledDriver(t, "stage3_e_old_capture_failure_after_edit.mjs", "", `
await bootReady();
await connectFlow();
await proveAndMark();
holdApi('buildSpec');
click('use-spec');
eq('capture launched', apiCalls('buildSpec').length, 1);
click('clear-example', { which: 'file' });
assertScreen('edited examples remain on Build', 'Build the spec');
const html = main._html, repaints = mainRepaints, calls = backendCallCount();
// Rule: clearing an example advances the input revision. The failed capture
// for the old pair cannot show an error over the edited Build state.
await rejectApi(apiCalls('buildSpec')[0], 'old capture inputs failed');
unchanged('stale capture failure', html, repaints, calls);
lacks('stale capture failure opens no error screen', 'Something went wrong');
lacks('stale capture failure leaves no capture spinner', 'Capturing');
`)
}

func TestStage3FExportsDiscoveryOutOfOrder(t *testing.T) {
	runScheduledDriver(t, "stage3_f_exports_out_of_order.mjs", `
holdApi('exports');
`, `
await bootReady();
await connectFlow();
click('back', { step: 'connect' });
eq('boot and reconnect discoveries are both pending', apiCalls('exports').length, 2);
await replyApi(apiCalls('exports')[1], { exports: ['/new-export'], supported: true });
has('newer discovery is displayed', '/new-export');
const html = main._html, repaints = mainRepaints, calls = backendCallCount();
// Rule: export discovery has an owner token too. The older boot reply cannot
// overwrite the newer reconnect reply.
await replyApi(apiCalls('exports')[0], { exports: ['/old-export'], supported: true });
unchanged('older exports reply', html, repaints, calls);
has('newer export survives', '/new-export');
lacks('older export never replaces it', '/old-export');
`)
}

func TestStage3GBootHistoryAfterNewConnect(t *testing.T) {
	runScheduledDriver(t, "stage3_g_boot_history_after_connect.mjs", `
holdApi('lastScan');
holdApi('lastApply');
`, `
assertScreen('boot is live before history', 'Connect to your FlashBlade');
await connectFlow('new.example', '/data');
await proveAndMark();
await acceptSpec();
input('f-folder', '/data/projects');
await scanToMismatch();
assertScreen('new connection has a live Scan', 'Some objects differ');
const html = main._html, repaints = mainRepaints, calls = backendCallCount();
// Rule: LastScan and LastApply belong to the boot generation. Their replies
// cannot insert reports into a connection established while boot was waiting.
await replyApi(apiCalls('lastScan')[0], { found: true, report: scanReport(70, '/old-boot-scan', 'mismatches').report });
unchanged('late boot LastScan', html, repaints, calls);
eq('retired boot makes no follow-on LastApply call', apiCalls('lastApply').length, 0);
lacks('boot scan is not current', '/old-boot-scan');
holdApi('previewApply');
click('to-step', { step: 'apply' });
await drain();
assertScreen('live Scan still launches Preview', 'Previewing the apply');
eq('late boot history did not suppress Preview launch', apiCalls('previewApply').length, 1);
lacks('historical boot Apply is not shown as the new flow result', 'Objects updated');
`)
}

func TestStage3HOldCancelReplyAfterNewPreview(t *testing.T) {
	runScheduledDriver(t, "stage3_h_old_cancel_reply_new_preview.mjs", "", `
await bootReady();
await buildToScan();
await scanToMismatch();
holdApi('previewApply');
holdApi('cancelScan');
click('to-step', { step: 'apply' });
await replyApi(apiCalls('previewApply')[0], { id: 81 });
click('cancel-scan');
queueWails('apply:preview-done', previewDone(81, 'preview-81'));
await fireNextEvent();
click('back', { step: 'scan' });
click('to-step', { step: 'apply' });
await drain();
await replyApi(apiCalls('previewApply')[1], { id: 82 });
assertScreen('new Preview owns the slot', 'Previewing the apply');
const html = main._html, repaints = mainRepaints, calls = backendCallCount();
// Rule: cancel 81 may clear only flags owned by operation 81. In particular it
// cannot clear scan.cancelling under Preview 82 and leave Cancel looking live
// while doCancel refuses every click.
await replyApi(apiCalls('cancelScan')[0], {});
unchanged('old cancel reply', html, repaints, calls);
click('cancel-scan');
eq('new Preview Cancel reaches the backend once', apiCalls('cancelScan').length, 2);
`)
}

func TestStage3IEarlyDoneBufferedExactlyOnce(t *testing.T) {
	runScheduledDriver(t, "stage3_i_early_done_buffered_once.mjs", "", `
await bootReady();
await buildToScan();
holdApi('startScan');
click('start-scan');
eq('launch is waiting for its id', apiCalls('startScan').length, 1);
// Rule: a tagged Done may precede its launch reply. Buffer it by id, reconcile
// it when id 91 arrives, and accept that legitimate completion exactly once.
queueWails('scan:progress', { id: 91, enumerated: 3 });
await fireNextEvent();
queueWails('scan:done', scanReport(91, '/early-done', 'mismatches'));
await fireNextEvent();
await replyApi(apiCalls('startScan')[0], { id: 91 });
assertScreen('early legitimate Done reconciled once', 'Some objects differ');
has('buffered report is the current report', '/early-done');
const html = main._html, repaints = mainRepaints, calls = backendCallCount();
queueWails('scan:done', scanReport(91, '/early-done', 'mismatches'));
await fireNextEvent();
unchanged('duplicate Done after reconciliation', html, repaints, calls);
`)
}

func TestStage3JLateScanDoneCannotCompleteVerify(t *testing.T) {
	runScheduledDriver(t, "stage3_j_late_scan_done_during_verify.mjs", "", `
await bootReady();
await fullApplyJourney();
click('to-step', { step: 'verify' });
holdApi('startScan');
click('start-verify');
await replyApi(apiCalls('startScan')[0], { id: 92 });
assertScreen('Verify running', 'Verifying /data/projects');
const html = main._html, repaints = mainRepaints, calls = backendCallCount();
// Rule: Verify 92 owns the shared slot now. Scan 1's late Done cannot complete
// it, clear its spinner or replace the Verify screen with a Scan result.
queueWails('scan:done', scanReport(1, '/old-scan', 'mismatches'));
await fireNextEvent();
unchanged('old Scan Done during Verify', html, repaints, calls);
assertScreen('Verify spinner remains owned by Verify', 'Verifying /data/projects');
lacks('old Scan did not produce Verify drift', 'Preview apply again');
`)
}
