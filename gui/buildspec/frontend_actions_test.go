package main

import (
	"fmt"
	"testing"
)

func TestActionRendererOverridesLegacyDisabledMarkup(t *testing.T) {
	url := frontendModuleURL(t, "screens.mjs")
	driver := fmt.Sprintf(`
import { withActions } from %q;
const vm = {
  flow: { current: 'scan', connected: true, spec: { specYaml: 'x' }, scanAuthorized: true },
  ops: {}, specFresh: true, folderOk: true, pendingRead: false,
};
const input = '<button data-action="start-scan" disabled>Scan</button>';
const enabled = withActions(vm, input);
if (/disabled|aria-describedby/.test(enabled)) throw new Error('selector did not enable authorized Scan: ' + enabled);
const pending = withActions({ ...vm, pendingRead: true }, input);
if (!/data-action="start-scan" disabled/.test(pending)) throw new Error('selector did not disable pending Scan: ' + pending);
if (!/aria-describedby="scan-reason"/.test(pending)) throw new Error('missing reason metadata: ' + pending);
if (!pending.includes('Wait for the permission read to finish, then try again')) throw new Error('missing visible reason: ' + pending);
console.log('ACTION RENDERER OK');
`, url)
	runNodeDriver(t, "action_renderer_selector.mjs", driver)
}

func TestActionSelectorPendingAndApplyRules(t *testing.T) {
	url := frontendModuleURL(t, "actions.mjs")
	driver := fmt.Sprintf(`
import { actionState } from %q;
let failed = 0;
const eq = (name, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  console.log((ok ? 'ok   ' : 'FAIL ') + name + (ok ? '' : ': ' + JSON.stringify(got)));
  if (!ok) failed++;
};
const flow = {
  current: 'scan', connected: true, target: { server: 'a.example', export: '/data' },
  spec: { specYaml: 'protocol: nfsv4' }, scan: { report: { verdict: 'mismatches' } },
  scanAuthorized: true, preview: { previewId: 'p', expiresAt: '' },
  applyFinished: true, applyRunning: false, buildLocked: false,
};
const vm = {
  flow,
  ops: { scan: 'idle', preview: 'idle', apply: 'idle', capture: 'idle', exports: 'idle', history: 'idle', save: 'idle' },
  specFresh: true, folderOk: true, canConnect: true, buildBusy: false,
  markedDir: true, markedFile: true, proofState: 'proven', selectedDirConfirmed: true,
  pendingRead: true, previewExpired: false,
  acks: { ackRecovery: true, ackCanary: true, ackWholeExport: false },
  saveAvailable: true, disconnecting: false,
};
const wait = 'Wait for the permission read to finish, then try again';
eq('pending Scan is disabled with its reason', actionState(vm, 'scan'), { enabled: false, reason: wait });
eq('pending Preview is disabled with its reason', actionState(vm, 'preview-apply'), { enabled: false, reason: wait });
eq('running Apply disables Disconnect', actionState({ ...vm, ops: { ...vm.ops, apply: 'running' } }, 'disconnect'), {
  enabled: false, reason: 'Apply is writing. Wait for it to finish.',
});
eq('unknown Apply leaves Disconnect available', actionState({ ...vm, ops: { ...vm.ops, apply: 'unknown' } }, 'disconnect').enabled, true);
eq('Connect has no Back control', actionState({ ...vm, flow: { ...flow, current: 'connect' } }, 'back', { step: 'scan' }).render, false);
if (failed) process.exit(1);
`, url)
	runNodeDriver(t, "action_selector_pending_apply.mjs", driver)
}

func TestPendingReadReasonBesideScanButton(t *testing.T) {
	runScheduledDriver(t, "pending_read_reason_beside_scan.mjs", "", `
await bootReady();
await buildToScan();
holdApi('readObject');
directAction('tree-select', { path: '/data/templates/file.txt', isdir: '0' });
holdApi('startScan');
directAction('start-scan');
assertScreen('pending read stays on Scan inputs', 'Folder to repair');
has('pending reason beside Scan', 'Wait for the permission read to finish, then try again');
ok('Scan button references selector reason', /data-action="start-scan"[^>]*aria-describedby="scan-reason"/.test(main._html));
eq('pending Scan made no backend launch', apiCalls('startScan').length, 0);
await replyApi(apiCalls('readObject')[0], {
  path: '/data/templates/file.txt', kind: 'file', mode: 0o660,
  dacl: ['A::OWNER@:rwaTcCoy', 'A:g:GROUP@:rncy', 'A:g:storage-admins@testdrive.local:rncy', 'A::10010:rwaTcCoy', 'D::EVERYONE@:waDdo'],
  sacl: [], owner: { uid: '', gid: '101', uidState: 'name', gidState: 'ok' },
});
lacks('read settlement clears pending reason', 'Wait for the permission read to finish, then try again');
`)
}

func TestPendingReadRefusesPreviewOnScanResult(t *testing.T) {
	runScheduledDriver(t, "pending_read_refuses_preview_on_scan_result.mjs", "", `
await bootReady();
await buildToScan();
await scanToMismatch();
holdApi('readObject');
holdApi('previewApply');
directAction('tree-select', { path: '/data/templates/file.txt', isdir: '0' });
directAction('to-step', { step: 'apply' });
await drain();
assertScreen('pending read keeps the Scan result current', 'Some objects differ');
has('pending reason sits beside Preview apply', 'Wait for the permission read to finish, then try again');
ok('Preview control references its reason', /data-action="to-step"[^>]*data-step="apply"[^>]*aria-describedby="preview-apply-reason"/.test(main._html));
eq('pending Preview makes no backend call', apiCalls('previewApply').length, 0);
`)
}

func TestDisconnectDuringScanStopsAndClears(t *testing.T) {
	runScheduledDriver(t, "disconnect_during_scan.mjs", "", `
await bootReady();
await buildToScan();
holdApi('startScan');
click('start-scan');
await replyApi(apiCalls('startScan')[0], { id: 41 });
holdApi('disconnect');
click('disconnect');
has('scan-stop explanation while Disconnect pends', 'Stopping the running scan, then disconnecting.');
await replyApi(apiCalls('disconnect')[0], {});
assertScreen('successful Disconnect returns to Connect', 'Connect to your FlashBlade');
has('successful Disconnect notice', 'Disconnected. Nothing was changed on the server.');
lacks('running Scan state cleared', 'Scanning /data/projects');
`)
}

func TestDisconnectDuringPreviewStopsAndClears(t *testing.T) {
	runScheduledDriver(t, "disconnect_during_preview.mjs", "", `
await bootReady();
await buildToScan();
await scanToMismatch();
holdApi('previewApply');
click('to-step', { step: 'apply' });
await replyApi(apiCalls('previewApply')[0], { id: 42 });
holdApi('disconnect');
click('disconnect');
has('preview-stop explanation while Disconnect pends', 'Stopping the running scan, then disconnecting.');
await replyApi(apiCalls('disconnect')[0], {});
assertScreen('successful preview Disconnect returns to Connect', 'Connect to your FlashBlade');
has('disconnect success notice', 'Disconnected. Nothing was changed on the server.');
`)
}

func TestDisconnectDuringApplyDisabledWithReason(t *testing.T) {
	runScheduledDriver(t, "disconnect_during_apply.mjs", "", `
await bootReady();
await buildToScan();
await scanToMismatch();
await previewToSummary();
click('enter-confirm');
change('ack-recovery', true);
change('ack-canary', true);
holdApi('startApply');
click('apply-now');
await replyApi(apiCalls('startApply')[0], { id: 43 });
const button = control('disconnect');
ok('Disconnect exists while Apply runs', !!button);
ok('running Apply disables Disconnect', button && button.disabled);
has('running Apply reason', 'Apply is writing. Wait for it to finish.');
`)
}

func TestDisconnectUnknownApplyRefusalKeepsState(t *testing.T) {
	runScheduledDriver(t, "disconnect_unknown_apply_refusal.mjs", "", `
await bootReady();
await buildToScan();
await scanToMismatch();
await previewToSummary();
click('enter-confirm');
change('ack-recovery', true);
change('ack-canary', true);
holdApi('startApply');
click('apply-now');
await replyApi(apiCalls('startApply')[0], { id: 44 });
queueWails('session:lost', { reason: 'connection to the server was lost', gen: m.api.mockConnectGen() });
await flushWails();
const button = control('disconnect');
ok('unknown Apply leaves Disconnect enabled', button && !button.disabled);
holdApi('disconnect');
click('disconnect');
await rejectApi(apiCalls('disconnect')[0], 'an apply is running; wait for it to finish');
has('Go Apply refusal is shown inline', 'an apply is running; wait for it to finish');
has('unknown Apply state survives refused Disconnect', 'The connection was lost while applying. The outcome is not known yet.');
lacks('refused Disconnect shows no success notice', 'Disconnected. Nothing was changed on the server.');
`)
}

func TestDisconnectApplyRefusalKeepsConnectedState(t *testing.T) {
	runScheduledDriver(t, "disconnect_apply_refusal_keeps_connected.mjs", "", `
await bootReady();
await connectFlow();
holdApi('disconnect');
click('disconnect');
await rejectApi(apiCalls('disconnect')[0], 'an apply is running; wait for it to finish');
assertScreen('refused Disconnect stays on Build', 'Build the spec');
has('refusal is visible', 'an apply is running; wait for it to finish');
has('connected shell still offers Disconnect', 'data-action="disconnect"');
lacks('refusal never prints success', 'Disconnected. Nothing was changed on the server.');
`)
}

func TestSuccessfulDisconnectClearsEverything(t *testing.T) {
	runScheduledDriver(t, "successful_disconnect_clears_everything.mjs", "", `
await bootReady();
await fullApplyJourney();
holdApi('disconnect');
click('disconnect');
await replyApi(apiCalls('disconnect')[0], {});
assertScreen('Disconnect lands on Connect', 'Connect to your FlashBlade');
has('disconnect notice', 'Disconnected. Nothing was changed on the server.');
lacks('old Apply result cleared', 'Objects updated');
lacks('old connection identity cleared', 'Running as uid');
await connectFlow();
assertScreen('reconnect after Disconnect starts at Build', 'Build the spec');
lacks('proof cleared', 'Safe reads proven');
lacks('folder example cleared', 'Folder example');
lacks('file example cleared', 'File example');
lacks('accepted capture cleared', 'Continue to Scan');
has('new examples required after Disconnect', 'data-action="use-spec" disabled');
`)
}

func TestReplacementConnectApplyRefusalKeepsRunningApply(t *testing.T) {
	runScheduledDriver(t, "replacement_connect_apply_refusal_keeps_apply.mjs", "", `
await bootReady();
await buildToScan();
await scanToMismatch();
await previewToSummary();
click('enter-confirm');
change('ack-recovery', true);
change('ack-canary', true);
holdApi('startApply');
click('apply-now');
await replyApi(apiCalls('startApply')[0], { id: 45 });
directAction('back', { step: 'connect' });
holdApi('connect');
directAction('connect');
await drain();
await rejectApi(apiCalls('connect')[0], 'an apply is running; wait for it to finish');
click('dismiss-error');
has('Apply refusal keeps connected identity', 'Connected to <code>fb.example</code>');
ok('Apply refusal keeps Disconnect disabled for the same writer', control('disconnect') && control('disconnect').disabled);
has('Apply refusal keeps the running-write reason', 'Apply is writing. Wait for it to finish.');
lacks('Apply refusal does not invent outcome unknown', 'The outcome is not known yet');
`)
}

func TestFailedReplacementConnectFailsClosed(t *testing.T) {
	runScheduledDriver(t, "failed_replacement_connect_fails_closed.mjs", "", `
await bootReady();
await connectFlow();
click('back', { step: 'connect' });
holdApi('connect');
click('connect');
await drain();
await rejectApi(apiCalls('connect')[0], 'replacement dial failed');
assertScreen('failed replacement shows Connect error', 'Something went wrong');
has('dial error is shown', 'replacement dial failed');
click('dismiss-error');
assertScreen('dismissed replacement failure returns to Connect', 'Connect to your FlashBlade');
lacks('failed replacement no longer claims connected identity', 'Connected to <code>fb.example</code>');
ok('failed replacement offers a fresh Connect', !!control('connect'));
`)
}
