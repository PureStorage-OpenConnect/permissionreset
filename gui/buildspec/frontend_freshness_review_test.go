package main

import (
	"fmt"
	"testing"
)

const freshnessFixtures = `
const fileA = {
  path: '/data/templates/file.txt', kind: 'file', mode: 0o660,
  dacl: [
    'A::OWNER@:rwaTcCoy', 'A:g:GROUP@:rncy',
    'A:g:storage-admins@testdrive.local:rncy', 'A::10010:rwaTcCoy', 'D::EVERYONE@:waDdo',
  ],
  sacl: [],
  owner: { uid: '', gid: '101', uidState: 'name', gidState: 'ok' },
};
const fileB = { ...fileA, mode: 0o600, dacl: ['A::99999:w'] };
function captureFile(view) {
  return (b) => ({
    ...b, fileAces: view.dacl, fileSacl: view.sacl,
    fileMode: view.mode, fileOwner: view.owner,
  });
}
function delegated(action, extra) {
  const control = {
    dataset: Object.assign({ action }, extra || {}), disabled: false, __parent: main,
    closest(sel) { return sel === '[data-action]' ? this : null; },
  };
  fire(control, { type: 'click' });
}
`

// TestFrontendAcceptedCaptureSnapshotControlsFreshness separates the accepted
// capture from the last panel read. Panel=A, accepted=B proves both directions:
// fresh A contradicts the accepted bytes; fresh B confirms them. A proof end
// before capture covers the old null-panel hiding case.
func TestFrontendAcceptedCaptureSnapshotControlsFreshness(t *testing.T) {
	cases := []struct {
		name          string
		beforeCapture string
		fresh         string
		retires       bool
	}{
		{name: "accepted_B_fresh_A", fresh: "fileA", retires: true},
		{name: "accepted_B_fresh_B", fresh: "fileB", retires: false},
		{name: "null_panel_accepted_B_fresh_A", beforeCapture: `await proveJourney('/data/projects');`, fresh: "fileA", retires: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(freshnessFixtures+`
await connectJourney();
await markExamplesJourney();
%s
const realBuild = m.api.buildSpec;
m.api.buildSpec = (req) => realBuild(req).then(captureFile(fileB));
click('use-spec');
await waitForHtml('These permissions changed since you viewed them.', 'B differs from panel A');
click('use-spec');
await waitForHtml('Folder to repair', 'accepted capture B');
click('back', { step: 'build' });
await waitForHtml('Use This Spec', 'back on Build with panel A');
const fresh = %s;
m.api.readObject = () => Promise.resolve(fresh);
click('tree-select', { path: fresh.path, isdir: '0' });
await sleep(40);
const scans = [];
m.api.startScan = (req) => { scans.push(req); return Promise.resolve({ id: 42 }); };
if (%t) {
  has('accepted capture contradiction is reported', 'The examples changed since this spec was accepted');
  ok('accepted capture contradiction removes Continue', !findControl(main, 'continue-scan'));
} else {
  lacks('read identical to accepted capture is not contradictory', 'The examples changed since this spec was accepted');
  ok('read identical to accepted capture keeps Continue', !!findControl(main, 'continue-scan'));
}
const continueButton = findControl(main, 'continue-scan');
if (continueButton && !continueButton.disabled) {
  click('continue-scan');
  await waitForHtml('Folder to repair', 'Continue enters Scan');
  input('f-folder', '/data/projects');
  click('start-scan');
} else {
  input('f-folder', '/data/projects');
  delegated('to-step', { step: 'scan' });
}
await sleep(40);
eq('freshness against accepted capture controls Scan', scans.length, %d);
`, tc.beforeCapture, tc.fresh, tc.retires, map[bool]int{true: 0, false: 1}[tc.retires])
			runReviewDriver(t, "accepted_capture_snapshot_"+tc.name+".mjs", body)
		})
	}
}

// TestFrontendStagedCaptureSnapshotControlsFreshness applies the same rule to
// the staged second-click decision. The last panel read is not the staged data.
func TestFrontendStagedCaptureSnapshotControlsFreshness(t *testing.T) {
	cases := []struct {
		name       string
		fresh      string
		wantBuilds int
	}{
		{name: "staged_B_fresh_A", fresh: "fileA", wantBuilds: 2},
		{name: "staged_B_fresh_B", fresh: "fileB", wantBuilds: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(freshnessFixtures+`
await connectJourney();
await markExamplesJourney();
const realBuild = m.api.buildSpec;
let builds = 0;
m.api.buildSpec = (req) => realBuild(req).then((b) => { builds++; return captureFile(fileB)(b); });
click('use-spec');
await waitForHtml('These permissions changed since you viewed them.', 'B staged against panel A');
const fresh = %s;
m.api.readObject = () => Promise.resolve(fresh);
click('tree-select', { path: fresh.path, isdir: '0' });
await sleep(40);
click('use-spec');
await sleep(450);
eq('staged snapshot decides whether recapture is needed', builds, %d);
if (%d === 1) {
  await waitForHtml('Folder to repair', 'fresh read identical to staged capture preserves second click');
} else {
  lacks('read different from staged capture cannot accept it', 'Folder to repair');
}
`, tc.fresh, tc.wantBuilds, tc.wantBuilds)
			runReviewDriver(t, "staged_capture_snapshot_"+tc.name+".mjs", body)
		})
	}
}

// TestExampleReadContradictionAfterSelectionChanges proves freshness owns a
// marked-path reply even when its panel update is stale. Proof and generation
// still match; only the operator's selection moved to another object.
func TestExampleReadContradictionAfterSelectionChanges(t *testing.T) {
	runReviewDriver(t, "marked_reply_after_selection_change.mjs", freshnessFixtures+`
await connectJourney();
await markExamplesJourney();
click('use-spec');
await waitForHtml('Folder to repair', 'original capture accepted');
click('back', { step: 'build' });
await waitForHtml('Continue to Scan', 'accepted spec offers Continue');
let resolveMarked;
const other = { ...fileA, path: '/data/templates/readme.md' };
m.api.readObject = (path) => {
  if (path === fileA.path) return new Promise((resolve) => { resolveMarked = resolve; });
  if (path === other.path) return Promise.resolve(other);
  return Promise.reject(new Error('unexpected path ' + path));
};
click('tree-select', { path: fileA.path, isdir: '0' });
click('tree-select', { path: other.path, isdir: '0' });
await sleep(40);
let backendInvalidations = 0;
m.api.invalidatePreview = () => { backendInvalidations++; return Promise.resolve(); };
resolveMarked(fileB);
await sleep(40);
has('stale-for-panel marked reply still reports contradiction', 'The examples changed since this spec was accepted');
ok('stale-for-panel marked reply removes Continue', !findControl(main, 'continue-scan'));
eq('contradiction invalidates the backend handshake', backendInvalidations, 1);
`)
}

// TestPendingContinueStaysOnBuild pins the inline-refusal boundary before the
// all-launch journey below: a pending read must not replace Build with S.err.
func TestPendingContinueStaysOnBuild(t *testing.T) {
	runReviewDriver(t, "pending_continue_inline.mjs", freshnessFixtures+`
await connectJourney();
await markExamplesJourney();
click('use-spec');
await waitForHtml('Folder to repair', 'original capture accepted');
click('back', { step: 'build' });
await waitForHtml('Continue to Scan', 'accepted spec offers Continue');
let resolveRead;
m.api.readObject = () => new Promise((resolve) => { resolveRead = resolve; });
click('tree-select', { path: fileA.path, isdir: '0' });
click('continue-scan');
lacks('pending Continue does not show the full error screen', 'Something went wrong');
has('pending Continue stays on Build', 'Build the spec');
ok('pending Continue is a polite inline status', /<div class="notice notice--info" data-inline-note="permission-read" role="status" aria-live="polite">Wait for the permission read to finish, then try again<\/div>/.test(main._html));
eq('persistent live region announces the refusal', els.live.textContent, 'Wait for the permission read to finish, then try again');
ok('Build footer repeats the refusal beside Continue', /<footer class="build-footer"[\s\S]*id="build-footer-note"[^>]*>Wait for the permission read to finish, then try again<\/p>/.test(main._html));
ok('Build remains usable', !!findControl(main, 'continue-scan'));
resolveRead(fileA);
await sleep(50);
lacks('settling the read clears the inline status', 'Wait for the permission read to finish, then try again');
`)
}

// TestPendingExampleReadBlocksEveryLaunch holds a marked read while trying
// Continue, Scan, Verify, Preview and Apply. Every refusal stays inline on the
// launching screen, no backend call escapes, and settlement clears the note.
func TestPendingExampleReadBlocksEveryLaunch(t *testing.T) {
	runReviewDriver(t, "pending_example_read_blocks_launches.mjs", freshnessFixtures+`
await connectJourney();
await markExamplesJourney();
click('use-spec');
await waitForHtml('Folder to repair', 'original capture accepted');
const waitSentence = 'Wait for the permission read to finish, then try again';
const readReplies = [];
m.api.readObject = () => new Promise((resolve) => { readReplies.push(resolve); });
const calls = [];
const realStartScan = m.api.startScan;
const realPreview = m.api.previewApply;
const realStartApply = m.api.startApply;
m.api.startScan = (req) => { calls.push('scan'); return realStartScan(req); };
m.api.previewApply = (req) => { calls.push('preview'); return realPreview(req); };
m.api.startApply = (req) => { calls.push('apply'); return realStartApply(req); };
function beginPendingRead() {
  delegated('tree-select', { path: fileA.path, kind: 'file', isdir: '0' });
  eq('selection starts one marked permission read', readReplies.length, 1);
}
async function settlePendingRead(label) {
  readReplies.shift()(fileA);
  await sleep(50);
  lacks(label + ': settlement clears the inline note', waitSentence);
  lacks(label + ': settlement does not expose an error screen', 'Something went wrong');
  eq(label + ': all replies consumed', readReplies.length, 0);
}
function assertInline(label, screenText) {
  has(label + ': wait sentence is visible', waitSentence);
  has(label + ': launching screen remains rendered', screenText);
  lacks(label + ': no generic error screen', 'Something went wrong');
  lacks(label + ': no error-screen dismissal control', 'data-action="dismiss-error"');
  ok(label + ': polite live status', /<div class="notice notice--info" data-inline-note="permission-read" role="status" aria-live="polite">/.test(main._html));
}

click('back', { step: 'build' });
await waitForHtml('Continue to Scan', 'accepted spec offers Continue');
beginPendingRead();
click('continue-scan');
assertInline('Continue', 'Build the spec');
ok('Continue leaves Build usable', !!findControl(main, 'continue-scan'));
eq('Continue makes no backend launch', calls, []);
await settlePendingRead('Continue');

input('f-folder', '/data/projects');
beginPendingRead();
delegated('to-step', { step: 'scan' });
assertInline('Scan', 'Folder to repair');
const waitingButton = findControl(main, 'start-scan');
ok('pending read disables the Scan button', waitingButton && waitingButton.disabled);
eq('Scan makes no backend launch', calls, []);
await settlePendingRead('Scan');
const readyButton = findControl(main, 'start-scan');
ok('settled read enables the Scan button', readyButton && !readyButton.disabled);
const scanDone = new Promise((resolve) => m.onScanDone(resolve));
click('start-scan');
await scanDone;
await waitForHtml('Some objects differ', 'Scan result ready');
eq('settled read permits Scan', calls, ['scan']);

// A direct Preview refusal on the Scan result stays there. Ordinary Edit
// folder navigation clears the note without settling the global read.
beginPendingRead();
delegated('preview');
assertInline('Preview on Scan result', 'Some objects differ');
ok('Scan result actions remain usable', !!findControl(main, 'edit-folder'));
eq('Preview on Scan result makes no backend launch', calls, ['scan']);
click('edit-folder');
await waitForHtml('Folder to repair', 'Edit folder navigation');
lacks('operator navigation clears the global inline note', 'data-inline-note="permission-read"');
has('selector reason remains beside Scan while the read pends', waitSentence);
delegated('to-step', { step: 'apply' });
assertInline('Preview on Apply', 'Preview the apply');
ok('Preview remains usable after refusal', !!findControl(main, 'back', { step: 'scan' }));
eq('Preview on Apply makes no backend launch', calls, ['scan']);
await settlePendingRead('Preview on Apply');
click('preview');
await waitForHtml('Continue to confirm', 'preview armed after settlement');
eq('settled read permits Preview', calls, ['scan', 'preview']);

click('enter-confirm');
change('ack-recovery', true);
change('ack-canary', true);
beginPendingRead();
click('apply-now');
assertInline('Apply', 'Apply to this folder');
ok('Apply confirmations remain usable', !!main.querySelector('[id="ack-recovery"]'));
eq('Apply makes no backend launch', calls, ['scan', 'preview']);
await settlePendingRead('Apply');
const applyDone = new Promise((resolve) => m.onApplyDone(resolve));
click('apply-now');
await applyDone;
await waitForHtml('data-action="to-step" data-step="verify"', 'Apply finished');
eq('settled read permits Apply', calls, ['scan', 'preview', 'apply']);

click('to-step', { step: 'verify' });
await waitForHtml('Verify the repair', 'Verify ready');
beginPendingRead();
click('start-verify');
assertInline('Verify', 'Verify the repair');
ok('Verify remains usable after refusal', !!findControl(main, 'start-verify'));
eq('Verify makes no backend launch', calls, ['scan', 'preview', 'apply']);
await settlePendingRead('Verify');
`)
}

// TestArrowSettleExampleReadBlocksContinue covers the 250 ms before the API
// request exists. ArrowUp from readme selects the marked file without issuing
// an immediate read; Continue must wait through both timer and read settlement.
func TestArrowSettleExampleReadBlocksContinue(t *testing.T) {
	runReviewDriver(t, "arrow_settle_example_read_blocks_continue.mjs", freshnessFixtures+`
await connectJourney();
await markExamplesJourney();
click('use-spec');
await waitForHtml('Folder to repair', 'original capture accepted');
click('back', { step: 'build' });
await waitForHtml('Continue to Scan', 'accepted spec offers Continue');
click('tree-select', { path: '/data/templates/readme.md', isdir: '0' });
await sleep(160);
let markedReads = 0;
m.api.readObject = (path) => { markedReads++; return Promise.resolve(fileA); };
const row = findControl(main, 'tree-select', { path: '/data/templates/readme.md', isdir: '0' });
fire(row, { type: 'keydown', key: 'ArrowUp' });
eq('arrow settle has not read the marked file yet', markedReads, 0);
click('continue-scan');
has('arrow-settle marked read blocks Continue inline', 'Wait for the permission read to finish, then try again');
lacks('arrow-settle refusal stays off the full error screen', 'Something went wrong');
await sleep(320);
eq('arrow settle issued the marked read', markedReads, 1);
lacks('settled arrow read clears the inline refusal', 'Wait for the permission read to finish, then try again');
click('continue-scan');
await waitForHtml('Folder to repair', 'settled arrow read permits Continue');
`)
}

// TestArrowTimerCancellationClearsWaitNote covers cancellation after a refused
// Continue: selecting an unmarked row retires the timer and the obsolete note.
func TestArrowTimerCancellationClearsWaitNote(t *testing.T) {
	runReviewDriver(t, "arrow_timer_cancellation_clears_wait_note.mjs", freshnessFixtures+`
await connectJourney();
await markExamplesJourney();
click('use-spec');
await waitForHtml('Folder to repair', 'original capture accepted');
click('back', { step: 'build' });
await waitForHtml('Continue to Scan', 'accepted spec offers Continue');
click('tree-select', { path: '/data/templates/readme.md', isdir: '0' });
await sleep(160);
let markedReads = 0;
m.api.readObject = (path) => {
  if (path === fileA.path) markedReads++;
  return Promise.resolve({ ...fileA, path });
};
const row = findControl(main, 'tree-select', { path: '/data/templates/readme.md', isdir: '0' });
fire(row, { type: 'keydown', key: 'ArrowUp' });
click('continue-scan');
has('pending arrow read refuses Continue inline', 'Wait for the permission read to finish, then try again');
click('tree-select', { path: '/data/templates/readme.md', isdir: '0' });
await sleep(300);
lacks('cancelling the marked arrow read clears the refusal', 'Wait for the permission read to finish, then try again');
eq('cancelled marked read never reaches the backend', markedReads, 0);
`)
}
