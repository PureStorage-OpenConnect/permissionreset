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

// TestPendingExampleReadBlocksEveryLaunch holds a marked read while trying
// Continue, Scan, Verify, Preview and Apply. The Scan view model must disable
// its button until the same read settles.
func TestPendingExampleReadBlocksEveryLaunch(t *testing.T) {
	runReviewDriver(t, "pending_example_read_blocks_launches.mjs", freshnessFixtures+`
await connectJourney();
await markExamplesJourney();
click('use-spec');
await waitForHtml('Folder to repair', 'original capture accepted');
click('back', { step: 'build' });
await waitForHtml('Continue to Scan', 'accepted spec offers Continue');
let resolveRead;
m.api.readObject = () => new Promise((resolve) => { resolveRead = resolve; });
click('tree-select', { path: fileA.path, isdir: '0' });
const calls = [];
m.api.startScan = (req) => { calls.push('scan'); return Promise.resolve({ id: 1 }); };
m.api.previewApply = (req) => { calls.push('preview'); return Promise.resolve({ id: 2 }); };
m.api.startApply = (req) => { calls.push('apply'); return Promise.resolve({ id: 3 }); };
input('f-folder', '/data/projects');
click('continue-scan');
has('pending read blocks Continue', 'Wait for the permission read to finish, then try again');
delegated('preview');
has('pending read blocks Preview', 'Wait for the permission read to finish, then try again');
delegated('apply-now');
has('pending read blocks Apply', 'Wait for the permission read to finish, then try again');
delegated('start-verify');
has('pending read blocks Verify', 'Wait for the permission read to finish, then try again');
delegated('to-step', { step: 'scan' });
has('pending read blocks Scan', 'Wait for the permission read to finish, then try again');
eq('no pending-read launch reaches the backend', calls, []);
click('dismiss-error');
const waitingButton = findControl(main, 'start-scan');
ok('pending read disables the Scan button', waitingButton && waitingButton.disabled);
resolveRead(fileA);
await sleep(50);
const readyButton = findControl(main, 'start-scan');
ok('settled read enables the Scan button', readyButton && !readyButton.disabled);
click('start-scan');
eq('settled read permits Scan', calls, ['scan']);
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
has('arrow-settle marked read blocks Continue', 'Wait for the permission read to finish, then try again');
await sleep(320);
eq('arrow settle issued the marked read', markedReads, 1);
click('dismiss-error');
click('continue-scan');
await waitForHtml('Folder to repair', 'settled arrow read permits Continue');
`)
}
