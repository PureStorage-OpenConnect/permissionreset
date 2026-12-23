package main

import (
	"fmt"
	"testing"
)

func TestDisconnectPreservesUnresolvedApplyOutcome(t *testing.T) {
	runScheduledDriver(t, "disconnect_preserves_unresolved_apply.mjs", "", `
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
queueWails('session:lost', { reason: 'connection to the server was lost', gen: m.api.mockConnectGen() });
await flushWails();
holdApi('disconnect');
click('disconnect');
queueWails('apply:done', applyDone(61));
await replyApi(apiCalls('disconnect')[0], {});
has('unfinished Apply Disconnect is explicitly unknown', 'Disconnected while Apply was unfinished. The outcome is not known yet.');
lacks('unfinished Apply never claims no change', 'Disconnected.');
await fireNextEvent();
has('late Apply Done still settles as history', 'This report is history from a previous run.');
`)
}

func TestDisconnectTeardownErrorFailsClosed(t *testing.T) {
	runScheduledDriver(t, "disconnect_teardown_error_fails_closed.mjs", "", `
await bootReady();
await connectFlow();
holdApi('disconnect');
click('disconnect');
await rejectApi(apiCalls('disconnect')[0], 'scan drain timed out');
assertScreen('teardown error shows disconnected Connect', 'Connect to your FlashBlade');
has('teardown failure is explicit', 'Disconnected, but teardown reported an error.');
has('underlying teardown error stays visible', 'scan drain timed out');
lacks('teardown failure does not preserve connected identity', 'Connected to <code>fb.example</code>');
lacks('teardown failure does not claim ordinary refusal', 'disconnect refused by test');
`)
}

func TestConnectAndDisconnectMutuallyDisable(t *testing.T) {
	url := frontendModuleURL(t, "actions.mjs")
	driver := fmt.Sprintf(`
import { actionState } from %q;
const flow = { current: 'connect', connected: true };
const ops = {};
const connecting = actionState({ flow, ops, canConnect: true, connecting: true, disconnecting: false }, 'disconnect');
const disconnecting = actionState({ flow, ops, canConnect: true, connecting: false, disconnecting: true }, 'connect');
if (connecting.enabled || connecting.reason !== 'Connecting. Wait before disconnecting.') throw new Error(JSON.stringify(connecting));
if (disconnecting.enabled || disconnecting.reason !== 'Disconnecting. Wait before reconnecting.') throw new Error(JSON.stringify(disconnecting));
console.log('CONNECTION OVERLAP OK');
`, url)
	runNodeDriver(t, "connect_disconnect_overlap.mjs", driver)
}

func TestDisconnectClosesDialogAndDropsLateListing(t *testing.T) {
	runScheduledDriver(t, "disconnect_closes_dialog_drops_listing.mjs", "", `
await bootReady();
await buildToScan();
holdApi('listDir');
click('browse', { fieldTarget: 'f-folder' });
ok('folder Browse dialog opened', dialog._html.includes('aria-modal="true"'));
holdApi('disconnect');
click('disconnect');
await replyApi(apiCalls('disconnect')[0], {});
await replyApi(apiCalls('listDir')[0], { entries: [{ name: 'old-session', isDir: true, isSymlink: false }], truncated: false });
eq('Disconnect closes the dialog markup', dialog._html, '');
lacks('late listing never appears', 'old-session');
`)
}

func TestInvalidAuxGidsPreserveConnectedSession(t *testing.T) {
	runScheduledDriver(t, "invalid_aux_gids_preserve_session.mjs", "", `
await bootReady();
await connectFlow();
click('back', { step: 'connect' });
input('f-gids', 'not-a-number');
holdApi('connect');
click('connect');
await drain();
eq('malformed gids stop before any backend Connect', apiCalls('connect').length, 0);
click('dismiss-error');
assertScreen('pre-detach validation returns to Connect', 'Connect to your FlashBlade');
has('pre-detach validation keeps connected identity', 'Connected to <code>fb.example</code>');
`)
}

func TestDisconnectCapturePendingText(t *testing.T) {
	runScheduledDriver(t, "disconnect_capture_pending_text.mjs", "", `
await bootReady();
await connectFlow();
await proveAndMark();
holdApi('buildSpec');
holdApi('disconnect');
click('use-spec');
click('disconnect');
has('capture Disconnect names capture wait', 'Waiting for the capture to finish, then disconnecting.');
lacks('capture Disconnect does not claim Scan cancellation', 'Stopping the running scan, then disconnecting.');
`)
}

func TestProofTimerSurvivesNewSpecAttemptBump(t *testing.T) {
	runScheduledDriver(t, "proof_timer_survives_new_spec_attempt.mjs", "", `
await bootReady();
await fullApplyJourney();
click('new-spec');
has('proof remains after Start a new spec', 'Safe reads proven.');
for (const [id, timer] of clockTimers) if (timer.at === 60000) clockTimers.delete(id);
await advance(15 * 60 * 1000 + 1);
await flushWails();
has('old deadline still expires rebound proof', 'Safe-read proof expired. Choose the test folder again.');
lacks('expired proof tag is cleared', '<span class="browerow__tag">Test folder</span>');
`)
}

func TestProofExpiryPreservesRefusedStagedSpec(t *testing.T) {
	url := frontendModuleURL(t, "browse.mjs")
	driver := fmt.Sprintf(nodeHarness+`
import { initialBrowse, browseReduce } from %q;
let state = initialBrowse();
state = browseReduce(state, { type: 'proofStarted', dir: '/data/scratch' });
state = browseReduce(state, { type: 'proofPassed', dir: '/data/scratch', attempt: state.proofAttempt, at: 100 });
state = browseReduce(state, { type: 'staged', build: { yaml: 'protocol: nfsv4\n# refused audit spec\n', error: 'audit refused' } });
state = browseReduce(state, { type: 'proofExpired', attempt: state.proofAttempt });
eq('expired proof preserves staged YAML for CLI save', state.staged && state.staged.yaml, 'protocol: nfsv4\n# refused audit spec\n');
eq('proof expiry itself is recorded', state.proof.state, 'expired');
report();
`, url)
	runNodeDriver(t, "proof_expiry_preserves_staged_yaml.mjs", driver)
}

func TestFolderTreeRowsKeepEligibilityDisabled(t *testing.T) {
	url := frontendModuleURL(t, "screens.mjs")
	driver := fmt.Sprintf(`
import { withActions } from %q;
const html = withActions({ flow: { current: 'scan' }, ops: {} }, '<button id="row-file" data-action="tree-select" data-kind="file" disabled>file.txt</button>');
if (!html.includes('data-action="tree-select" disabled')) throw new Error('file row was re-enabled: ' + html);
console.log('TREE ELIGIBILITY OK');
`, url)
	runNodeDriver(t, "folder_tree_row_eligibility.mjs", driver)
}

func TestScanInvalidFolderErrorAppearsOnBlur(t *testing.T) {
	runScheduledDriver(t, "scan_invalid_folder_error_on_blur.mjs", "", `
await bootReady();
await buildToScan();
input('f-folder', '');
has('untouched blank folder starts neutral', '<p class="field__hint" id="folder-feedback">Choose a folder to repair.</p>');
fire({ id: 'f-folder', dataset: { field: 'f-folder' }, __parent: main }, { type: 'focusout' });
has('folder blur reveals the existing error', '<p class="field__msg is-bad" id="folder-feedback">choose the folder to repair</p>');
`)
}

func TestSelectedRowRevealUsesPaneRelativeBounds(t *testing.T) {
	url := frontendModuleURL(t, "renderkeep.mjs")
	driver := fmt.Sprintf(nodeHarness+`
import { restoreRenderState } from %q;
const scroller = {
  scrollTop: 340, clientHeight: 100,
  getAttribute(name) { return name === 'data-scroll' ? 'build-tree' : null; },
  getBoundingClientRect() { return { top: 100, height: 100 }; },
};
const row = {
  id: 'selected', offsetTop: 999, offsetHeight: 24, offsetParent: {}, disabled: false,
  getAttribute(name) { return name === 'class' ? 'is-selected' : null; },
  getBoundingClientRect() { return { top: 460, height: 24 }; },
  closest(selector) { return selector === '[data-scroll]' ? scroller : null; },
  focus() {}, scrollIntoView() {},
};
const root = {
  querySelectorAll(selector) {
    if (selector === '[data-action="tree-select"]') return [row];
    if (selector === '[data-scroll]') return [scroller];
    return [];
  },
};
const doc = { activeElement: null, getElementById() { return null; }, defaultView: null };
const snapshot = { focus: null, scroll: [{ name: 'build-tree', top: 340 }], details: [], window: null };
restoreRenderState(snapshot, [root], doc, { revealSelected: true });
// Pane-relative top is 460 - 100 + 340 = 700, not offsetTop 999.
eq('reveal uses bounds when offsetParent differs', scroller.scrollTop, 640);
report();
`, url)
	runNodeDriver(t, "selected_row_reveal_pane_relative_bounds.mjs", driver)
}

func TestDisconnectNeverClaimsNothingChanged(t *testing.T) {
	runScheduledDriver(t, "disconnect_no_unchanged_claim.mjs", "", `
await bootReady();
await fullApplyJourney();
holdApi('disconnect');
click('disconnect');
await replyApi(apiCalls('disconnect')[0], {});
assertScreen('Disconnect lands on Connect', 'Connect to your FlashBlade');
has('plain disconnect banner', 'Disconnected.');
lacks('no claim about server state after a finished Apply', 'Nothing was changed');
lacks('no claim about server state, any wording', 'changed on the server');
`)
}
