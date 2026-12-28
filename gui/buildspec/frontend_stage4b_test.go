package main

import (
	"fmt"
	"testing"
)

func TestSelectedRowRevealMarginSurvivesRestore(t *testing.T) {
	url := frontendModuleURL(t, "renderkeep.mjs")
	driver := fmt.Sprintf(nodeHarness+`
import { restoreRenderState } from %q;
const scroller = {
  scrollTop: 340, clientHeight: 100, offsetTop: 0,
  getAttribute(name) { return name === 'data-scroll' ? 'build-tree' : null; },
};
const row = {
  id: 'selected', offsetTop: 400, offsetHeight: 24, disabled: false,
  getAttribute(name) { return name === 'class' ? 'is-selected' : null; },
  closest(selector) { return selector === '[data-scroll]' ? scroller : null; },
  focus() {},
  // Native nearest-block behavior reproduced by the fake DOM: keep the row's
  // bottom at the viewport edge, with no design margin.
  scrollIntoView() {
    const bottom = this.offsetTop + this.offsetHeight;
    if (bottom > scroller.scrollTop + scroller.clientHeight) scroller.scrollTop = bottom - scroller.clientHeight;
    if (this.offsetTop < scroller.scrollTop) scroller.scrollTop = this.offsetTop;
  },
};
const root = {
  querySelectorAll(selector) {
    if (selector === '[data-action="tree-select"]') return [row];
    if (selector === '[data-scroll]') return [scroller];
    if (selector.startsWith('details')) return [];
    return [];
  },
};
const doc = { activeElement: null, getElementById() { return null; }, defaultView: null };
const snapshot = { focus: null, scroll: [{ name: 'build-tree', top: 320 }], details: [], window: null };
restoreRenderState(snapshot, [root], doc, { revealSelected: true });
// Row [400,424] plus a 16 px margin in a 100 px viewport requires scrollTop
// 340. Native nearest leaves 324 and clips the margin. Scroll restoration must
// preserve the reveal instead of restoring the old 320/340 positions.
eq('selected row reveal includes 16 px margin', scroller.scrollTop, 340);
ok('row bottom and margin fit', scroller.scrollTop + scroller.clientHeight >= 424 + 16);
ok('row top and margin fit', scroller.scrollTop <= 400 - 16);
report();
`, url)
	runNodeDriver(t, "selected_row_reveal_margin.mjs", driver)
}

func TestScanFolderHelpStartsNeutral(t *testing.T) {
	runScheduledDriver(t, "scan_folder_help_neutral_until_attempt.mjs", "", `
await bootReady();
await buildToScan();
input('f-folder', '');
has('initial folder guidance is neutral', '<p class="field__hint" id="folder-feedback">Choose a folder to repair.</p>');
lacks('arrival has no red folder error', '<p class="field__msg is-bad" id="folder-feedback">choose the folder to repair</p>');
directAction('start-scan');
has('attempt reveals the same red error', '<p class="field__msg is-bad" id="folder-feedback">choose the folder to repair</p>');
eq('invalid attempt made no backend call', scheduledBackendCalls.filter((call) => call.name === 'startScan').length, 0);
`)
}

func TestApplyAndVerifyFinishedAnnouncements(t *testing.T) {
	runScheduledDriver(t, "apply_verify_finished_announcements.mjs", "", `
await bootReady();
await fullApplyJourney();
has('Apply finished badge states outcome', 'Apply finished. Objects updated.');
ok('Apply result offers Verify', !!control('to-step', { step: 'verify' }));
ok('Apply result offers Start a new spec', !!control('new-spec'));
ok('Apply result shell offers Disconnect', !!control('disconnect'));
click('to-step', { step: 'verify' });
const ordinaryStartScan = m.api.startScan;
m.api.startScan = (req) => ordinaryStartScan({ ...req, mockVerdict: 'all match' });
click('start-verify');
await drain();
await advance(1400);
await flushWails();
has('Verify finished badge states outcome', 'Verify finished. All compared objects matched.');
click('finish');
has('finished next action is explicit', 'Finished. Disconnect or start a new spec when you are ready.');
ok('finished badge is announced politely', /aria-live="polite"[^>]*>Verify finished\. All compared objects matched\./.test(main._html));
ok('obsolete Done action is gone', !control('finish'));
ok('finished run still offers Start a new spec', !!control('new-spec'));
ok('finished run still offers Disconnect', !!control('disconnect'));
`)
}

func TestProofExpiresOnClientClock(t *testing.T) {
	runScheduledDriver(t, "proof_expires_on_client_clock.mjs", "", `
await bootReady();
await connectFlow();
await proveAndMark();
has('live proof marks Test folder', '<span class="browerow__tag">Test folder</span>');
has('proof success is visible', 'Safe reads proven.');
has('folder example survives before expiry', 'Folder example');
has('file example survives before expiry', 'File example');
const calls = backendCallCount();
for (const [id, timer] of clockTimers) if (timer.at === 60000) clockTimers.delete(id); // harness watchdog, not app work
await advance(15 * 60 * 1000 + 1);
await flushWails();
lacks('expired proof loses Test folder tag', '<span class="browerow__tag">Test folder</span>');
lacks('expired proof no longer claims success', 'Safe reads proven.');
has('expired proof explains the state', 'Safe-read proof expired. Choose the test folder again.');
has('folder example mark survives expiry', 'Folder example');
has('file example mark survives expiry', 'File example');
eq('proof expiry makes no server call', backendCallCount(), calls);
`)
}
