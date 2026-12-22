package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestFrontendScanIDGuard exercises frontend/scanid.mjs -- the pure scan-id
// guard behind the Scan and Cancel buttons and the scan, preview and apply
// event streams -- with node, including the gated-promise sequence where a
// scan's own done event is delivered before its StartScan reply and a later
// reply must not overwrite the scan now on screen. It also syntax-checks every
// frontend script (node --check, per the GUI review) and checks the wiring
// the linear-flow UI relies on: app.js still routes every scan/preview/apply
// event and reply through the scanid guards, and neither the controller nor
// the screens module says "Remaining" (the counter cannot prove what changed,
// so the word never appears). When node is absent the test skips and prints
// the manual check: `node --check frontend/app.js frontend/screens.mjs
// frontend/cli.mjs frontend/api.js frontend/scanid.mjs`, then drive the mock
// UI (index.html?mock=1) through a scan, a Cancel click (the button must flip
// to "Cancelling" immediately, before the mock's drain), and a stale Cancel
// reply (a cancel clicked for one scan must not disable Cancel on the next).
func TestFrontendScanIDGuard(t *testing.T) {
	// Wiring checks run without node: they only read files.
	appJS, err := os.ReadFile(filepath.Join("frontend", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	appStr := string(appJS)
	for _, want := range []string{
		// Every guard from scanid.mjs is imported and called by the
		// controller: a late event or reply must never move the screen.
		"scanEventIsCurrent",
		"opEventIsCurrent",
		"launchReplyIsCurrent",
		"opReplyIsCurrent",
		"cancelReplyIsCurrent",
		// Plain-language errors and the flow machine the UI is driven by.
		"plainError",
		"reduce(",
	} {
		if !strings.Contains(appStr, want) {
			t.Errorf("app.js does not mention %q: the linear-flow controller must route events through it", want)
		}
	}
	screensJS, err := os.ReadFile(filepath.Join("frontend", "screens.mjs"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Remaining", "Read without proof", "SACL plan"} {
		if strings.Contains(appStr, name) {
			t.Errorf("app.js contains %q: this wording is banned from the linear flow (design sections 6 and 9)", name)
		}
		if strings.Contains(string(screensJS), name) {
			t.Errorf("screens.mjs contains %q: this wording is banned from the linear flow (design sections 6 and 9)", name)
		}
	}

	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed; run the manual check described in this test's comment")
	}
	frontend, err := filepath.Abs("frontend")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"app.js", "api.js", "screens.mjs", "cli.mjs", "scanid.mjs", "reportlines.mjs", "flow.mjs", "verdicts.mjs", "errors.mjs", "folder.mjs", "apply-gate-ui.mjs", "aclview.mjs", "renderkeep.mjs"} {
		out, err := exec.Command(node, "--check", filepath.Join(frontend, f)).CombinedOutput()
		if err != nil {
			t.Fatalf("node --check %s: %v\n%s", f, err, out)
		}
	}

	url := "file:///" + filepath.ToSlash(filepath.Join(frontend, "scanid.mjs"))
	driver := fmt.Sprintf(`
import { scanEventIsCurrent, cancelReplyIsCurrent, launchReplyIsCurrent } from %q;

const cases = [
  ["event for the tracked scan passes", scanEventIsCurrent(7, 7), true],
  ["event for an older scan is dropped", scanEventIsCurrent(8, 7), false],
  ["untagged report (restart restore) passes", scanEventIsCurrent(7, undefined), true],
  ["event before the launch reply lands passes", scanEventIsCurrent(null, 5), true],
  ["cancel reply for the clicked scan applies", cancelReplyIsCurrent(7, 7), true],
  ["cancel reply after a newer scan started is dropped", cancelReplyIsCurrent(7, 8), false],
  ["cancel reply once its scan finished is dropped", cancelReplyIsCurrent(7, null), false],
  ["cancel clicked before the launch id arrived", cancelReplyIsCurrent(null, null), true],
  ["launch reply of the latest launch applies", launchReplyIsCurrent(2, 2), true],
  ["launch reply after a newer launch is dropped", launchReplyIsCurrent(1, 2), false],
];

// The gated-promise sequence app.js guards against, driven the way the panel
// is actually driven: a launch numbers itself (doStartScan), a settled StartScan
// reply fills in the tracked id only while its number is still the latest
// (launchReplyIsCurrent), and a scan event moves the panel only when its id
// matches the tracked one (scanEventIsCurrent). Here scan A's done event is
// delivered BEFORE A's StartScan reply, the operator launches B in between, and
// A's reply arrives last -- it must not take B's id away.
let latestSeq = 0;
const panel = { id: null, running: false, done: null };
function launch() { // the click: state reset, StartScan promise now in flight
  const seq = ++latestSeq;
  panel.id = null;
  panel.running = true;
  panel.done = null;
  return seq;
}
function launchReply(seq, id) {
  if (!launchReplyIsCurrent(seq, latestSeq)) return;
  panel.id = id;
}
function doneEvent(id) { // scan:done; returns whether the panel took it
  if (!scanEventIsCurrent(panel.id, id)) return false;
  panel.running = false;
  panel.done = id;
  panel.id = null;
  return true;
}
const seqA = launch();
const tookADone = doneEvent(1); // A reports before its launch reply landed
const seqB = launch();
launchReply(seqB, 2); // B is the scan on screen now
launchReply(seqA, 1); // A's late reply: dropped by the launch token
const tookBDone = doneEvent(2); // B finishes

cases.push(
  ["A's early completion is accepted", tookADone, true],
  ["B's completion survives A's late reply", tookBDone, true],
  ["B is the report on screen", panel.done, 2],
  ["the panel is not stuck on Scanning", panel.running, false],
);

let failed = 0;
for (const [name, got, want] of cases) {
  if (got !== want) {
    failed++;
    console.error(name + ": got " + got + ", want " + want);
  }
}
if (failed) process.exit(1);
console.log("ok");
`, url)

	driverPath := filepath.Join(t.TempDir(), "scanid_guard.mjs")
	if err := os.WriteFile(driverPath, []byte(driver), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, driverPath)
	cmd.Dir = frontend
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("scanid guard cases: %v\n%s", err, out)
	}
}
