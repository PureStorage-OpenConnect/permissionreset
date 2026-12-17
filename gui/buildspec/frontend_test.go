package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestFrontendScanIDGuard exercises frontend/scanid.mjs -- the pure scan-id
// guard behind the Cancel button and the scan events -- with node, and
// syntax-checks the frontend's scripts (node --check on app.js and api.js,
// per the GUI review). When node is absent the test skips and prints the
// manual check: `node --check frontend/app.js frontend/api.js
// frontend/scanid.mjs`, then drive the mock UI (index.html?mock=1) through a
// scan, a Cancel click (the button must flip to "Cancelling" immediately,
// before the mock's drain), and a stale Cancel reply (a cancel clicked for
// one scan must not disable Cancel on the next).
func TestFrontendScanIDGuard(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed; run the manual check described in this test's comment")
	}
	frontend, err := filepath.Abs("frontend")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"app.js", "api.js", "scanid.mjs"} {
		out, err := exec.Command(node, "--check", filepath.Join(frontend, f)).CombinedOutput()
		if err != nil {
			t.Fatalf("node --check %s: %v\n%s", f, err, out)
		}
	}

	url := "file:///" + filepath.ToSlash(filepath.Join(frontend, "scanid.mjs"))
	driver := fmt.Sprintf(`
import { scanEventIsCurrent, cancelReplyIsCurrent } from %q;

const cases = [
  ["event for the tracked scan passes", scanEventIsCurrent(7, 7), true],
  ["event for an older scan is dropped", scanEventIsCurrent(8, 7), false],
  ["untagged report (restart restore) passes", scanEventIsCurrent(7, undefined), true],
  ["event before the launch reply lands passes", scanEventIsCurrent(null, 5), true],
  ["cancel reply for the clicked scan applies", cancelReplyIsCurrent(7, 7), true],
  ["cancel reply after a newer scan started is dropped", cancelReplyIsCurrent(7, 8), false],
  ["cancel reply once its scan finished is dropped", cancelReplyIsCurrent(7, null), false],
  ["cancel clicked before the launch id arrived", cancelReplyIsCurrent(null, null), true],
];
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
