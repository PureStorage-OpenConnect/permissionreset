package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestFrontendReportBannerLines exercises frontend/reportlines.mjs -- the rule
// behind which lines a finished scan's result shows and which of them are
// warnings -- with node, and then checks that the linear-flow screens actually
// style on the flag.
//
// The rule exists because a report's warnings arrive under EVERY verdict,
// including "all match": today they name a disposable probe directory the client
// left in the tree because it could not prove the directory was its own. Shown
// in the same style as the server/export header line, that notice inside a green
// success banner reads as part of the success. So verdicts.mjs keeps ONE
// warningsBlock (ordering by reportlines.mjs) and screens.mjs styles a flagged
// line with the warning class instead of the plain note class.
//
// When node is absent the driven half skips and prints the manual check; the
// wiring half still runs, because it only reads files.
func TestFrontendReportBannerLines(t *testing.T) {
	verdictsJS, err := os.ReadFile(filepath.Join("frontend", "verdicts.mjs"))
	if err != nil {
		t.Fatal(err)
	}
	screensJS, err := os.ReadFile(filepath.Join("frontend", "screens.mjs"))
	if err != nil {
		t.Fatal(err)
	}
	appCSS, err := os.ReadFile(filepath.Join("frontend", "app.css"))
	if err != nil {
		t.Fatal(err)
	}
	// verdicts.mjs derives the one list from reportlines.mjs; screens.mjs draws
	// every result screen's warnings through verdicts.warningsBlock and styles a
	// flagged line with the warning class rather than the plain note class.
	// Either half missing is the same bug as the other: a warning that renders
	// as ordinary text.
	if !strings.Contains(string(verdictsJS), "reportBannerLines(report, errorText)") {
		t.Error("verdicts.mjs does not derive warningsBlock from reportBannerLines: the warning order would have two definitions")
	}
	for _, want := range []string{
		"warningsBlock(",
		"warnings__item--warn",
	} {
		if !strings.Contains(string(screensJS), want) {
			t.Errorf("screens.mjs does not mention %q: result screens must build their warnings block through verdicts.warningsBlock and style the warned lines", want)
		}
	}
	if !strings.Contains(string(appCSS), ".warnings__item--warn") {
		t.Error("app.css defines no .warnings__item--warn style, so the warning class would render as plain text")
	}

	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed; drive the mock UI (index.html?mock=1) and confirm a report with warnings shows them in the warning style under an all-match verdict")
	}
	frontend, err := filepath.Abs("frontend")
	if err != nil {
		t.Fatal(err)
	}
	url := "file:///" + filepath.ToSlash(filepath.Join(frontend, "reportlines.mjs"))
	driver := fmt.Sprintf(`
import { reportBannerLines } from %q;

const leftover = 'WARNING: probe directory /.permissionreset-probe-0f0f may have been left behind by an interrupted probe';
const second = 'WARNING: probe path /.permissionreset-probe-aaaa exists and is not a directory (NFS type 1)';
const incompleteLine = 'could not read /data/locked: permission denied';

const cases = [];
function push(name, got, want) { cases.push([name, got, want]); }

// A warning is a warning under every verdict, all match included: the caller
// picks the banner colour from the verdict, and the flag is what keeps the
// notice from being read as part of a green success.
for (const verdict of ['all match', 'nothing-compared', 'mismatches', 'cancelled', 'incomplete']) {
  const lines = reportBannerLines({ verdict, warnings: [leftover, second] }, null);
  push(verdict + ': both warnings are shown', lines.length, 2);
  push(verdict + ': the first warning is flagged', lines[0] && lines[0].warn, true);
  push(verdict + ': the second warning is flagged', lines[1] && lines[1].warn, true);
  push(verdict + ': the text is shown as the report wrote it', lines[0] && lines[0].text, leftover);
}

// Incomplete directories and the scan's own error are the banner's ordinary
// body text: they describe what the scan could not check, which is what the
// banner around them is already saying. Only Report.warnings carries the flag.
const mixed = reportBannerLines(
  { verdict: 'incomplete', warnings: [leftover], incomplete: [incompleteLine] },
  'connection lost');
push('the lines stay in order', mixed.length, 3);
push('the warning comes first and is flagged', mixed[0].warn, true);
push('the incomplete line is not flagged', mixed[1].warn, false);
push('the incomplete line keeps its text', mixed[1].text, incompleteLine);
push('the scan error is not flagged', mixed[2].warn, false);
push('the scan error keeps its text', mixed[2].text, 'connection lost');

// A report with nothing to say produces no lines at all, and a report shaped by
// an older or partial scan must not throw on the missing fields.
push('a clean report adds no lines', reportBannerLines({ verdict: 'all match' }, null).length, 0);
push('no report adds no lines', reportBannerLines(null, null).length, 0);
push('a missing warnings list is not an error', reportBannerLines({ warnings: null }, '').length, 0);

// A warning that is not a string still has to be readable, not '[object Object]'.
push('a numeric warning is shown as text', String(reportBannerLines({ warnings: [7] }, null)[0].text), '7');

let failed = 0;
for (const [name, got, want] of cases) {
  if (got !== want) {
    failed++;
    console.error(name + ': got ' + got + ', want ' + want);
  }
}
if (failed) process.exit(1);
console.log('ok');
`, url)

	driverPath := filepath.Join(t.TempDir(), "report_banner_lines.mjs")
	if err := os.WriteFile(driverPath, []byte(driver), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, driverPath)
	cmd.Dir = frontend
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("report banner line cases: %v\n%s", err, out)
	}
}
