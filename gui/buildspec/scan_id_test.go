package main

import (
	"testing"
	"time"
)

// waitForEvents blocks until the fake runtime has seen at least n events
// named name (events arrive from the scan's own goroutine).
func waitForEvents(t *testing.T, rt *fakeRuntime, name string, n int) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for rt.countEvents(name) < n {
		if time.Now().After(deadline) {
			t.Fatalf("only %d %q events within 15s, want %d", rt.countEvents(name), name, n)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// TestScanEventsCarryTheLaunchedScanID: StartScan returns an id and every
// scan:progress / scan:done event of that scan carries it, so the frontend can
// drop a late cancel reply or event that belongs to a scan it no longer
// tracks. A second scan gets a fresh id.
func TestScanEventsCarryTheLaunchedScanID(t *testing.T) {
	withScanStateDir(t)
	withScanTransport(t, buildScanTree(scanTreeOpts{dirs: 3, files: 4}))
	rt := &fakeRuntime{}
	a := connectedScanApp(rt)

	first, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"})
	if err != nil {
		t.Fatalf("StartScan: %v", err)
	}
	if first.ID == 0 {
		t.Fatal("a launched scan must carry a nonzero id")
	}

	waitForEvents(t, rt, "scan:progress", 1)
	if p, ok := rt.lastPayload(t, "scan:progress").(ScanProgress); !ok {
		t.Fatalf("scan:progress payload is not a ScanProgress: %+v", p)
	} else if p.ID != first.ID {
		t.Errorf("progress id %d differs from the launched scan id %d", p.ID, first.ID)
	}
	done := scanDonePayload(t, rt)
	if done.ID != first.ID {
		t.Errorf("done id %d differs from the launched scan id %d", done.ID, first.ID)
	}

	second, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"})
	if err != nil {
		t.Fatalf("second StartScan: %v", err)
	}
	if second.ID == first.ID {
		t.Fatalf("second scan reused id %d", second.ID)
	}
	waitForEvents(t, rt, "scan:done", 2)
	done2, ok := rt.lastPayload(t, "scan:done").(ScanDone)
	if !ok {
		t.Fatal("second scan:done payload is not a ScanDone")
	}
	if done2.ID != second.ID {
		t.Errorf("second done id %d differs from its launch id %d", done2.ID, second.ID)
	}
	waitForEvents(t, rt, "scan:progress", 2)
	prog2, ok := rt.lastPayload(t, "scan:progress").(ScanProgress)
	if !ok {
		t.Fatal("second scan:progress payload is not a ScanProgress")
	}
	if prog2.ID != second.ID {
		t.Errorf("second progress id %d differs from its launch id %d", prog2.ID, second.ID)
	}
}

// TestRefusedScanLaunchCarriesNoID: a launch that never claimed the slot
// returns a zero id and consumes none -- ids belong to launched scans only.
func TestRefusedScanLaunchCarriesNoID(t *testing.T) {
	withScanStateDir(t)
	withScanTransport(t, buildScanTree(scanTreeOpts{dirs: 1, files: 1}))
	rt := &fakeRuntime{}
	a := connectedScanApp(rt)

	if res, err := a.StartScan(ScanRequest{}); err == nil || res.ID != 0 {
		t.Fatalf("specless StartScan = (%+v, %v), want a zero id and a refusal", res, err)
	}
	launched, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"})
	if err != nil {
		t.Fatalf("StartScan: %v", err)
	}
	if launched.ID != 1 {
		t.Errorf("first launched scan got id %d, want 1 (a refused launch must not consume ids)", launched.ID)
	}
	scanDonePayload(t, rt)
}
