package scan

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/run"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/stats"
)

// TestScanCancelBeforeStartIsCancelled: a cancel that lands before the run
// admits anything -- the context is already done when Scan is called -- makes
// run.Run return context.Canceled from its own entry check, with Interrupted
// false and every counter zero. That was reported "incomplete", as if the
// engine had failed; the operator cancelled, so the verdict is "cancelled".
func TestScanCancelBeforeStartIsCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	rep, err := Scan(ctx, Request{
		Root: "/root", Spec: mustSpec(t),
		Transport: buildTree(treeOpts{dirs: 3, files: 4}),
		Workers:   1,
	}, nil, fixedClock(t))
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Scan error = %v, want one wrapping context.Canceled", err)
	}
	if rep.Verdict != VerdictCancelled {
		t.Errorf("Verdict = %q, want %q", rep.Verdict, VerdictCancelled)
	}
	if rep.Complete {
		t.Error("Complete = true on a cancelled scan")
	}
	if len(rep.Incomplete) == 0 || !strings.Contains(rep.Incomplete[0], "cancel") {
		t.Errorf("Incomplete reasons do not lead with the cancellation: %v", rep.Incomplete)
	}
}

// TestScanCancelOnFirstTransportCallIsCancelled: the same truth for a cancel
// pulled while the run is just getting going -- the first transport call
// cancels the context, before any object has been compared. Whether the run
// records the interruption itself or the context check at report time catches
// it, the verdict is "cancelled" and the scan is not complete.
func TestScanCancelOnFirstTransportCallIsCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	tr := buildTree(treeOpts{dirs: 3, files: 4, onRead: func(n int) {
		if n == 1 {
			cancel()
		}
	}})

	rep, err := Scan(ctx, Request{
		Root: "/root", Spec: mustSpec(t), Transport: tr, Workers: 1,
	}, nil, fixedClock(t))
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Scan error = %v, want one wrapping context.Canceled", err)
	}
	if rep.Verdict != VerdictCancelled {
		t.Errorf("Verdict = %q, want %q", rep.Verdict, VerdictCancelled)
	}
	if rep.Complete {
		t.Error("Complete = true on a cancelled scan")
	}
}

// TestReportCancelKeepsAllClear: the one outcome a cancel does NOT overwrite
// is a scan that finished all-clear before it landed. A run that checked the
// whole tree, found everything matching and returned nil error keeps its
// "all match" verdict with the context done by the time the Report is built.
func TestReportCancelKeepsAllClear(t *testing.T) {
	now := time.Now()
	res := run.Result{
		Stats:      stats.Snapshot{Enumerated: 5},
		MatchCount: 5,
	}
	rep := buildReport(Request{Root: "/root"}, now, now, res, newLineSink(8), newLineSink(8), nil, true)
	if rep.Verdict != VerdictAllMatch || !rep.Complete {
		t.Errorf("cancelled after all-clear: verdict=%q complete=%v, want %q/true",
			rep.Verdict, rep.Complete, VerdictAllMatch)
	}

	// And the cancel-flagged zero-counter shape -- the pre-walk early return
	// -- is cancelled, not nothing-compared and not incomplete.
	rep = buildReport(Request{Root: "/root"}, now, now, run.Result{}, newLineSink(8), newLineSink(8), context.Canceled, true)
	if rep.Verdict != VerdictCancelled || rep.Complete {
		t.Errorf("early cancel report: verdict=%q complete=%v, want %q/false",
			rep.Verdict, rep.Complete, VerdictCancelled)
	}
}
