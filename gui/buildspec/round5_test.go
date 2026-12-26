package main

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/repair"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/scan"
)

func waitRound5SlotIdle(t *testing.T, a *App) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		a.scanMu.Lock()
		idle := a.scanPhase == scanIdle
		a.scanMu.Unlock()
		if idle {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("operation did not release the slot")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestCancelScanByIDLateAgainstNewScan(t *testing.T) {
	withScanStateDir(t)
	rt := &fakeRuntime{}
	a := connectedScanApp(rt)

	first := &parkedScanEngine{entered: make(chan struct{}), release: make(chan struct{})}
	first.install(t)
	launched, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"})
	if err != nil {
		t.Fatalf("first StartScan: %v", err)
	}
	<-first.entered
	close(first.release)
	scanDonePayload(t, rt)

	second := &parkedScanEngine{entered: make(chan struct{}), release: make(chan struct{})}
	second.install(t)
	newLaunch, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root"})
	if err != nil {
		t.Fatalf("second StartScan: %v", err)
	}
	<-second.entered
	if newLaunch.ID == launched.ID {
		t.Fatalf("replacement scan reused id %d", launched.ID)
	}
	if err := a.CancelScanByID(launched.ID); !errors.Is(err, errOperationFinished) {
		t.Fatalf("late CancelScanByID(%d) = %v, want errOperationFinished", launched.ID, err)
	}
	if second.wasCancelled() {
		t.Fatal("a late cancel stopped the replacement scan")
	}
	close(second.release)
	waitForEvents(t, rt, "scan:done", 2)
	done := scanDonePayload(t, rt)
	if done.ID != newLaunch.ID || done.Report.Verdict != scan.VerdictAllMatch || !done.Report.Complete {
		t.Fatalf("replacement scan changed after late cancel: id=%d verdict=%q complete=%v", done.ID, done.Report.Verdict, done.Report.Complete)
	}
	waitRound5SlotIdle(t, a)
}

func TestCancelScanByIDLateAgainstNewPreview(t *testing.T) {
	rt := &fakeRuntime{}
	a := gateApp(t, rt) // setup scan owns id 1 and authorizes this preview
	entered := make(chan struct{})
	release := make(chan struct{})
	fake := &repairFake{
		entered: entered,
		block: func(req repair.Request) <-chan struct{} {
			if req.Mode == repair.ModePreview {
				return release
			}
			return nil
		},
	}
	fake.install(t)
	preview, err := a.PreviewApply(PreviewRequest{})
	if err != nil {
		t.Fatalf("PreviewApply: %v", err)
	}
	<-entered
	if err := a.CancelScanByID(preview.ID - 1); !errors.Is(err, errOperationFinished) {
		t.Fatalf("late CancelScanByID = %v, want errOperationFinished", err)
	}
	a.scanMu.Lock()
	cancelled := a.scanCancelRequested
	a.scanMu.Unlock()
	if cancelled {
		t.Fatal("a late cancel marked the replacement preview cancelled")
	}
	close(release)
	done := waitForPreviewDone(t, rt)
	if done.ID != preview.ID || done.PreviewID == "" {
		t.Fatalf("replacement preview was touched by late cancel: %+v", done)
	}
	waitRound5SlotIdle(t, a)
}

func TestCancelScanByIDNeverStopsApply(t *testing.T) {
	rt := &fakeRuntime{}
	a, finish := startParkedApply(t, rt)
	a.scanMu.Lock()
	applyID := a.scanSeq
	a.scanMu.Unlock()

	if err := a.CancelScanByID(applyID - 1); !errors.Is(err, errOperationFinished) {
		t.Fatalf("late CancelScanByID during Apply = %v, want errOperationFinished", err)
	}
	if err := a.CancelScanByID(applyID); !errors.Is(err, errStopNotDuringApply) {
		t.Fatalf("current-id CancelScanByID during Apply = %v, want errStopNotDuringApply", err)
	}
	a.scanMu.Lock()
	cancelled := a.scanCancelRequested
	op := a.scanOp
	phase := a.scanPhase
	a.scanMu.Unlock()
	if cancelled || op != opApply || phase != scanRunning {
		t.Fatalf("cancel changed running Apply: cancelled=%v op=%v phase=%v", cancelled, op, phase)
	}
	finish()
	waitRound5SlotIdle(t, a)
}

type sessionStatusProbe struct {
	fakeSess
	expiredCalls atomic.Int32
}

func (s *sessionStatusProbe) Expired() bool {
	s.expiredCalls.Add(1)
	return false
}

func TestSessionStatusDoesNotRefreshOrWaitForOperation(t *testing.T) {
	a := newTestApp(&fakeRuntime{})
	probe := &sessionStatusProbe{}
	a.sess = probe
	a.connGen.Store(9)
	a.scanMu.Lock()
	statusCh := make(chan SessionStatusResult, 1)
	go func() { statusCh <- a.SessionStatus() }()
	var status SessionStatusResult
	select {
	case status = <-statusCh:
	case <-time.After(2 * time.Second):
		a.scanMu.Unlock()
		t.Fatal("SessionStatus blocked behind scanMu")
	}
	a.scanMu.Unlock()
	if !status.Connected || status.Gen != 9 {
		t.Fatalf("SessionStatus = %+v, want connected generation 9", status)
	}
	if calls := probe.expiredCalls.Load(); calls != 0 {
		t.Fatalf("SessionStatus called Expired %d times; it must not touch idle activity", calls)
	}
}

func TestSessionStatusConcurrentIdleDetach(t *testing.T) {
	rt := &fakeRuntime{}
	a := newTestApp(rt)
	for i := 0; i < 200; i++ {
		probe := &fakeSess{expired: true}
		a.mu.Lock()
		a.sess = probe
		gen := a.connGen.Load()
		a.mu.Unlock()

		start := make(chan struct{})
		statuses := make(chan SessionStatusResult, 8)
		var receivers sync.WaitGroup
		for j := 0; j < 8; j++ {
			receivers.Add(1)
			go func() {
				defer receivers.Done()
				<-start
				statuses <- a.SessionStatus()
			}()
		}
		tickDone := make(chan struct{})
		go func() {
			<-start
			a.tick()
			close(tickDone)
		}()
		close(start)
		receivers.Wait()
		<-tickDone
		close(statuses)
		for status := range statuses {
			connectedBefore := status.Connected && status.Gen == gen
			disconnectedAfter := !status.Connected && status.Gen == gen+1
			if !connectedBefore && !disconnectedAfter {
				t.Fatalf("iteration %d: inconsistent SessionStatus %+v; before gen=%d after gen=%d", i, status, gen, gen+1)
			}
		}
	}
	if got := a.SessionStatus(); got.Connected {
		t.Fatalf("final SessionStatus = %+v, want disconnected", got)
	}
}

func TestCloseBlockedInfoDuringApplyFinish(t *testing.T) {
	rt := &fakeRuntime{}
	a, finish := startParkedApply(t, rt)
	a.scanMu.Lock()
	applyID := a.scanSeq
	a.scanMu.Unlock()

	const callers = 64
	start := make(chan struct{})
	results := make(chan [3]uint64, callers) // beginClose result, info id, info ok
	var callersDone sync.WaitGroup
	for i := 0; i < callers; i++ {
		callersDone.Add(1)
		go func() {
			defer callersDone.Done()
			<-start
			blocked := a.beginClose()
			id, ok := a.closeBlockedInfo()
			blockedNum := uint64(0)
			if blocked {
				blockedNum = 1
			}
			okNum := uint64(0)
			if ok {
				okNum = 1
			}
			results <- [3]uint64{blockedNum, id, okNum}
		}()
	}
	close(start)
	finish()
	callersDone.Wait()
	close(results)
	for result := range results {
		id, ok := result[1], result[2] == 1
		if ok && id != applyID {
			t.Fatalf("close reported stale apply id %d, running id was %d", id, applyID)
		}
		if !ok && id != 0 {
			t.Fatalf("close returned id %d with ok=false", id)
		}
	}
	waitRound5SlotIdle(t, a)
}
