package main

import "testing"

func TestRound5ReviewM3BeginCloseReturnsApplyIDFromSameDecision(t *testing.T) {
	rt := &fakeRuntime{}
	a, finish := startParkedApply(t, rt)
	a.scanMu.Lock()
	applyID := a.scanSeq
	a.scanMu.Unlock()

	blocked, id := a.beginClose()
	if !blocked || id != applyID {
		t.Fatalf("beginClose during Apply = (blocked=%v id=%d), want (true, %d)", blocked, id, applyID)
	}
	a.scanMu.Lock()
	closing := a.closing
	a.scanMu.Unlock()
	if closing {
		t.Fatal("a refused close marked the app closing")
	}
	finish()
	waitRound5SlotIdle(t, a)

	blocked, id = a.beginClose()
	if blocked || id != 0 {
		t.Fatalf("beginClose after Apply = (blocked=%v id=%d), want (false, 0)", blocked, id)
	}
}
