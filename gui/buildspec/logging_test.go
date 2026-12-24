package main

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/platform"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/run"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/scan"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/speccapture"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

func TestAddLogTimestampsSingleLinesAndKeepsCap(t *testing.T) {
	a := newTestApp(&fakeRuntime{})
	a.now = func() time.Time { return time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC) }
	for i := 0; i < logCap+1; i++ {
		a.addLog("line\nwith a newline")
	}
	logs := a.Logs()
	if len(logs) != logCap {
		t.Fatalf("log length = %d, want %d", len(logs), logCap)
	}
	for _, line := range logs {
		if strings.Contains(line, "\n") || !strings.HasPrefix(line, "2026-12-21T12:00:00Z line with a newline") {
			t.Fatalf("bad timestamped single log line: %q", line)
		}
	}
}

func TestAddLogBoundsRetainedBytesOnRuneBoundary(t *testing.T) {
	a := newTestApp(&fakeRuntime{})
	a.now = func() time.Time { return time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC) }
	for _, line := range []string{strings.Repeat("x", 600), strings.Repeat("é", 400)} {
		a.addLog(line)
	}
	for _, line := range a.Logs() {
		if len(line) != 512 {
			t.Errorf("retained log line has %d bytes, want 512", len(line))
		}
		if !strings.HasSuffix(line, "…") {
			t.Errorf("truncated log line has no ellipsis: %q", line)
		}
		if !utf8.ValidString(line) {
			t.Error("truncated log line splits a rune")
		}
	}
}

func TestLogsCoverOperatorActionsWithoutSecrets(t *testing.T) {
	withScanStateDir(t)
	origCaps := caps
	caps = platform.Capabilities{CredentialFromProcess: true}
	t.Cleanup(func() { caps = origCaps })

	fake := &fakeSess{
		root:      "/root",
		transport: "userspace",
		readView: speccapture.ObjectView{
			Kind: transport.KindRegular,
			DACL: []string{"credential-sentinel"},
		},
	}
	withFakeConnect(t, fake)
	rt := &fakeRuntime{}
	a := newTestApp(rt)
	a.now = func() time.Time { return time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC) }

	if _, err := a.Connect(ConnectRequest{
		Transport: "credential-sentinel-transport", Server: "https://user:credential-sentinel@server.example", Export: "/root",
		AuthUid: 1, AuthGid: 1, AuthGids: "credential-sentinel",
	}); err == nil {
		t.Fatal("Connect with an invalid gid list succeeded")
	}
	if _, err := a.Connect(ConnectRequest{
		Transport: "userspace", Server: "server.example", Export: "/root", AuthUid: testConnectUID(), AuthGid: testConnectGID(),
	}); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	fake.proveErrs = map[string]error{"/root/bad": errors.New("credential-sentinel")}
	if _, err := a.ProveReads("/root/bad"); err == nil {
		t.Fatal("failed proof succeeded")
	}
	fake.proveErrs = nil
	if _, err := a.ProveReads("/root/probe"); err != nil {
		t.Fatalf("ProveReads: %v", err)
	}
	if _, err := a.ReadObject("/root/file"); err != nil {
		t.Fatalf("ReadObject: %v", err)
	}

	origScan := scanFn
	var scanCalls atomic.Int32
	scanFn = func(ctx context.Context, req scan.Request, progress func(run.Progress), now func() time.Time) (scan.Report, error) {
		progress(run.Progress{})
		if scanCalls.Add(1) == 1 {
			return scan.Report{Root: req.Root, Verdict: scan.VerdictMismatches, Complete: true, Counts: scan.Counts{Enumerated: 3, Mismatched: 2}}, nil
		}
		return scan.Report{Root: req.Root, Verdict: scan.VerdictAllMatch, Complete: true, Counts: scan.Counts{Enumerated: 3, Matched: 3}}, nil
	}
	t.Cleanup(func() { scanFn = origScan })
	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root/data"}); err != nil {
		t.Fatalf("StartScan: %v", err)
	}
	_ = scanDonePayload(t, rt)
	if _, err := a.StartScan(ScanRequest{SpecYAML: scanSpecYAML, Root: "/root/data", Verify: true}); err != nil {
		t.Fatalf("StartScan(verify): %v", err)
	}
	waitForEvents(t, rt, "scan:done", 2)

	engine := &repairFake{}
	engine.install(t)
	a.scanMu.Lock()
	a.scanSeq++
	id := a.scanSeq
	a.scanOp = opApply
	a.scanPhase = scanRunning
	a.scanCancelRequested = false
	a.scanDone = make(chan struct{})
	a.scanMu.Unlock()
	go a.runApply(context.Background(), func() {}, pendingPreview{root: "/root/data", specYAML: []byte(scanSpecYAML)}, id, "server.example", "/root", nil, func() error { return nil })
	if got := rt.lastPayload(t, "apply:done").(ApplyDone).Report.Counts.Written; got != 8 {
		t.Fatalf("apply written = %d, want 8", got)
	}

	logs := a.Logs()
	for _, want := range []string{
		"connect: failed", "connect: success", "transport=userspace",
		"proof: start", "proof: failed", "proof: passed", `read: path="/root/file" result=passed`,
		"scan: start", "scan: progress", "scan: finish", "verdict=mismatches",
		"apply: start", "apply: finish", "written=8", "verify: start", "verify: finish",
	} {
		found := false
		for _, line := range logs {
			if strings.Contains(line, want) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("Logs missing %q:\n%s", want, strings.Join(logs, "\n"))
		}
	}
	for _, line := range logs {
		if strings.Contains(line, "credential-sentinel") {
			t.Errorf("log line leaked a secret or ACL contents: %q", line)
		}
		if strings.Contains(line, "connect:") {
			if strings.Contains(line, "server.example") || strings.Contains(line, "server=") || strings.Contains(line, "export=") || strings.Contains(line, "/root") {
				t.Errorf("connect log includes request or endpoint text: %q", line)
			}
		}
		if !strings.HasPrefix(line, "2026-12-21T12:00:00Z ") {
			t.Errorf("log line has no injected timestamp: %q", line)
		}
	}
}
