// Scan actions: the GUI's read-only whole-tree check. All walk, match and
// count logic lives in internal/scan (a thin wrapper over run.Run in validate
// mode); nothing here reimplements the engine. The GUI launches scan.Scan in a
// goroutine with the session's connection identity, forwards the engine's own
// progress ticks as Wails events, and persists the Report via scan.Save.

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/run"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/scan"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/session"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/spec"
)

// scanStateDir is where the last Scan Report is persisted so a restart can show
// it (os.UserConfigDir()/permissionreset-gui). A package var so tests override
// it. An empty result means no state directory is available, which StartScan's
// save step and LastScan report as errors rather than silently skipping.
var scanStateDir = defaultScanStateDir

func defaultScanStateDir() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "permissionreset-gui")
}

// scanFn is the seam over scan.Scan so tests can inject an in-memory transport
// into the Request. Production leaves it bound to the real engine.
var scanFn = scan.Scan

// maxSpecFileBytes bounds what ChooseSpec reads; a permissionreset spec is a
// few KB, and anything at megabyte scale is not a spec.
const maxSpecFileBytes = 4 << 20

// ScanRequest is the frontend's scan form. SpecYAML is the spec text -- the
// captured spec or one ChooseSpec loaded from a file. Root defaults to the
// session root when empty. Excludes are extra patterns on top of the spec's.
type ScanRequest struct {
	SpecYAML string   `json:"specYaml"`
	Root     string   `json:"root"`
	Excludes []string `json:"excludes"`
}

// ScanProgress mirrors what the engine's run.Progress reports while it walks.
// stats.Snapshot counts only what a validate pass actually accrues: match and
// mismatch totals live in the Result, so they arrive with the Report, not here.
// Labels on the frontend must not claim more than these fields carry.
type ScanProgress struct {
	Enumerated int64 `json:"enumerated"`
	Excluded   int64 `json:"excluded"`
	Symlinks   int64 `json:"symlinks"`
	Errors     int64 `json:"errors"`
	ElapsedMs  int64 `json:"elapsedMs"`
}

// ScanDone is the scan:done event payload. Report is always present. Error
// carries a run failure the Report does not already speak for (a spec that
// failed to parse, a preflight refusal); "" when the Report itself is the
// whole story (clean, mismatches, incomplete, cancelled). SaveError records a
// failure to persist the Report -- the scan still completed, only the restart
// view is lost.
type ScanDone struct {
	Report    *scan.Report `json:"report"`
	Error     string       `json:"error,omitempty"`
	SaveError string       `json:"saveError,omitempty"`
}

// ScanReportResult is the outcome of LastScan.
type ScanReportResult struct {
	Found  bool         `json:"found"`
	Report *scan.Report `json:"report,omitempty"`
}

// SpecFileResult is the outcome of ChooseSpec.
type SpecFileResult struct {
	Path string `json:"path"`
	Yaml string `json:"yaml"`
}

// errScanRunning refuses a second StartScan while one is in flight.
var errScanRunning = errors.New("a scan is already running; wait for it or cancel it")

// errNoScanRunning is CancelScan's refusal when there is nothing to cancel.
var errNoScanRunning = errors.New("no scan is running")

// StartScan launches one read-only Scan in the background and returns
// immediately; results arrive as scan:progress / scan:done events and are
// persisted for the next launch via LastScan. It requires a connected
// userspace session (the kernel transport has no server endpoint to hand the
// engine) and a spec. The session's server/export/auth identify the endpoint
// the scan reads with; a fresh transport is built for this scan and closed by
// the engine when it returns. a.mu is never held across the scan.
func (a *App) StartScan(req ScanRequest) error {
	a.mu.Lock()
	if a.sess == nil {
		a.mu.Unlock()
		return errNoSession
	}
	if a.sess.Transport() != session.Userspace {
		a.mu.Unlock()
		return errors.New("scan needs the userspace transport: the kernel transport has no server endpoint for a background scan")
	}
	if a.scanCancel != nil {
		a.mu.Unlock()
		return errScanRunning
	}
	yamlText := strings.TrimSpace(req.SpecYAML)
	if yamlText == "" {
		a.mu.Unlock()
		return errors.New("scan needs a spec: capture one in this window or load a spec file")
	}
	root := strings.TrimSpace(req.Root)
	if root == "" {
		root = a.sess.Root()
	}
	var excludes []string
	for _, e := range req.Excludes {
		if s := strings.TrimSpace(e); s != "" {
			excludes = append(excludes, s)
		}
	}

	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	scanCtx, cancel := context.WithCancel(ctx)
	a.scanCancel = cancel
	sreq := scan.Request{
		Root:     root,
		SpecYAML: []byte(yamlText),
		Server:   a.connServer,
		Export:   a.connExport,
		Auth:     a.connAuth,
		Exclude:  excludes,
	}
	a.mu.Unlock()

	go a.runScan(scanCtx, cancel, sreq)
	return nil
}

// runScan drives the engine to completion, persists the Report, and emits
// scan:done. It runs on its own goroutine: a.mu is taken only around the event
// emissions and the claim release, never around scanFn.
func (a *App) runScan(ctx context.Context, cancel context.CancelFunc, sreq scan.Request) {
	defer cancel()

	progress := func(p run.Progress) {
		payload := ScanProgress{
			Enumerated: p.Stats.Enumerated,
			Excluded:   p.Stats.Excluded,
			Symlinks:   p.Stats.Symlinks,
			Errors:     p.Stats.Errors,
			ElapsedMs:  p.Elapsed.Milliseconds(),
		}
		a.mu.Lock()
		a.emitLocked("scan:progress", payload)
		a.mu.Unlock()
	}

	report, runErr := scanFn(ctx, sreq, progress, time.Now)
	errText := surfaceScanError(&report, runErr)

	saveErr := ""
	if dir := scanStateDir(); dir == "" {
		saveErr = "no user configuration directory is available; the report was not saved"
	} else if err := scan.Save(dir, report); err != nil {
		saveErr = err.Error()
	}

	a.mu.Lock()
	a.emitLocked("scan:done", ScanDone{Report: &report, Error: errText, SaveError: saveErr})
	// Release the one-scan-at-a-time claim. Only this goroutine clears it:
	// CancelScan/Disconnect call cancel() but leave the claim held until the
	// engine has actually unwound, so a second scan never overlaps the first.
	a.scanCancel = nil
	a.mu.Unlock()
}

// surfaceScanError returns the run error text to show beside the Report when
// the Report alone would hide it (a refused preflight or spec). The engine
// already downgrades such a Report to incomplete.
func surfaceScanError(report *scan.Report, runErr error) string {
	if runErr == nil {
		return ""
	}
	if report.Verdict == scan.VerdictIncomplete && report.Counts.Enumerated == 0 {
		return runErr.Error()
	}
	return ""
}

// CancelScan stops the running scan. The engine interrupts the walk; the scan
// finishes on its own goroutine with a Report whose verdict is "cancelled"
// (Complete=false), which is saved and emitted like any other outcome.
func (a *App) CancelScan() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.scanCancel == nil {
		return errNoScanRunning
	}
	a.scanCancel()
	return nil
}

// LastScan loads the persisted Report so the UI can show the previous scan
// after a restart. found=false (nil error) when none was saved; a corrupt file
// is a clear error, never an empty success.
func (a *App) LastScan() (ScanReportResult, error) {
	dir := scanStateDir()
	if dir == "" {
		return ScanReportResult{}, errors.New("no user configuration directory is available for saved scans")
	}
	r, ok, err := scan.Load(dir)
	if err != nil {
		return ScanReportResult{}, err
	}
	if !ok {
		return ScanReportResult{Found: false}, nil
	}
	return ScanReportResult{Found: true, Report: &r}, nil
}

// scanActive reports whether a scan is in flight. Callers must hold a.mu.
func (a *App) scanActive() bool { return a.scanCancel != nil }

// cancelScanLocked interrupts a running scan, if any. The claiming goroutine
// still owns the report and the scanCancel release; this only pulls the brake.
func (a *App) cancelScanLocked() {
	if a.scanCancel != nil {
		a.scanCancel()
	}
}

// ChooseSpec opens a spec file and returns its YAML text for StartScan. It
// parses the file first so a bad spec is a dialog error, not a scan that dies
// after launch. An empty Path means the dialog was cancelled.
func (a *App) ChooseSpec() (SpecFileResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	path, err := a.rt.OpenFileDialog(ctx, wailsruntime.OpenDialogOptions{
		Title: "Choose a permissionreset spec to scan against",
		Filters: []wailsruntime.FileFilter{
			{DisplayName: "YAML spec", Pattern: "*.yaml;*.yml"},
		},
	})
	if err != nil || path == "" {
		return SpecFileResult{}, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return SpecFileResult{}, err
	}
	if info.Size() > maxSpecFileBytes {
		return SpecFileResult{}, errors.New("spec file is too large to be a permissionreset spec")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return SpecFileResult{}, err
	}
	if _, err := spec.Parse(data, path); err != nil {
		return SpecFileResult{}, err
	}
	return SpecFileResult{Path: path, Yaml: string(data)}, nil
}
