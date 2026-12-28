// Scan actions: the GUI's read-only whole-tree check. All walk, match and
// count logic lives in internal/scan (a thin wrapper over run.Run in validate
// mode); nothing here reimplements the engine. The GUI launches scan.Scan in a
// goroutine with the session's connection identity, forwards the engine's own
// progress ticks as Wails events, and persists the Report via scan.Save.
//
// The scan state machine below is what makes CancelScan honest. It lives under
// a.scanMu -- deliberately NOT a.mu -- so a scan's cancel/progress/completion
// path never queues behind session traffic (a ListDir waiting on RPC retries
// used to block all three), and session bindings never wait on a scan. Lock
// order, stated once: a.mu may be taken before scanMu (Connect and the idle
// tick hold a.mu while they read or claim the scan slot; StartScan snapshots
// the session, releases, then claims the slot), and no path takes a.mu while
// holding scanMu.
//
// The race this fixes: CancelScan used to return nil the moment it pulled the
// brake. If the engine had already finished -- or finished mid-cancel -- with a
// clean verdict, the UI showed "Cancelling" and then a green report from the
// very scan the operator had just cancelled. Now: cancel either refuses once
// the verdict is fixed (the engine has returned), or waits -- and by the time
// it returns, the report is decided, downgraded-if-cancelled, saved and
// emitted. The UI cannot be showing "Cancelling" while a greener verdict lands.

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/cmdflags"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/run"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/scan"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/session"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/spec"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/speccapture"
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

// saveScanReport is the seam over scan.Save: persisting is the second half of
// the work CancelScan waits for, and a test needs to watch (and stall) it.
var saveScanReport = scan.Save

// scanCancelDrainTimeout bounds how long CancelScan (and Disconnect/shutdown)
// wait for a cancelled scan to finish unwinding -- engine return, save, emit --
// before reporting that it did not stop. A var so tests shrink it.
var scanCancelDrainTimeout = 30 * time.Second

// scanLaunchHook, when non-nil, runs between a StartScan's snapshot of the
// connection and its claim of the scan slot. Nil in production. A test parks a
// launch there to reproduce a scan launch that straddles the idle tick's
// detach: the launch has the old generation in hand and has not claimed yet.
var scanLaunchHook func()

// slotFinishGrace bounds how long a launch that finds the slot FINISHING waits
// (off-lock, on the operation's done channel) for that operation to release the
// slot and re-validate its own claim. The window it closes: completion events
// fire before the slot is released, so a frontend that reacts to a valid
// preview id or an apply:done event by immediately launching the next operation
// used to meet a busy refusal from the run that just authorized it. A var so
// tests shrink it.
var slotFinishGrace = 3 * time.Second

// errAppClosing refuses new operations once the window close has been accepted:
// the app is going away, and a scan/preview/apply claimed after that point
// would have nowhere to report to (and for an apply, the writer would outlive
// the close the operator already approved).
var errAppClosing = errors.New("the app is closing; no new operations start")

// maxSpecFileBytes bounds what ChooseSpec reads; a permissionreset spec is a
// few KB, and anything at megabyte scale is not a spec.
const maxSpecFileBytes = 4 << 20

// ScanRequest is the frontend's scan form. SpecYAML is the spec text -- the
// captured spec or one ChooseSpec loaded from a file. Root is the folder to
// repair: it is REQUIRED (an empty Root is refused, never defaulted to the
// session root -- docs/design-gui-linear-flow.md section 4 makes the operator
// name the exact folder before any walk). Excludes are extra patterns on top of
// the spec's. WholeExport is the deliberate confirmation that Root IS the export
// root; without it a scan whose Root equals the export is refused. Bare "/"
// is refused first with directions to the deliberate whole-export checkbox.
type ScanRequest struct {
	SpecYAML    string   `json:"specYaml"`
	Root        string   `json:"root"`
	Excludes    []string `json:"excludes"`
	WholeExport bool     `json:"wholeExport"`
	Verify      bool     `json:"verify,omitempty"`
}

// ScanStartResult is StartScan's success payload: the id of the scan just
// launched. The same id rides every scan:progress / scan:done event this scan
// emits, so the frontend can ignore a late CancelScan reply or event that
// belongs to a scan it no longer tracks.
type ScanStartResult struct {
	ID uint64 `json:"id"`
}

// ScanProgress mirrors what the engine's run.Progress reports while it walks.
// stats.Snapshot counts only what a validate pass actually accrues: match and
// mismatch totals live in the Report, so they arrive with the Report, not here.
// Labels on the frontend must not claim more than these fields carry. ID is
// the launching scan's id (see ScanStartResult).
type ScanProgress struct {
	ID         uint64 `json:"id"`
	Enumerated int64  `json:"enumerated"`
	Excluded   int64  `json:"excluded"`
	Symlinks   int64  `json:"symlinks"`
	Errors     int64  `json:"errors"`
	ElapsedMs  int64  `json:"elapsedMs"`
}

// ScanDone is the scan:done event payload. Report is always present. Error
// carries a run failure the Report does not already speak for (a spec that
// failed to parse, a preflight refusal); "" when the Report itself is the
// whole story (clean, mismatches, incomplete, cancelled). SaveError records a
// failure to persist the Report -- the scan still completed, only the restart
// view is lost. ID is the launching scan's id (see ScanStartResult).
type ScanDone struct {
	ID        uint64       `json:"id"`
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

// scanPhase is the scan state machine.
//
//	scanIdle      no scan; StartScan may claim the slot.
//	scanRunning   the engine has not returned; CancelScan can still stop it.
//	scanFinishing the engine HAS returned -- the verdict is fixed -- and the
//	              report is being saved and emitted. CancelScan refuses here:
//	              pulling the brake now cannot change what this scan reports,
//	              and claiming otherwise is the race this machine exists for.
type scanPhase int

const (
	scanIdle scanPhase = iota
	scanRunning
	scanFinishing
)

// scanPreflightState is one StartScan launch's cancellable server StatDir
// phase. Its identity lets one launch clear its registration without erasing
// a newer launch's, even when several preflights overlap.
type scanPreflightState struct {
	cancelled bool // guarded by scanMu
}

// errScanStartCancelled reports a preflight stopped before it claimed the slot.
var errScanStartCancelled = errors.New("scan start was cancelled before the scan started")

// errScanRunning refuses a second StartScan while a scan is in flight.
var errScanRunning = errors.New("a scan is already running; wait for it or cancel it")

// errStopNotDuringApply is CancelScan's refusal while an apply owns the slot:
// v1 has no bounded engine stop, so Stop during a write would be dishonest.
var errStopNotDuringApply = errors.New("Stop is not available while applying in this version")

// errApplyRunning refuses Connect and Disconnect while an apply holds the slot:
// tearing down the connection under a running write is not allowed.
var errApplyRunning = errors.New("an apply is running; wait for it to finish")

// errNoScanRunning is CancelScan's refusal when there is nothing to cancel.
var errNoScanRunning = errors.New("no scan is running")

// errOperationFinished is CancelScanByID's refusal when id no longer owns the
// slot. It never reaches a newer scan, preview or apply: only an exact current
// id gets as far as the operation-specific cancel rules.
var errOperationFinished = errors.New("that operation already finished")

// errScanFinishing is CancelScan's refusal once the engine has returned: the
// verdict cannot be cancelled any more, only saved and reported.
var errScanFinishing = errors.New("scan is already finishing")

// cancelDowngradeReason is the Incomplete line added when the engine returned
// a greener verdict than the cancellation the operator pulled.
const cancelDowngradeReason = "the scan was cancelled before its result was reported"

// StartScan launches one read-only Scan in the background and returns
// immediately with the new scan's id; results arrive as scan:progress /
// scan:done events carrying that id and are persisted for the next launch via
// LastScan. It requires a connected userspace session (the kernel transport
// has no server endpoint to hand the engine) and a spec. The session's
// server/export/auth identify the endpoint the scan reads with; a fresh
// transport is built for this scan and closed by the engine when it returns.
// a.mu is never held across the scan, nor across any call into the session.
func (a *App) StartScan(req ScanRequest) (ScanStartResult, error) {
	a.mu.Lock()
	s := a.sess
	ctx := a.ctx
	gen := a.connGen.Load()
	server, export, auth := a.connServer, a.connExport, a.connAuth
	a.mu.Unlock()
	if s == nil {
		return ScanStartResult{}, errNoSession
	}
	// Root() and Transport() take the session's own lock, so they run with no
	// App lock held; a session parked on RPC retries must not block this
	// binding behind it. If the connection moves while we are unlocked,
	// launchScan's generation re-check under scanMu refuses the launch.
	if s.Transport() != session.Userspace {
		return ScanStartResult{}, errors.New("scan needs the userspace transport: the kernel transport has no server endpoint for a background scan")
	}
	return a.launchScan(ctx, gen, s, req, server, export, auth)
}

// paddedPathMessage is the operator sentence refusing a path with a padded
// NAME. It is the Go twin of folder.mjs's PADDED_PATH_MESSAGE -- keep the two
// byte-identical (TestFrontendPaddedPathMessage pins the JS text against it).
const paddedPathMessage = "A folder name has a space at its start or end. Remove it so the right folder is scanned."

// wholeExportRootMessage is the Go twin of folder.mjs's
// WHOLE_EXPORT_ROOT_MESSAGE. Bare "/" never silently selects the whole tree.
const wholeExportRootMessage = `To scan everything, tick "Repair the whole export".`

// hasPaddedPathSegment reports whether any '/'-separated segment of p starts
// or ends with whitespace (including the whole string). Cleaning drops a
// trailing slash and with it the visible proof that "projects " was typed,
// silently retargeting the walk at a sibling object -- so padded segments are
// refused everywhere a path is taken as typed, not normalized away.
func hasPaddedPathSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == "" {
			continue
		}
		// TrimFunc walks RUNES, so a legal multi-byte name is judged by its
		// first and last code points, never by a stray continuation byte.
		if strings.TrimFunc(seg, unicode.IsSpace) != seg {
			return true
		}
	}
	return false
}

// checkScanRoot is the scan/preview/apply target guard: it names the folder to
// repair (a blank field is refused, never defaulted to the session root), runs
// the SHARED cmdflags userspace root guard (whole-server refusal, absolute
// path) so the GUI refuses exactly what the CLI refuses with the same words
// (design section 4: "the GUI calls the same code, not a weaker copy"), and
// refuses a whole-export root without the deliberate WholeExport confirmation.
// It returns the canonicalized (cleaned) root to walk, or a plain operator
// sentence. It issues no I/O.
func checkScanRoot(root, export string, wholeExport bool) (string, error) {
	if strings.TrimSpace(root) == "" {
		return "", errors.New("choose the folder to repair")
	}
	// REFUSE, never trim: a field that starts or ends with whitespace, or
	// holds a NAME that does ("/data/projects /" cleans to "/data/projects ",
	// a different object than "/data/projects"), used to be quietly rewritten
	// here while the UI sent it as typed. The walk must name exactly the
	// object the operator wrote, so any padded segment is refused with the
	// same plain sentence folder.mjs's instant check shows.
	if hasPaddedPathSegment(root) {
		return "", errors.New(paddedPathMessage)
	}
	if path.Clean(root) == "/" {
		return "", errors.New(wholeExportRootMessage)
	}
	clean, err := cmdflags.TargetForUserspace(root, export)
	if err != nil {
		switch {
		case errors.Is(err, cmdflags.ErrServerRootExport):
			return "", errors.New("this would repair the server itself, not a folder in an export; choose a folder under an export")
		case errors.Is(err, cmdflags.ErrTargetNotAbsolute):
			return "", errors.New("the folder must be an absolute server-side path")
		default:
			// A future narrowing of the shared guard: surface its own words
			// rather than mislabel them as one of the two known refusals.
			return "", err
		}
	}
	// An empty export counts as "/" for the whole-export comparison too: the
	// transport (nfs41.normalizeConfig) defaults it there, and the shared guard
	// above now refuses "/" against "" as the server root. Both root guards
	// must read the export the same way or the second one never fires.
	if export == "" {
		export = "/"
	}
	if path.Clean(clean) == path.Clean(export) && !wholeExport {
		return "", errors.New("repairing the whole export needs its own confirmation")
	}
	return clean, nil
}

// launchScan is StartScan's second half: argument checks and the claim. The
// claim goes into the scan state machine under scanMu; once scanCancel is set,
// CancelScan can pull the brake, so the goroutine starts with the bookkeeping
// already consistent. A successful claim assigns the scan its id.
func (a *App) launchScan(ctx context.Context, gen uint64, s sess, req ScanRequest, server, export string, auth *nfs41.AuthSys) (ScanStartResult, error) {
	yamlText := strings.TrimSpace(req.SpecYAML)
	if yamlText == "" {
		return ScanStartResult{}, errors.New("scan needs a spec: capture one in this window or load a spec file")
	}
	root, rerr := checkScanRoot(req.Root, export, req.WholeExport)
	if rerr != nil {
		return ScanStartResult{}, rerr
	}
	// Confirm the target on the server before claiming anything. The preflight
	// registration makes this slow StatDir visible to CancelScan without
	// pretending the scan already owns the running slot.
	preflight := &scanPreflightState{}
	a.scanMu.Lock()
	a.scanPreflight = preflight
	a.scanMu.Unlock()
	defer func() {
		a.scanMu.Lock()
		if a.scanPreflight == preflight {
			a.scanPreflight = nil
		}
		a.scanMu.Unlock()
	}()
	if err := s.StatDir(root); err != nil {
		// Cancel marks only preflight state; it cannot cause the server's
		// answer. A real StatDir error therefore wins over a pending cancel.
		// The claim-loop check below still refuses a start after a successful
		// StatDir followed by Cancel.
		switch {
		case errors.Is(err, speccapture.ErrDirMissing):
			return ScanStartResult{}, fmt.Errorf("The folder %s does not exist on the server.", root)
		case errors.Is(err, speccapture.ErrNotDir):
			return ScanStartResult{}, fmt.Errorf("%s is not a folder.", root)
		default:
			return ScanStartResult{}, a.handleSessionErr(s, err)
		}
	}
	var excludes []string
	for _, e := range req.Excludes {
		if s := strings.TrimSpace(e); s != "" {
			excludes = append(excludes, s)
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	sreq := scan.Request{
		Root:     root,
		SpecYAML: []byte(yamlText),
		Server:   server,
		Export:   export,
		Auth:     auth,
		Exclude:  excludes,
	}

	scanCtx, cancel := context.WithCancel(ctx)
	if scanLaunchHook != nil {
		scanLaunchHook()
	}
	a.scanMu.Lock()
	var rev uint64
	for {
		if preflight.cancelled {
			a.scanMu.Unlock()
			cancel()
			return ScanStartResult{}, errScanStartCancelled
		}
		if a.closing {
			a.scanMu.Unlock()
			cancel()
			return ScanStartResult{}, errAppClosing
		}
		if a.connGen.Load() != gen {
			// The connection moved since StartScan's snapshot: a Connect replaced
			// it, a Disconnect or shutdown tore it down, the idle tick detached
			// the expired session, or a session error detached it. Every
			// detacher bumps the generation under scanMu, exactly here, so a
			// launch either sees the idle slot it snapshotted or is refused; it
			// can never start against a session that is being closed.
			a.scanMu.Unlock()
			cancel()
			return ScanStartResult{}, errors.New("the connection changed while the scan was starting; connect again and retry")
		}
		if a.scanPhase == scanIdle {
			break
		}
		// The slot is busy. If the holder is FINISHING -- its completion event
		// fires before it releases, and that event is often exactly what
		// launched this call -- give it the bounded grace to release and then
		// re-validate every condition above, instead of refusing an operation
		// the finished one just authorized.
		if !a.waitForSlotIdleLocked() {
			if preflight.cancelled {
				// Cancel while the bounded wait ran in the background: the
				// folder check succeeded, but this launch may not claim the slot.
				a.scanMu.Unlock()
				cancel()
				return ScanStartResult{}, errScanStartCancelled
			}
			busy := a.busyErrLocked()
			a.scanMu.Unlock()
			cancel()
			return ScanStartResult{}, busy
		}
	}
	// A new scan invalidates the apply handshake: the gate it would unlock and
	// any preview issued against the old tree both describe a run this scan
	// supersedes (design section 4's invalidation rules). The revision bump is
	// that invalidation made countable: an operation that captured an earlier
	// revision may no longer publish a gate or an id.
	rev = a.bumpInputRevisionLocked()
	a.applyGate = nil
	a.applyPreview = nil
	a.scanSeq++
	id := a.scanSeq
	a.scanOp = opScan
	a.scanCancelRequested = false
	a.scanPhase = scanRunning
	a.scanCancel = cancel
	a.scanDone = make(chan struct{})
	a.scanMu.Unlock()

	operation := "scan"
	if req.Verify {
		operation = "verify"
	}
	a.addLog(fmt.Sprintf("%s: start id=%d root=%q", operation, id, root))
	go a.runScan(scanCtx, cancel, sreq, id, req.WholeExport, gen, rev, req.Verify)
	return ScanStartResult{ID: id}, nil
}

// waitForSlotIdleLocked implements the slotFinishGrace wait: the caller holds
// scanMu and has found the slot not idle. If the holder is finishing, release
// the lock, wait for its done channel (the same one CancelScan drains on),
// retake the lock and report true so the caller re-validates every condition of
// its claim; a busy-running holder or a timeout returns false without waiting,
// and the caller refuses as it always did.
func (a *App) waitForSlotIdleLocked() bool {
	if a.scanPhase != scanFinishing {
		return false
	}
	done := a.scanDone
	a.scanMu.Unlock()
	idle := done == nil
	if !idle {
		select {
		case <-done:
			idle = true
		case <-time.After(slotFinishGrace):
		}
	}
	a.scanMu.Lock()
	return idle
}

// runScan drives the engine to completion, persists the Report, and emits
// scan:done. It runs on its own goroutine and takes no App lock across any
// work: scanMu only for phase transitions, and emits need only emitMu.
// wholeExport is the scan's whole-export confirmation, recorded into the apply
// gate (if this scan sets one) so the preview/apply that follow inherit it.
// gen and rev are the connection generation and input revision captured at
// this scan's claim: the gate may be published only while BOTH still stand, so
// a scan superseded by a Connect/Disconnect/detach or invalidated by an input
// change cannot unlock Apply against a tree its result no longer describes.
func (a *App) runScan(ctx context.Context, cancel context.CancelFunc, sreq scan.Request, id uint64, wholeExport bool, gen, rev uint64, verify bool) {
	defer cancel()
	operation := "scan"
	if verify {
		operation = "verify"
	}
	lastProgress := int64(-1)

	progress := func(p run.Progress) {
		enumerated := p.Stats.Enumerated
		if lastProgress < 0 || enumerated/1000 != lastProgress/1000 {
			a.addLog(fmt.Sprintf("%s: progress id=%d enumerated=%d", operation, id, enumerated))
			lastProgress = enumerated
		}
		payload := ScanProgress{
			ID:         id,
			Enumerated: p.Stats.Enumerated,
			Excluded:   p.Stats.Excluded,
			Symlinks:   p.Stats.Symlinks,
			Errors:     p.Stats.Errors,
			ElapsedMs:  p.Elapsed.Milliseconds(),
		}
		a.emit("scan:progress", payload)
	}

	report, runErr := scanFn(ctx, sreq, progress, time.Now)

	// The engine returned; the verdict this scan will report is now fixed.
	// From here, CancelScan answers "scan is already finishing" instead of
	// pretending it can still stop something.
	a.scanMu.Lock()
	a.scanPhase = scanFinishing
	cancelRequested := a.scanCancelRequested
	a.scanMu.Unlock()

	// Never green after a cancel. The engine downgrades a run it saw cancelled
	// itself, but a cancel that landed after the engine produced a clean
	// (or any non-cancelled) report must not let that verdict through: this
	// scan was stopped by the operator, and that is the truth the UI shows.
	if (cancelRequested || ctx.Err() != nil) && report.Verdict != scan.VerdictCancelled && report.Verdict != scan.VerdictIncomplete {
		report.Complete = false
		report.Verdict = scan.VerdictCancelled
		report.Incomplete = append(report.Incomplete, cancelDowngradeReason)
	}

	errText := surfaceScanError(&report, runErr)
	result := "success"
	if runErr != nil {
		result = "failed"
	}
	a.addLog(fmt.Sprintf("%s: finish id=%d result=%s verdict=%s complete=%t enumerated=%d matched=%d mismatched=%d errors=%d",
		operation, id, result, report.Verdict, report.Complete, report.Counts.Enumerated,
		report.Counts.Matched, report.Counts.Mismatched, report.Counts.Errors))

	saveErr := ""
	if dir := scanStateDir(); dir == "" {
		saveErr = "no user configuration directory is available; the report was not saved"
	} else if err := saveScanReport(dir, report); err != nil {
		saveErr = err.Error()
	}

	// Decide the apply gate BEFORE announcing the verdict, so the moment a
	// frontend sees scan:done the gate already reflects it: ONLY a complete,
	// mismatched scan unlocks Apply (design section 4). Every other verdict --
	// all-match, nothing-compared, incomplete, cancelled, or a refused run --
	// clears the gate, so a partial result never carries a stale unlock forward.
	// A loaded last-scan.json never runs through here, so a stored report can
	// never unlock Apply (LastScan is read-only history). Set while the slot is
	// still held (finishing): a preview cannot claim it until this scan releases.
	// Publish only on this scan's own terms: its generation is still live (no
	// Connect/Disconnect/detach happened while the engine returned -- a swap
	// clears the gate under scanMu, and republishing here would hand the NEW
	// connection an unlock this scan earned), no cancel was pulled (a drained
	// CancelScan must not leave an unlock behind), and the input revision is
	// unchanged since the claim (an InvalidatePreview or newer scan means the
	// operator moved on). The scan's own slot can never have been taken: it is
	// released only after this point.
	a.scanMu.Lock()
	if a.connGen.Load() == gen && !a.scanCancelRequested && a.inputRevision == rev {
		a.applyGate = gateFromScan(id, &report, &sreq, wholeExport, gen)
		if a.applyGate != nil {
			a.bumpInputRevisionLocked()
		}
	}
	a.scanMu.Unlock()

	a.emit("scan:done", ScanDone{ID: id, Report: &report, Error: errText, SaveError: saveErr})

	// Release the one-scan-at-a-time claim only now, after the report is saved
	// and emitted: CancelScan/Disconnect drain on scanDone and a second scan
	// must never overlap the first's teardown.
	a.scanMu.Lock()
	a.scanCancel = nil
	a.scanOp = opNone
	a.scanPhase = scanIdle
	close(a.scanDone)
	a.scanDone = nil
	a.scanMu.Unlock()
}

// gateFromScan builds the in-memory apply gate a scan's finished Report
// authorises, or nil when the verdict does not. It runs under scanMu with the
// finishing scan's sreq (the frozen spec bytes, root, excludes and identity the
// scan actually used) so the gate binds the exact bytes, not a later frontend
// edit. Only VerdictMismatches AND Complete qualify.
func gateFromScan(id uint64, report *scan.Report, sreq *scan.Request, wholeExport bool, gen uint64) *applyGate {
	if report == nil || report.Verdict != scan.VerdictMismatches || !report.Complete {
		return nil
	}
	g := &applyGate{
		scanID:      id,
		specDigest:  specSHA256(sreq.SpecYAML),
		specYAML:    append([]byte(nil), sreq.SpecYAML...),
		root:        sreq.Root,
		wholeExport: wholeExport,
		excludes:    append([]string(nil), sreq.Exclude...),
		server:      sreq.Server,
		export:      sreq.Export,
		connGen:     gen,
		mismatched:  report.Counts.Mismatched,
		scannedAt:   report.FinishedAt,
	}
	if sreq.Auth != nil {
		g.hasAuth = true
		g.authUID = sreq.Auth.UID
		g.authGID = sreq.Auth.GID
	}
	return g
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

// CancelScan stops the running scan and does not return until the scan has
// fully unwound: the engine returned, the Report (whose verdict is "cancelled"
// or was downgraded to it) is saved, and scan:done has been emitted. So when
// CancelScan returns nil the UI is showing the cancelled report, never a
// "Cancelling" label followed by a green result. If the scan does not drain
// within scanCancelDrainTimeout, it reports that rather than claiming a stop
// it cannot prove.
func (a *App) CancelScan() error {
	return a.cancelScan(0, false, nil)
}

// CancelScanByID is the id-scoped frontend binding. A late reply for an old
// scan or preview returns errOperationFinished without touching the current
// operation; the exact current id then follows CancelScan's drain and refusal
// rules. A preflight has no id yet, so this binding refuses it rather than
// guessing which launch the caller meant. CancelScan remains for existing Go
// callers and retains the legacy unscoped preflight cancellation behavior.
func (a *App) CancelScanByID(id uint64) error {
	return a.cancelScan(id, true, nil)
}

// CancelScanForGeneration preserves legacy preflight cancellation only while
// gen still owns the connection. The generation check and every operation state
// change happen under one scanMu hold, so a queued old-generation call can
// never reach a scan, preview or Apply claimed by a newer connection.
func (a *App) CancelScanForGeneration(gen uint64) error {
	return a.cancelScan(0, false, &gen)
}

func (a *App) cancelScan(id uint64, byID bool, generation *uint64) error {
	a.scanMu.Lock()
	if generation != nil && a.connGen.Load() != *generation {
		a.scanMu.Unlock()
		return errOperationFinished
	}
	// Validate identity before inspecting the operation kind. In particular a
	// late cancel for an old preview must not even see the Apply refusal for a
	// newer writer: it gets "already finished" and changes no Apply state.
	if byID && (a.scanPhase == scanIdle || a.scanSeq != id) {
		a.scanMu.Unlock()
		return errOperationFinished
	}
	switch a.scanPhase {
	case scanIdle:
		if !byID && a.scanPreflight != nil {
			a.scanPreflight.cancelled = true
			a.scanMu.Unlock()
			return nil
		}
		a.scanMu.Unlock()
		return errNoScanRunning
	case scanFinishing:
		// A previous run's finishing report must not hide a newly registered
		// folder check. Only the no-ID paths may cancel that preflight; by-ID
		// retains its finishing refusal, just like an idle slot with no preflight.
		if !byID && a.scanPreflight != nil {
			a.scanPreflight.cancelled = true
			a.scanMu.Unlock()
			return nil
		}
		a.scanMu.Unlock()
		return errScanFinishing
	}
	// An apply cannot be stopped in this version: the engine has no bounded
	// stop yet (a cancel stops new file batches but the walk keeps repairing
	// directories), so offering Stop here would be a lie (design section 7). A
	// running scan or preview is cancellable and falls through.
	if a.scanOp == opApply {
		a.scanMu.Unlock()
		return errStopNotDuringApply
	}
	cancel := a.scanCancel
	done := a.scanDone
	id = a.scanSeq
	op := a.scanOp
	a.scanCancelRequested = true
	a.scanMu.Unlock()

	if cancel != nil {
		cancel()
	}
	operation := "scan"
	if op == opPreview {
		operation = "preview"
	}
	a.addLog(fmt.Sprintf("%s: cancel requested id=%d", operation, id))
	return drainScan(done)
}

// stopScanAndDrain is Disconnect/shutdown's version: cancel a running scan if
// there is one and wait the same way, but with no opinion when no scan is
// running. Callers must hold no App lock -- the wait must not serialize behind
// (or ahead of) session traffic.
func (a *App) stopScanAndDrain() error {
	a.scanMu.Lock()
	if a.scanPhase == scanIdle {
		a.scanMu.Unlock()
		return nil
	}
	// An apply cannot be cancelled in this version, and its owner (Disconnect)
	// refuses earlier, so this path only sees an apply during shutdown. This
	// helper returns promptly for it (its own contract: never park a caller on
	// a writer); shutdown's wait for the active writer is separate, bounded,
	// and lives in app.go's shutdown (activeApplyDone + shutdownWriterGrace).
	if a.scanOp == opApply {
		a.scanMu.Unlock()
		return nil
	}
	cancel := a.scanCancel
	done := a.scanDone
	id := a.scanSeq
	op := a.scanOp
	a.scanCancelRequested = true
	a.scanMu.Unlock()

	if cancel != nil {
		cancel()
	}
	operation := "scan"
	if op == opPreview {
		operation = "preview"
	}
	a.addLog(fmt.Sprintf("%s: cancel requested id=%d", operation, id))
	return drainScan(done)
}

// activeApplyDone returns the drain channel of an apply that currently owns
// the slot, or nil when no apply is running. shutdown waits on it (bounded,
// off-lock): an apply mid-write must finish before the process goes away if
// waiting is possible at all.
func (a *App) activeApplyDone() chan struct{} {
	a.scanMu.Lock()
	defer a.scanMu.Unlock()
	if a.scanPhase != scanIdle && a.scanOp == opApply {
		return a.scanDone
	}
	return nil
}

// capturedScan is the scan slot's identity at one point in time: the id of the
// scan that owned it then, plus the handles needed to stop exactly that scan.
// Connect captures it together with its connection claim, so its teardown can
// never reach a scan a newer connection launched.
type capturedScan struct {
	id     uint64
	cancel context.CancelFunc
	done   chan struct{}
}

// stopCapturedScan is stopScanAndDrain for a scan someone captured earlier: it
// cancels and drains c only while c still owns the slot. If the slot is idle or
// holds a different scan, that scan belongs to somebody else's connection and
// this returns nil without touching it. Callers hold no App lock.
func (a *App) stopCapturedScan(c *capturedScan) error {
	if c == nil {
		return nil
	}
	a.scanMu.Lock()
	// Both the id and the drain channel must match: each claim mints a fresh
	// channel, so together they say "still the very same scan".
	if a.scanPhase == scanIdle || a.scanSeq != c.id || a.scanDone != c.done {
		a.scanMu.Unlock()
		return nil
	}
	cancel := a.scanCancel
	done := a.scanDone
	id := a.scanSeq
	op := a.scanOp
	a.scanCancelRequested = true
	a.scanMu.Unlock()

	if cancel != nil {
		cancel()
	}
	operation := "scan"
	if op == opPreview {
		operation = "preview"
	}
	a.addLog(fmt.Sprintf("%s: cancel requested id=%d", operation, id))
	return drainScan(done)
}

// drainScan waits for the scan goroutine to finish saving and emitting. done
// is nil only if the scan released its claim between reading the phase and
// reading the channel, which means it drained: nil returns success.
func drainScan(done chan struct{}) error {
	if done == nil {
		return nil
	}
	select {
	case <-done:
		return nil
	case <-time.After(scanCancelDrainTimeout):
		return fmt.Errorf("scan did not stop within %s", scanCancelDrainTimeout)
	}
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

// scanActive reports whether a scan owns the slot (running or finishing).
// Takes scanMu; callers must hold no other App lock.
func (a *App) scanActive() bool {
	a.scanMu.Lock()
	defer a.scanMu.Unlock()
	return a.scanPhase != scanIdle
}

// ChooseSpec opens a spec file and returns its YAML text for StartScan. It
// parses the file first so a bad spec is a dialog error, not a scan that dies
// after launch. An empty Path means the dialog was cancelled. The dialog and
// the file read run with no App lock held: a modal dialog can sit open for
// minutes, and a scan that wants to report progress meanwhile must not care.
func (a *App) ChooseSpec() (SpecFileResult, error) {
	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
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
