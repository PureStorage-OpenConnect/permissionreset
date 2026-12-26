// Apply actions: the GUI's preview (dry run) and apply (write) steps, the
// second half of the linear flow after a scan. The engine work lives entirely
// in internal/repair (a thin wrapper over run.Run); nothing here walks or
// matches or writes the tree itself. This file owns the SAFETY binding around
// that engine: an apply may only run when a complete mismatched scan authorized
// it (the gate), a dry run minted a one-time preview id bound to that exact
// scan/spec/connection, and the operator checked both recovery boxes.
//
// Preview and apply SHARE the one operation slot with scan (see scan.go): they
// run scanPhase/scanOp under scanMu exactly like a scan does, so at most one
// operation is live at a time and the existing Connect/Disconnect/idle-tick/
// window-close reasoning extends unchanged. Lock order is still a.mu -> scanMu,
// never the reverse, and no binding holds a.mu across repairFn.
//
// The apply is additionally fenced CROSS-PROCESS by a file lock
// (internal/filelock) in a MACHINE-WIDE directory, so two build-spec windows
// on one machine -- any user -- cannot both write. That lock is taken BEFORE
// the slot is claimed and released only when the apply goroutine ends, and it
// is deliberately the outermost guard: a contended lock must refuse without
// burning the preview id. There is NO per-user fallback: if the machine-wide
// lock cannot be verified, the apply refuses ("machine-wide exclusion could
// not be verified: <why>"), because the confirm screen promises the operator
// machine-wide exclusion and a narrower lock would be a silent lie about it.

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/filelock"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/repair"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/run"
)

// opKind names which operation currently owns the single slot. It is the peer
// of scanPhase (running/finishing): Phase says "something is in flight", opKind
// says "what", which is the fact Cancel/Connect/Disconnect/close-block all need.
type opKind int

const (
	opNone    opKind = iota // slot idle
	opScan                  // scan.Scan in flight
	opPreview               // repair.Run preview in flight
	opApply                 // repair.Run apply in flight
)

// repairFn is the seam over repair.Run so tests can inject the engine's shape
// without a server. Production leaves it bound to the real engine (scan.go owns
// the matching scanFn seam for the scan path).
var repairFn = repair.Run

// saveApplyReport is the seam over repair.SaveReport: the persisted last-apply
// report is the second half of an apply, and a test needs to watch it.
var saveApplyReport = repair.SaveReport

// previewTTL bounds how long a minted preview id stays valid. A var so tests
// shrink it. Design section 7: a preview is a point-in-time authorization, not
// a standing permission.
var previewTTL = 15 * time.Minute

// applyLockFile is the cross-process writer lock's name. It lives ONLY in the
// MACHINE-wide lock directory (see applyMachineLockDir) so every GUI user on
// the box contends on one file. The per-user fallback was removed: a lock
// that excludes only this user's other windows cannot support the exclusion
// the confirm screen states, so an unverifiable machine-wide lock refuses the
// apply instead of quietly narrowing it.
const applyLockFile = ".permissionreset-apply.lock"

// applyMachineLockDir names the machine-wide lock directory: Windows
// %ProgramData%\permissionreset, unix /var/tmp (world-writable-with-sticky on
// every unix; the lock file itself is created 0666 so all users can open and
// contend on it). An error -- or a lock that cannot be opened or verified --
// fails the apply closed; see defaultAcquireApplyLock. A package var so tests
// can redirect or refuse it.
var applyMachineLockDir = defaultApplyMachineLockDir

func defaultApplyMachineLockDir() (string, error) {
	if runtime.GOOS == "windows" {
		pd := os.Getenv("ProgramData")
		if pd == "" {
			return "", errors.New("the ProgramData environment variable is not set")
		}
		return filepath.Join(pd, "permissionreset"), nil
	}
	return "/var/tmp", nil
}

// errLockUnverifiedPrefix heads every lock refusal that is NOT contention.
// The operator must see plainly that the machine-wide exclusion the confirm
// screen promised could not be verified, and why.
const errLockUnverifiedPrefix = "machine-wide exclusion could not be verified"

// lockUnverified wraps a non-contention lock failure in the refusal sentence.
func lockUnverified(cause error) error {
	return fmt.Errorf("%s: %w", errLockUnverifiedPrefix, cause)
}

// acquireApplyLock is the seam over the cross-process writer lock. It returns
// a release func (nil-safe) and an error; an error wrapping filelock.ErrLocked
// is mapped to errApplyLockBusy so the GUI says the machine is busy, not the
// errno. EVERY other failure -- an unusable machine directory, a permission
// refusal on the lock file, a symlink or non-regular file at its path, a
// refusing lock primitive -- fails closed as a refusal wrapped in
// errLockUnverifiedPrefix; there is no per-user fallback. A test replaces it
// to force contention and to observe acquire/release.
var acquireApplyLock = defaultAcquireApplyLock

// defaultAcquireApplyLock takes ONLY the machine-wide lock. The old per-user
// fallback is gone on purpose: a per-user lock excludes this user's other
// windows while the success it enables reads like machine-wide exclusion, and
// the confirm screen's other-client disclosure leans on that exclusion being
// what it says. Better no write than a wrongly-unlocked write.
func defaultAcquireApplyLock() (func() error, error) {
	dir, err := applyMachineLockDir()
	if err != nil {
		return nil, lockUnverified(err)
	}
	release, lerr := lockInDir(dir, 0o777)
	if lerr != nil {
		if errors.Is(lerr, errApplyLockBusy) {
			// Genuine machine-wide contention: another user's apply is
			// writing. That is a refusal, never a reason to do anything else.
			return nil, lerr
		}
		return nil, lockUnverified(lerr)
	}
	return release, nil
}

// lockInDir ensures dir, opens the lock file WITHOUT following symlinks and
// creating only via O_CREAT|O_EXCL (see openApplyLock for the platform rules:
// the 0666 chmod belongs ONLY to a file this process just created; an
// existing file opens O_RDWR without O_CREAT and its mode is left exactly as
// it is), verifies via Stat ON THE OPENED HANDLE that the lock is a regular
// file (the handle's identity, not a path re-stat that could name something
// else by then), and takes the non-blocking lock on that handle.
func lockInDir(dir string, dirMode os.FileMode) (func() error, error) {
	if dir == "" {
		return nil, errors.New("no directory is available to hold the apply lock")
	}
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, applyLockFile)
	f, err := openApplyLock(path)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("the apply lock path %s is not a regular file", path)
	}
	l, err := filelock.TryLockFile(f)
	if err != nil {
		_ = f.Close()
		if errors.Is(err, filelock.ErrLocked) {
			return nil, errApplyLockBusy
		}
		return nil, err
	}
	return l.Close, nil
}

var (
	// errApplyLockBusy refuses an apply that another permissionreset process
	// already holds the writer lock for.
	errApplyLockBusy = errors.New("another permissionreset apply is running on this machine")
	// errPreviewInvalid is the single answer for every unusable preview id --
	// unknown, already used, expired, or invalidated by a new scan / reconnect /
	// Disconnect -- so the frontend never learns WHICH, only that it must
	// preview again (design section 4: a downstream result is thrown away).
	errPreviewInvalid = errors.New("this preview is no longer valid: preview again")
	// errNoPreviewGate refuses a preview when no scan authorized one.
	errNoPreviewGate = errors.New("scan first: only a complete scan that finds differences can be previewed")
	// errGateStale refuses a preview whose authorizing scan belongs to a
	// connection that has since moved (a new scan claim clears the gate before
	// this fires; this catches a generation change the gate was never cleared for).
	errGateStale = errors.New("the connection changed after the scan; scan again before previewing")
	// errAcksRequired refuses an apply without both recovery acknowledgements.
	errAcksRequired = errors.New("confirm both acknowledgements before applying: a verified recovery point for this file system, and a canary you ran and checked from a client")
	// errWholeExportAck refuses a whole-export apply without its own extra ack.
	errWholeExportAck = errors.New("this repairs the whole export; tick the whole-export confirmation to continue")
)

// busyErrLocked names the operation currently holding the slot. Caller holds
// scanMu and has established the slot is not idle.
func (a *App) busyErrLocked() error {
	switch a.scanOp {
	case opPreview:
		return errors.New("a preview is already running; wait for it or cancel it")
	case opApply:
		return errors.New("an apply is already running; wait for it to finish")
	default:
		// opScan, and opNone from a legacy poked state, both read as a scan.
		return errScanRunning
	}
}

// gateLocked returns the apply gate if one is present and bound to the live
// connection generation, or a refusal. Caller holds scanMu.
func (a *App) gateLocked(gen uint64) (*applyGate, error) {
	if a.applyGate == nil {
		return nil, errNoPreviewGate
	}
	if a.applyGate.connGen != gen {
		return nil, errGateStale
	}
	return a.applyGate, nil
}

// applyGate is the in-memory record that a complete mismatched scan authorized
// an apply, and the exact bytes/identity it authorized against. It lives under
// scanMu and NEVER comes from a persisted report -- last-scan.json is history,
// not authorization (design section 4).
type applyGate struct {
	scanID      uint64
	specDigest  string // sha256 of the frozen spec bytes
	specYAML    []byte
	root        string
	wholeExport bool
	excludes    []string
	server      string
	export      string
	// auth fingerprint: uid/gid ONLY, for identity display and a weak
	// cross-check. The secret credential never lives here; the apply rebuilds
	// its transport from the live connection's Auth, which is only reachable
	// while connGen still matches.
	hasAuth bool
	authUID uint32
	authGID uint32
	connGen uint64
	// display fields for "differed at last scan".
	mismatched int64
	scannedAt  time.Time
}

// pendingPreview is the single outstanding preview id an apply may consume. It
// is bound to the gate's scan id and spec digest, so a new gate (a new scan)
// invalidates an old id without any extra bookkeeping. Lives under scanMu; only
// one is ever held (a new preview replaces the old).
type pendingPreview struct {
	id          string // 128-bit crypto/rand hex
	scanID      uint64
	specDigest  string
	specYAML    []byte
	root        string
	excludes    []string
	wholeExport bool
	server      string
	export      string
	connGen     uint64
	report      *repair.Report
	expiresAt   time.Time
	mismatched  int64
	scannedAt   time.Time
}

// PreviewRequest is the frontend's preview form. It carries NO spec, root, or
// excludes: those are frozen in the gate the scan produced. WholeExport is the
// preview-time confirmation for a whole-export gate.
type PreviewRequest struct {
	WholeExport bool `json:"wholeExport"`
}

// PreviewStartResult is PreviewApply's synchronous payload: the numeric id of
// the preview just launched (from the shared scanSeq, so it is distinguishable
// from scan ids in the same event stream). The real result -- a preview report,
// the one-time preview id, and the "differed at last scan" line -- arrives on
// the apply:preview-done event carrying this id.
type PreviewStartResult struct {
	ID uint64 `json:"id"`
}

// DifferedAtScan is the "differed at last scan" line: the gate scan's mismatch
// count and when it finished. It is NOT the preview's candidate count -- the
// design keeps those two numbers on separate lines because they mean different
// things (candidates is an upper bound on writes; this is what the scan saw).
type DifferedAtScan struct {
	Mismatched int64     `json:"mismatched"`
	At         time.Time `json:"at"`
}

// PreviewProgress mirrors ScanProgress for the preview's walk. ID is the
// launching preview's id.
type PreviewProgress struct {
	ID         uint64 `json:"id"`
	Enumerated int64  `json:"enumerated"`
	Excluded   int64  `json:"excluded"`
	Symlinks   int64  `json:"symlinks"`
	Errors     int64  `json:"errors"`
	ElapsedMs  int64  `json:"elapsedMs"`
}

// PreviewDone is the apply:preview-done payload. PreviewID is the one-time id to
// hand StartApply; it is "" when the preview did not finish usable (an error or
// an incomplete read), in which case Error carries the reason and no apply can
// run. DifferedAtLastScan is present on a usable preview. ID is the launch id.
// ExpiresAt is the BACKEND's deadline for the minted id (zero when no id was
// issued): the frontend must read the expiry from this frozen instant rather
// than re-deriving its own copy of the TTL, which drifts whenever the backend's
// previewTTL changes. Excludes carries the preview's frozen exclude patterns
// (its root/server/export ride inside Report) so the Confirm screen can render
// the authorized scope from the backend's data, never from the editable form.
type PreviewDone struct {
	ID                 uint64          `json:"id"`
	PreviewID          string          `json:"previewId,omitempty"`
	Report             *repair.Report  `json:"report"`
	DifferedAtLastScan *DifferedAtScan `json:"differedAtLastScan,omitempty"`
	Error              string          `json:"error,omitempty"`
	ExpiresAt          time.Time       `json:"expiresAt"`
	Excludes           []string        `json:"excludes,omitempty"`
}

// ApplyRequest is StartApply's whole input: the single-use preview id plus three
// acknowledgements. It carries NO spec, root, or options -- everything the write
// uses comes from the preview the id names (design section 7: nothing can be
// swapped after the operator read it).
type ApplyRequest struct {
	PreviewID      string `json:"previewId"`
	AckRecovery    bool   `json:"ackRecovery"`
	AckCanary      bool   `json:"ackCanary"`
	AckWholeExport bool   `json:"ackWholeExport"`
}

// ApplyStartResult is StartApply's synchronous payload: the apply's id (from the
// shared scanSeq). Progress and result arrive on apply:progress / apply:done.
type ApplyStartResult struct {
	ID uint64 `json:"id"`
}

// ApplyProgress mirrors ScanProgress for the apply's walk. ID is the launching
// apply's id.
type ApplyProgress struct {
	ID         uint64 `json:"id"`
	Enumerated int64  `json:"enumerated"`
	Excluded   int64  `json:"excluded"`
	Symlinks   int64  `json:"symlinks"`
	Errors     int64  `json:"errors"`
	ElapsedMs  int64  `json:"elapsedMs"`
}

// ApplyDone is the apply:done payload: the repair report, a run error the report
// does not already speak for, and a save error (the apply still wrote; only the
// restart view is lost). ID is the launching apply's id.
type ApplyDone struct {
	ID        uint64         `json:"id"`
	Report    *repair.Report `json:"report"`
	Error     string         `json:"error,omitempty"`
	SaveError string         `json:"saveError,omitempty"`
}

// ApplyReportResult is LastApply's outcome. Historical is always true for a
// persisted report: a loaded apply never unlocks anything.
type ApplyReportResult struct {
	Found      bool           `json:"found"`
	Historical bool           `json:"historical"`
	Report     *repair.Report `json:"report,omitempty"`
}

// specSHA256 is the digest the gate binds a preview/apply pair to: the hash of
// the exact frozen spec bytes, matching repair.Report.SpecSHA256 so the preview
// and the apply provably ran the same spec.
func specSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// newPreviewID mints the 128-bit single-use preview id. crypto/rand.Read does
// not return an error on supported Go (it panics rather than fail), so its
// result is used unconditionally.
func newPreviewID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// PreviewApply launches one dry-run preview over the gate's frozen spec and
// folder and returns immediately with the preview's id; the report and the
// one-time apply id arrive on the apply:preview-done event. It requires a live
// session, a gate that a complete mismatched scan set, and a connection that has
// not moved since. It runs no engine call for a spec or root the caller supplies
// -- the frontend supplies only the whole-export confirmation.
func (a *App) PreviewApply(req PreviewRequest) (PreviewStartResult, error) {
	a.mu.Lock()
	s := a.sess
	ctx := a.ctx
	gen := a.connGen.Load()
	server, export, auth := a.connServer, a.connExport, a.connAuth
	a.mu.Unlock()
	if s == nil {
		return PreviewStartResult{}, errNoSession
	}
	if ctx == nil {
		ctx = context.Background()
	}

	scanCtx, cancel := context.WithCancel(ctx)
	a.scanMu.Lock()
	var g applyGate
	var rev uint64
	for {
		if a.closing {
			a.scanMu.Unlock()
			cancel()
			return PreviewStartResult{}, errAppClosing
		}
		gate, gerr := a.gateLocked(gen)
		if gerr != nil {
			a.scanMu.Unlock()
			cancel()
			return PreviewStartResult{}, gerr
		}
		if a.scanPhase == scanIdle {
			g = *gate // snapshot the frozen fields for the goroutine; the gate stays
			break
		}
		// A finishing scan emits scan:done before it releases the slot, and
		// that event is often what clicked Preview: give it the bounded grace
		// and re-validate rather than refuse an authorized preview.
		if !a.waitForSlotIdleLocked() {
			busy := a.busyErrLocked()
			a.scanMu.Unlock()
			cancel()
			return PreviewStartResult{}, busy
		}
	}
	// The preview captures (does not bump) the input revision: a new scan
	// claim or an InvalidatePreview while this dry run walks raises the counter,
	// and runPreview's store re-check refuses to mint an id into a handshake the
	// operator has already moved past.
	rev = a.inputRevision
	// Claiming the slot for a NEW preview invalidates the outstanding id from
	// the previous one, in this same critical section. A replacement preview
	// that then FAILS or is cancelled mints no id and stores none -- without
	// this clear the first preview's id would still sit in the slot and remain
	// applyable behind a screen the operator left on a failed second preview.
	a.applyPreview = nil
	a.scanSeq++
	id := a.scanSeq
	a.scanOp = opPreview
	a.scanPhase = scanRunning
	a.scanCancelRequested = false
	a.scanCancel = cancel
	a.scanDone = make(chan struct{})
	a.scanMu.Unlock()

	go a.runPreview(scanCtx, cancel, g, id, server, export, auth, req.WholeExport, rev)
	return PreviewStartResult{ID: id}, nil
}

// runPreview drives the dry run, mints the one-time id on a usable result,
// emits apply:preview-progress / apply:preview-done, and releases the slot. It
// takes no App lock across repairFn (scanMu only for phase transitions).
// rev is the input revision captured at this preview's claim; an id may be
// minted and stored only while it still stands (see PreviewApply).
func (a *App) runPreview(ctx context.Context, cancel context.CancelFunc, g applyGate, id uint64, server, export string, auth *nfs41.AuthSys, wholeExport bool, rev uint64) {
	defer cancel()
	a.addLog(fmt.Sprintf("preview: start id=%d root=%q", id, g.root))

	progress := func(p run.Progress) {
		a.emit("apply:preview-progress", PreviewProgress{
			ID:         id,
			Enumerated: p.Stats.Enumerated,
			Excluded:   p.Stats.Excluded,
			Symlinks:   p.Stats.Symlinks,
			Errors:     p.Stats.Errors,
			ElapsedMs:  p.Elapsed.Milliseconds(),
		})
	}

	rep := repair.Request{
		Root:        g.root,
		SpecYAML:    g.specYAML,
		Server:      server,
		Export:      export,
		Auth:        auth,
		Exclude:     g.excludes,
		Mode:        repair.ModePreview,
		WholeExport: wholeExport,
	}
	report, runErr := repairFn(ctx, rep, progress, time.Now)
	result := "success"
	if runErr != nil {
		result = "failed"
	}
	a.addLog(fmt.Sprintf("preview: finish id=%d result=%s verdict=%s complete=%t enumerated=%d candidates=%d failed=%d errors=%d",
		id, result, report.Verdict, report.Complete, report.Counts.Enumerated,
		report.Counts.Candidates, report.Counts.Failed, report.Counts.Errors))

	// The finishing transition is the last honest moment to ask whether this
	// preview may still authorize anything. A CancelScan can land AFTER the
	// engine returned a clean report and BEFORE this line -- the operator
	// stopped this run, and no minted id may outlive that fact -- so re-check,
	// under scanMu, the cancel flag, the context, the connection generation
	// and the input revision. All must be clean for an id.
	a.scanMu.Lock()
	a.scanPhase = scanFinishing
	cancelRequested := a.scanCancelRequested
	ctxClean := ctx.Err() == nil
	genClean := a.connGen.Load() == g.connGen
	revClean := a.inputRevision == rev
	a.scanMu.Unlock()

	// A preview authorizes an apply only when it ran clean and saw the whole
	// tree, on the exact spec the gate froze, on the connection and handshake
	// it was launched against. Anything less -- a run error, an incomplete
	// read, spec bytes that no longer hash to the gate's digest, or a
	// cancel/disconnect/invalidate that landed while the engine returned --
	// yields no id, so StartApply cannot be reached against an unproven tree.
	errText := surfaceRepairError(&report, runErr)
	var previewID string
	var differed *DifferedAtScan
	var expiresAt time.Time     // the minted id's backend deadline; zero with no id
	var frozenExcludes []string // the id's frozen scope, for the Confirm screen
	if runErr == nil && report.Complete && report.SpecSHA256 == g.specDigest && !cancelRequested && ctxClean && genClean && revClean {
		newID := newPreviewID()
		pend := &pendingPreview{
			id:          newID,
			scanID:      g.scanID,
			specDigest:  g.specDigest,
			specYAML:    append([]byte(nil), g.specYAML...),
			root:        g.root,
			excludes:    append([]string(nil), g.excludes...),
			wholeExport: g.wholeExport,
			server:      server,
			export:      export,
			connGen:     g.connGen,
			report:      &report,
			expiresAt:   time.Now().Add(previewTTL),
			mismatched:  g.mismatched,
			scannedAt:   g.scannedAt,
		}
		a.scanMu.Lock()
		// Store only while THIS preview still owns the slot and every
		// condition still holds at the storing instant; the emitted event
		// carries the id only when it is genuinely stored, never a minted-
		// then-rejected one.
		stored := a.scanOp == opPreview && a.scanPhase == scanFinishing &&
			a.connGen.Load() == g.connGen && !a.scanCancelRequested &&
			ctx.Err() == nil && a.inputRevision == rev
		if stored {
			a.applyPreview = pend
		}
		a.scanMu.Unlock()
		if stored {
			previewID = newID
			differed = &DifferedAtScan{Mismatched: g.mismatched, At: g.scannedAt}
			expiresAt = pend.expiresAt
			frozenExcludes = append([]string(nil), pend.excludes...)
		}
	}
	if previewID == "" && errText == "" && (cancelRequested || !ctxClean) {
		errText = "the preview was cancelled before its apply id was issued"
	}

	a.emit("apply:preview-done", PreviewDone{ID: id, PreviewID: previewID, Report: &report, DifferedAtLastScan: differed, Error: errText, ExpiresAt: expiresAt, Excludes: frozenExcludes})

	a.scanMu.Lock()
	a.scanCancel = nil
	a.scanPhase = scanIdle
	a.scanOp = opNone
	close(a.scanDone)
	a.scanDone = nil
	a.scanMu.Unlock()
}

// StartApply consumes a preview id and launches the real write. It validates
// EVERYTHING first (both recovery acks, the live session, the cross-process
// writer lock, the preview's freshness and binding, and slot availability) and
// only then consumes the id atomically under scanMu -- so a refusal for any
// reason leaves the preview untouched and a later call with the same id is
// still a clean "preview again". The write itself runs repair.Run(ModeApply) in
// a goroutine with everything sourced from the preview/gate, never the request.
func (a *App) StartApply(req ApplyRequest) (ApplyStartResult, error) {
	// Stateless ack gate first: nothing is read or locked until both boxes are
	// checked. (The whole-export ack needs the preview to know the root, so it
	// is checked just below.)
	if !req.AckRecovery || !req.AckCanary {
		return ApplyStartResult{}, errAcksRequired
	}

	a.mu.Lock()
	s := a.sess
	ctx := a.ctx
	gen := a.connGen.Load()
	server, export, auth := a.connServer, a.connExport, a.connAuth
	a.mu.Unlock()
	if s == nil {
		return ApplyStartResult{}, errNoSession
	}
	if ctx == nil {
		ctx = context.Background()
	}

	// Acquire the cross-process writer lock BEFORE touching App state, so a
	// contended lock never burns the single-use id. There is no fallback path:
	// any non-contention failure here is the fail-closed refusal it returns.
	release, lerr := acquireApplyLock()
	if lerr != nil {
		return ApplyStartResult{}, lerr
	}

	scanCtx, cancel := context.WithCancel(ctx)
	a.scanMu.Lock()
	var p pendingPreview
	for {
		if a.closing {
			a.scanMu.Unlock()
			cancel()
			_ = release()
			return ApplyStartResult{}, errAppClosing
		}
		pend, perr := a.peekPreviewLocked(req.PreviewID, gen)
		if perr != nil {
			a.scanMu.Unlock()
			cancel()
			_ = release()
			return ApplyStartResult{}, perr
		}
		if pend.wholeExport && !req.AckWholeExport {
			a.scanMu.Unlock()
			cancel()
			_ = release()
			return ApplyStartResult{}, errWholeExportAck
		}
		// Re-check the connection generation here, in the same critical
		// section as the claim and right after the peek: the session may have
		// detached (generation bumped, handshake cleared) while this call was
		// acquiring the writer lock, and a write must never launch on a
		// connection that is already gone.
		if a.connGen.Load() != gen {
			a.scanMu.Unlock()
			cancel()
			_ = release()
			return ApplyStartResult{}, errPreviewInvalid
		}
		if a.scanPhase == scanIdle {
			p = *pend
			break
		}
		// The slot holder is finishing -- possibly the very preview whose done
		// event launched this apply. Wait the bounded grace and re-run every
		// check above (the finishing preview may have stored the id this call
		// is about to use) instead of refusing on a stale view.
		if !a.waitForSlotIdleLocked() {
			busy := a.busyErrLocked()
			a.scanMu.Unlock()
			cancel()
			_ = release()
			return ApplyStartResult{}, busy
		}
	}
	// All checks passed: consume the id (delete it -- single use) and claim the
	// slot. Copy the preview's bound data before clearing the pointer.
	a.applyPreview = nil
	a.scanSeq++
	id := a.scanSeq
	a.scanOp = opApply
	a.scanPhase = scanRunning
	a.scanCancelRequested = false
	a.scanCancel = cancel
	a.scanDone = make(chan struct{})
	a.scanMu.Unlock()

	go a.runApply(scanCtx, cancel, p, id, server, export, auth, release)
	return ApplyStartResult{ID: id}, nil
}

// peekPreviewLocked validates that id names a live, unexpired preview bound to
// the current gate and generation. It does NOT consume it (the caller deletes it
// only after also clearing the whole-export ack and the slot check, so a refusal
// for those reasons leaves the id reusable). Caller holds scanMu.
func (a *App) peekPreviewLocked(id string, gen uint64) (*pendingPreview, error) {
	p := a.applyPreview
	if id == "" || p == nil || p.id != id {
		return nil, errPreviewInvalid
	}
	if time.Now().After(p.expiresAt) {
		return nil, errPreviewInvalid
	}
	if p.connGen != gen || a.connGen.Load() != gen {
		return nil, errPreviewInvalid
	}
	gate, err := a.gateLocked(gen)
	if err != nil || p.scanID != gate.scanID || p.specDigest != gate.specDigest {
		// Any gate problem -- cleared, stale, or a different scan/spec than the
		// preview bound to -- invalidates the id the same way.
		return nil, errPreviewInvalid
	}
	return p, nil
}

// runApply drives the write to completion, persists the report, emits
// apply:progress / apply:done, releases the slot and the writer lock, and clears
// the gate so a second Apply needs a fresh scan and preview. It takes no App
// lock across repairFn.
func (a *App) runApply(ctx context.Context, cancel context.CancelFunc, p pendingPreview, id uint64, server, export string, auth *nfs41.AuthSys, releaseLock func() error) {
	defer cancel()
	a.addLog(fmt.Sprintf("apply: start id=%d root=%q", id, p.root))
	// The writer lock is released exactly when the apply goroutine ends -- defer
	// ordering puts it last, after the slot is closed and the report saved.
	defer func() { _ = releaseLock() }()

	progress := func(pr run.Progress) {
		a.emit("apply:progress", ApplyProgress{
			ID:         id,
			Enumerated: pr.Stats.Enumerated,
			Excluded:   pr.Stats.Excluded,
			Symlinks:   pr.Stats.Symlinks,
			Errors:     pr.Stats.Errors,
			ElapsedMs:  pr.Elapsed.Milliseconds(),
		})
	}

	rep := repair.Request{
		Root:        p.root,
		SpecYAML:    p.specYAML,
		Server:      server,
		Export:      export,
		Auth:        auth,
		Exclude:     p.excludes,
		Mode:        repair.ModeApply,
		WholeExport: p.wholeExport,
	}
	report, runErr := repairFn(ctx, rep, progress, time.Now)
	result := "success"
	if runErr != nil {
		result = "failed"
	}
	a.addLog(fmt.Sprintf("apply: finish id=%d result=%s verdict=%s complete=%t enumerated=%d candidates=%d written=%d failed=%d errors=%d",
		id, result, report.Verdict, report.Complete, report.Counts.Enumerated,
		report.Counts.Candidates, report.Counts.Written, report.Counts.Failed, report.Counts.Errors))

	a.scanMu.Lock()
	a.scanPhase = scanFinishing
	a.scanMu.Unlock()

	errText := surfaceRepairError(&report, runErr)
	saveErr := ""
	if dir := scanStateDir(); dir == "" {
		saveErr = "no user configuration directory is available; the report was not saved"
	} else if err := saveApplyReport(dir, report); err != nil {
		saveErr = err.Error()
	}

	a.emit("apply:done", ApplyDone{ID: id, Report: &report, Error: errText, SaveError: saveErr})

	// Release the slot and clear the gate: an apply consumes the authorization
	// it was built on, so a second Apply cannot reuse the old scan+preview.
	// The clear is a gate change: bump the revision so an in-flight operation
	// that captured the old handshake cannot publish into it.
	a.scanMu.Lock()
	a.bumpInputRevisionLocked()
	a.scanCancel = nil
	a.scanPhase = scanIdle
	a.scanOp = opNone
	a.applyGate = nil
	close(a.scanDone)
	a.scanDone = nil
	a.scanMu.Unlock()
}

// surfaceRepairError returns the run error text to show beside a Report when the
// Report would otherwise hide it -- a pre-walk guard refusal or a spec-parse
// failure, which arrive as an empty verdict with no counts. A run that reached
// the tree and errored is already spoken for by Verdict / Incomplete, so it
// returns "" (mirrors scan.go's surfaceScanError).
func surfaceRepairError(report *repair.Report, runErr error) string {
	if runErr == nil {
		return ""
	}
	if report.Verdict == "" && !report.Complete {
		return runErr.Error()
	}
	return ""
}

// LastApply loads the persisted last-apply report so the UI can show the
// previous write after a restart. It is always flagged historical and NEVER
// touches the apply gate: a saved report is history, not authorization
// (design section 4). found=false (nil error) when none was saved; a corrupt
// file is a clear error.
func (a *App) LastApply() (ApplyReportResult, error) {
	dir := scanStateDir()
	if dir == "" {
		return ApplyReportResult{}, errors.New("no user configuration directory is available for saved applies")
	}
	r, ok, err := repair.LoadReport(dir)
	if err != nil {
		return ApplyReportResult{}, err
	}
	if !ok {
		return ApplyReportResult{Found: false}, nil
	}
	return ApplyReportResult{Found: true, Historical: true, Report: &r}, nil
}

// bumpInputRevisionLocked raises the invalidation counter and returns the new
// value. Caller holds scanMu. It fires on every event that makes an in-flight
// operation's result stale: a new scan claim, a gate change, a connection
// teardown/detach, and the frontend's InvalidatePreview.
func (a *App) bumpInputRevisionLocked() uint64 {
	a.inputRevision++
	return a.inputRevision
}

// InvalidatePreview drops the outstanding preview id, so a later StartApply
// with it is refused and the operator must preview again (design section 4's
// invalidation rules: "back from confirm" and input edits throw the downstream
// result away). Safe to call at any time, with or without a session, a gate or
// a preview; it never waits on an operation. It also bumps the input revision,
// which additionally forbids an IN-FLIGHT preview (one between its claim and
// its id mint) from storing an id the operator has already invalidated. The
// scan's gate is left alone: the authorization to preview survives; only the
// issued answer does not.
func (a *App) InvalidatePreview() {
	a.scanMu.Lock()
	a.bumpInputRevisionLocked()
	a.applyPreview = nil
	a.scanMu.Unlock()
}

// CloseBlockedEvent tells the frontend which running Apply kept its window
// open. ID is zero only when the Apply finished between beginClose's refusal
// and the payload read; the frontend also accepts older plain-string events.
type CloseBlockedEvent struct {
	ID     uint64 `json:"id"`
	Reason string `json:"reason"`
}

// closeBlockedInfo returns the id of the Apply that owns the slot at this
// instant. Reading id and kind under one scanMu hold prevents a completed run
// from leaving a stale id attached to the next close decision.
func (a *App) closeBlockedInfo() (uint64, bool) {
	a.scanMu.Lock()
	defer a.scanMu.Unlock()
	if a.scanPhase != scanIdle && a.scanOp == opApply {
		return a.scanSeq, true
	}
	return 0, false
}

// closeBlocked reports whether an apply owns the slot, in which case the window
// must not close (the write is not interruptible in this version). Reads, scans
// and previews never block the close. Used by main.go's OnBeforeClose.
func (a *App) closeBlocked() bool {
	_, blocked := a.closeBlockedInfo()
	return blocked
}

// beginClose is the OnBeforeClose decision: mark the app closing and report
// whether the close must be prevented, in ONE scanMu critical section. The mark
// makes every later scan/preview/apply claim refuse, which closes the window
// where OnBeforeClose passed on an idle slot while a StartApply was still
// between its checks and its claim: that claim now refuses instead of
// launching a write the operator has already closed the window on. When an
// apply holds the slot the close is refused and NOTHING is marked: the window
// stays open, the operator keeps working (verify, new scans), and the next
// close attempt -- after the writer finishes -- is the one that marks and is
// accepted. Setting the mark on a refused close used to strand the live app
// behind errAppClosing for the rest of its life.
func (a *App) beginClose() bool {
	a.scanMu.Lock()
	defer a.scanMu.Unlock()
	if a.scanPhase != scanIdle && a.scanOp == opApply {
		return true
	}
	a.closing = true
	return false
}
