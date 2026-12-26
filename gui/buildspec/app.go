// Command buildspec is a Wails v2 desktop wrapper around
// internal/session.Session, giving build-spec's capture/verify workflow a
// point-and-click UI instead of the CLI.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/auditproof"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/cmdflags"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/platform"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/saclplan"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/session"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/spec"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/speccapture"
)

// idle is how long a session may sit unused before the app closes it and
// tells the frontend to reconnect.
const idle = 15 * time.Minute

// logCap bounds the in-memory ring the app keeps of session log lines.
const logCap = 200

// maxLogLineBytes includes the timestamp and trailing ellipsis.
const maxLogLineBytes = 512

// caps is platform.Current(), held in a package var so tests can override it
// to exercise the branch a single test binary cannot reach via build tags.
var caps = platform.Current()

// version is stamped by ldflags: -X main.version=<value>.
var version = "dev"

// sess is the narrow surface App needs from *session.Session. Session is a
// concrete type; this interface lets tests inject a fake without a network.
type sess interface {
	Root() string
	Transport() session.Transport
	StatDir(string) error
	ListDir(string, int) ([]session.Entry, bool, error)
	Exports(context.Context) ([]string, bool, error)
	// ProveReads and ReadObject are the revision-4 object browser's proof and
	// subsequent single-object read. App binds the proof to the connection;
	// neither method offers an unproven-read option.
	ProveReads(string) (auditproof.Proof, speccapture.ProofDomain, error)
	ReadObject(string, speccapture.ProofDomain, func() error) (speccapture.ObjectView, error)
	// Capture is the read BuildSpec (build.go) runs its exemplar pair
	// through -- always with ProbeDir set and WithDACL/AcceptUnprovenRead
	// forced off. The old App.Capture/App.Verify bindings that forwarded
	// those unsafe options (the pre-linear-flow UI) are gone; session.Verify
	// has no caller here anymore and is not part of this interface.
	Capture(string, string, speccapture.Options, func()) (*speccapture.Result, error)
	Expired() bool
	Close() error
}

// connect is a package var wrapping session.Connect so tests can substitute a
// fake session without a network or a mount.
var connect = func(ctx context.Context, req session.ConnectRequest, idle time.Duration, now func() time.Time) (sess, error) {
	return session.Connect(ctx, req, idle, now)
}

// connectClaimedHook, when non-nil, runs between a Connect's claim of the
// connection generation and the teardown of whatever that claim replaced. Nil
// in production. A test parks a Connect here to reproduce an attempt whose
// claim was superseded before it got the chance to stop anything.
var connectClaimedHook func()

// disconnectClaimedHook, when non-nil, runs after Disconnect detaches its
// connection and before it closes that session. Nil in production. Tests park
// Disconnect here to prove its teardown cannot erase a newer connection's
// browse proof.
var disconnectClaimedHook func()

// runtimeSeam is the slice of wails runtime functions App uses, narrowed so
// tests can inject a fake instead of a real Wails context.
type runtimeSeam interface {
	EventsEmit(ctx context.Context, eventName string, data ...interface{})
	SaveFileDialog(ctx context.Context, options wailsruntime.SaveDialogOptions) (string, error)
	OpenDirectoryDialog(ctx context.Context, options wailsruntime.OpenDialogOptions) (string, error)
	OpenFileDialog(ctx context.Context, options wailsruntime.OpenDialogOptions) (string, error)
}

// wailsSeam implements runtimeSeam over the real github.com/wailsapp/wails/v2/pkg/runtime package.
type wailsSeam struct{}

func (wailsSeam) EventsEmit(ctx context.Context, eventName string, data ...interface{}) {
	wailsruntime.EventsEmit(ctx, eventName, data...)
}

func (wailsSeam) SaveFileDialog(ctx context.Context, options wailsruntime.SaveDialogOptions) (string, error) {
	return wailsruntime.SaveFileDialog(ctx, options)
}

func (wailsSeam) OpenDirectoryDialog(ctx context.Context, options wailsruntime.OpenDialogOptions) (string, error) {
	return wailsruntime.OpenDirectoryDialog(ctx, options)
}

func (wailsSeam) OpenFileDialog(ctx context.Context, options wailsruntime.OpenDialogOptions) (string, error) {
	return wailsruntime.OpenFileDialog(ctx, options)
}

// App is the bound backend for the frontend.
//
// Lock discipline (the scan-cancel review): a.mu guards the session pointer
// and the connection identity ONLY. No binding holds it across a network call,
// a dialog or file I/O — a ListDir parked on RPC retries used to block
// CancelScan, every progress emit and the scan's completion behind it, so a
// cancelled scan could not even report its own verdict. Bindings copy the
// session pointer under a.mu, release it, then work; closing the session under
// a live call is safe (the call returns an error; nothing crashes).
//
// Scan state (phase, brake, drain channel) lives under its own scanMu so a
// scan never queues behind session traffic and vice versa; see scan.go.
// Event emission uses emitMu — or, more precisely, guards only the one read
// of the startup context — so emits flow while a ListDir or Capture is in
// flight.
//
// rt is written once in NewApp/tests before any binding runs and read without
// a lock thereafter.
type App struct {
	mu   sync.Mutex
	ctx  context.Context
	rt   runtimeSeam
	sess sess

	// proofMu guards the successful browse proof and its epoch. The record is
	// valid only while the session pointer and connection generation still match
	// it; the epoch makes every ProveReads supersede every older probe.
	proofMu  sync.Mutex
	proof    *proofRecord
	proofSeq uint64

	// now supplies the clock used to bind a browse proof's absolute maximum age.
	// Tests replace it; production leaves it as time.Now.
	now func() time.Time

	// Connection identity from the last Connect, kept because a Scan builds its
	// own transport from Server/Export/Auth rather than borrowing the session's.
	connServer string
	connExport string
	connAuth   *nfs41.AuthSys

	// scanMu guards the scan state machine in scan.go (scanPhase, scanCancel,
	// scanDone). Deliberately separate from mu: see the type comment.
	scanMu sync.Mutex
	// connGen counts connection changes (detach, replace). StartScan snapshots
	// it with the endpoint it reads and the claim refuses if it moved, so a
	// scan can never start against a connection Disconnect is tearing down.
	connGen atomic.Uint64
	// scanCancelRequested is set under scanMu by the same step that cancels
	// the scan context, so a cancel that lands while the engine is returning
	// is still seen when the verdict is fixed.
	scanCancelRequested bool
	// scanPreflight tracks the current StartScan server StatDir phase. It is
	// deliberately separate from the slot: the slot is still idle here.
	scanPreflight *scanPreflightState
	scanPhase     scanPhase
	scanCancel    context.CancelFunc
	scanDone      chan struct{}
	// scanSeq numbers launched scans under scanMu. StartScan returns the id of
	// the scan it launched and every scan:progress / scan:done event carries
	// it, so the frontend can tell a late reply for an old scan from state
	// that belongs to the current one. The SAME counter numbers previews and
	// applies (they share this one slot), so those events carry ids from the
	// same sequence and a stale event is still recognizably stale.
	scanSeq uint64
	// scanOp names which operation currently holds the single slot --
	// opScan, opPreview or opApply -- or opNone when the slot is idle. It sits
	// beside scanPhase (which stays the running/finishing granularity CancelScan
	// races depend on) and answers the question Phase cannot: WHICH operation is
	// running, so Cancel refuses during an apply, Connect/Disconnect refuse
	// during an apply, and the window close is blocked during an apply. Guarded
	// by scanMu, set on claim and cleared to opNone on release.
	scanOp opKind
	// applyGate and applyPreview are the apply handshake (see apply.go): the
	// complete-mismatch scan that unlocked Apply, and the one outstanding
	// preview its id authorizes. Both live under scanMu -- the same lock as the
	// slot and scanOp -- because their whole contract is to be valid only while
	// this exact connection generation and slot hold: claiming the slot,
	// clearing the gate and consuming a preview must all be atomic against a
	// concurrent scan claim or a generation change.
	applyGate    *applyGate
	applyPreview *pendingPreview
	// inputRevision counts apply-handshake invalidations (see apply.go's
	// InvalidatePreview): the frontend's "back from confirm" and input edits,
	// every new scan claim and every gate change bump it. In-flight scans and
	// previews capture it at their claim and may not publish a gate or mint a
	// preview id once it moved -- the tree they are reporting on is no longer
	// the one the operator is looking at. Guarded by scanMu with the rest of
	// the handshake.
	inputRevision uint64
	// closing marks an accepted window close (main.go's OnBeforeClose marks it
	// atomically with the apply check). New scans/previews/applies refuse once
	// it is set, so nothing can claim the slot between the operator's close and
	// the app's exit. Guarded by scanMu.
	closing bool

	// emitMu guards emitCtx, the Wails context delivered by startup. Kept
	// separate from mu so event emission never waits behind session traffic.
	emitMu  sync.Mutex
	emitCtx context.Context

	logMu sync.Mutex
	log   []string

	stopTicker chan struct{}
}

// session returns the live session or nil. Callers that are about to do
// network or disk work use the copy and release the lock — in-flight calls
// against a session Disconnect has since closed must return an error rather
// than crash, which internal/session guarantees by its own locking.
func (a *App) session() sess {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sess
}

// claimCurrent reports whether a Connect's generation claim is still the live
// one: true until a newer Connect, a Disconnect or shutdown bumps the
// generation. A false answer means this attempt no longer owns the connection
// and must touch none of its state.
func (a *App) claimCurrent(claim uint64) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.connGen.Load() == claim
}

// NewApp constructs an App bound to the real Wails runtime.
func NewApp() *App {
	return &App{rt: wailsSeam{}, now: time.Now}
}

func (a *App) startup(ctx context.Context) {
	a.emitMu.Lock()
	a.emitCtx = ctx
	a.emitMu.Unlock()
	a.mu.Lock()
	a.ctx = ctx
	a.stopTicker = make(chan struct{})
	stop := a.stopTicker
	a.mu.Unlock()

	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				a.tick()
			}
		}
	}()
}

// tick checks session idle expiry. Broken out from the ticker goroutine so
// tests can drive it directly with a fake session whose Expired() returns
// true, without waiting on a real timer.
//
// A running Scan is not session traffic -- but closing the session under the
// operator's feet mid-scan would strand the UI the scan is reporting into, so
// expiry waits for the scan to finish and fires on the next tick. That holds
// for a scan that launched while Expired() was parked too, which is why the
// scan slot is re-checked at the detach and not only up front.
func (a *App) tick() {
	// Scan state lives under scanMu; take it (and never a.mu with it held,
	// see scan.go's lock-order note) before deciding about the session.
	if a.scanActive() {
		return
	}
	// Expired() waits on the session's own lock, so it runs with no App lock
	// held (same reason as Close below: a busy session must never park Cancel,
	// Progress or Disconnect behind the idle tick). Snapshot the pointer and
	// the connection generation, ask the session off-lock, then re-take a.mu
	// and act only if nothing moved in the meantime.
	a.mu.Lock()
	s := a.sess
	gen := a.connGen.Load()
	a.mu.Unlock()
	if s == nil || !s.Expired() {
		return
	}
	a.mu.Lock()
	a.scanMu.Lock()
	// Three things must all still hold. The generation is where the snapshot
	// left it: if it moved, a newer Connect claimed or a Disconnect or shutdown
	// tore the connection down, and whoever moved it owns closing it. The
	// pointer is still the session that answered Expired: if it changed,
	// handleSessionErr or a replacement detached it, and again that party closes
	// it. And the scan slot is idle: a scan launched while Expired() was parked
	// runs through this very session, and pulling the session out from under it
	// strands the UI that scan reports into.
	//
	// Bumping the generation here, with scanMu held, is what makes this detach
	// and a concurrent StartScan claim mutually exclusive (lock order a.mu ->
	// scanMu, see scan.go): a launch that snapshotted the old generation is
	// refused by launchScan's own generation re-check under scanMu, and a launch
	// that claimed the slot first is seen by the idle test above.
	detach := a.connGen.Load() == gen && a.sess == s && a.scanPhase == scanIdle
	if detach {
		a.connGen.Add(1)
		a.dropProof()
		a.sess = nil
		// The connection is gone: the apply handshake that was bound to it dies
		// with it (a preview id must never survive a reconnect -- design
		// section 4). scanPhase is idle here, so no operation can be running.
		a.bumpInputRevisionLocked()
		a.applyGate = nil
		a.applyPreview = nil
	}
	a.scanMu.Unlock()
	a.mu.Unlock()
	if !detach {
		return
	}
	_ = s.Close()
	// Tagged with `gen`, the generation that was just detached (NOT the bumped
	// one): the frontend compares it against the generation its current
	// Connect reported to decide whether this event speaks about the session
	// still on screen.
	a.emit("session:lost", SessionLostEvent{Reason: "idle timeout", Gen: gen})
}

// shutdownWriterGrace bounds how long shutdown waits, OFF-lock, for an apply
// that owns the slot to finish writing before the app goes away anyway. The
// close path normally refuses the close while an apply runs (beginClose), so
// shutdown only meets one if the window was torn down another way; waiting the
// writer out is the honest answer, skipping it would let the process exit
// mid-write. A package var so tests shrink it.
var shutdownWriterGrace = 30 * time.Second

func (a *App) shutdown(ctx context.Context) {
	a.mu.Lock()
	a.scanMu.Lock()
	a.closing = true
	a.connGen.Add(1)
	a.dropProof()
	a.scanMu.Unlock()
	a.mu.Unlock()
	// Interrupt AND drain a running scan first, without holding a.mu: a scan
	// still walking must finish its report before the App goes away, and the
	// scan's completion path must never queue behind a lock shutdown holds.
	// If the drain times out, proceed anyway — the window is closing.
	if err := a.stopScanAndDrain(); err != nil {
		a.addLog("shutdown: " + err.Error())
	}
	// stopScanAndDrain never drains an apply (its Disconnect/shutdown caller
	// contract is to answer promptly), but shutdown IS the last line: an apply
	// that owns the slot now is mid-write, and exiting around it would orphan
	// the write with no window left to report to. Wait, off-lock, bounded.
	if done := a.activeApplyDone(); done != nil {
		select {
		case <-done:
		case <-time.After(shutdownWriterGrace):
			a.addLog("shutdown: apply did not finish within " + shutdownWriterGrace.String())
		}
	}
	a.mu.Lock()
	if a.stopTicker != nil {
		close(a.stopTicker)
		a.stopTicker = nil
	}
	s := a.sess
	a.sess = nil
	a.mu.Unlock()
	if s != nil {
		_ = s.Close()
	}
}

// emit delivers a Wails event. It deliberately does not touch a.mu: while a
// ListDir or Capture is in flight the UI must still receive scan progress and
// busy transitions. The only shared state it reads — the startup context — is
// guarded by emitMu.
func (a *App) emit(name string, data ...interface{}) {
	a.emitMu.Lock()
	ctx := a.emitCtx
	a.emitMu.Unlock()
	if a.rt != nil && ctx != nil {
		a.rt.EventsEmit(ctx, name, data...)
	}
}

func (a *App) addLog(line string) {
	now := a.now
	if now == nil {
		now = time.Now
	}
	// Backend messages can contain line feeds. Keep one event per line so the
	// disclosure's cap counts operations, not an arbitrary embedded newline.
	line = strings.NewReplacer("\r", " ", "\n", " ").Replace(line)
	line = now().Format(time.RFC3339) + " " + line
	if len(line) > maxLogLineBytes {
		const ellipsis = "…"
		limit := maxLogLineBytes - len(ellipsis)
		end := 0
		for end < limit {
			_, size := utf8.DecodeRuneInString(line[end:])
			if end+size > limit {
				break
			}
			end += size
		}
		line = line[:end] + ellipsis
	}
	a.logMu.Lock()
	defer a.logMu.Unlock()
	a.log = append(a.log, line)
	if len(a.log) > logCap {
		a.log = a.log[len(a.log)-logCap:]
	}
}

// Logs returns the last logCap lines the session backend has logged.
func (a *App) Logs() []string {
	a.logMu.Lock()
	defer a.logMu.Unlock()
	out := make([]string, len(a.log))
	copy(out, a.log)
	return out
}

// CapabilitiesResult reports what this build can do, for the frontend to
// gate userspace-only or kernel-only UI affordances.
type CapabilitiesResult struct {
	OS                    string `json:"os"`
	KernelTransport       bool   `json:"kernelTransport"`
	CredentialFromProcess bool   `json:"credentialFromProcess"`
	Version               string `json:"version"`
}

// Capabilities reports the platform matrix and build version.
func (a *App) Capabilities() CapabilitiesResult {
	return CapabilitiesResult{
		OS:                    caps.OS,
		KernelTransport:       caps.KernelTransport,
		CredentialFromProcess: caps.CredentialFromProcess,
		Version:               version,
	}
}

// ConnectRequest is the frontend-facing connection form.
type ConnectRequest struct {
	Transport    string `json:"transport"`
	Server       string `json:"server"`
	Export       string `json:"export"`
	MountPath    string `json:"mountPath"`
	AuthUid      int    `json:"authUid"`
	AuthGid      int    `json:"authGid"`
	AuthGids     string `json:"authGids"`
	RpcTimeoutMs int    `json:"rpcTimeoutMs"`
	RetryBudget  int    `json:"retryBudget"`
	RetryBaseMs  int    `json:"retryBaseMs"`
}

// ConnectResult is returned on a successful Connect.
type ConnectResult struct {
	Root     string   `json:"root"`
	Warnings []string `json:"warnings"`
	// Gen is the connection generation this Connect installed its session
	// under. The frontend keeps it and ignores session:lost events tagged
	// with an older generation: a late teardown event from a session that a
	// newer Connect already replaced must not clear the NEW session's UI
	// state.
	Gen uint64 `json:"gen"`
	// Identity is the one-line effective credential the session runs as,
	// computed from what this Connect actually built ("uid 1001, gid 1001, no
	// extra groups") -- display for the Connect result line, never an
	// inferred echo of the form.
	Identity string `json:"identity"`
}

// SessionStatusResult is a point-in-time view of the installed session and its
// connection generation. The frontend compares Gen with its latest Connect so
// a status reply can retire only the session it was asking about.
type SessionStatusResult struct {
	Connected bool   `json:"connected"`
	Gen       uint64 `json:"gen"`
}

// SessionStatus reports whether a session is installed without touching session
// activity. In particular it never calls Expired or any session method, performs
// no server I/O, and takes only a.mu briefly: idle expiry must not be extended
// and a running operation must not delay this read-only status check.
func (a *App) SessionStatus() SessionStatusResult {
	a.mu.Lock()
	defer a.mu.Unlock()
	return SessionStatusResult{Connected: a.sess != nil, Gen: a.connGen.Load()}
}

// SessionLostEvent is the session:lost payload: why the session died and the
// connection generation that was torn down. The generation tag lets the
// frontend drop stale events -- an old session's teardown landing after a
// newer Connect must not move the new session's screen.
type SessionLostEvent struct {
	Reason string `json:"reason"`
	Gen    uint64 `json:"gen"`
}

// identityDisplay words the credential a Connect actually built for the
// Connect result line. A nil auth means the process credential is used
// directly (nothing was typed); on a platform without one there is nothing
// honest to name, so it says so.
func identityDisplay(auth *nfs41.AuthSys) string {
	if auth == nil {
		if caps.CredentialFromProcess {
			p := nfs41.CurrentAuthSys()
			return identityString(p.UID, p.GID, p.AuxGIDs)
		}
		return "this app's process identity (no uid/gid was typed and this platform has none)"
	}
	return identityString(auth.UID, auth.GID, auth.AuxGIDs)
}

func identityString(uid, gid uint32, aux []uint32) string {
	if len(aux) == 0 {
		return fmt.Sprintf("uid %d, gid %d, no extra groups", uid, gid)
	}
	parts := make([]string, len(aux))
	for i, g := range aux {
		parts[i] = fmt.Sprintf("%d", g)
	}
	return fmt.Sprintf("uid %d, gid %d, extra groups %s", uid, gid, strings.Join(parts, ", "))
}

// Connect opens a new session, replacing any existing one first. The dial and
// the old session's Close run with no App lock held: a connect against an
// unreachable array burns the full RPC timeout/retry budget, and holding a.mu
// across it would freeze CancelScan, progress and every other binding for it.
//
// Overlapping Connects are settled by generation, not by holding a lock across
// the dial: each attempt claims a connection generation before dialling, and
// the install only goes through while that claim is still current. A claim
// invalidated by a newer Connect, a Disconnect or shutdown closes its own
// freshly built session and returns errConnectSuperseded, so at most one
// session ends up installed and every other built session is closed exactly
// once.
//
// The teardown is scoped to the claim too. An attempt stops only the scan that
// owned the slot at its own claim (captured in the same critical section), and
// only while its claim is still current: an attempt that a newer Connect has
// overtaken must not reach across into the connection it no longer holds and
// cancel the scan that newer connection launched. The session this attempt
// detached is its own to close either way -- nobody else has a reference to it.
func (a *App) Connect(req ConnectRequest) (out ConnectResult, retErr error) {
	a.emit("busy", "connecting")
	defer a.emit("busy", "")
	// Log only the outcome and a known transport. Endpoint text, request
	// fields, AuthSys and dial errors may contain credentials and stay out.
	defer func() {
		result := "success"
		if retErr != nil {
			result = "failed"
		}
		line := "connect: " + result
		transportName := session.Transport(req.Transport)
		if transportName == session.Userspace || transportName == session.Kernel {
			line += " transport=" + string(transportName)
		}
		a.addLog(line)
	}()

	transport := session.Transport(req.Transport)

	var warnings []string
	var auth *nfs41.AuthSys

	typed := req.AuthUid >= 0 || req.AuthGid >= 0 || req.AuthGids != ""
	nothingTyped := req.AuthUid < 0 && req.AuthGid < 0 && req.AuthGids == ""

	if nothingTyped {
		if !caps.CredentialFromProcess && transport == session.Userspace {
			return ConnectResult{}, fmt.Errorf(
				"--auth-uid and --auth-gid are required on this platform: " +
					"the process uid/gid are not available (os.Getuid and os.Getgid return -1). " +
					"Provide both flags to identify yourself to the array")
		}
		auth = nil
	} else if typed {
		var base nfs41.AuthSys
		if caps.CredentialFromProcess {
			base = nfs41.CurrentAuthSys()
		} else {
			host, err := os.Hostname()
			if err != nil {
				host = "localhost"
			}
			base = nfs41.AuthSys{Machine: host}
		}
		// A typed uid/gid does NOT inherit this process's supplemental
		// groups: the operator named an identity, and silently shipping the
		// desktop's group list behind it would let permissions the operator
		// never chose ride on every write. The auxiliary list is EMPTY unless
		// the operator typed one -- on every platform, so macOS (which has a
		// real process group list) and Windows (which has none) behave the
		// same way.
		base.AuxGIDs = nil
		if req.AuthUid >= 0 {
			base.UID = uint32(req.AuthUid)
		}
		if req.AuthGid >= 0 {
			base.GID = uint32(req.AuthGid)
		}
		if req.AuthGids != "" {
			parsed, err := cmdflags.ParseGIDList(req.AuthGids)
			if err != nil {
				return ConnectResult{}, err
			}
			base.AuxGIDs = parsed
		}
		auth = &base
	}

	if transport == session.Userspace && req.AuthGids == "" {
		warnings = append(warnings, cmdflags.ProcessCredentialNotes()...)
	}
	// credentialWarnings (the low-uid heuristic in internal/cmdflags) is
	// unexported, so this build cannot reproduce it; see report deviations.

	rpcTimeout := req.RpcTimeoutMs
	if rpcTimeout == 0 {
		rpcTimeout = 30000
	}
	retryBudget := req.RetryBudget
	if retryBudget == 0 {
		retryBudget = 5
	}
	retryBaseMs := req.RetryBaseMs
	if retryBaseMs == 0 {
		retryBaseMs = 100
	}

	sreq := session.ConnectRequest{
		Transport:      transport,
		Server:         req.Server,
		Export:         req.Export,
		Auth:           auth,
		RPCTimeout:     time.Duration(rpcTimeout) * time.Millisecond,
		RetryBudget:    retryBudget,
		RetryBaseDelay: time.Duration(retryBaseMs) * time.Millisecond,
		MountPath:      req.MountPath,
		Log:            a.addLog,
	}

	// Claim this attempt before dialling: the generation bump makes every
	// older in-flight Connect lose its install race, and doing it in the same
	// critical section as the detach means no StartScan can snapshot the
	// session between the two. The old session is replaced the way Disconnect
	// replaces: interrupt and drain the scan that owned the slot at this claim
	// (with no lock held), then Close off-lock, so a cancelled scan's report can
	// never land after the reconnection has announced itself. Unlike Disconnect,
	// an attempt a newer claim overtook stops no scan at all: whatever runs then
	// belongs to the connection that superseded it. If the replacement dial fails,
	// the app is left session-less exactly as before: Connect never had a
	// keep-the-old-session-on-failure contract, and a half-live session under
	// a UI that just announced "connecting" would be worse than none.
	a.mu.Lock()
	claim, old, replaced, applyBusy := a.swapConnectionLocked()
	a.mu.Unlock()
	if applyBusy {
		// An apply owns the slot: refuse the reconnect BEFORE the generation
		// moved (swapConnectionLocked refuses to bump the generation in that
		// case), so the running write keeps its connection untouched.
		return ConnectResult{}, errApplyRunning
	}

	if connectClaimedHook != nil {
		connectClaimedHook()
	}

	// Stop the scan this attempt replaced, and only while this attempt still
	// holds the connection. A superseded attempt that skipped this leaves the
	// running scan alone on purpose: whoever claimed last owns that scan's
	// teardown, and stopping it here would cancel a scan this Connect never
	// replaced anything from.
	if a.claimCurrent(claim) {
		if err := a.stopCapturedScan(replaced); err != nil {
			a.addLog("connect: " + err.Error())
		}
	}
	if old != nil {
		_ = old.Close()
	}

	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}

	s, err := connect(ctx, sreq, idle, time.Now)
	if err != nil {
		return ConnectResult{}, err
	}

	a.mu.Lock()
	if a.connGen.Load() != claim {
		// A newer Connect claimed, or Disconnect/shutdown tore the connection
		// down while this one was dialling. This attempt is stale: close the
		// session it built (nothing else has a reference to it) and say so.
		a.mu.Unlock()
		_ = s.Close()
		return ConnectResult{}, errConnectSuperseded
	}
	a.sess = s
	a.connServer = req.Server
	a.connExport = req.Export
	a.connAuth = auth
	a.mu.Unlock()

	return ConnectResult{Root: s.Root(), Warnings: warnings, Gen: claim, Identity: identityDisplay(auth)}, nil
}

// errConnectSuperseded reports a Connect whose freshly built session lost the
// install race: a newer Connect, a Disconnect or shutdown moved the connection
// generation while this one was dialling, so the built session was closed
// instead of installed.
var errConnectSuperseded = errors.New("connection attempt superseded")

// swapConnectionLocked performs the atomic half of a Connect's teardown-and-
// replace, and must be called with a.mu held. It takes scanMu (lock order
// a.mu -> scanMu; see scan.go) to make the apply refusal, the generation bump,
// the handshake clear and the capture of the running operation ONE decision.
//
// If an apply holds the slot it changes nothing and returns applyBusy=true:
// a running write is not interrupted and, crucially, its generation is NOT
// bumped, so the apply's later gate/preview re-checks still match. Otherwise it
// bumps the generation (invalidating every older in-flight Connect and every
// pending gate/preview, since those are bound to the old generation), clears
// the apply handshake, detaches the current session, and captures whichever
// scan or preview (if any) owned the slot so the caller can stop it OFF-lock.
// The returned claim is the new generation; the caller uses it to decide
// whether a superseded attempt may still stop the captured operation.
func (a *App) swapConnectionLocked() (claim uint64, old sess, replaced *capturedScan, applyBusy bool) {
	a.scanMu.Lock()
	defer a.scanMu.Unlock()
	if a.scanPhase != scanIdle && a.scanOp == opApply {
		return 0, nil, nil, true
	}
	claim = a.connGen.Add(1)
	a.dropProof()
	a.bumpInputRevisionLocked()
	a.applyGate = nil
	a.applyPreview = nil
	old = a.sess
	a.sess = nil
	if a.scanPhase != scanIdle {
		replaced = &capturedScan{id: a.scanSeq, cancel: a.scanCancel, done: a.scanDone}
	}
	return claim, old, replaced, false
}

// handleSessionErr classifies err: if it is ErrSessionLost or ErrExpired, the
// session is closed, nilled, and a "session:lost" event is emitted. Callers
// hold no lock. err is returned unchanged either way.
//
// origin is the session the failing call ran on. Only that session is
// detached: a delayed failure from an old session must never close, or clear
// the UI state of, a newer session a Connect has installed since.
func (a *App) handleSessionErr(origin sess, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, session.ErrSessionLost) || errors.Is(err, session.ErrExpired) {
		// Detach under a.mu; Close (a network call) off-lock. The lost/expired
		// verdict is the session's own, so clearing the current pointer matches
		// the old in-lock behavior — and Connect serializes any swap anyway.
		// Detach under a.mu, and -- taking scanMu inside it, the stated lock
		// order -- bump the connection generation and clear the apply
		// handshake in that same critical section. Without the bump, a
		// StartApply that had already snapshotted this session would find the
		// generation unmoved, pass its preview re-checks and consume the id to
		// WRITE with a session that just died; the bump makes every in-flight
		// claim and every outstanding gate/preview refuse, exactly as the idle
		// tick's detach does.
		a.mu.Lock()
		current := a.sess == origin
		var lostGen uint64
		if current {
			a.sess = nil
			a.scanMu.Lock()
			lostGen = a.connGen.Load() // the generation THIS session belonged to
			a.connGen.Add(1)
			a.dropProof()
			a.bumpInputRevisionLocked()
			a.applyGate = nil
			a.applyPreview = nil
			a.scanMu.Unlock()
		}
		a.mu.Unlock()
		if current {
			_ = origin.Close()
			a.emit("session:lost", SessionLostEvent{Reason: err.Error(), Gen: lostGen})
		} else if origin != nil {
			// A stale session: close it (idempotent) but leave the live one.
			_ = origin.Close()
		}
	}
	return err
}

var errNoSession = errors.New("no active session; connect first")

// ExportsResult is the outcome of Exports.
type ExportsResult struct {
	Exports   []string `json:"exports"`
	Supported bool     `json:"supported"`
}

// Exports lists the exports visible from the session's server.
func (a *App) Exports() (ExportsResult, error) {
	s := a.session()
	if s == nil {
		return ExportsResult{}, errNoSession
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	names, supported, err := s.Exports(ctx)
	if err != nil {
		// Discovery runs on a separate connection, so even a session-shaped
		// discovery error must not detach the installed browse session or proof.
		return ExportsResult{}, err
	}
	return ExportsResult{Exports: names, Supported: supported}, nil
}

// Entry is one child of a listed directory.
type Entry struct {
	Name      string `json:"name"`
	IsDir     bool   `json:"isDir"`
	IsSymlink bool   `json:"isSymlink"`
}

// ListDirResult is the outcome of ListDir.
type ListDirResult struct {
	Entries   []Entry `json:"entries"`
	Truncated bool    `json:"truncated"`
}

// ListDir lists the children of path.
func (a *App) ListDir(path string, limit int) (ListDirResult, error) {
	s := a.session()
	if s == nil {
		return ListDirResult{}, errNoSession
	}
	a.emit("busy", "listing")
	defer a.emit("busy", "")

	entries, truncated, err := s.ListDir(path, limit)
	if err != nil {
		return ListDirResult{}, a.handleSessionErr(s, err)
	}
	out := make([]Entry, len(entries))
	for i, e := range entries {
		out[i] = Entry{Name: e.Name, IsDir: e.IsDir, IsSymlink: e.IsSymlink}
	}
	return ListDirResult{Entries: out, Truncated: truncated}, nil
}

// Identity mirrors speccapture.IdentityReport with camelCase JSON tags. The
// top-level counts are distinct DACL principals; Sacl counts the audit ACEs'.
type Identity struct {
	Special      int         `json:"special"`
	Named        int         `json:"named"`
	NumericUser  int         `json:"numericUser"`
	NumericGroup int         `json:"numericGroup"`
	Sacl         KindCounts  `json:"sacl"`
	Principals   []Principal `json:"principals"`
	Verified     bool        `json:"verified"`
}

// KindCounts mirrors speccapture.KindCounts.
type KindCounts struct {
	Special      int `json:"special"`
	Named        int `json:"named"`
	NumericUser  int `json:"numericUser"`
	NumericGroup int `json:"numericGroup"`
}

// Principal mirrors speccapture.Principal, with Where precomputed.
type Principal struct {
	Who   string `json:"who"`
	Group bool   `json:"group"`
	Kind  string `json:"kind"`
	Where string `json:"where"`
}

func toIdentity(r speccapture.IdentityReport) Identity {
	ps := make([]Principal, len(r.Principals))
	for i, p := range r.Principals {
		ps[i] = Principal{Who: p.Who, Group: p.Group, Kind: p.Kind, Where: p.Where()}
	}
	return Identity{
		Special:      r.Special,
		Named:        r.Named,
		NumericUser:  r.NumericUser,
		NumericGroup: r.NumericGroup,
		Sacl: KindCounts{
			Special:      r.SACL.Special,
			Named:        r.SACL.Named,
			NumericUser:  r.SACL.NumericUser,
			NumericGroup: r.SACL.NumericGroup,
		},
		Principals: ps,
		Verified:   r.Verified,
	}
}

// OwnerInfo mirrors speccapture.OwnerInfo: one exemplar's numeric owner and
// group ids with per-field states. Uid is a real id only when UidState is
// "ok", and Gid only when GidState is "ok"; "name" means the server reported
// a name instead of an id for that field, and "unavailable" means the read
// was not possible (no OwnerReader, an unproven read, a changed object, or a
// failed Owner call). The frontend must never show a number whose field
// state is not "ok".
//
// Uid and Gid cross the Go->JS boundary as DECIMAL STRINGS, never JSON
// numbers: these are int64 server ids, and a JS number is a float64 — an id
// above 2^53-1 would arrive silently rounded. A string keeps every digit the
// server sent. The string is "" for any field whose state is not "ok".
type OwnerInfo struct {
	Uid      string `json:"uid"`
	Gid      string `json:"gid"`
	UidState string `json:"uidState"`
	GidState string `json:"gidState"`
}

// ownerState normalizes a speccapture state word for the wire: anything the
// engine did not label "ok" or "name" (including the empty state of a Result
// that never attempted the read) reaches the frontend as "unavailable", so
// the frontend has exactly three states to render and never shows a stale
// zero as a real id.
func ownerState(s string) string {
	switch s {
	case speccapture.OwnerStateOK, speccapture.OwnerStateName:
		return s
	}
	return speccapture.OwnerStateUnavailable
}

func toOwnerInfo(o speccapture.OwnerInfo) OwnerInfo {
	out := OwnerInfo{UidState: ownerState(o.UidState), GidState: ownerState(o.GidState)}
	if out.UidState == speccapture.OwnerStateOK {
		out.Uid = strconv.FormatInt(o.Uid, 10)
	}
	if out.GidState == speccapture.OwnerStateOK {
		out.Gid = strconv.FormatInt(o.Gid, 10)
	}
	return out
}

// CaptureResult mirrors speccapture.Result with camelCase JSON tags.
type CaptureResult struct {
	Yaml     string   `json:"yaml"`
	DirAces  []string `json:"dirAces"`
	FileAces []string `json:"fileAces"`
	DirSacl  []string `json:"dirSacl"`
	FileSacl []string `json:"fileSacl"`
	// DirMode and FileMode are the exemplars' mode bits as the server reported
	// them (0 when the transport reports none), for the design section 13.2
	// "mode as read from the server" display.
	DirMode  uint32 `json:"dirMode"`
	FileMode uint32 `json:"fileMode"`
	// DirOwner and FileOwner carry each exemplar's owner/group ids (decimal
	// strings — see OwnerInfo) with the per-field states
	// ("ok"/"name"/"unavailable"); the panels show a number only for an "ok"
	// field.
	DirOwner  OwnerInfo `json:"dirOwner"`
	FileOwner OwnerInfo `json:"fileOwner"`
	// HasSacl is true when either exemplar carried an audit (U) ACE.
	HasSacl bool `json:"hasSacl"`
	// KeepsDacl is true when the spec's rules are sacl:-only, so applying it
	// leaves every object's own DACL in place.
	KeepsDacl bool     `json:"keepsDacl"`
	Notes     []string `json:"notes"`
	Identity  Identity `json:"identity"`
}

func toCaptureResult(r *speccapture.Result) CaptureResult {
	return CaptureResult{
		Yaml:      string(r.YAML),
		DirAces:   r.DirACEs,
		FileAces:  r.FileACEs,
		DirSacl:   r.DirSACL,
		FileSacl:  r.FileSACL,
		DirMode:   r.DirMode,
		FileMode:  r.FileMode,
		DirOwner:  toOwnerInfo(r.DirOwner),
		FileOwner: toOwnerInfo(r.FileOwner),
		HasSacl:   r.HasSACL(),
		KeepsDacl: r.KeepsDACL,
		Notes:     r.Notes,
		Identity:  toIdentity(r.Identity),
	}
}

// Capture/Verify note (legacy bindings removed): the old single-screen UI
// reached the session through App.Capture(dir, file, withDACL,
// acceptUnprovenRead) and App.Verify(scratch, dir, file, withDACL), the two
// call sites that could forward build-spec's --with-dacl and
// --accept-unproven-read. The linear flow's Build spec step replaced both:
// BuildSpec (build.go) is the ONLY capture path, and the browse read path is
// ProveReads then ReadObject in browse.go. BuildSpec makes the probe proof
// mandatory and forces WithDACL and AcceptUnprovenRead off at the request; the
// browse bindings require a live proof. There is no binding left that can ask
// for an unproven read or a DACL rewrite. toCaptureResult stays because
// BuildResult embeds it.

// SaveResult is the outcome of SaveSpec and ChooseScratch.
type SaveResult struct {
	Path string `json:"path"`
}

// SaveSpec writes yaml to a location chosen through a save dialog. It never
// overwrites an existing file.
func (a *App) SaveSpec(yaml, suggestedName string) (SaveResult, error) {
	return a.saveNew(yaml, wailsruntime.SaveDialogOptions{
		DefaultFilename: suggestedName,
		Title:           "Save spec",
		Filters: []wailsruntime.FileFilter{
			{DisplayName: "YAML spec", Pattern: "*.yaml;*.yml"},
		},
	})
}

// SavePlan writes a SACL plan's JSON to a location chosen through a save
// dialog, with the same never-overwrite rule as SaveSpec.
func (a *App) SavePlan(json, suggestedName string) (SaveResult, error) {
	return a.saveNew(json, wailsruntime.SaveDialogOptions{
		DefaultFilename: suggestedName,
		Title:           "Save SACL plan",
		Filters: []wailsruntime.FileFilter{
			{DisplayName: "SACL plan", Pattern: "*.json"},
		},
	})
}

// saveNew asks for a path and writes content to it as a new file. An empty
// path means the dialog was cancelled. Dialog and disk write run unlocked: a
// modal save dialog can stay open indefinitely and must never freeze the rest
// of the app.
func (a *App) saveNew(content string, options wailsruntime.SaveDialogOptions) (SaveResult, error) {
	a.emit("busy", "saving")
	defer a.emit("busy", "")

	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	path, err := a.rt.SaveFileDialog(ctx, options)
	if err != nil {
		return SaveResult{}, err
	}
	if path == "" {
		return SaveResult{Path: ""}, nil
	}

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		if os.IsExist(err) {
			return SaveResult{}, fmt.Errorf("refusing to overwrite existing file %s: build-spec never overwrites", path)
		}
		return SaveResult{}, err
	}
	defer f.Close()
	if _, err := f.WriteString(content); err != nil {
		return SaveResult{}, err
	}
	return SaveResult{Path: path}, nil
}

// SaclPlanResult is the outcome of SaclPlan: build-spec --sacl-plan's JSON
// for one spec, plus what the frontend needs to summarize it.
type SaclPlanResult struct {
	SpecPath string `json:"specPath"`
	JSON     string `json:"json"`
	Rules    int    `json:"rules"`
	// Refused lists the rules (by plan label) that carry acl: or dacl:.
	// Set-SaclOnly refuses a plan with any of them, since such a spec is for
	// permissionreset.
	Refused []string `json:"refused"`
}

// SaclPlan asks for a permissionreset spec and returns its SACL plan, the JSON
// Set-SaclOnly -Plan reads. It reads only the chosen file, needs no session,
// and an empty SpecPath means the dialog was cancelled.
func (a *App) SaclPlan() (SaclPlanResult, error) {
	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	path, err := a.rt.OpenFileDialog(ctx, wailsruntime.OpenDialogOptions{
		Title: "Choose a permissionreset spec",
		Filters: []wailsruntime.FileFilter{
			{DisplayName: "YAML spec", Pattern: "*.yaml;*.yml"},
		},
	})
	if err != nil || path == "" {
		return SaclPlanResult{}, err
	}
	a.emit("busy", "planning")
	defer a.emit("busy", "")
	return saclPlanFor(path)
}

// saclPlanFor is build-spec --sacl-plan for path: full spec validation, then
// the plan, rendered exactly as the CLI prints it.
func saclPlanFor(path string) (SaclPlanResult, error) {
	s, err := spec.Load(path)
	if err != nil {
		return SaclPlanResult{}, err
	}
	plan, err := saclplan.Build(s, path)
	if err != nil {
		return SaclPlanResult{}, err
	}
	out, err := plan.Marshal()
	if err != nil {
		return SaclPlanResult{}, fmt.Errorf("encode plan: %w", err)
	}
	res := SaclPlanResult{SpecPath: path, JSON: string(out), Rules: len(plan.Rules), Refused: []string{}}
	for _, r := range append([]saclplan.Rule{plan.Default}, plan.Rules...) {
		if r.HasACL || r.HasDACL {
			res.Refused = append(res.Refused, r.Label)
		}
	}
	return res, nil
}

// ChooseScratch opens a directory chooser for the Verify scratch directory.
// Only meaningful on the kernel transport, since userspace has no local
// filesystem to browse for one.
func (a *App) ChooseScratch() (SaveResult, error) {
	a.mu.Lock()
	s := a.sess
	ctx := a.ctx
	a.mu.Unlock()
	if s == nil || s.Transport() != session.Kernel {
		return SaveResult{}, errors.New("scratch chooser is only available on the kernel transport")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	path, err := a.rt.OpenDirectoryDialog(ctx, wailsruntime.OpenDialogOptions{
		Title: "Choose scratch directory",
	})
	if err != nil {
		return SaveResult{}, err
	}
	return SaveResult{Path: path}, nil
}

// Disconnect closes the active session, if any. A running scan or preview is
// interrupted and drained FIRST -- waiting the same full way CancelScan does,
// so the operator who hit Disconnect never sees that report land after the
// session it belonged to is gone -- and that wait happens with no App lock
// held. Holding a.mu across the drain would recreate the exact deadlock this
// refactor removes: the scan cannot finish saving/emitting its report while
// Disconnect sits on the lock every completion path needs.
//
// An apply is the exception: Disconnect REFUSES while one owns the slot, so a
// write is never torn down from under the operator. The refusal and the actual
// swap (generation bump, handshake clear, session detach) happen atomically in
// swapConnectionLocked, so no apply can slip into the window between deciding
// to refuse and moving the generation.
func (a *App) Disconnect() error {
	a.mu.Lock()
	_, s, replaced, applyBusy := a.swapConnectionLocked()
	a.mu.Unlock()
	if applyBusy {
		return errApplyRunning
	}
	if disconnectClaimedHook != nil {
		disconnectClaimedHook()
	}
	// Stop the scan/preview that owned the slot at the swap (off-lock, so its
	// report can drain), then close the detached session.
	scanErr := a.stopCapturedScan(replaced)
	var closeErr error
	if s != nil {
		closeErr = s.Close()
	}
	if scanErr != nil {
		return scanErr
	}
	return closeErr
}
