// Package repair drives the GUI's "Preview" and "Apply" steps: it walks a
// server tree and writes the spec's ACLs, returning a machine-readable Report
// -- the engine a GUI runs without the command line in the loop.
//
// It is a thin wrapper over run.Run. Everything about the walk, the spec
// matching, the comparing and the writing lives in internal/run; repair never
// reimplements them and never calls anything but run.Run on the tree. Preview
// runs the engine exactly as the CLI's dry run (--apply off / --dry-run); Apply
// runs it with Compare and OneFilesystem on, as docs/design-gui-linear-flow.md
// section 7 specifies, so a GUI Apply and a CLI --apply --compare --one-filesystem
// are the same run. Like internal/scan, the whole point is that the GUI and the
// CLI cannot disagree, because they are the same engine.
//
// Portability: nothing here uses a Unix-only API. A preview or apply is
// offline-testable against an in-memory transport and builds for Windows and
// macOS as the engine does.
package repair

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/evidence"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/run"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/spec"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// maxProblemLines bounds how many of the run's error-log lines a Report
// carries -- "the first N problems", never a growing log. Same bound and
// meaning as internal/scan.
const maxProblemLines = 200

// maxErrOutReasons bounds how many of the run's ErrOut ERROR lines an
// interrupted or partly-applied Report carries into Incomplete and Problems
// (a bad exclude pattern, a preflight refusal). Same as scan.
const maxErrOutReasons = 5

// maxSampleLines bounds Report.Sample: the GUI shows a handful of concrete
// would-change lines, not the tree. It ALSO bounds the preview's in-memory
// audit capture: the capture keeps at most this many records and counts the
// rest, so a big tree cannot grow the preview's memory through its garnish.
const maxSampleLines = 20

// maxWarnLines bounds how many of the engine's WARNING lines a Report carries.
// The advisories are few by design (one per rule that trips the size check,
// a handful at the end of a walk); this is the guard against a chatty future
// engine flooding the report.
const maxWarnLines = 16

// defaultBatchSize is the worker batch repair hands to run.Run. A GUI run does
// not tune it; this is just enough to satisfy run's BatchSize >= 1 requirement
// and group ACL reads/writes sensibly. Same value as scan.
const defaultBatchSize = 256

// wouldPrefix marks the engine's dry-run audit records ("WOULD: setxattr
// nfs4_acl /path ..."). Those records -- and only those -- become a preview's
// Sample. internal/apply builds them; this pins the prefix, and the preview
// tests assert a populated Sample, so an engine rename surfaces as a failing
// test rather than a silently empty panel.
const wouldPrefix = "WOULD:"

// mkPreviewTempDir is the seam over os.MkdirTemp for the preview's scratch
// directory (its cleanup is registered the instant the call succeeds, so a
// test can hand Run a directory that breaks the next step and still watch the
// scratch get removed).
var mkPreviewTempDir = os.MkdirTemp

// Mode selects which half of the flow Run performs. It is the same run.Config
// engine either way; only the flags differ.
type Mode int

const (
	// ModePreview runs the engine dry: it walks and reports, and writes
	// nothing. It is what the confirm screen is built from. It shares the
	// apply's OneFilesystem scope (Run sets it for both modes), so what the
	// dry run saw is what the write can reach.
	ModePreview Mode = iota
	// ModeApply runs the engine for real: Apply true, DryRun false, Compare
	// true (already-correct objects are skipped, not rewritten), and
	// OneFilesystem true (nested mounts are skipped, never followed), per
	// design section 4 and 7.
	ModeApply
)

// String names the mode for rendering; the Report embeds the number, the GUI
// shows the word.
func (m Mode) String() string {
	if m == ModeApply {
		return "apply"
	}
	return "preview"
}

// Request describes one preview or apply. Root is the folder to repair; Server
// and Export name the userspace NFS endpoint used when the caller does not
// supply its own Transport. Exactly one of Spec or SpecYAML names the rules to
// write. WholeExport is the GUI's extra confirmation: it must be set when Root
// is the export root, and it never authorises the server root itself (the
// shared cmdflags guard refuses that whatever the caller claims).
//
// No field here is secret except the Auth identity, and Auth is never copied
// into the Report or persisted.
type Request struct {
	Root     string
	Spec     *spec.Spec
	SpecYAML []byte
	Server   string
	Export   string
	Auth     *nfs41.AuthSys
	Exclude  []string
	// Workers bounds the run's concurrency. Zero lets run pick its userspace
	// default.
	Workers int
	Mode    Mode
	// WholeExport confirms a repair whose folder IS the export root. The
	// server root itself stays refused (guard 2).
	WholeExport bool

	// Transport is a test seam, exactly as in internal/scan: when non-nil it
	// is handed to run.Run as Config.TransportInstance, run uses it directly
	// and does NOT close it (the caller owns it), and no real endpoint is
	// contacted. When nil, run builds a fresh userspace transport from
	// Server/Export/Auth for this call and closes it on the way out.
	Transport transport.Transport
}

// Counts is the headline tally of a preview or apply, derived from
// run.Result.Stats -- repair counts nothing itself, so a GUI run and a CLI run
// over the same tree cannot disagree. The mapping is explicit per mode:
//
//	Enumerated     = Stats.Enumerated  (objects the run admitted for work)
//	Candidates     preview only: Stats.Applied. A dry run on this transport
//	               READS NO ACLs (a read without the proven audit bypass can
//	               empty inherited auditing), so it cannot know an object
//	               already matches: every object a rule covers counts as
//	               would-change. The number is therefore an UPPER BOUND on
//	               what Apply may write, never a prediction -- already-correct
//	               objects sit in it, and Apply with Compare skips them. The
//	               design doc (section 7) names the screen line after exactly
//	               this: "Candidates seen".
//	Written        apply only: Stats.Applied (ACL writes the run made). Zero
//	               on a preview by definition: a preview writes nothing, so
//	               the dry run's would-change count lives only in Candidates.
//	AlreadyCorrect apply: Stats.Skipped; preview: Stats.Skipped. The engine
//	               already keeps no-rule objects OUT of Skipped (they were
//	               never compared, so "already correct" overstates them), so
//	               no subtraction is due here -- that is this engine's
//	               contract, pinned by internal/run's norule/compare tests.
//	NoRule         = Stats.NoRule (objects no rule said anything about)
//	Excluded       = Stats.Excluded
//	Symlinks       = Stats.Symlinks (not followed, not touched)
//	Failed         = Stats.Errors   (objects whose stat, read or write failed;
//	               the per-object error tally)
//	WalkErrors     = Result.WalkErrors
//	UnreadableDirs = Result.DirFixErrors + Result.ReaddirErrors (directories
//	               whose listing failed and could not be repaired; their whole
//	               subtrees were never reached)
//	Errors         = Result.TotalErrors (the headline count the CLI prints)
type Counts struct {
	Enumerated int64 `json:"enumerated"`
	Candidates int64 `json:"candidates"`
	Written    int64 `json:"written"`
	// AlreadyCorrect counts objects a rule covered that already held the
	// spec's ACL (compare skipped them). NoRule objects are NOT in it.
	AlreadyCorrect int64 `json:"alreadyCorrect"`
	NoRule         int64 `json:"noRule"`
	Excluded       int64 `json:"excluded"`
	Symlinks       int64 `json:"symlinks"`
	Failed         int64 `json:"failed"`
	WalkErrors     int64 `json:"walkErrors"`
	UnreadableDirs int64 `json:"unreadableDirs"`
	Errors         int64 `json:"errors"`
}

// Verdict is the one-word outcome a GUI shows. The values below are the only
// ones Run produces for a run that reached (or tried to reach) the tree; a run
// refused by a repair guard or a spec-parse error carries the empty verdict
// (its Incomplete reasons are the whole story, and none of these words would
// be true).
const (
	// VerdictPreview: the dry run finished; Complete says whether the whole
	// tree was seen.
	VerdictPreview = "preview"
	// VerdictApplied: a real apply finished, wrote at least one object, and
	// hit no error.
	VerdictApplied = "applied"
	// VerdictPartlyApplied: an apply that reached the tree and finished or
	// failed with errors, unreadable directories, or walk errors -- some
	// objects may have been written and the tree is not fully known. Never
	// green; it leads the operator to a fresh diagnostic scan, exactly like
	// design section 4's transition rules. A run the engine refused BEFORE
	// the walk is VerdictRefused, not this one: no write was ever possible.
	VerdictPartlyApplied = "partly-applied"
	// VerdictRefused: the engine refused before enumerating a single object
	// (an invalid exclude pattern, a refused preflight) and the run failed.
	// Written is 0 and the refusal reason rides in Incomplete/Problems. It is
	// deliberately NOT partly-applied: nothing could have been written.
	VerdictRefused = "refused"
	// VerdictNothingToChange: a real apply with Compare finished clean and
	// wrote nothing -- every covered object already matched.
	VerdictNothingToChange = "nothing-to-change"
	// VerdictNothingCompared: a real apply finished clean but NOTHING was
	// ever compared -- every spec-covered path had vanished, or no rule
	// covered anything the walk reached. It is deliberately not
	// "nothing-to-change": an unproven tree must not read as an already
	// correct one (mirrors internal/scan's nothing-compared verdict).
	VerdictNothingCompared = "nothing-compared"
	// VerdictInterrupted: the context ended the run (v1 has no Stop button,
	// but ctx can still arrive: app quit, timeout, OS) -- or went done before
	// the report was finalized, which outranks every other verdict. Writes
	// may have completed; the report never claims how many remain.
	VerdictInterrupted = "interrupted"
)

// Report is the durable record of one preview or apply. It carries no secrets:
// Server and Export identify the endpoint, but the Auth identity is never
// copied here.
type Report struct {
	StartedAt  time.Time     `json:"startedAt"`
	FinishedAt time.Time     `json:"finishedAt"`
	Elapsed    time.Duration `json:"elapsedNs"`

	Mode Mode `json:"mode"`

	Root   string `json:"root"`
	Server string `json:"server,omitempty"`
	Export string `json:"export,omitempty"`

	// SpecSHA256 is the hex SHA-256 of the spec bytes this run used, so a
	// caller (the GUI's apply gate) can prove a preview and the apply that
	// consumes it ran the SAME frozen spec bytes. It is "" when the run was
	// handed a *Spec without bytes to hash (only the byte form is hashable);
	// the GUI always supplies SpecYAML, so a GUI report always carries it.
	SpecSHA256 string `json:"specSHA256,omitempty"`

	Counts Counts `json:"counts"`

	// Complete is true only when the run reached the whole tree without being
	// interrupted and without hitting any unreadable directory, walk error, or
	// failed object. A cancelled, refused, or partial run is not complete.
	Complete bool `json:"complete"`
	// Incomplete lists the human-readable reasons Complete is false. It is
	// empty when Complete is true.
	Incomplete []string `json:"incomplete,omitempty"`
	// Verdict is one of the Verdict* constants, or "" for a run refused
	// before the tree was reached.
	Verdict string `json:"verdict"`
	// Warnings holds advisory lines the GUI must show in warning style, on
	// EVERY verdict: the probe-leftover warnings the run's transport recorded
	// (run.Result.ProbeWarnings) -- an interrupted run is exactly when a probe
	// whose CREATE reply was lost leaves a directory behind, and the operator
	// must still be told the path -- then the run's own WARNING: lines written
	// to the engine's error stream (the oversized-ACL advisory, the
	// end-of-run walk/fix/readdir advisories), and finally, when the preview's
	// sample capture itself could not be set up, one line saying so. Empty
	// when none happened.
	Warnings []string `json:"warnings,omitempty"`

	// Problems carries up to the first maxProblemLines lines from the run's
	// error log. On an interrupted or partly-applied run, the
	// up-to-maxErrOutReasons ErrOut refusal lines (when there are any) come
	// first, exactly as scan does.
	Problems []string `json:"problems,omitempty"`

	// Sample is preview-only: the first maxSampleLines "WOULD:" lines the run
	// recorded, oldest first -- concrete would-change lines for the confirm
	// screen. Always nil for an apply (it has no would-change lines to show,
	// and its audit trail is the engine's own evidence path, not this
	// report). Bounded by construction.
	Sample []string `json:"sample,omitempty"`
}

// Run performs req.Mode's half of the flow over req.Root and returns the
// Report. It returns whatever run.Run returns as its error: a clean apply is a
// nil error; a tree with failures, an interrupted or refused run is non-nil.
// In every case the Report describes what the run actually did, so a caller can
// render a useful screen on a non-nil error (a cancelled or partial run, say).
// A guard refusal or a spec-parse failure returns a *GuardError (or the parse
// error) with a populated Report and no transport use: Run checks every guard
// in guards.go BEFORE configuring a run, so a refusal provably touched nothing.
//
// progress, if non-nil, is forwarded to run.Config.Progress and is never called
// after Run returns. now supplies the start/finish timestamps; pass time.Now in
// production, a fixed clock in tests.
func Run(ctx context.Context, req Request, progress func(run.Progress), now func() time.Time) (Report, error) {
	if now == nil {
		now = time.Now
	}
	// specDigest is the hash the GUI's apply gate binds a preview to: the exact
	// bytes this run applied, so the preview and the apply that consumes its id
	// provably ran the same spec. Only the byte form is hashable; a run handed a
	// *Spec with no bytes leaves it empty.
	var specDigest string
	if len(req.SpecYAML) > 0 {
		sum := sha256.Sum256(req.SpecYAML)
		specDigest = hex.EncodeToString(sum[:])
	}
	// Supplying both spec forms is an ambiguous request: refusing it here (a
	// guard, before any transport exists) beats silently preferring one.
	if req.Spec != nil && len(req.SpecYAML) > 0 {
		gErr := &GuardError{
			Reason: ErrBothSpecForms.Error(),
			Plain:  "this request carries two specs at once; supply only one",
			Err:    ErrBothSpecForms,
		}
		t := now()
		return Report{
			StartedAt:  t,
			FinishedAt: t,
			Mode:       req.Mode,
			Root:       req.Root,
			Server:     req.Server,
			Export:     req.Export,
			SpecSHA256: specDigest,
			Complete:   false,
			Incomplete: []string{"refused before any server contact: " + guardPlain(gErr)},
		}, gErr
	}
	sp := req.Spec
	if sp == nil {
		if len(req.SpecYAML) == 0 {
			return Report{}, fmt.Errorf("repair: request has neither Spec nor SpecYAML")
		}
		parsed, err := spec.Parse(req.SpecYAML, "repair-request")
		if err != nil {
			// The tree was never touched; populate the Report with the
			// identity and the parse error rather than returning an empty one
			// next to the error, as scan does.
			t := now()
			return Report{
				StartedAt:  t,
				FinishedAt: t,
				Mode:       req.Mode,
				Root:       req.Root,
				Server:     req.Server,
				Export:     req.Export,
				SpecSHA256: specDigest,
				Complete:   false,
				Incomplete: []string{"refused before any server contact: the spec did not parse: " + err.Error()},
			}, fmt.Errorf("repair: parse spec: %w", err)
		}
		sp = parsed
	}

	// Every guard is pure and runs BEFORE any transport exists or is used: a
	// refusal here provably read and wrote nothing. An invalid exclude pattern
	// is deliberately NOT checked here -- the engine validates it and refuses
	// with its own words; surfacing that refusal through run (Problems /
	// Incomplete) keeps one definition of what a valid pattern is, as scan
	// does.
	if gErr := checkRequest(req, sp); gErr != nil {
		t := now()
		return Report{
			StartedAt:  t,
			FinishedAt: t,
			Mode:       req.Mode,
			Root:       req.Root,
			Server:     req.Server,
			Export:     req.Export,
			SpecSHA256: specDigest,
			Complete:   false,
			Incomplete: []string{"refused before any server contact: " + guardPlain(gErr)},
		}, gErr
	}

	// All sinks are bounded so a huge or chatty run cannot grow the GUI's
	// memory. Log holds only failures; ErrOut's lines are split by prefix:
	// ERROR: lines (refusal reasons -- a bad exclude pattern, a preflight
	// refusal) feed Problems/Incomplete, WARNING: lines (the oversized-ACL
	// advisory, the end-of-run walk/fix/readdir advisories) feed Warnings on
	// EVERY verdict, and the NOTE:/plain chatter is dropped. The split keeps a
	// warning flood from evicting the refusal lines the cap is sized for.
	logSink := newLineSink(maxProblemLines)
	errSink := newLineSink(64)
	warnSink := newLineSink(maxWarnLines)

	cfg := run.Config{
		Root:              req.Root,
		Spec:              sp,
		Exclude:           req.Exclude,
		Validate:          false,
		Transport:         "userspace",
		Server:            req.Server,
		Export:            req.Export,
		Auth:              req.Auth,
		SkipIdentityCheck: true,
		Quiet:             true,
		Workers:           req.Workers,
		BatchSize:         defaultBatchSize,
		Log:               logSink,
		ErrOut:            newPrefixSink(errSink, warnSink),
		Progress:          progress,
		// TransportInstance is req.Transport (nil in production, where run
		// builds and closes a userspace transport from the fields above).
		TransportInstance: req.Transport,
	}
	// OneFilesystem on BOTH modes: Scan, Preview and Apply must share one
	// filesystem scope, or the dry run promises a tree the write then skips
	// (or meets) across a nested mount. Note: run does not expose which mount
	// roots it skipped -- Prepass drops the foreign-FSID child silently -- so
	// no "skipped nested mounts" line can ride into Report.Warnings; the skip
	// itself is enforced, its listing is not (same shape as the CLI's
	// --one-filesystem).
	cfg.OneFilesystem = true
	switch req.Mode {
	case ModeApply:
		// The CLI's apply-minus-dry-run shape, plus the flags the GUI's apply
		// contract requires: Compare so already-correct objects are skipped
		// rather than rewritten (the only honest way "Candidates seen" can
		// overstate), and OneFilesystem (set above) so nested mounts under the
		// folder are skipped, never repaired (design section 4). Validate stays
		// false: this is the write run, not the check run.
		cfg.Apply = true
		cfg.DryRun = false
		cfg.Compare = true
		cfg.SetOwner = false
	default:
		// The CLI's dry run exactly: the engine's own defaulting
		// (Apply false implies DryRun true, run.go) plus the explicit flag.
		cfg.Apply = false
		cfg.DryRun = true
		cfg.Compare = false
		cfg.SetOwner = false
	}

	// Preview's Sample rides the engine's audit channel: the WOULD records go
	// to Config.Evidence (and ONLY there -- cfg.Log sees errors), so the
	// capture is an evidence sink with an in-memory shard (the Create seam)
	// under a scratch directory, closed and removed before Run returns. Apply
	// leaves Evidence nil: its report has no Sample, and wiring an audit sink
	// would be the GUI's separate durability decision, not this wrapper's.
	var sample []string
	var sampleWarning string
	var previewSink *evidence.Sink
	var mem *memCapture
	if req.Mode == ModePreview {
		mem = newMemCapture()
		dir, err := mkPreviewTempDir("", "permissionreset-repair-preview-*")
		if err == nil {
			// Register the cleanup the instant the directory exists: every
			// step below can fail, and a scratch directory left behind by a
			// preview that never started is a leak on the operator's disk.
			defer func() { _ = os.RemoveAll(dir) }()
			var sink *evidence.Sink
			sink, err = evidence.Open(evidence.Options{
				Dir:        dir,
				ShardBytes: -1, // never rotate: one in-memory shard for a bounded preview
				Create:     mem.create,
			})
			if err == nil {
				cfg.Evidence = sink
				previewSink = sink
			}
		}
		if err != nil {
			// A preview that cannot capture its sample still previews: the
			// counts are the point, the sample is garnish. Say so rather
			// than fail or stay silent.
			sampleWarning = "preview sample capture unavailable: " + err.Error()
		}
	}

	started := now()
	res, runErr := run.Run(ctx, cfg, io.Discard)
	finished := now()

	if previewSink != nil {
		// The preview wrote nothing, so the manifest may say complete whatever
		// the walk did; the error is only "the scratch manifest file failed".
		// Close drains the writer goroutine, so the capture is final when it
		// returns. The scratch directory -- the manifest and nothing else, the
		// shard lived in memory -- is removed by the defer registered when it
		// was created, which also covers the Open-failure path.
		_, _ = previewSink.Close(true)
		sample = mem.wouldLines()
	}

	// A cancel can land before run.Run ever records one: with the context done
	// during transport setup, preflight, or the identity stat, Run returns
	// context.Canceled with Interrupted false and every counter zero. The
	// caller cancelled either way, so the verdict must say "interrupted".
	// buildReport applies this to any outcome short of a finished clean apply,
	// mirroring scan.
	cancelled := ctx.Err() != nil || errors.Is(runErr, context.Canceled)

	rep := buildReport(req, started, finished, res, logSink, errSink, warnSink, runErr, cancelled)
	rep.SpecSHA256 = specDigest
	rep.Sample = sample
	if sampleWarning != "" {
		rep.Warnings = append(rep.Warnings, sampleWarning)
	}
	return rep, runErr
}

// buildReport turns one run's Result into the Report. cancelled says the run's
// context was done when run.Run returned, whether or not the run itself
// recorded the interruption; it outranks EVERY verdict: a clean apply result
// whose context went done before the report was built is reported as
// interrupted, because "cancelled" is the fact the operator knows and no
// counter can prove the green reading past it.
func buildReport(req Request, started, finished time.Time, res run.Result, logSink, errSink, warnSink *lineSink, runErr error, cancelled bool) Report {
	unreadableDirs := int64(res.DirFixErrors + res.ReaddirErrors)
	preview := req.Mode != ModeApply

	c := Counts{
		Enumerated:     res.Stats.Enumerated,
		AlreadyCorrect: res.Stats.Skipped,
		NoRule:         res.Stats.NoRule,
		Excluded:       res.Stats.Excluded,
		Symlinks:       res.Stats.Symlinks,
		Failed:         res.Stats.Errors,
		WalkErrors:     res.WalkErrors,
		UnreadableDirs: unreadableDirs,
		Errors:         res.TotalErrors,
	}
	if preview {
		// The dry run's per-object "applied" tally is its would-change tally
		// (the engine counts a WOULD as applied; see the Candidates comment on
		// Counts). Written stays 0: nothing was written, that is the promise.
		c.Candidates = res.Stats.Applied
		c.Written = 0
	} else {
		c.Written = res.Stats.Applied
		c.Candidates = 0
	}

	// The honest cancel sentence. It says some writes may have landed and
	// never claims what remains -- the counter cannot prove either (design
	// section 7's stop semantics).
	const cancelSentence = "stopped before finishing; some changes may already be written; scan again"

	var reasons []string
	if res.Interrupted {
		reasons = append(reasons, cancelSentence)
	}
	notReached := "not inspected"
	if !preview {
		notReached = "not repaired"
	}
	if unreadableDirs > 0 {
		reasons = append(reasons, fmt.Sprintf("unreadable directories: %d directories could not be read; their subtrees were %s", unreadableDirs, notReached))
	}
	if res.WalkErrors > 0 {
		reasons = append(reasons, fmt.Sprintf("enumeration errors: %d errors while walking the tree", res.WalkErrors))
	}
	if res.Stats.Errors > 0 {
		what := "could not be read"
		if !preview {
			what = "could not be repaired"
		}
		reasons = append(reasons, fmt.Sprintf("failed objects: %d objects %s", res.Stats.Errors, what))
	}

	// Complete means "the whole tree was seen and understood." Any
	// interruption, unreadable directory, walk error, or failed object makes
	// it false -- which is what keeps a verdict from ever calling a tree the
	// run did not fully process a good one.
	complete := !res.Interrupted && unreadableDirs == 0 && res.WalkErrors == 0 && res.Stats.Errors == 0

	var verdict string
	if preview {
		// Preview has one verdict; its honesty lives in Complete/Incomplete.
		verdict = VerdictPreview
	} else {
		switch {
		case res.Interrupted:
			verdict = VerdictInterrupted
		case runErr != nil && res.Stats.Enumerated == 0 && c.Written == 0:
			// Refused before the walk: a bad exclude pattern or a refused
			// preflight ends the run with the enumeration never started, so
			// no object was reached and no write can have landed. Calling
			// that partly-applied would claim a write progress the run
			// provably never had.
			verdict = VerdictRefused
			complete = false
			reasons = append(reasons, "refused before the walk: "+runErr.Error())
		case !complete:
			// Errors on an apply mean writes may have landed and work is
			// unproven -- never a green claim.
			verdict = VerdictPartlyApplied
		case c.Written+c.AlreadyCorrect == 0:
			// Nothing was ever compared: every spec-covered path had
			// vanished (or the spec covered nothing the walk reached). This
			// is NOT "already correct" -- not one object ever held the
			// spec's ACL as far as this run can prove.
			verdict = VerdictNothingCompared
		case c.Written == 0:
			verdict = VerdictNothingToChange
		default:
			verdict = VerdictApplied
		}
	}

	// The cancel the run never recorded: the context went done during
	// transport setup, preflight or the identity stat -- or after run.Run
	// returned but before this report was built -- so the run reads clean
	// while the operator already knows they stopped it. Cancellation
	// outranks EVERY verdict, green included: the confirmed write counts are
	// kept (the counters stand), but the verdict says interrupted, because a
	// green word past a cancel is the one claim the timing can never prove.
	if cancelled && verdict != VerdictInterrupted {
		complete = false
		verdict = VerdictInterrupted
		reasons = append([]string{cancelSentence}, reasons...)
	}

	// run.Run returns an error for a refused preflight (a bad exclude pattern,
	// a traversal-lockout refusal) as well as for object failures. If it
	// failed and the run nevertheless reads clean, the tree was NOT fully
	// processed -- an all-zero clean-looking nothing-to-change over a refused
	// run would be the single most dangerous lie this report could tell (an
	// operator who believed it would stop here). Downgrade: never a green
	// verdict behind a run error. (A refusal that never reached the tree went
	// to VerdictRefused above; a refusal after it lands here.)
	if runErr != nil && complete && (verdict == VerdictApplied || verdict == VerdictNothingToChange || verdict == VerdictNothingCompared || verdict == VerdictPreview) {
		complete = false
		if !preview {
			verdict = VerdictPartlyApplied
		}
		reasons = append(reasons, "the run stopped before finishing: "+runErr.Error())
	}

	// The run's own error is often the generic errRunFailed; the specific
	// refusal went to ErrOut. On a run that errored or did not complete,
	// surface up to the first maxErrOutReasons ERROR: lines -- trimmed,
	// prefix kept -- in Problems always and, while not complete, in
	// Incomplete. NOTE/WARNING chatter (the inheritance note, the audit
	// proof line) never names a failure, so it stays out, exactly as in scan.
	problems, _ := logSink.snapshot()
	errLines, _ := errSink.snapshot()
	if runErr != nil || verdict == VerdictPartlyApplied || verdict == VerdictInterrupted {
		var top []string
		for _, line := range errLines {
			if len(top) == maxErrOutReasons {
				break
			}
			if t := strings.TrimSpace(line); strings.HasPrefix(t, "ERROR:") {
				top = append(top, t)
			}
		}
		if len(top) > 0 {
			if !complete {
				reasons = append(reasons, top...)
			}
			problems = append(append([]string{}, top...), problems...)
		}
	}

	// Warnings ride EVERY verdict -- probe leftovers first, then the run's own
	// WARNING: lines (the oversized-ACL advisory, the end-of-run walk/fix/
	// readdir advisories). They name conditions the operator must see even on
	// a green or interrupted run, so they are not tied to any one verdict.
	var warnings []string
	warnings = append(warnings, res.ProbeWarnings...)
	if warnSink != nil {
		warnLines, _ := warnSink.snapshot()
		warnings = append(warnings, warnLines...)
	}

	return Report{
		StartedAt:  started,
		FinishedAt: finished,
		Elapsed:    finished.Sub(started),
		Mode:       req.Mode,
		Root:       req.Root,
		Server:     req.Server,
		Export:     req.Export,
		Counts:     c,
		Complete:   complete,
		Incomplete: reasons,
		Verdict:    verdict,
		Warnings:   warnings,
		Problems:   problems,
	}
}

// memCapture is the preview's evidence shard kept entirely in memory: the
// engine's audit records land here via the evidence.Options.Create seam, and
// wouldLines reads the WOULD records back. It exists so a preview -- a run
// that must never write -- captures its Sample without creating audit files
// the operator did not ask for. (The scratch directory evidence.Open insists on
// holds only the manifest and is removed before Run returns.)
//
// The capture is BOUNDED while it is written, not after: records arrive as
// arbitrary Write fragments (the evidence writer flushes when it likes), so
// lines are assembled here with a bounded carry, the first maxSampleLines WOULD
// records are kept complete, every later WOULD record is counted and discarded,
// and non-WOULD records are dropped on arrival. A preview over a 10-million-
// object tree therefore holds ~20 lines of sample, not the tree's audit log.
type memCapture struct {
	mu      sync.Mutex
	keep    []string
	dropped int
	carry   []byte
}

type memFile struct {
	c *memCapture
}

func (m *memCapture) create(string) (evidence.File, error) { return &memFile{c: m}, nil }

// Write never reports an error: a capture that failed would make the ENGINE
// stop scheduling writes, so this type must never look like a failing file.
func (f *memFile) Write(p []byte) (int, error) {
	f.c.record(p)
	return len(p), nil
}

func (f *memFile) Sync() error  { return nil }
func (f *memFile) Close() error { return nil }

func newMemCapture() *memCapture { return &memCapture{} }

func (m *memCapture) record(p []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	data := append(m.carry, p...)
	for {
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			break
		}
		line := string(data[:i])
		data = data[i+1:]
		if !strings.HasPrefix(line, wouldPrefix) {
			continue // not sample material: drop it now, keep nothing
		}
		if len(m.keep) < maxSampleLines {
			m.keep = append(m.keep, line)
		} else {
			m.dropped++
		}
	}
	if len(data) > maxCarry {
		// A runaway unterminated record: keep the tail, count the loss, so
		// the carry cannot grow with the tree.
		m.dropped++
		data = data[len(data)-maxCarry:]
	}
	m.carry = data
}

// wouldLines returns the kept WOULD records, oldest first -- at most
// maxSampleLines of them. Called after the sink's Close, so the writer
// goroutine is finished and the capture is final.
func (m *memCapture) wouldLines() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.keep...)
}

// droppedCount reports how many WOULD records past the cap were seen and
// discarded (tests pin that bounding kept counting).
func (m *memCapture) droppedCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.dropped
}

// prefixSink assembles complete lines (the run's io.Writer gives no line
// guarantees) and routes each by its trimmed prefix: "ERROR:" to the error
// sink, "WARNING:" to the warnings sink, everything else (NOTE: lines and
// plain chatter that names no failure and no advisory) is dropped. Both sinks
// are bounded lineSinks, so neither class can evict the other's cap.
type prefixSink struct {
	mu    sync.Mutex
	errW  *lineSink
	warnW *lineSink
	carry []byte
}

func newPrefixSink(errW, warnW *lineSink) *prefixSink { return &prefixSink{errW: errW, warnW: warnW} }

func (s *prefixSink) Write(p []byte) (int, error) {
	n := len(p)
	s.mu.Lock()
	defer s.mu.Unlock()
	data := append(s.carry, p...)
	for {
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			break
		}
		s.route(string(data[:i]))
		data = data[i+1:]
	}
	if len(data) > maxCarry {
		data = data[len(data)-maxCarry:]
	}
	s.carry = data
	return n, nil
}

func (s *prefixSink) route(line string) {
	t := strings.TrimSpace(line)
	switch {
	case t == "":
	case strings.HasPrefix(t, "ERROR:"):
		_, _ = s.errW.Write([]byte(t + "\n"))
	case strings.HasPrefix(t, "WARNING:"):
		_, _ = s.warnW.Write([]byte(t + "\n"))
	}
}

// snapshot returns the ERROR: and WARNING: lines routed so far.
func (s *prefixSink) snapshot() (errs, warns []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, _ := s.errW.snapshot()
	w, _ := s.warnW.snapshot()
	return e, w
}

// lineSink is an io.Writer that keeps at most max complete lines and drops the
// rest, so a bounded buffer holds the first few problem lines without growing
// with the tree. It is safe for concurrent use: run hands Log to many workers.
// (Structurally identical to scan's, by contract: two packages, one proven
// shape.)
type lineSink struct {
	mu      sync.Mutex
	max     int
	keep    []string
	dropped int
	carry   []byte
}

func newLineSink(max int) *lineSink { return &lineSink{max: max} }

const maxCarry = 1 << 16 // a single unterminated line is capped so carry stays bounded

func (s *lineSink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(p)
	if len(s.keep) >= s.max {
		// Past the cap we no longer parse: count what we can and discard, keeping
		// memory bounded regardless of how much the run writes.
		s.dropped++
		return n, nil
	}
	data := s.carry
	data = append(data, p...)
	for {
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			break
		}
		line := string(data[:i])
		data = data[i+1:]
		if line != "" {
			if len(s.keep) < s.max {
				s.keep = append(s.keep, line)
			} else {
				s.dropped++
			}
		}
	}
	if len(data) > maxCarry {
		// Drop a runaway partial line rather than let carry grow.
		s.dropped++
		data = data[len(data)-maxCarry:]
	}
	s.carry = data
	return n, nil
}

func (s *lineSink) snapshot() (lines []string, dropped int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.keep))
	copy(out, s.keep)
	return out, s.dropped
}
