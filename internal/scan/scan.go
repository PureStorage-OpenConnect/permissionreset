// Package scan drives a read-only "Scan": it walks a server tree, compares every
// object against a permission spec, and returns a machine-readable Report -- the
// engine a GUI runs without the command line in the loop.
//
// It is a thin wrapper over run.Run in validate mode. Everything about the walk,
// the spec matching and the counting lives in internal/run; scan never
// reimplements them and never calls anything but run.Run on the tree. The whole
// point is that a GUI Scan and a CLI --validate produce identical numbers, because
// they are the same run. One deliberate flag is always on here: OneFilesystem,
// because the GUI's Scan, Preview and Apply must share one filesystem scope --
// `--validate --one-filesystem` is the command line's matching shape.
//
// Portability: nothing here uses a Unix-only API. A Scan is offline-testable
// against an in-memory transport and builds for Windows and macOS as the engine
// does.
package scan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/run"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/spec"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// maxProblemLines bounds how many of the run's log lines a Report carries. The
// validate log holds only what went wrong -- mismatches and object errors -- so
// this is "the first N problems," not a sample of the whole tree.
const maxProblemLines = 200

// maxErrOutReasons bounds how many of the run's ErrOut lines an incomplete or
// failed Report carries into Incomplete and Problems. run.Run's refusal
// reasons -- a bad exclude pattern, a sacl refusal, a preflight failure --
// arrive there, and the first few lines name the cause well enough for a GUI
// panel without letting a hint block grow the report.
const maxErrOutReasons = 5

// defaultBatchSize is the validate worker batch scan.Run hands to run.Run. A GUI
// scan does not tune it; this is just enough to satisfy run's BatchSize >= 1
// requirement and group ACL reads sensibly.
const defaultBatchSize = 256

// Request describes one Scan. Root is the directory to walk; Server and Export
// name the userspace NFS endpoint used when the caller does not supply its own
// Transport. Exactly one of Spec or SpecYAML names the rules to check against.
//
// No field here is secret except the Auth identity, and Auth is never copied into
// the Report or persisted.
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

	// Transport is a test seam. When non-nil it is handed to run.Run as
	// Config.TransportInstance: run uses it directly and does NOT close it (the
	// caller owns it), and no real endpoint is contacted. When nil, Scan lets run
	// build a fresh userspace transport from Server/Export/Auth for this call and
	// close it on the way out -- a fresh transport per Scan, exactly as the CLI
	// does for --transport=userspace.
	Transport transport.Transport
}

// Scan runs a read-only validate over req.Root and returns the Report. It returns
// whatever run.Run returns as its error: a clean tree is a nil error, while a
// tree with mismatches, an interrupted run, or a refused spec is a non-nil error.
// In every case the Report describes what the run actually did, so a caller can
// render a useful screen on a non-nil error (a cancelled or partial scan, say).
//
// progress, if non-nil, is forwarded to run.Config.Progress and is never called
// after Scan returns. now supplies the start/finish timestamps; pass time.Now in
// production, a fixed clock in tests.
func Scan(ctx context.Context, req Request, progress func(run.Progress), now func() time.Time) (Report, error) {
	if now == nil {
		now = time.Now
	}
	sp := req.Spec
	if sp == nil {
		if len(req.SpecYAML) == 0 {
			return Report{}, fmt.Errorf("scan: request has neither Spec nor SpecYAML")
		}
		parsed, err := spec.Parse(req.SpecYAML, "scan-request")
		if err != nil {
			// The tree was never checked, and the caller (the GUI's runScan)
			// saves and emits the Report like any other outcome: populate it
			// with the identity and the parse error rather than returning an
			// empty one next to the error.
			t := now()
			return Report{
				StartedAt:  t,
				FinishedAt: t,
				Root:       req.Root,
				Server:     req.Server,
				Export:     req.Export,
				Complete:   false,
				Incomplete: []string{"the scan stopped before checking the tree: " + err.Error()},
				Verdict:    VerdictIncomplete,
			}, fmt.Errorf("scan: parse spec: %w", err)
		}
		sp = parsed
	}

	// Both sinks are bounded so a huge or chatty run cannot grow the GUI's memory.
	// Log holds only failures and mismatches; ErrOut holds the run's notes,
	// warnings and the specific refusal reasons (a bad exclude pattern, a sacl
	// refusal, a preflight failure). Up to maxErrOutReasons ErrOut lines ride
	// into an incomplete or failed Report -- the run's error alone ("permission
	// repair run failed") would not say why.
	logSink := newLineSink(maxProblemLines)
	errSink := newLineSink(64)

	started := now()
	cfg := run.Config{
		Root:              req.Root,
		Spec:              sp,
		Exclude:           req.Exclude,
		Validate:          true,
		Apply:             false,
		DryRun:            false,
		Transport:         "userspace",
		Server:            req.Server,
		Export:            req.Export,
		Auth:              req.Auth,
		SkipIdentityCheck: true,
		Quiet:             true,
		Workers:           req.Workers,
		BatchSize:         defaultBatchSize,
		Log:               logSink,
		ErrOut:            errSink,
		Progress:          progress,
		// OneFilesystem: the GUI's Scan, Preview and Apply must share one
		// filesystem scope, so the check never certifies a tree the write
		// would skip (or meet) across a nested mount. This narrows only the
		// GUI wrapper; the CLI --validate stays as it is. run enforces the
		// skip by refusing to descend a foreign-FSID child but does not
		// expose which mount roots it skipped (Prepass drops them silently),
		// so no "skipped nested mounts" line can ride into Report.Warnings.
		OneFilesystem: true,
		// TransportInstance is req.Transport (nil in production, where run builds
		// and closes a userspace transport from the fields above). Evidence and
		// Checkpoint are deliberately left nil: a Scan is read-only and stateless.
		TransportInstance: req.Transport,
	}
	res, runErr := run.Run(ctx, cfg, io.Discard)
	finished := now()

	// A cancel can land before run.Run ever records one: with the context done
	// during transport setup, preflight or the identity stat, Run returns
	// context.Canceled with Interrupted false and every counter zero, and the
	// walk's in-loop check never runs. The caller cancelled either way, so the
	// verdict must say "cancelled", not "incomplete". buildReport applies this
	// to any outcome short of a finished all-clear scan.
	cancelled := ctx.Err() != nil || errors.Is(runErr, context.Canceled)

	return buildReport(req, started, finished, res, logSink, errSink, runErr, cancelled), runErr
}

// Counts is the headline tally of a Scan, derived from run.Result. The mapping is
// deliberately explicit so the Report and the CLI --validate summary cannot drift:
//
//	Enumerated     = Result.Stats.Enumerated  (objects the run admitted for checking)
//	Matched        = Result.MatchCount
//	Mismatched     = Result.MismatchCount
//	UnreadableDirs = Result.DirFixErrors + Result.ReaddirErrors
//	                 (directories whose listing failed and could not be repaired;
//	                  their whole subtrees were never checked -- the same figure
//	                  --validate prints as "Unreadable dirs")
//	Excluded       = Result.Stats.Excluded
//	Symlinks       = Result.Stats.Symlinks    (not followed, not checked)
//	ObjectErrors   = Result.UnreadableCount   (objects whose stat or ACL read failed,
//	                  so neither matched nor mismatched)
//	WalkErrors     = Result.WalkErrors
//	Errors         = Result.TotalErrors       (the headline count the CLI prints;
//	                  = ObjectErrors + WalkErrors + UnreadableDirs + Mismatched)
//
//	NoConstraint   = Result.NoConstraintCount (objects the enumerated set
//	                included but the effective spec rule said nothing about;
//	                deliberately NOT in Matched -- nothing was compared)
type Counts struct {
	Enumerated     int64 `json:"enumerated"`
	Matched        int64 `json:"matched"`
	Mismatched     int64 `json:"mismatched"`
	NoConstraint   int64 `json:"noConstraint"`
	UnreadableDirs int64 `json:"unreadableDirs"`
	Excluded       int64 `json:"excluded"`
	Symlinks       int64 `json:"symlinks"`
	ObjectErrors   int64 `json:"objectErrors"`
	WalkErrors     int64 `json:"walkErrors"`
	Errors         int64 `json:"errors"`
}

// Verdict is the one-word outcome a GUI shows. The five values below are the
// only ones Scan produces.
const (
	VerdictAllMatch = "all match"
	// VerdictNothingCompared means the walk completed but no comparison
	// happened: Matched+Mismatched == 0, so either no spec rule applied to any
	// scanned object (every object landed on a constraint-free default) or the
	// tree held no checkable object at all. It is deliberately NOT "all
	// match": an untested tree must not read as a clean one.
	VerdictNothingCompared = "nothing-compared"
	VerdictMismatches      = "mismatches"
	VerdictIncomplete      = "incomplete"
	VerdictCancelled       = "cancelled"
)

// Report is the durable record of one Scan. It carries no secrets: Server and
// Export identify the endpoint, but the Auth identity is never copied here.
type Report struct {
	StartedAt  time.Time     `json:"startedAt"`
	FinishedAt time.Time     `json:"finishedAt"`
	Elapsed    time.Duration `json:"elapsedNs"`

	Root   string `json:"root"`
	Server string `json:"server,omitempty"`
	Export string `json:"export,omitempty"`

	Counts Counts `json:"counts"`

	// Complete is true only when the run walked the whole tree without being
	// interrupted and without hitting any unreadable directory, walk error, or
	// unreadable object. A cancelled or partial scan is not complete.
	Complete bool `json:"complete"`
	// Incomplete lists the human-readable reasons Complete is false -- cancelled,
	// unreadable directories, enumeration errors, unreadable objects. It is empty
	// when Complete is true.
	Incomplete []string `json:"incomplete,omitempty"`
	// Verdict is one of the Verdict* constants.
	Verdict string `json:"verdict"`
	// Warnings holds advisory lines the GUI must show in warning style.
	// Two producers: the probe-leftover warnings the run's userspace
	// transport recorded (run.Result.ProbeWarnings), which ride with EVERY
	// verdict -- a cancelled or incomplete scan is exactly when a probe
	// whose CREATE reply was lost leaves a directory behind, and the
	// operator must still be told the path -- and the VerdictNothingCompared
	// sentence, which rides only with that verdict: a scan that compared
	// nothing is neither green nor a mismatch, and the sentence says so.
	// Empty when neither happened.
	Warnings []string `json:"warnings,omitempty"`

	// Problems carries up to the first maxProblemLines lines from the run's error
	// log: mismatch details and object-error lines, oldest first. On an
	// incomplete or failed run, the up-to-maxErrOutReasons ErrOut refusal
	// lines (when there are any) come first.
	Problems []string `json:"problems,omitempty"`
}

// buildReport turns one run's Result into the Report. cancelled says the run's
// context was done when run.Run returned (the caller cancelled), whether or
// not the run itself recorded the interruption; it forces the "cancelled"
// verdict for any scan that did not finish all-clear.
func buildReport(req Request, started, finished time.Time, res run.Result, logSink, errSink *lineSink, runErr error, cancelled bool) Report {
	unreadableDirs := int64(res.DirFixErrors + res.ReaddirErrors)

	c := Counts{
		Enumerated:     res.Stats.Enumerated,
		Matched:        res.MatchCount,
		Mismatched:     res.MismatchCount,
		NoConstraint:   res.NoConstraintCount,
		UnreadableDirs: unreadableDirs,
		Excluded:       res.Stats.Excluded,
		Symlinks:       res.Stats.Symlinks,
		ObjectErrors:   res.UnreadableCount,
		WalkErrors:     res.WalkErrors,
		Errors:         res.TotalErrors,
	}

	var reasons []string
	if res.Interrupted {
		reasons = append(reasons, "cancelled: the scan was interrupted before it finished")
	}
	if unreadableDirs > 0 {
		reasons = append(reasons, fmt.Sprintf("unreadable directories: %d directories could not be read; their subtrees were not checked", unreadableDirs))
	}
	if res.WalkErrors > 0 {
		reasons = append(reasons, fmt.Sprintf("enumeration errors: %d errors while walking the tree", res.WalkErrors))
	}
	if res.UnreadableCount > 0 {
		reasons = append(reasons, fmt.Sprintf("unreadable objects: %d objects could not be read or compared", res.UnreadableCount))
	}

	// Complete means "the whole tree was seen and understood." Any interruption,
	// unreadable directory, walk error, or unreadable object makes it false, which
	// is exactly what keeps Verdict from ever claiming "all match" on a tree the
	// run did not fully check.
	complete := !res.Interrupted && unreadableDirs == 0 && res.WalkErrors == 0 && res.UnreadableCount == 0

	// Precedence: cancelled > incomplete > mismatches > nothing-compared >
	// all match. A scan that stopped early is reported as such rather than as
	// a clean "mismatches," which would overstate confidence in a partial
	// result. A scan that completed but compared nothing (every object landed
	// on a constraint-free default, or nothing checkable was reached) is
	// "nothing-compared", never "all match": matchCount excludes no-constraint
	// objects, so Matched+Mismatched == 0 says exactly "no object passed a
	// comparison". A partially constrained spec still lands on all match with
	// the NoConstraint count riding in Counts.
	var verdict string
	switch {
	case res.Interrupted:
		verdict = VerdictCancelled
	case !complete:
		verdict = VerdictIncomplete
	case c.Mismatched > 0 || c.Errors > 0:
		verdict = VerdictMismatches
	case c.Matched+c.Mismatched == 0:
		verdict = VerdictNothingCompared
	default:
		verdict = VerdictAllMatch
	}

	// A cancel the run never recorded: the context went done during transport
	// setup, preflight or the identity stat, so run.Run returned
	// context.Canceled with Interrupted false and the counters below are
	// whatever the run managed before that. The operator stopped this scan;
	// "incomplete" would read like an engine failure and "nothing-compared"
	// like a spec problem, and neither is true. Any outcome short of a
	// finished all-clear run reports as cancelled, in place of the
	// interrupted-verdict branch above for the case that branch could not
	// see. A scan that reached "all match" did its work before the cancel
	// landed and keeps its verdict.
	if cancelled && verdict != VerdictAllMatch && verdict != VerdictCancelled {
		complete = false
		verdict = VerdictCancelled
		reasons = append([]string{"cancelled: the scan was interrupted before it finished"}, reasons...)
	}

	// run.Run returns an error for a refused preflight or spec as well as for
	// mismatches. If it failed and nothing above explains it, the tree was not
	// checked, so the report must not say "all match" -- and a clean-looking
	// nothing-compared over a refused run (walk never started, all counters
	// zero) is "incomplete" with the refusal for the same reason.
	if runErr != nil && (verdict == VerdictAllMatch || verdict == VerdictNothingCompared) {
		complete = false
		verdict = VerdictIncomplete
		reasons = append(reasons, "the scan stopped before checking the tree: "+runErr.Error())
	}

	// The probe-leftover lines ride with EVERY verdict, including the
	// cancelled and incomplete ones this warning exists for: the transport
	// could not remove a may-have-landed probe because no reply proved it
	// ours, so the report is the only place left to say which path an
	// operator should delete by hand. The nothing-compared sentence, by
	// contrast, still rides only with the verdict that produced it, attached
	// after the downgrade above so a refused run's report carries its
	// reasons in Incomplete instead.
	var warnings []string
	warnings = append(warnings, res.ProbeWarnings...)
	if verdict == VerdictNothingCompared {
		// The exit-code clause names the command line equivalent so a GUI
		// operator and a script driver read the same outcome: the CLI's
		// --validate over this tree exits 4 (exitCodeNothingCompared), not 0.
		warnings = append(warnings, "No objects were compared: no rule in the spec applied to anything that was scanned; a command line validate of this would exit 4")
	}

	// The run's own error is often the generic errRunFailed; the specific
	// refusal (bad exclude pattern, sacl refusal, preflight failure) went to
	// ErrOut. On an incomplete or failed run, surface up to the first
	// maxErrOutReasons of those lines -- trimmed, "ERROR:" prefix kept -- in
	// Problems always and, while the report is not complete, in Incomplete.
	// A complete-but-mismatched run (runErr != nil, Complete true) keeps them
	// out of Incomplete: that field's contract is "empty when Complete".
	problems, _ := logSink.snapshot()
	errLines, _ := errSink.snapshot()
	if runErr != nil || verdict == VerdictIncomplete {
		var top []string
		for _, line := range errLines {
			if len(top) == maxErrOutReasons {
				break
			}
			// Only the run's ERROR lines name failures; ErrOut also carries
			// NOTE/WARNING chatter (the audit-bypass proof line), which is not
			// a reason a tree went unchecked.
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

	return Report{
		StartedAt:  started,
		FinishedAt: finished,
		Elapsed:    finished.Sub(started),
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

// lineSink is an io.Writer that keeps at most max complete lines and drops the
// rest, so a bounded buffer holds the first few problem lines without growing with
// the tree. It is safe for concurrent use: run hands Log to many workers.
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
