package partition

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/fsync"
)

// StateName is the state file inside the manifest's state_dir. The state
// file, the report and the lock file all carry a leading dot: partition names
// must start with a letter or a digit (nameRE in manifest.go), so no
// partition's directory under state_dir can ever equal one of them -- on any
// volume, including the case-folding ones the manifest may travel through.
// That is why manifest validation no longer reserves these names.
const StateName = ".permissionreset-state.json"

// legacyStateName is where releases before the dot-prefixed names wrote the
// state file. --resume still reads it (see loadState), but reading is not
// resuming: openState refuses a state whose tool_version differs from this
// binary's, so the fallback only ever resumes a state written by THIS tool
// version before the file rename shipped. A state left by an older release is
// read, refused by that version check, and the run must be restarted under a
// new state_dir. The next save writes StateName and the legacy file is left
// alone. A DIRECTORY of this name is a partition's own directory --
// "state.json" is an ordinary partition name now -- and is never state.
const legacyStateName = "state.json"

// ReportName is the aggregate report a partitioned run writes into the
// manifest's state_dir after every invocation. The writer lives in the
// command (cmd/permissionreset runPartitioned); the name lives here beside
// the other tool file names so the three cannot drift.
const ReportName = ".permissionreset-report.json"

// lockName is the lock file the state directory holds for the life of a
// run (lockDir).
const lockName = ".permissionreset-lock"

// legacyLockName is where releases before the dot-prefixed names took the
// state-directory lock. Those binaries created this file and held it for the
// life of the run; they never removed it. lockDir try-locks a regular file of
// this name when one already exists, so a pre-rename binary that is still
// running against the same state_dir is refused rather than raced. This is
// best effort: a pre-rename binary that starts AFTER this run has no reason to
// look at the new lock, so the ordering that excludes it is operator
// discipline, not the lock (docs/partitions.md says so). The legacy lock is
// never created here -- a partition named "lock" owns that NAME as a
// directory now, and a directory of that name is never a lock.
const legacyLockName = "lock"

// statPath is os.Stat as a package seam: loadState's legacy lookup and
// lockDir's legacy check must tell "absent" from "unreadable", and a test
// cannot arrange an EACCES-on-stat on a filesystem its user can still read.
var statPath = os.Stat

const stateVersion = 1

// Partition status values.
const (
	StatusPending  = "pending"
	StatusRunning  = "running"
	StatusComplete = "complete"
	StatusFailed   = "failed"
)

// State is the durable record of a partitioned run: which partitions are done,
// and every attempt's result. It is rewritten whole (temp file, fsync,
// rename) after every status change, so a crash leaves either the old file or
// the new one.
type State struct {
	Version        int    `json:"state_version"`
	ManifestDigest string `json:"manifest_sha256"`
	// Mode is "apply" or "validate". A state belongs to one: a validate that
	// resumed an apply's state would report repairs as verified.
	Mode string `json:"mode"`
	// OneFilesystem records the run's --one-filesystem, which changes what a
	// completed partition means (other-filesystem children count as done
	// unwalked when it is set). A state file written before this field existed
	// decodes as false, which is the legacy meaning (flag off): such a state
	// still resumes with the flag off and is refused with it on.
	OneFilesystem bool                `json:"one_filesystem,omitempty"`
	ToolVersion   string              `json:"tool_version"`
	Identities    map[string]Identity `json:"identities,omitempty"`
	Partitions    []PartState         `json:"partitions"`
}

// PartState is one partition's progress.
type PartState struct {
	Name     string    `json:"name"`
	Root     string    `json:"root"`
	Status   string    `json:"status"`
	Attempts []Attempt `json:"attempts,omitempty"`
}

// Attempt is one run of one partition.
type Attempt struct {
	N        int       `json:"n"`
	Started  time.Time `json:"started"`
	Ended    time.Time `json:"ended,omitzero"`
	Resumed  bool      `json:"resumed"`
	ExitCode int       `json:"exit_code"`
	Error    string    `json:"error,omitempty"`
	// Reasons says why a finished attempt is not complete.
	Reasons             []string `json:"reasons,omitempty"`
	Counts              Counts   `json:"counts"`
	EnumerationComplete bool     `json:"enumeration_complete"`
	Interrupted         bool     `json:"interrupted,omitempty"`
	// Uncounted is set when the process died during the attempt: what it did
	// before dying is not in Counts.
	Uncounted bool `json:"uncounted,omitempty"`
	// HandedOff is the residual's pruned partition roots, this attempt.
	HandedOff      []string `json:"handed_off,omitempty"`
	Checkpoint     string   `json:"checkpoint,omitempty"`
	ErrorLog       string   `json:"error_log,omitempty"`
	EvidenceDir    string   `json:"evidence_dir,omitempty"`
	EvidenceStatus string   `json:"evidence_status,omitempty"`
	// EvidenceRecords is records written to the attempt's shards.
	EvidenceRecords int64 `json:"evidence_records,omitempty"`
}

// Counts is one attempt's object counts, the same fields the run summary
// reports, so an aggregate is a plain sum.
type Counts struct {
	Enumerated int64 `json:"enumerated"`
	Applied    int64 `json:"applied"`
	Skipped    int64 `json:"skipped"`
	// NoRule is objects the effective spec rule said nothing about, kept apart
	// from Skipped exactly as the single-run summary and JSON summary keep
	// them. A state file from before this field existed decodes it as zero.
	NoRule       int64 `json:"no_rule,omitempty"`
	Symlinks     int64 `json:"symlinks"`
	Excluded     int64 `json:"excluded"`
	Failed       int64 `json:"failed"`
	Match        int64 `json:"match"`
	Mismatch     int64 `json:"mismatch"`
	Unreadable   int64 `json:"unreadable"`
	NotAttempted int64 `json:"not_attempted"`
	TotalErrors  int64 `json:"total_errors"`
}

func (c *Counts) add(o Counts) {
	c.Enumerated += o.Enumerated
	c.Applied += o.Applied
	c.Skipped += o.Skipped
	c.NoRule += o.NoRule
	c.Symlinks += o.Symlinks
	c.Excluded += o.Excluded
	c.Failed += o.Failed
	c.Match += o.Match
	c.Mismatch += o.Mismatch
	c.Unreadable += o.Unreadable
	c.NotAttempted += o.NotAttempted
	c.TotalErrors += o.TotalErrors
}

// part returns name's state, or nil.
func (s *State) part(name string) *PartState {
	for i := range s.Partitions {
		if s.Partitions[i].Name == name {
			return &s.Partitions[i]
		}
	}
	return nil
}

func newState(p *Plan, mode string, oneFilesystem bool, toolVersion string, ids map[string]Identity) *State {
	s := &State{
		Version: stateVersion, ManifestDigest: p.Digest, Mode: mode,
		OneFilesystem: oneFilesystem, ToolVersion: toolVersion, Identities: ids,
	}
	for _, j := range p.Jobs {
		s.Partitions = append(s.Partitions, PartState{Name: j.Name, Root: j.Root, Status: StatusPending})
	}
	return s
}

// loadState reads the state file, or returns nil when there is none; the
// second result is the file it read (empty when there was none), so operator
// messages name the file that actually holds the record. A state dir whose
// only record is the legacy regular file (legacyStateName) is read from it,
// and the next save writes StateName. What actually resumes is bounded by the
// tool-version check in openState, not by this read: only a legacy file
// written by this same tool version gets past it, so a run interrupted by a
// release upgrade is refused and must be restarted with a new state_dir (see
// legacyStateName). A directory of the legacy name is a partition's own
// directory, not state, and reads as no state file. A stat failure that is
// not absence (a permission error, say) says nothing about the legacy file,
// so it is returned, not swallowed as "no state" -- guessing absence could
// start a second run beside a state that is there.
func loadState(dir string) (*State, string, error) {
	path := filepath.Join(dir, StateName)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		legacy := filepath.Join(dir, legacyStateName)
		fi, statErr := statPath(legacy)
		if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
			return nil, "", statErr
		}
		if statErr != nil || !fi.Mode().IsRegular() {
			return nil, "", nil
		}
		if data, err = os.ReadFile(legacy); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, "", nil
			}
			return nil, "", err
		}
		path = legacy
	} else if err != nil {
		return nil, "", err
	}
	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, "", fmt.Errorf("%s: %w", path, err)
	}
	if s.Version != stateVersion {
		return nil, "", fmt.Errorf("%s: unsupported state version %d", path, s.Version)
	}
	return &s, path, nil
}

// save writes the state atomically.
func (s *State) save(dir string) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, StateName), append(data, '\n'))
}

func writeAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return fsync.SyncDir(filepath.Dir(path))
}

// lockDir takes an exclusive, non-blocking lock on dir/.permissionreset-lock
// for the life of the process. Two drivers on one state directory would run
// the same partition at once, which is exactly the shared-boundary race serial
// execution rules out, so the second is refused rather than queued.
//
// Releases from before the dot-prefixed names lock dir/lock instead, and do
// not know this file exists, so the two names alone would let one old and one
// current binary run against one state_dir at the same time. lockDir therefore
// also try-locks the legacy file when a regular dir/lock already exists (see
// legacyLockName for why existence is the precondition and why a directory of
// that name is ignored). A held legacy lock is refused exactly like a held
// new lock. The one exception is a legacy file that is the SAME inode as the
// new lock (a hard link): one flock on that inode is the whole lock, so the
// shared inode is locked once, through the new name, and the second handle is
// dropped -- joining both names would have this process contend with its own
// first flock.
//
// The same-inode decision compares the OPEN handles (each handle's Stat()
// through os.SameFile), never two stats. A stat and a later open of the same
// NAME can describe different inodes if the file was replaced in between, and
// the decision must be about the file this call is going to lock: with stats,
// a same-inode answer could describe an inode that the subsequent open no
// longer reaches, and the legacy lock actually sitting under the name would be
// silently joined by nobody. Comparing handles makes "lock once" and "lock
// both" each a statement about the inodes that are opened here and locked
// here.
func lockDir(dir string) (release func(), err error) {
	// The legacy lock is opened (never created) first, and flocked before the
	// new lock file is opened with O_CREATE, so a refusal on it leaves the
	// state directory exactly as it was found.
	legacy, err := openExistingLegacy(dir)
	if err != nil {
		return nil, err
	}
	newPath := filepath.Join(dir, lockName)
	if legacy != nil {
		// Is the legacy name a different file, or this run's own new lock seen
		// from its old name? Compare the handles (see the rule in the doc
		// above): open the new name WITHOUT O_CREATE first, so this check
		// creates nothing either.
		nf, openErr := os.OpenFile(newPath, os.O_RDWR, 0)
		if openErr == nil {
			legacyFi, statErr := legacy.Stat()
			if statErr != nil {
				nf.Close()
				legacy.Close()
				return nil, statErr
			}
			newFi, statErr := nf.Stat()
			if statErr != nil {
				nf.Close()
				legacy.Close()
				return nil, statErr
			}
			if os.SameFile(legacyFi, newFi) {
				// One inode behind both names: lock it once through the new
				// name and drop the legacy handle. Contention is still
				// refused, just with the new name's message: another run
				// reaching the same shared inode fails the flock below, and a
				// run holding the legacy name of a DIFFERENT file is refused
				// by the flock further down exactly as before.
				legacy.Close()
				legacy = nil
				if err := flockExclusive(nf); err != nil {
					nf.Close()
					if errors.Is(err, syscall.EWOULDBLOCK) {
						return nil, fmt.Errorf("another partitioned run holds %s: %w", newPath, err)
					}
					return nil, err
				}
				return func() {
					flockRelease(nf)
					nf.Close()
				}, nil
			}
			// Separate inodes: nf was only ever the second handle for the
			// comparison; the run locks this file through the handle it opens
			// after the legacy flock below.
			nf.Close()
		} else if !errors.Is(openErr, os.ErrNotExist) {
			legacy.Close()
			return nil, openErr
		}
		// Take the legacy lock before anything new is created: this is the
		// refusal that must leave nothing behind. O_RDWR without O_CREATE
		// throughout -- the legacy lock is only ever joined, never started
		// here.
		if err := flockExclusive(legacy); err != nil {
			legacy.Close()
			if errors.Is(err, syscall.EWOULDBLOCK) {
				return nil, fmt.Errorf("a partitioned run by an older release holds %s: %w", filepath.Join(dir, legacyLockName), err)
			}
			return nil, err
		}
	}
	releaseLegacy := func() {
		if legacy != nil {
			flockRelease(legacy)
			legacy.Close()
		}
	}
	f, err := os.OpenFile(newPath, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		releaseLegacy()
		return nil, err
	}
	if err := flockExclusive(f); err != nil {
		f.Close()
		releaseLegacy()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			// %w, not a bare message: callers branch on the contention
			// sentinel (errors.Is(err, syscall.EWOULDBLOCK) -- see
			// lock_windows_test.go), and dropping the cause here makes the
			// operator text and the sentinel mutually exclusive.
			return nil, fmt.Errorf("another partitioned run holds %s: %w", newPath, err)
		}
		return nil, err
	}
	return func() {
		flockRelease(f)
		f.Close()
		releaseLegacy()
	}, nil
}

// openExistingLegacy opens the legacy pre-rename lock (legacyLockName) when
// that lock exists as a regular file, and returns the open handle -- held
// open so lockDir's same-inode decision (see the note there) can be made
// about the very inode this call reached, not about whatever a stat saw under
// the name earlier. No file, or a directory of that name (a partition's own
// directory), returns nil with no error and never creates anything. O_RDWR
// without O_CREATE: the legacy lock is only ever joined, never started here.
// If it vanished between the stat and the open, the pre-rename run that made
// it is gone (it held the file for its whole life) or never held it, so
// absence means go ahead.
func openExistingLegacy(dir string) (*os.File, error) {
	path := filepath.Join(dir, legacyLockName)
	fi, err := statPath(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, nil
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return f, nil
}
