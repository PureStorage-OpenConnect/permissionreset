// Package speccapture reads NFSv4 ACLs from two exemplar objects (a directory
// and a regular file) and produces a validated permissionreset spec YAML.
//
// The package owns no CLI flags and no filesystem or network construction.
// Callers supply a Reader; the package supplies the logic.
package speccapture

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/auditproof"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41/xdr"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs4acl"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/spec"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// Reader is the narrow interface Capture uses to observe the two exemplar
// objects. Implementations may be the kernel or userspace transport; tests use
// a fake. ACLs are read individually -- no batch -- for precise error attribution.
type Reader interface {
	Stat(transport.Ref) (transport.Attr, error)
	GetACL(transport.Ref) ([]byte, error)
}

// Principal kinds, as IdentityReport and Principal.Kind name them.
const (
	KindSpecial      = "special"       // OWNER@, GROUP@, EVERYONE@
	KindNamed        = "named"         // contains '@' but not one of the three special forms
	KindNumericUser  = "numeric user"  // all decimal digits, no g flag
	KindNumericGroup = "numeric group" // all decimal digits, g flag set
)

// KindCounts counts distinct principals by kind.
type KindCounts struct {
	Special      int
	Named        int
	NumericUser  int
	NumericGroup int
}

// Principal is one distinct principal across both exemplars, with where it
// appears. A numeric user and a numeric group with the same id are two
// principals: the g flag, not the spelling, tells them apart.
type Principal struct {
	Who      string // as the server returned it: numeric ids are not resolved
	Group    bool   // the ACE carries the g flag
	Kind     string // one of the Kind constants
	DirDACL  bool   // in an allow or deny ACE on the directory exemplar
	FileDACL bool   // in an allow or deny ACE on the file exemplar
	DirSACL  bool   // in an audit ACE on the directory exemplar
	FileSACL bool   // in an audit ACE on the file exemplar
}

// Where lists the ACLs the principal appears in, e.g. "directory DACL, file SACL".
func (p Principal) Where() string {
	var w []string
	for _, e := range []struct {
		in   bool
		name string
	}{{p.DirDACL, "directory DACL"}, {p.FileDACL, "file DACL"}, {p.DirSACL, "directory SACL"}, {p.FileSACL, "file SACL"}} {
		if e.in {
			w = append(w, e.name)
		}
	}
	return strings.Join(w, ", ")
}

// IdentityReport counts the distinct principals in both exemplar ACLs, once
// each however many ACEs name them. The DACL (allow and deny ACEs) and the
// SACL (audit ACEs) are counted separately; alarm ACEs are left out, as the
// spec leaves them out.
type IdentityReport struct {
	Special      int // distinct DACL principals of each kind
	Named        int
	NumericUser  int
	NumericGroup int
	SACL         KindCounts  // distinct audit-ACE principals of each kind
	Principals   []Principal // every distinct principal, in the order first seen
	Verified     bool        // false from Capture; set to true by a verifier
}

// String renders the report for human consumption (stderr). The last line
// always reports verification status.
func (r IdentityReport) String() string {
	var b strings.Builder
	b.WriteString("ACL identity summary (distinct principals in both exemplars; numeric ids are as the server returned them):\n")
	fmt.Fprintf(&b, "  DACL: special %d, named %d, numeric user %d, numeric group %d\n",
		r.Special, r.Named, r.NumericUser, r.NumericGroup)
	fmt.Fprintf(&b, "  SACL: special %d, named %d, numeric user %d, numeric group %d\n",
		r.SACL.Special, r.SACL.Named, r.SACL.NumericUser, r.SACL.NumericGroup)
	width := 0
	for _, p := range r.Principals {
		if n := len(p.label()); n > width {
			width = n
		}
	}
	for _, p := range r.Principals {
		fmt.Fprintf(&b, "    %-*s  %-13s  %s\n", width, p.label(), p.Kind, p.Where())
	}
	if r.Verified {
		b.WriteString("write verification: passed\n")
	} else {
		b.WriteString("write verification: not performed\n")
	}
	return b.String()
}

// Owner id states, as OwnerInfo names each field of an exemplar's ownership.
// The states are per field, not per exemplar: a server that reports a NAME
// for FATTR4_OWNER may still report a numeric id for FATTR4_OWNER_GROUP, and
// vice versa.
const (
	// OwnerStateOK: the id is the numeric id the server reported.
	OwnerStateOK = "ok"
	// OwnerStateName: the server reported a name ("alice@domain") for this
	// field, not a numeric id. The transport surfaces that as -1; no id is
	// invented for it.
	OwnerStateName = "name"
	// OwnerStateUnavailable: the read could not be made — the reader cannot
	// read owner at all, or its Owner returned an error.
	OwnerStateUnavailable = "unavailable"
)

// OwnerInfo is one exemplar's numeric owner and group ids as the server
// reported them. Uid is meaningful only when UidState is OwnerStateOK, and
// Gid only when GidState is OwnerStateOK; in every other state the number
// carries no claim and a caller must not show it. A field the server reports
// as a name, and a field whose read failed or was not attempted, are distinct
// states on purpose: "the server says this owner has no numeric id here" is
// information; "we could not ask" is not.
type OwnerInfo struct {
	Uid      int64
	Gid      int64
	UidState string // one of the OwnerState constants
	GidState string // one of the OwnerState constants
}

// unavailableOwner is the owner answer for an exemplar whose ids were never
// read: both fields "unavailable", no number, no name claim.
func unavailableOwner() OwnerInfo {
	return OwnerInfo{UidState: OwnerStateUnavailable, GidState: OwnerStateUnavailable}
}

// ownerReadSucceeded reports whether an OwnerInfo came from an Owner call the
// server answered. A read that ran answers every field "ok" or "name"; both
// shapes below ("unavailable"/"unavailable") mean the call never ran or
// failed, and there is nothing for the TOCTOU re-check to protect.
func ownerReadSucceeded(o OwnerInfo) bool {
	return o.UidState != OwnerStateUnavailable || o.GidState != OwnerStateUnavailable
}

// recheckOwnerACLs closes the window between the owner read and the ACL read
// (TOCTOU): after the Owner calls it re-reads each exemplar's ACL and compares
// the bytes with the first read. An exemplar whose ACL changed — or whose
// re-read failed — loses its owner ids: both fields become "unavailable",
// because the ids we hold may describe an object the capture no longer
// describes. The capture itself does not fail, and the YAML and ACE lines
// built from the first read are kept exactly as captured. Only an exemplar
// whose Owner call succeeded is re-read; there is no id claim to defend when
// the read never ran.
func recheckOwnerACLs(r Reader, dir, file transport.Ref, dirRaw, fileRaw []byte, dirOwner, fileOwner OwnerInfo) (OwnerInfo, OwnerInfo, error, error) {
	dirResult, dirErr := recheckOwnerACL(r, dir, dirRaw, dirOwner)
	fileResult, fileErr := recheckOwnerACL(r, file, fileRaw, fileOwner)
	return dirResult, fileResult, dirErr, fileErr
}

func recheckOwnerACL(r Reader, ref transport.Ref, raw []byte, owner OwnerInfo) (OwnerInfo, error) {
	if ownerReadSucceeded(owner) {
		current, err := r.GetACL(ref)
		if err != nil {
			return unavailableOwner(), err
		}
		if !bytes.Equal(current, raw) {
			return unavailableOwner(), nil
		}
	}
	return owner, nil
}

// readOwnerInfo reads one exemplar's owner ids when r can read them at all.
// It is deliberately infallible: an Owner read failing is a display gap, not
// a capture failure, so the result says "unavailable" and the capture keeps
// the YAML and ACE lines it built from the ACL reads. It must be called only
// when the read-safety proof actually SUCCEEDED (not on the accepted
// unproven-read path, where no proof ran) and after the exemplar ACL reads —
// never before (PS-02: nothing touches the exemplars ahead of the proof).
func readOwnerInfo(r Reader, ref transport.Ref) (OwnerInfo, error) {
	info := OwnerInfo{UidState: OwnerStateUnavailable, GidState: OwnerStateUnavailable}
	or, ok := r.(transport.OwnerReader)
	if !ok {
		return info, nil
	}
	uid, gid, err := or.Owner(ref)
	if err != nil {
		return info, err
	}
	// -1 is transport.OwnerReader's sentinel for "the server reported a name
	// for this field" (see its doc): the read succeeded, the field has no
	// numeric answer. It is never a numeric id, so it is never kept as one.
	if uid == -1 {
		info.UidState = OwnerStateName
	} else {
		info.Uid = uid
		info.UidState = OwnerStateOK
	}
	if gid == -1 {
		info.GidState = OwnerStateName
	} else {
		info.Gid = gid
		info.GidState = OwnerStateOK
	}
	return info, nil
}

// Options selects what a capture with audit ACEs emits and how the capture
// makes reading the exemplars safe. WithDACL has no effect when neither
// exemplar carries an audit (U) ACE: that spec is the DACL spec it has always
// been.
type Options struct {
	// WithDACL also writes each exemplar's DACL as acl:. By default a capture
	// that finds audit ACEs emits DACL-keeping rules (sacl: and no acl:), which
	// leave every object's own DACL in place and replace only its SACL.
	WithDACL bool

	// ProbeDir is a directory where the capture may create and remove a
	// disposable probe to prove the audit bypass before it reads either
	// exemplar's ACL (PS-02). The Reader must also be an auditproof.Prober.
	ProbeDir string

	// OnProof, when set, is called once the audit-bypass proof under ProbeDir
	// passes and before either exemplar's ACL is read, so a caller can report
	// the proof in order with the reads (#31).
	OnProof func(auditproof.Proof)

	// AcceptUnprovenRead reads the exemplars with no proof. On an array where
	// an unprivileged read empties inherited auditing, that read can change
	// the exemplars. Ignored when ProbeDir is set.
	AcceptUnprovenRead bool

	// probeDirRef carries the fresh pinned probe handle resolved by the caller
	// through the proof, so the probe cannot be retargeted by name on stale.
	probeDirRef transport.Ref
}

// ErrUnprovenRead reports a capture asked to read exemplar ACLs with neither
// a probe directory nor an explicit acceptance of the unproven read.
var ErrUnprovenRead = errors.New("reading the exemplar ACLs needs a proven audit bypass first: " +
	"give a probe directory where a disposable object can be created and removed, " +
	"or explicitly accept an unproven read")

// ErrDirMissing reports a probe or scratch directory that does not exist.
// The capture never creates one: a directory it made would be a write left
// behind in the export, and a mistyped path would put it in live data.
var ErrDirMissing = errors.New("does not exist")

// ErrNotDir reports a probe or scratch path that names something other than a
// directory. A symlink counts: following it could move the probe off the mount
// the caller checked.
var ErrNotDir = errors.New("is not a directory")

// CheckWorkDir confirms that path names an existing directory, not a symlink,
// before anything is created under it. label names the path in the error
// ("probe directory", "--verify-write scratch"). It reads only path's
// attributes, never an ACL. A missing path wraps ErrDirMissing, a
// non-directory wraps ErrNotDir, and any other stat failure is returned
// wrapped as is. Backends that support HandlePinner resolve the pathname fresh
// so a cached handle cannot make a renamed directory pass as its old path.
func CheckWorkDir(r Reader, path, label string) error {
	ref, err := pinnedReadRef(r, transport.Ref{Path: path})
	if err != nil {
		if isNotExist(err) {
			return fmt.Errorf("%s %q %w", label, path, ErrDirMissing)
		}
		return fmt.Errorf("resolve %s %q: %w", label, path, err)
	}
	return checkWorkDirRef(r, ref, label)
}

func checkWorkDirRef(r Reader, ref transport.Ref, label string) error {
	_, err := checkWorkDirAttr(r, ref, label)
	return err
}

func checkWorkDirAttr(r Reader, ref transport.Ref, label string) (transport.Attr, error) {
	path := ref.Path
	a, err := r.Stat(ref)
	if err != nil {
		if isNotExist(err) {
			return transport.Attr{}, fmt.Errorf("%s %q %w", label, path, ErrDirMissing)
		}
		return transport.Attr{}, fmt.Errorf("%s %q: %w", label, path, err)
	}
	if a.IsSymlink {
		return transport.Attr{}, fmt.Errorf("%s %q %w (it is a symlink, which is never followed)", label, path, ErrNotDir)
	}
	if !a.IsDir {
		return transport.Attr{}, fmt.Errorf("%s %q %w", label, path, ErrNotDir)
	}
	return a, nil
}

// nfsStatuser is implemented by the userspace client's status errors.
type nfsStatuser interface{ NFSStatus() uint32 }

// isNotExist recognizes a missing path from either transport: ENOENT from the
// kernel's lstat, or NFS4ERR_NOENT from the userspace client.
func isNotExist(err error) bool {
	if errors.Is(err, fs.ErrNotExist) {
		return true
	}
	var se nfsStatuser
	return errors.As(err, &se) && se.NFSStatus() == uint32(xdr.NFS4ERR_NOENT)
}

// proveReadSafe runs before any exemplar ACL is read. It proves the audit
// bypass under opts.ProbeDir, or returns ErrUnprovenRead unless the operator
// accepted the risk, in which case it returns the note to show. proved
// reports whether the proof actually ran and passed — the owner ids may be
// read only then (see CaptureWithOptions), never on the accepted unproven
// path where the proof was skipped.
func proveReadSafe(r Reader, opts Options) (note string, proved bool, err error) {
	if opts.ProbeDir != "" {
		p, ok := r.(auditproof.Prober)
		if !ok {
			return "", false, fmt.Errorf("probe directory %q: this transport cannot create a disposable probe", opts.ProbeDir)
		}
		probeRef := opts.probeDirRef
		if probeRef.Path == "" {
			var err error
			probeRef, err = pinnedReadRef(r, transport.Ref{Path: opts.ProbeDir})
			if err != nil {
				return "", false, fmt.Errorf("resolve probe directory %q: %w", opts.ProbeDir, err)
			}
		}
		if err := checkWorkDirRef(r, probeRef, "probe directory"); err != nil {
			return "", false, err
		}
		proof, err := auditproof.Prove(p, probeRef)
		if err != nil {
			return "", false, fmt.Errorf("probe directory %q: %w", opts.ProbeDir, err)
		}
		if opts.OnProof != nil {
			opts.OnProof(proof)
		}
		return "", true, nil
	}
	if opts.AcceptUnprovenRead {
		return "the exemplar ACLs were read with no audit-bypass proof; on an array where an " +
			"unprivileged read empties inherited auditing, check the exemplars' audit ACEs from SMB", false, nil
	}
	return "", false, ErrUnprovenRead
}

// Result holds the output of a successful Capture call.
type Result struct {
	DirACEs  []string // formatted DACL (A/D) ACE strings for the directory exemplar
	FileACEs []string // formatted DACL (A/D) ACE strings for the file exemplar
	DirSACL  []string // formatted audit (U) ACE strings for the directory exemplar
	FileSACL []string // formatted audit (U) ACE strings for the file exemplar
	DirMode  uint32   // mode bits of the directory exemplar, from its Stat (0 when the transport reports none)
	FileMode uint32   // mode bits of the file exemplar, from its Stat (0 when the transport reports none)
	// DirOwner and FileOwner carry each exemplar's numeric owner/group ids,
	// read through transport.OwnerReader ONLY when the audit-bypass proof
	// actually succeeded (never on the accepted unproven read), with
	// per-field states for the name and unavailable cases. A reader without
	// that capability, a failed read, or an exemplar whose ACL changed
	// between the reads yields OwnerStateUnavailable without failing the
	// capture; the ids never alter the YAML or the ACE lines.
	DirOwner  OwnerInfo // directory exemplar's owner ids, after the ACL reads
	FileOwner OwnerInfo // file exemplar's owner ids, after the ACL reads

	// These errors preserve why owner data became unavailable. They are
	// transport diagnostics, not display data; internal/session inspects them
	// for terminal connection loss before returning the capture.
	DirOwnerErr    error `json:"-"`
	FileOwnerErr   error `json:"-"`
	DirRecheckErr  error `json:"-"`
	FileRecheckErr error `json:"-"`

	KeepsDACL bool           // the YAML has DACL-keeping rules (sacl: without acl:)
	Notes     []string       // operator notes for stderr, one line each, without a NOTE: prefix
	YAML      []byte         // validated spec YAML, ready to write to a file
	Identity  IdentityReport // principal-kind tallies; Verified is always false here
	opts      Options
	proofNote string // the unproven-read note, kept for Verify
}

// HasSACL reports whether either exemplar carried an audit ACE.
func (r *Result) HasSACL() bool { return len(r.DirSACL) > 0 || len(r.FileSACL) > 0 }

// Capture reads ACLs from dir and file, formats them as ACE strings, and
// returns a Result whose YAML has been validated through spec.Parse.
//
// Preconditions checked before any ACL read:
//   - dir must be a directory (IsDir true, IsSymlink false)
//   - file must be a regular non-symlink (IsDir false, IsSymlink false)
//   - reversed order, two directories, two files, symlinks, and stat errors
//     each produce a distinct error.
//
// ACLs are read individually; any FormatACL error names the exemplar and ACE
// index so the operator knows which object has the unsupported mask bit.
func Capture(r Reader, dir, file transport.Ref) (*Result, error) {
	return CaptureWithOptions(r, dir, file, Options{})
}

// captureProofDomainFor is a test seam for exercising Capture's exemplar
// fence with an already-established domain. Production uses proofDomainFor.
var captureProofDomainFor = proofDomainFor

// CaptureWithOptions is Capture with the audit-ACE output choice made explicit.
func CaptureWithOptions(r Reader, dir, file transport.Ref, opts Options) (result *Result, err error) {
	proofBacked := opts.ProbeDir != ""
	var epochReader EpochReader
	var hasEpoch bool
	if proofBacked {
		epochReader, hasEpoch = r.(EpochReader)
	}
	var dirOwnerErr, fileOwnerErr, dirRecheckErr, fileRecheckErr error
	var proofEpoch uint64
	defer func() {
		if err == nil {
			return
		}
		err = withReadStageErrors(err, dirOwnerErr, fileOwnerErr, dirRecheckErr, fileRecheckErr)
		if hasEpoch && !errors.Is(err, ErrProofReplaced) {
			err = proofEpochAfterFinalLookup(epochReader, proofEpoch, err)
		}
		if proofBacked && !errors.Is(err, ErrProofReplaced) {
			err = mapProofReadError(err)
		}
	}()
	if hasEpoch {
		// Snapshot before the first lookup, and fence probe and exemplar ACL reads
		// for the entire call. The fence is cleared on every return path.
		proofEpoch = epochReader.ProofEpoch()
		epochReader.FenceACLReads(proofEpoch)
		defer epochReader.ClearACLFence()
	}
	checkEpoch := func() error {
		if !hasEpoch {
			return nil
		}
		return requireProofEpoch(epochReader, proofEpoch)
	}

	dir, err = pinnedReadRef(r, dir)
	if err != nil {
		return nil, fmt.Errorf("resolve directory exemplar %q: %w", dir.Path, err)
	}
	if err := checkEpoch(); err != nil {
		return nil, err
	}
	file, err = pinnedReadRef(r, file)
	if err != nil {
		return nil, fmt.Errorf("resolve file exemplar %q: %w", file.Path, err)
	}
	if err := checkEpoch(); err != nil {
		return nil, err
	}
	// Stat both exemplars before touching any ACL.
	dirAttr, err := r.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("stat directory exemplar %q: %w", dir.Path, err)
	}
	if err := checkEpoch(); err != nil {
		return nil, err
	}
	fileAttr, err := r.Stat(file)
	if err != nil {
		return nil, fmt.Errorf("stat file exemplar %q: %w", file.Path, err)
	}

	if dirAttr.Kind != transport.KindDirectory {
		if fileAttr.Kind == transport.KindDirectory {
			return nil, fmt.Errorf(
				"arguments are reversed: %q is a directory and %q is not; expected (directory, file)",
				file.Path, dir.Path)
		}
		if dirAttr.Kind == transport.KindSymlink {
			return nil, fmt.Errorf("directory exemplar %q is a symlink; provide a real directory", dir.Path)
		}
		return nil, fmt.Errorf("directory exemplar %q is not a directory", dir.Path)
	}
	if fileAttr.Kind == transport.KindDirectory {
		return nil, fmt.Errorf(
			"file exemplar %q is a directory; both arguments are directories -- expected (directory, file)",
			file.Path)
	}
	if fileAttr.Kind == transport.KindSymlink {
		return nil, fmt.Errorf("file exemplar %q is a symlink; provide a regular file", file.Path)
	}
	if fileAttr.Kind != transport.KindRegular {
		return nil, fmt.Errorf("file exemplar %q is not a regular file", file.Path)
	}

	// Bind the exemplars to the probe's full server/filesystem domain before
	// even the disposable proof reads an ACL. The check is repeated after the
	// proof to close any identity change during the probe.
	if opts.ProbeDir != "" {
		if err := checkEpoch(); err != nil {
			return nil, err
		}
		probeRef, err := pinnedReadRef(r, transport.Ref{Path: opts.ProbeDir})
		if err != nil {
			if isNotExist(err) {
				return nil, fmt.Errorf("probe directory %q %w", opts.ProbeDir, ErrDirMissing)
			}
			return nil, fmt.Errorf("resolve probe directory %q: %w", opts.ProbeDir, err)
		}
		opts.probeDirRef = probeRef
		if err := checkEpoch(); err != nil {
			return nil, err
		}
		probeAttr, err := checkWorkDirAttr(r, probeRef, "probe directory")
		if err != nil {
			return nil, err
		}
		if err := checkEpoch(); err != nil {
			return nil, err
		}
		domain, err := captureProofDomainFor(r, probeAttr, proofEpoch)
		if err != nil {
			return nil, fmt.Errorf("probe directory %q: %w", opts.ProbeDir, err)
		}
		if !proofDomainMatches(r, dirAttr, domain) || !proofDomainMatches(r, fileAttr, domain) {
			return nil, fmt.Errorf("capture filesystems do not match the probe's full fsid4 and server: %w", ErrDifferentFilesystem)
		}
	}

	// Prove the read is safe before either ACL is read (PS-02): the warning
	// about unprivileged reads further down comes too late to protect them.
	if err := checkEpoch(); err != nil {
		return nil, err
	}
	proofNote, proved, err := proveReadSafe(r, opts)
	if err != nil {
		return nil, err
	}
	if err := checkEpoch(); err != nil {
		return nil, err
	}
	if proved {
		// Re-resolve the probe after proof and compare the full fsid4 and server
		// identity again before authorizing either exemplar ACL read.
		probeRef, err := pinnedReadRef(r, transport.Ref{Path: opts.ProbeDir})
		if err != nil {
			return nil, fmt.Errorf("resolve probe directory %q after proof: %w", opts.ProbeDir, err)
		}
		if err := checkEpoch(); err != nil {
			return nil, err
		}
		probeAttr, err := checkWorkDirAttr(r, probeRef, "probe directory")
		if err != nil {
			return nil, fmt.Errorf("after proof: %w", err)
		}
		if err := checkEpoch(); err != nil {
			return nil, err
		}
		domain, err := captureProofDomainFor(r, probeAttr, proofEpoch)
		if err != nil {
			return nil, fmt.Errorf("probe directory %q after proof: %w", opts.ProbeDir, err)
		}
		if !proofDomainMatches(r, dirAttr, domain) || !proofDomainMatches(r, fileAttr, domain) {
			return nil, fmt.Errorf("capture filesystems do not match the probe's full fsid4 and server: %w", ErrDifferentFilesystem)
		}
	}

	// Read ACLs individually for precise error attribution.
	if err := checkEpoch(); err != nil {
		return nil, err
	}
	dirRaw, err := r.GetACL(dir)
	if err != nil {
		return nil, fmt.Errorf("get ACL for directory %q: %w", dir.Path, err)
	}
	if err := checkEpoch(); err != nil {
		return nil, err
	}
	fileRaw, err := r.GetACL(file)
	if err != nil {
		return nil, fmt.Errorf("get ACL for file %q: %w", file.Path, err)
	}

	// Read the exemplars' owner ids ONLY when the audit-bypass proof actually
	// succeeded, after the proof and the ACL reads, never before. On the
	// --accept-unproven-read path the proof was skipped, so no Owner call
	// runs at all and every owner field stays "unavailable": ids read from a
	// possibly read-unsafe exemplar would present numbers this capture cannot
	// vouch for. Like the proof, this is display data: a reader without
	// transport.OwnerReader, or an Owner error, marks the fields unavailable
	// and the capture proceeds unchanged — it must never fail here and never
	// invents an id. After a successful Owner call the exemplars' ACLs are
	// re-read and compared (recheckOwnerACLs): an object that changed between
	// the reads loses its ids, not its ACE lines.
	owner, fileOwner := unavailableOwner(), unavailableOwner()
	if proved {
		if err := checkEpoch(); err != nil {
			return nil, err
		}
		owner, dirOwnerErr = readOwnerInfo(r, dir)
		if err := checkEpoch(); err != nil {
			return nil, err
		}
		fileOwner, fileOwnerErr = readOwnerInfo(r, file)
		if err := checkEpoch(); err != nil {
			return nil, err
		}
		owner, fileOwner, dirRecheckErr, fileRecheckErr = recheckOwnerACLs(r, dir, file, dirRaw, fileRaw, owner, fileOwner)
	}
	for _, stageErr := range []error{dirOwnerErr, fileOwnerErr, dirRecheckErr, fileRecheckErr} {
		err := mapProofReadError(stageErr)
		if errors.Is(err, ErrProofReplaced) || errors.Is(err, ErrObjectChanged) {
			return nil, err
		}
	}
	for _, ref := range []transport.Ref{dir, file} {
		if err := checkEpoch(); err != nil {
			return nil, err
		}
		finalErr := verifyPinnedHandle(r, ref)
		if epochReader != nil {
			finalErr = proofEpochAfterFinalLookup(epochReader, proofEpoch, finalErr)
		}
		if finalErr != nil {
			if errors.Is(finalErr, ErrProofReplaced) {
				return nil, finalErr
			}
			return nil, fmt.Errorf("exemplar %q changed during capture: %w", ref.Path, finalErr)
		}
	}

	// Format ACEs. FormatACL rejects unsupported mask bits and names the ACE index.
	dirACEs, err := nfs4acl.FormatACL(dirRaw)
	if err != nil {
		return nil, fmt.Errorf("directory ACL %q: %w", dir.Path, err)
	}
	fileACEs, err := nfs4acl.FormatACL(fileRaw)
	if err != nil {
		return nil, fmt.Errorf("file ACL %q: %w", file.Path, err)
	}

	idReport := buildIdentityReport(dirRaw, fileRaw)

	res, err := assemble(dirRaw, dirACEs, fileRaw, fileACEs, opts)
	if err != nil {
		return nil, err
	}
	res.Identity = idReport
	res.DirMode = dirAttr.Mode
	res.FileMode = fileAttr.Mode
	res.DirOwner = owner
	res.FileOwner = fileOwner
	res.DirOwnerErr = dirOwnerErr
	res.FileOwnerErr = fileOwnerErr
	res.DirRecheckErr = dirRecheckErr
	res.FileRecheckErr = fileRecheckErr
	res.addProofNote(proofNote)
	return res, nil
}

// addProofNote records the unproven-read note first among the notes, where
// Verify can carry it into the result it rebuilds.
func (r *Result) addProofNote(note string) {
	if note == "" {
		return
	}
	r.proofNote = note
	r.Notes = append([]string{note}, r.Notes...)
}

// assemble splits each exemplar's formatted ACEs into DACL and SACL by type,
// drops alarm (L) ACEs, builds the YAML and validates it through spec.Parse --
// the same validation permissionreset uses at startup. Capture and Verify both end
// here, so a verified spec has the same shape as an unverified one.
func assemble(dirRaw []byte, dirACEs []string, fileRaw []byte, fileACEs []string, opts Options) (*Result, error) {
	res := &Result{opts: opts}
	var alarms int
	var err error
	if res.DirACEs, res.DirSACL, alarms, err = splitByType(dirRaw, dirACEs); err != nil {
		return nil, fmt.Errorf("directory ACL: %w", err)
	}
	fa := 0
	if res.FileACEs, res.FileSACL, fa, err = splitByType(fileRaw, fileACEs); err != nil {
		return nil, fmt.Errorf("file ACL: %w", err)
	}
	alarms += fa

	res.KeepsDACL = res.HasSACL() && !opts.WithDACL
	res.YAML = buildYAML(res)
	if _, err := spec.Parse(res.YAML, "<generated>"); err != nil {
		return nil, fmt.Errorf("internal: generated YAML failed spec validation: %w", err)
	}

	if alarms > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf(
			"dropped %d alarm (L) ACE(s): permissionreset cannot write them, and FlashArray does not act on them", alarms))
	}
	switch {
	case res.KeepsDACL:
		res.Notes = append(res.Notes,
			fmt.Sprintf("captured %d audit (U) ACE(s); the spec keeps each object's own DACL and replaces only its SACL "+
				"(to set the DACL as well, capture with --with-dacl, or turn on \"Also write the DACL\" in the desktop app)", len(res.DirSACL)+len(res.FileSACL)),
			"apply it with permissionreset --sacl, as an identity with the array's audit bypass: root over AUTH_SYS with root squash off, "+
				"or an AD identity the array grants it; Domain Admins membership is not enough")
	case res.HasSACL():
		res.Notes = append(res.Notes,
			fmt.Sprintf("captured %d audit (U) ACE(s) as sacl: alongside the DACL (--with-dacl); "+
				"applying this spec replaces every object's DACL", len(res.DirSACL)+len(res.FileSACL)),
			"apply it with permissionreset --sacl, as an identity with the array's audit bypass: root over AUTH_SYS with root squash off, "+
				"or an AD identity the array grants it; Domain Admins membership is not enough")
	}
	if res.HasSACL() {
		for _, e := range []struct {
			kind string
			sacl []string
		}{{"directory", res.DirSACL}, {"file", res.FileSACL}} {
			if len(e.sacl) == 0 {
				res.Notes = append(res.Notes, fmt.Sprintf(
					"the %s exemplar has no audit (U) ACEs, so the %s rule is sacl: [] -- applying it removes "+
						"the audit ACEs from every %s it matches; edit that rule if this is not intended", e.kind, e.kind, e.kind))
			}
		}
	} else {
		res.Notes = append(res.Notes,
			"no audit (U) ACEs were read; on FlashArray an identity without the audit bypass sees none even "+
				"when they exist, and on Purity//FA before 6.12.1 that read also empties an inheriting SACL on the "+
				"exemplar -- capture FlashArray exemplars with the bypass")
		if opts.WithDACL {
			res.Notes = append(res.Notes, "--with-dacl has no effect: there are no audit ACEs, so the spec sets the DACL as always")
		}
	}
	return res, nil
}

// splitByType pairs each formatted ACE with its decoded type. FormatACL emits
// one line per decoded ACE in order, so index i in lines is ACE i in raw.
func splitByType(raw []byte, lines []string) (dacl, sacl []string, alarms int, err error) {
	aces, err := nfs4acl.DecodeACL(raw)
	if err != nil {
		return nil, nil, 0, err
	}
	if len(aces) != len(lines) {
		return nil, nil, 0, fmt.Errorf("internal: %d decoded ACEs but %d formatted lines", len(aces), len(lines))
	}
	for i, ace := range aces {
		switch ace.Type {
		case nfs4acl.TypeAudit:
			sacl = append(sacl, lines[i])
		case nfs4acl.TypeAlarm:
			alarms++
		default:
			dacl = append(dacl, lines[i])
		}
	}
	return dacl, sacl, alarms, nil
}

// buildYAML constructs the spec YAML from formatted ACE slices.
//
// Format contract: two-space indent, double-quoted ACE strings, LF newlines on
// all platforms, exactly one trailing newline, deterministic field order.
// A Linux and Windows capture of the same two server ACLs must produce
// byte-identical output.
//
// With no audit ACEs the output is exactly the DACL spec build-spec has always
// written, with no sacl: key, so it runs without --sacl; under --sacl the SACL
// guard refuses it before it replaces a FlashArray SACL. With audit ACEs
// every rule gets sacl: -- sacl: [] for an exemplar that had none, which is
// what that exemplar says -- and acl: only under --with-dacl.
func buildYAML(r *Result) []byte {
	var b strings.Builder
	// Comment block: note provenance and the file-rule coverage.
	b.WriteString("# build-spec capture -- generated by permissionreset build-spec\n")
	b.WriteString("# type: file also matches FIFO, socket, and device nodes; exclude by name\n")
	b.WriteString("# if the file exemplar's ACL is not appropriate for them.\n")
	if r.KeepsDACL {
		b.WriteString("# Rules with sacl: and no acl: keep each object's own DACL and replace only\n")
		b.WriteString("# its audit (U) ACEs. Apply with the array's audit bypass.\n")
	}
	b.WriteString("protocol: nfsv4\n")
	b.WriteString("default: {}\n")
	b.WriteString("rules:\n")
	writeRule(&b, "directory", r.DirACEs, r.DirSACL, r.HasSACL(), r.KeepsDACL)
	writeRule(&b, "file", r.FileACEs, r.FileSACL, r.HasSACL(), r.KeepsDACL)
	return []byte(b.String())
}

func writeRule(b *strings.Builder, kind string, dacl, sacl []string, withSACL, keepsDACL bool) {
	b.WriteString("  - match:\n")
	fmt.Fprintf(b, "      type: %s\n", kind)
	if !keepsDACL {
		b.WriteString("    acl:\n")
		for _, ace := range dacl {
			fmt.Fprintf(b, "      - %q\n", ace)
		}
	}
	if !withSACL {
		return
	}
	if len(sacl) == 0 {
		b.WriteString("    sacl: []\n")
		return
	}
	b.WriteString("    sacl:\n")
	for _, ace := range sacl {
		fmt.Fprintf(b, "      - %q\n", ace)
	}
}

// specialWho is the set of NFSv4 special principal spellings.
var specialWho = map[string]bool{
	"OWNER@":    true,
	"GROUP@":    true,
	"EVERYONE@": true,
}

// isAllDigits reports whether s is a non-empty string of ASCII decimal digits.
func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// label is the principal as the summary prints it: a group's numeric id or
// name gets a "g:" prefix, as in the spec's ACE strings.
func (p Principal) label() string {
	if p.Group && p.Kind != KindSpecial {
		return "g:" + p.Who
	}
	return p.Who
}

// principalKind classifies who. The g flag (nfs4acl.FlagGroup), not the who
// spelling, distinguishes numeric group from numeric user. No local identity
// resolution is performed. A who of no known form returns "".
func principalKind(who string, isGroup bool) string {
	switch {
	case specialWho[who]:
		return KindSpecial
	case strings.Contains(who, "@"):
		return KindNamed
	case isAllDigits(who) && !isGroup:
		return KindNumericUser
	case isAllDigits(who) && isGroup:
		return KindNumericGroup
	}
	return ""
}

func (k *KindCounts) add(kind string) {
	switch kind {
	case KindSpecial:
		k.Special++
	case KindNamed:
		k.Named++
	case KindNumericUser:
		k.NumericUser++
	case KindNumericGroup:
		k.NumericGroup++
	}
}

// buildIdentityReport decodes the directory and file exemplars' raw ACLs and
// counts their distinct principals, DACL and SACL apart.
func buildIdentityReport(dirRaw, fileRaw []byte) IdentityReport {
	var rep IdentityReport
	index := map[string]int{} // principal key -> index in rep.Principals
	for i, raw := range [][]byte{dirRaw, fileRaw} {
		aces, err := nfs4acl.DecodeACL(raw)
		if err != nil {
			continue
		}
		for _, ace := range aces {
			if ace.Type == nfs4acl.TypeAlarm {
				continue
			}
			isGroup := ace.Flags&nfs4acl.FlagGroup != 0
			kind := principalKind(ace.Who, isGroup)
			if kind == "" {
				continue
			}
			// The specials are distinct by name alone; GROUP@ may or may not carry g.
			key := ace.Who
			if kind != KindSpecial && isGroup {
				key = "g:" + key
			}
			n, ok := index[key]
			if !ok {
				n = len(rep.Principals)
				index[key] = n
				rep.Principals = append(rep.Principals, Principal{Who: ace.Who, Group: isGroup && kind != KindSpecial, Kind: kind})
			}
			p := &rep.Principals[n]
			audit := ace.Type == nfs4acl.TypeAudit
			switch {
			case i == 0 && !audit:
				p.DirDACL = true
			case i == 1 && !audit:
				p.FileDACL = true
			case i == 0:
				p.DirSACL = true
			default:
				p.FileSACL = true
			}
		}
	}
	var dacl KindCounts
	for _, p := range rep.Principals {
		if p.DirDACL || p.FileDACL {
			dacl.add(p.Kind)
		}
		if p.DirSACL || p.FileSACL {
			rep.SACL.add(p.Kind)
		}
	}
	rep.Special, rep.Named, rep.NumericUser, rep.NumericGroup = dacl.Special, dacl.Named, dacl.NumericUser, dacl.NumericGroup
	return rep
}
