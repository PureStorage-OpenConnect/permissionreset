// Package run owns one complete permission-repair run independently of the
// command-line interface that configured it.
package run

import (
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/apply"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/checkpoint"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/evidence"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/idmap"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs4acl"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/spec"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/stats"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/walk"
)

// rootSquashHint explains a userspace failure that a squashed root credential
// would have produced. It is an explanation of something that already went
// wrong, not a warning issued before anything has: uid 0 is a perfectly
// ordinary way to run against an export that does not squash, so the fact is
// worth saying only once it might be the reason for a failure the operator is
// already looking at.
//
// It writes nothing on the kernel transport, where the mount authenticates and
// AUTH_SYS never goes on the wire, and nothing for any other uid.
func rootSquashHint(errOut io.Writer, cfg Config) {
	if cfg.Transport != "userspace" {
		return
	}
	uid := nfs41.CurrentAuthSys().UID
	if cfg.Auth != nil {
		uid = cfg.Auth.UID
	}
	if uid != 0 {
		return
	}
	fmt.Fprintln(errOut, "note: the AUTH_SYS uid was 0. Exports commonly squash root to nobody, "+
		"so a userspace run can connect and still be denied on every object. If that is what "+
		"happened here, give --auth-uid/--auth-gid for an identity the array's directory knows.")
}

// runPreflight runs apply.ProbePreflight against the real target and renders
// its outcome for the operator. It is the one call site for both the apply
// path and --validate (runValidate calls it directly), so a privilege or
// retention failure is reported identically no matter which flag triggered
// it.
//
// ErrAuditPrivilege and ErrAuditNotRetained are handled before the generic
// message: each names a specific, actionable cause for a sacl: spec, and the
// "common causes" list below -- aimed at identity mapping and ACL support --
// would otherwise bury it. They can also come from apply.ProveAuditBypass's
// privilege proof (PS-02), ahead of any live root read, and are rendered the
// same way either way.
//
// It is a var, like closeTransport and newUserspaceTransport above, so a
// test can stand in for the probe: the proof writes system.nfs4_acl to a
// disposable target, which a filesystem that is not an NFSv4 mount refuses
// (EOPNOTSUPP), and without a seam the code that runs after a passing
// preflight -- the walk, and the apply NOTE that precedes it -- is
// unreachable from a test.
var runPreflight = func(tr transport.Transport, cfg Config, errOut io.Writer) error {
	var err error

	// CheckKeepDACLTarget reads root's live ACL, and a DACL reset that keeps
	// auditing (an acl: rule with no sacl: key, without --sacl) reads every
	// object's. On at least one array an unprivileged read has been observed
	// to empty inherited auditing (PS-02, #71), so reading an object to keep
	// its auditing can itself destroy it. Prove the audit bypass on a
	// disposable probe target FIRST -- never touching root -- and fail closed
	// before any live read runs at all. This must stay the first thing
	// runPreflight does.
	if needsAuditBypassProof(cfg) {
		err = proveAndReport(tr, cfg, errOut)
	}

	// A DACL-keeping rule writes the DACL it reads back to the array, so check
	// the root before the probe writes anything: if the root already shows an
	// unmapped principal, the whole run is refused instead of failing per object.
	if err == nil && len(cfg.Spec.KeepDACLRules()) > 0 {
		err = apply.CheckKeepDACLTarget(tr, transport.Ref{Path: cfg.Root})
	}
	if err == nil {
		matchRoot := cfg.MatchRoot
		if matchRoot == "" {
			matchRoot = cfg.Root
		}
		err = apply.ProbePreflight(tr, transport.Ref{Path: cfg.Root}, cfg.Spec, matchRoot)
	}
	if err == nil {
		if cfg.Spec.Protocol == "nfsv4" && !cfg.Validate {
			unmappedReadBackWarning(tr, cfg, errOut)
		}
		return nil
	}
	return renderPreflightErr(err, cfg, errOut)
}

// needsAuditBypassProof reports whether the run reads existing objects' NFSv4
// ACLs, so the audit bypass must be proven on a disposable probe first (PS-02,
// #71): a DACL-keeping rule reads root and every object, a DACL reset that
// keeps auditing reads every object -- on --validate too, which reads every
// object whatever the spec says -- and --compare reads every object before
// the blind write it may then skip, which would leave an audit ACL the read
// emptied in place.
func needsAuditBypassProof(cfg Config) bool {
	if cfg.Spec.Protocol != "nfsv4" {
		return false
	}
	return len(cfg.Spec.KeepDACLRules()) > 0 ||
		(!cfg.Sacl && len(cfg.Spec.MissingSACL()) > 0) ||
		cfg.Validate || cfg.Compare
}

// proveAuditBypass runs only the audit-bypass proof and renders a failure the
// way runPreflight does. --validate uses it for a spec with no sacl: key: the
// full preflight would also write the spec's ACL to the probe, which proves
// nothing a read-only run needs. A real (non-dry-run) dacl apply uses it too:
// its audit check reads attribute 12, and that read needs the bypass proven.
// It is a variable for the same reason runPreflight is -- tests stand in for
// it, since the probe write needs a live NFSv4 filesystem.
var proveAuditBypass = func(tr transport.Transport, cfg Config, errOut io.Writer) error {
	if err := proveAndReport(tr, cfg, errOut); err != nil {
		return renderPreflightErr(err, cfg, errOut)
	}
	return nil
}

// summaryHeading names the summary block. Only a run that reached the end of the tree says it is
// complete: an interrupted run, or one that stopped making changes after an evidence or log write
// failed, is headed incomplete with the reason, so stdout alone never claims a completion the
// exit code and stderr deny (release acceptance L8).
func summaryHeading(complete, incomplete string, interrupted, stopped bool) string {
	switch {
	case stopped:
		return incomplete + " (stopped making changes after an evidence or log write failed):"
	case interrupted:
		return incomplete + " (interrupted):"
	}
	return complete + ":"
}

// proveAndReport runs the audit-bypass proof and, when it passes, prints one
// line saying so. Both callers run it before any live ACL read, so the line's
// place in the output shows the proof came first (#31). A failure is returned
// unprinted, for the caller to render.
func proveAndReport(tr transport.Transport, cfg Config, errOut io.Writer) error {
	proof, err := apply.ProveAuditBypass(tr, transport.Ref{Path: cfg.Root})
	if err != nil {
		return err
	}
	fmt.Fprintf(errOut, "NOTE: %s\n", proof)
	return nil
}

// renderPreflightErr prints a preflight or audit-bypass failure with its
// operator text and returns the run error for it.
func renderPreflightErr(err error, cfg Config, errOut io.Writer) error {
	switch {
	case errors.Is(err, apply.ErrUnmappedPrincipal):
		fmt.Fprintf(errOut, "ERROR: %v\n", err)
		unmappedPrincipalHint(errOut)
		return fmt.Errorf("%w: %w", errRunFailed, err)
	case errors.Is(err, apply.ErrSyntheticRangePrincipal):
		fmt.Fprintf(errOut, "ERROR: %v\n", err)
		fmt.Fprintln(errOut, "FlashBlade shows a SID with no RFC 2307 id as 1000000000 + RID, and on an NFS write it")
		fmt.Fprintln(errOut, "reads every id at or above 1000000000 that way, including real uidNumbers/gidNumbers that")
		fmt.Fprintln(errOut, "high and the ids it gives BUILTIN\\* and other well-known SIDs. The entry would come back")
		fmt.Fprintln(errOut, "naming a different SID, with nothing reported. Nothing was written. See RISKS.md #12.")
		return fmt.Errorf("%w: %w", errRunFailed, err)
	case errors.Is(err, apply.ErrAuditPrivilege):
		fmt.Fprintf(errOut, "ERROR: %v\n", err)
		fmt.Fprintln(errOut, "Writing audit (SACL) ACEs needs the array's audit bypass. That means one of:")
		fmt.Fprintln(errOut, "  - root over AUTH_SYS with root squash off on the export")
		fmt.Fprintln(errOut, "    (kernel: mount NFSv4.1 as root; userspace: --auth-uid 0), or")
		fmt.Fprintln(errOut, "  - an identity the array grants the audit bypass directly.")
		fmt.Fprintln(errOut, "Domain Admins membership is not enough.")
		return errRunFailed
	case errors.Is(err, apply.ErrAuditNotRetained):
		fmt.Fprintf(errOut, "ERROR: %v\n", err)
		fmt.Fprintln(errOut, "The array accepted the preflight write, but the read-back carries no audit ACEs:")
		fmt.Fprintln(errOut, "it dropped them instead of keeping them.")
		return errRunFailed
	default:
		fmt.Fprintf(errOut, "ERROR: preflight probe failed: %v\n", err)
		fmt.Fprintln(errOut, "Fix the spec or environment before running. Common causes:")
		fmt.Fprintln(errOut, "  - NFSv4 user@domain principal not resolvable by idmapd (EINVAL)")
		fmt.Fprintln(errOut, "  - insufficient permissions on target directory")
		fmt.Fprintln(errOut, "  - NFS mount not supporting NFSv4 ACLs")
		rootSquashHint(errOut, cfg)
	}
	// The default case's message prints err itself, so the returned error keeps
	// it wrapped: a caller (or test) that inspects the cause -- for instance
	// the apply.SetACLError mapping of an oversized-ACL refusal -- still finds
	// it with errors.Is/errors.As alongside errRunFailed. The named cases
	// above return their verdicts bare, as they always did.
	return fmt.Errorf("%w: %w", errRunFailed, err)
}

// unmappedReadBackWarning warns, without stopping the run, about spec
// principals the array reads back as nobody (apply.ProbeUnmappedPrincipals).
// On FlashArray that is expected for a principal with no RFC 2307 id: the SID
// is stored and SMB shows the right account (#50), so the reset is correct.
// What breaks is everything that trusts the NFS view afterwards. A failed
// probe is a warning too: the ordinary preflight already passed, and an array
// that refuses a principal fails the objects that name it on its own.
func unmappedReadBackWarning(tr transport.Transport, cfg Config, errOut io.Writer) {
	who, err := apply.ProbeUnmappedPrincipals(tr, transport.Ref{Path: cfg.Root}, cfg.Spec)
	if err != nil {
		fmt.Fprintf(errOut, "WARNING: could not check how the array reads back the spec's principals: %v\n", err)
		return
	}
	if len(who) == 0 {
		return
	}
	fmt.Fprintln(errOut, "WARNING: the array reads these spec principals back as nobody (65534) over NFS:")
	for _, w := range who {
		fmt.Fprintf(errOut, "  %s\n", w)
	}
	fmt.Fprintln(errOut, "They have no RFC 2307 uidNumber/gidNumber the array resolves. FlashArray still stores each")
	fmt.Fprintln(errOut, "one's SID, so SMB shows the right account and this reset is correct. The NFS view, though,")
	fmt.Fprintln(errOut, "shows them all as one identity:")
	fmt.Fprintln(errOut, "  - --compare cannot see that these objects already match, and rewrites them on every run;")
	fmt.Fprintln(errOut, "  - a tool that reads these ACLs over NFS and writes them back stores nobody in their")
	fmt.Fprintln(errOut, "    place, which is why a DACL-keeping sacl: rule refuses such objects (RISKS.md #11).")
	fmt.Fprintln(errOut, "Check the result from SMB, not NFS. Give each principal a uidNumber/gidNumber to avoid this.")
	fmt.Fprintln(errOut, "The run continues.")
}

// unmappedPrincipalHint explains ErrUnmappedPrincipal to the operator when
// the preflight refuses the whole run. A single object refused during the walk
// carries the shorter ErrUnmappedPrincipal text in its own error line.
func unmappedPrincipalHint(errOut io.Writer) {
	fmt.Fprintln(errOut, "The array shows a SID it has no RFC 2307 id for as nobody (65534), and folds every")
	fmt.Fprintln(errOut, "such SID -- users, groups, Domain Users, BUILTIN\\* -- into that one identity. Writing")
	fmt.Fprintln(errOut, "the ACL back over NFS replaces each of them with the array's local nobody SID, and the")
	fmt.Fprintln(errOut, "NFS view does not change, so the damage is visible only from SMB.")
	fmt.Fprintln(errOut, "Nothing was written to the refused objects. To proceed, either:")
	fmt.Fprintln(errOut, "  - give every principal in these DACLs a uidNumber/gidNumber the array resolves, or")
	fmt.Fprintln(errOut, "  - add the SACL from the SMB side, where no SID-to-uid translation happens.")
	fmt.Fprintln(errOut, "See benchmarks/sacl-unmapped-sid-20261020/RESULTS.md.")
}

type Config struct {
	Root, SpecPath, Transport, Server, Export                              string
	Spec                                                                   *spec.Spec
	Workers, BatchSize, Connections, Slots, MaxOpsPerCompound, RetryBudget int
	RPCTimeout, RetryBaseDelay                                             time.Duration
	Apply, DryRun, Compare, Validate, SetOwner, OneFilesystem, Pfind       bool
	SkipIdentityCheck, Quiet, AllowNonPureServer                           bool
	// Sacl is the operator's --sacl, SACL mode. Without it a spec that names
	// sacl: anywhere is refused. With it, the SACL guard below refuses an
	// NFSv4 spec that sets acl: on some rule without also naming a sacl: key
	// (sacl: [] included) for that rule.
	Sacl bool
	// AcceptDACLFlattening is --accept-dacl-flattening. Under --sacl, an
	// apply with a DACL-keeping rule is refused without it (ErrDACLFlattening).
	AcceptDACLFlattening bool
	// AllowHighIDs is --allow-high-ids. An apply whose spec names an id at or
	// above 1000000000 is refused without it (ErrHighIDPrincipal).
	AllowHighIDs bool
	// AllowAuditedDACLReset is --allow-audited-dacl-reset. A DACL reset
	// refuses each object that carries audit ACEs without it
	// (apply.ErrAuditedObject).
	AllowAuditedDACLReset bool
	// InheritanceNoted, when non-nil, is the once-per-invocation flag for
	// the applyInheritanceNote an nfsv4 apply prints: Run prints the NOTE
	// only when the flag's CompareAndSwap(false, true) wins. A driver that
	// runs several Run calls for one operator invocation -- the --partitions
	// command -- hands every config the same new(atomic.Bool), so the
	// note is said once, at the first run that reaches its writes. Nil means
	// print every time, which is right for the single Run of an ordinary
	// invocation.
	InheritanceNoted *atomic.Bool
	// NoInheritanceNote is --no-inheritance-note. When true, Run never prints
	// applyInheritanceNote: the operator says the target is not shared over
	// SMB, where the lost inheritance link has no effect. Set by the CLI flag
	// and unconditionally by sweep, whose trials write only scratch trees the
	// sweep generates.
	NoInheritanceNote bool
	// ACLAttribute is --nfs4-acl-attribute: "" or "acl" selects the default
	// NFSv4 acl attribute (attribute 12) and every path below runs exactly as
	// it always has; "dacl" selects dacl mode, which writes the NFSv4.1 dacl
	// attribute through transport.DACLTransport and refuses everything this
	// mode cannot express (the kernel transport, sacl: rules, --validate).
	// There is no fallback to attribute 12 in dacl mode.
	ACLAttribute string
	// RPCStats adds the write-path report to the summary: achieved gather
	// depth, arrival rate, client CPU saturation, and the linger verdict. The
	// counters it reads increment unconditionally, so the flag costs nothing at
	// runtime and only decides whether the numbers are printed. Userspace only
	// -- the kernel transport has no write loop to report on.
	RPCStats bool
	// Auth overrides the AUTH_SYS credential the userspace transport presents.
	// Nil leaves nfs41 to build one from the process. Userspace only -- the
	// kernel transport authenticates through the mount, which this program does
	// not perform.
	Auth *nfs41.AuthSys
	// LocalIdentityAuthoritative is whether a name this host cannot resolve is a
	// reason to refuse the run.
	//
	// True on the kernel transport, where the local directory is exactly what
	// the repair will consult, so an unresolvable name is a typo worth catching
	// before a million objects. False on the userspace transport, where the
	// ARRAY resolves principals from the wire string and a local miss proves
	// nothing -- making it fatal there would turn --skip-identity-check into a
	// requirement, which is backwards.
	//
	// It is a consequence, not a platform: both commands set it from the
	// transport the operator selected, so internal/run never imports
	// internal/platform and a Linux --transport=userspace run behaves the same
	// as a macOS one.
	LocalIdentityAuthoritative bool

	CheckpointPath string
	Resume         bool
	Version        string
	// Exclude carries the patterns from the command line. They are unioned with
	// Spec.Exclude here rather than by the caller, so every caller of Run gets
	// the spec's own exclusions whether or not it knows about the flag.
	Exclude []string
	// ExcludeRoot anchors slash exclude patterns. Empty means Root. A partition
	// sets it to the manifest root, so `logs/*.gz` names the same objects
	// whichever partition reaches them (PS-12, #81).
	ExcludeRoot string
	// MatchRoot anchors match.path rule globs. Empty means Root. A partition
	// sets it to the manifest root, exactly as ExcludeRoot does for slash
	// excludes, so `Finance/**` names the same objects whichever partition
	// reaches them.
	MatchRoot string
	// Handoff lists directories under Root that another partition owns. Each is
	// pruned like an excluded directory -- not fixed, not descended -- but
	// counted in Result.HandedOff and recorded as HANDOFF:, never as an
	// exclusion, so the partition driver can prove every partition root was
	// reached exactly once. Part of the checkpoint binding.
	Handoff []string
	// Log receives only what went wrong: walk and apply errors, pre-pass
	// directory-fix failures, and validation mismatches. Its size is bounded by
	// the number of problems, not by the size of the tree. A failed write to it
	// stops the run from scheduling further changes, as an evidence failure does.
	Log io.Writer
	// Evidence receives every record -- one OK:/WOULD:/FALLBACK:/SKIP:/EXCLUDE:
	// line per object touched, and the error lines Log gets -- in sharded files
	// behind a bounded queue. It is opt-in because at a hundred million objects
	// it is many gigabytes. Run closes it before returning and puts its manifest
	// in Result.Evidence. Once it fails, Run schedules no further changes:
	// evidence is required, so a change it cannot record is not made.
	Evidence *evidence.Sink
	ErrOut   io.Writer
	// OversizeWarned dedupes the oversized-ACL warning across the jobs of one
	// partitioned invocation: every partition job runs the same spec, so the
	// warning for an over-limit rule would otherwise print once per job, once
	// per partition, for a spec the operator wrote once. The partitions command
	// creates one map per invocation and hands the same pointer to every job;
	// it is keyed by rule label. Nil (a plain run) prints the warning every
	// time -- which is once anyway, because a plain run has one job.
	OversizeWarned *sync.Map
}

// oversizeNotYetWarned reports whether this invocation has not yet printed the
// oversized-ACL warning for the rule labeled label, and records it as printed.
// Nil OversizeWarned (a plain run) always says yes.
func (c Config) oversizeNotYetWarned(label string) bool {
	if c.OversizeWarned == nil {
		return true
	}
	_, printed := c.OversizeWarned.LoadOrStore(label, true)
	return !printed
}

// warnOversizedACLRules prints one WARNING per spec rule whose ACL to write
// carries more ACEs than FlashArray's default limit. It prints on a dry run,
// on --validate, and on a run without --apply -- never on a real apply, where
// the operator has already decided and an array that refuses the write gets
// its refusal explained by apply.SetACLError.
//
// For a DACL-keeping (sacl:-only) rule the count is a lower bound: the rule's
// own ACEs are all a dry run can know, but the write also carries each
// object's own DACL, which the dry run does not read. The apply-time error
// mapping covers what the warning undercounts.
func warnOversizedACLRules(cfg Config, errOut io.Writer) {
	if !(cfg.DryRun || cfg.Validate || !cfg.Apply) {
		return
	}
	for _, r := range cfg.Spec.OversizedACLRules() {
		if !cfg.oversizeNotYetWarned(r.Label) {
			continue
		}
		if r.KeepDACL {
			fmt.Fprintf(errOut, "WARNING: %s: SACL to write has at least %d ACEs, plus each object's own DACL: %s\n", r.Label, r.Count, nfs4acl.FlashArrayMaxACEsMessage())
		} else {
			fmt.Fprintf(errOut, "WARNING: %s: ACL to write has %d ACEs: %s\n", r.Label, r.Count, nfs4acl.FlashArrayMaxACEsMessage())
		}
	}
}

// isErrorLine reports whether a log line is a failure record rather than a
// per-object audit record. The two travel together out of the pre-pass, whose
// Fix function returns one string for both outcomes.
func isErrorLine(msg string) bool {
	return strings.HasPrefix(msg, "ERR:") || strings.HasPrefix(msg, "[pre-pass] ERR:")
}

// Result is everything a caller can learn about a finished run without having
// parsed the human-readable output. The fields beyond Stats/Elapsed/WalkErrors
// exist because Run resolves them and nothing outside it can: the effective
// worker count after transport-aware defaulting, which filesystem actually
// answered, the per-phase timings, and the two conditions -- interruption and
// duplicate completion signals -- that make a run's counts untrustworthy.
// cmd/permissionreset renders them into the JSON run summary.
type Result struct {
	Stats      stats.Snapshot
	Elapsed    time.Duration
	WalkErrors int64

	// Excludes is the effective pattern list, spec plus command line, after the
	// union. The command records it in the JSON summary; nothing else needs it.
	Excludes []string

	// Effective options, after defaulting. Workers is what ran, not what was
	// typed; DryRun and Compare likewise reflect --apply's default and the
	// Compare that --resume forces on.
	Workers          int
	WorkersDefaulted bool
	DryRun           bool
	Compare          bool

	// Which filesystem answered. FilesystemIDSource is "st_dev" on the kernel
	// transport, "fsid" in userspace, "unknown" when it could not be read --
	// the numbers are not comparable across the two, so the label travels with
	// the value.
	Platform           string
	FilesystemID       uint64
	FilesystemIDSource string

	// Wall-clock phase split. PrepassSeconds is zero on a fused run, where
	// there is no separate pre-pass to time; Fused says which shape ran.
	PrepassSeconds float64
	ApplySeconds   float64
	Fused          bool

	// Pre-pass (directory fix) accounting. FixSeconds and ReaddirSeconds are
	// summed across workers, not wall clock.
	DirsFixed      int
	DirFixErrors   int
	ReaddirErrors  int
	FixSeconds     float64
	ReaddirSeconds float64

	// Interrupted and DuplicateCompletions each mean the counts above describe
	// less work than the tree needed. TotalErrors is the figure the stdout
	// counts block prints, including the walker failure and the duplicate
	// signals that are not in any per-phase counter.
	Interrupted          bool
	DuplicateCompletions int64
	TotalErrors          int64

	// Validate-only counts. Zero on a repair run. UnreadableCount is objects
	// whose stat or ACL read failed, so they were neither matched nor
	// mismatched; it is part of TotalErrors, not added to it.
	IsValidate      bool
	MatchCount      int64
	MismatchCount   int64
	UnreadableCount int64

	// AuditKept counts objects whose existing audit ACEs a DACL reset carried
	// forward (an acl: rule with no sacl: key). It is what the write sent, as
	// the NFS view shows it -- not a read-back, and not SMB descriptor state.
	AuditKept int64

	// EvidenceStopped is true when a failed evidence or error-log write made
	// the run stop scheduling changes. NotAttempted counts the objects the run
	// reached but did not write because of it; the walk also stops, so objects
	// it never reached are in no count at all.
	EvidenceStopped bool
	NotAttempted    int64
	// HandedOff is the Config.Handoff directories the walk reached and
	// pruned, sorted, one entry per prune.
	HandedOff []string
	// Evidence is the closed sink's manifest; nil when the run had no sink.
	Evidence *evidence.Manifest
}

// maxMismatchSamples bounds the mismatches a validate run keeps to print.
const maxMismatchSamples = 10

var errRunFailed = errors.New("permission repair run failed")

// ErrDACLFlattening is returned when an --sacl apply has a DACL-keeping rule
// but not --accept-dacl-flattening.
var ErrDACLFlattening = errors.New("DACL-keeping apply needs --accept-dacl-flattening: FlashArray stores inherited ACEs written back over NFS as explicit")

// ErrHighIDPrincipal is returned when an apply's spec names an id at or above
// 1000000000 (numeric, or a name NSS resolves to one) without --allow-high-ids.
// FlashBlade decodes such ids as 1000000000+RID on write, so the ACE would
// name a different, usually nonexistent, SID (RISKS.md #12, #50).
var ErrHighIDPrincipal = errors.New("spec names an id at or above 1000000000, which FlashBlade stores as a different SID; pass --allow-high-ids only for FlashArray")

// highIDLookup resolves a named principal to its POSIX id for the high-id
// check. It is a variable so tests can script it without the host's NSS.
var highIDLookup = idmap.NumericID

// ErrCheckpointUnflushed reports that the repair itself finished cleanly but the
// checkpoint could not be flushed and closed, so the file on disk does not
// describe the work that was actually done. Resuming from it would skip
// directories that were never completed, or redo ones that were — either way the
// file cannot be trusted, and that is a different outcome from "the repair
// failed". It is exported so automation can distinguish the two with errors.Is
// rather than by matching on stderr text; the command maps it to its own exit
// code.
var ErrCheckpointUnflushed = errors.New("repair succeeded but the checkpoint was not flushed; do not --resume from it")

// ErrEvidenceIncomplete reports that the run's evidence is not a complete
// record of what it did: a write to it failed (and the run stopped making
// changes), or its manifest could not be written.
var ErrEvidenceIncomplete = errors.New("evidence is incomplete")

// ErrTraverseNotPreserved reports that the spec's directory permissions would
// strip execute/traverse from the running identity, which would lock the walk
// out of child directories partway through its own descent. The run refuses
// before anything is modified. Like ErrCheckpointUnflushed it is exported so
// automation can match the outcome with errors.Is; the returned error wraps both
// this sentinel and the underlying apply.CheckTraversePreserved cause, so the
// specific offending rule stays matchable and printable. The operator-facing
// remedy text lives in the command, not here.
var ErrTraverseNotPreserved = errors.New("spec's directory permissions would remove traverse for the running identity")

// closeTransport and closeCheckpoint exist only so tests can observe the two
// close paths below independently. Run constructs both resources itself, and
// there is no portable way to make a real DESTROY_SESSION or a real fsync fail
// on demand, so the alternative to these seams is no coverage of the two
// behaviours that the close paths were split apart to express.
//
// newUserspaceTransport is the same kind of seam for construction: a test can
// stand in for nfs41.New and see where Run routes the transport's own messages
// without an NFS server.
var (
	closeTransport        = func(tr transport.Transport) error { return tr.Close() }
	closeCheckpoint       = func(ckpt *checkpoint.Checkpoint) error { return ckpt.Close() }
	newUserspaceTransport = func(ctx context.Context, c nfs41.Config) (transport.Transport, error) { return nfs41.New(ctx, c) }
)

type namedWriter interface {
	Name() string
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (w lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.w.Write(p)
}

// applyInheritanceNote is printed once per nfsv4 apply, after every guard
// that can refuse the run before it writes and before the walk touches a
// live object. An ACL written over NFS reads back over SMB protected from
// inheritance, with each ACE explicit (FlashArray, RISKS.md #11; FlashBlade,
// benchmarks/restore-fb-20261117/), and the NFS bytes the spec builds carry no
// inherited flag, so an apply over NFS cannot keep the link and --validate
// cannot see it. A documented limit, not a refusal (docs/limitations.md;
// issue #137). The same limit ends --restore-from --apply's writes; that path
// prints its own variant (restore.smbInheritanceNote).
const applyInheritanceNote = "NOTE: this tool writes the NFSv4 acl attribute, which does not keep the Windows inheritance link. Each object this run writes is protected from inheritance over SMB, with its ACEs explicit: later changes to a parent folder do not reach it. This matters only where the target is also shared over SMB. To restore the link, reset inheritance on the affected objects from Windows (this replaces their explicit ACEs); see docs/limitations.md"

// ApplyInheritanceNote exposes applyInheritanceNote to test doubles that
// stand in for Run -- the --partitions seam -- so the NOTE's text lives in
// one place.
const ApplyInheritanceNote = applyInheritanceNote

// applyDACLInheritanceNote is the dacl mode's variant of the apply NOTE,
// printed under the same conditions and silenced by the same flags. It says
// what the mode writes and what it does not claim: whether a later change to
// a parent folder reaches an object written this way is unverified, so the
// NOTE does not say it does.
const applyDACLInheritanceNote = "NOTE: --nfs4-acl-attribute=dacl writes the NFSv4.1 DACL attribute with the control flags from dacl_flags (an omitted dacl_flags writes back the flags value read just before the write). The ACEs of each rule replace the object's whole ACE list, inherited entries included. An object whose ACL carries audit ACEs is refused and counted as an error, because a dacl write would remove them. In one lab test on FlashBlade a later parent ACL change made over SMB reached a child written with the auto_inherit flag; that is one observation, not a guarantee; see docs/limitations.md"

// ApplyDACLInheritanceNote exposes applyDACLInheritanceNote for the same
// reason ApplyInheritanceNote does.
const ApplyDACLInheritanceNote = applyDACLInheritanceNote

// evidenceProfile reports the record profile of the run's evidence sink, or
// the default when evidence is off.
func evidenceProfile(sink *evidence.Sink) evidence.Profile {
	if sink == nil {
		return evidence.ProfileCompact
	}
	return sink.Profile()
}

// CheckDACLMode applies the dacl-mode refusal guards. Run calls it on every
// dacl invocation -- before the transport is constructed, before the walk, and
// on dry runs and --validate alike, so an impossible invocation is refused
// with nothing touched and no session opened -- and --partitions calls it up
// front, before any partition state exists, so a refused mode never leaves a
// state directory behind. profile is the run's evidence record profile; pass
// evidence.ProfileCompact when there is no sink. The messages carry their own
// ERROR prefix, so the caller prints nothing on a non-nil return.
func CheckDACLMode(cfg Config, profile evidence.Profile, errOut io.Writer) error {
	switch {
	case cfg.Spec.Protocol != "nfsv4":
		fmt.Fprintf(errOut, "ERROR: --nfs4-acl-attribute=dacl applies to an nfsv4 spec only; this spec is %s\n", cfg.Spec.Protocol)
	case cfg.Sacl:
		fmt.Fprintln(errOut, "ERROR: --sacl cannot be used with --nfs4-acl-attribute=dacl: dacl mode writes only the DACL attribute and has no way to write audit ACEs")
	case len(cfg.Spec.SaclRules()) > 0:
		fmt.Fprintln(errOut, "ERROR: the following NFSv4 rule(s) set sacl: (audit ACEs), which dacl mode cannot write -- it writes only the DACL attribute:")
		for _, label := range cfg.Spec.SaclRules() {
			fmt.Fprintf(errOut, "  %s\n", label)
		}
		fmt.Fprintln(errOut, "Remove the sacl: keys, or run without --nfs4-acl-attribute=dacl.")
	case len(cfg.Spec.KeepDACLRules()) > 0:
		// KeepDACL (sacl: with no acl:) is also caught by the sacl: case
		// above; this case names the failure in the mode's own words so an
		// operator converting a spec to dacl mode is told exactly which
		// rules have nothing for this mode to write.
		fmt.Fprintln(errOut, "ERROR: the following NFSv4 rule(s) keep each object's existing ACL (sacl: with no acl:), which dacl mode has nothing to write:")
		for _, label := range cfg.Spec.KeepDACLRules() {
			fmt.Fprintf(errOut, "  %s\n", label)
		}
		fmt.Fprintln(errOut, "Remove the sacl:-only rules, or run without --nfs4-acl-attribute=dacl.")
		// A plain acl: rule (no sacl: key) is the normal dacl-mode spec, not
		// a refusal: its attr-12 PreserveSACL semantics ("keep the object's
		// existing audit ACEs") are accepted here, because an object that
		// actually carries audit ACEs is refused outright in this mode -- a
		// dacl write replaces the object's whole ACL state through attribute
		// 58 and takes the audit entries with it on FlashBlade, so the mode
		// refuses audited objects rather than write them. This mode reads and
		// writes no SACL attribute itself. Refusing the rule shape would leave
		// no rule this mode can write.
	case cfg.Validate:
		fmt.Fprintln(errOut, "ERROR: --validate is not supported with --nfs4-acl-attribute=dacl in this release: validation compares the acl attribute's bytes, and dacl mode writes the dacl attribute")
	case cfg.Transport == "kernel":
		fmt.Fprintln(errOut, "ERROR: --nfs4-acl-attribute=dacl needs --transport=userspace: the kernel NFS client cannot write the NFSv4.1 dacl attribute; use --transport=userspace; FlashArray is not supported in this mode")
	case !cfg.OneFilesystem:
		// The capability question -- does this filesystem offer attribute 58?
		// -- is answered once, on the target root. Without --one-filesystem a
		// run can cross onto filesystems whose answer differs, and the run
		// would find that out per object. Requirement, not advice: the mode is
		// refused outright without the flag.
		fmt.Fprintln(errOut, "ERROR: dacl mode needs --one-filesystem: attribute support is reported per filesystem and is checked once, on the target root")
	case profile == evidence.ProfileDetailed:
		// Detailed evidence records each object's state before the write; that
		// before-state is not recorded from the dacl attribute in this release,
		// so a detailed run would promise detail it cannot deliver.
		fmt.Fprintln(errOut, "ERROR: --evidence-profile=detailed is not supported with --nfs4-acl-attribute=dacl in this release: the detailed profile records each object's state before the write, and that before-state is not recorded from the dacl attribute")
	default:
		return nil
	}
	return errRunFailed
}

// dirACLSelector returns the prepass fold selector -- the func that hands the
// walk the pre-encoded attribute-12 ACL a directory's rule would fold into its
// READDIR+SETATTR COMPOUND -- or nil when the fold must not happen: on any
// protocol other than nfsv4, on a dry run or compare (which write nothing or
// read first), with --set-owner, and in dacl mode. The dacl case is the load-
// bearing one: the fold writes the acl attribute (attribute 12), which is
// exactly the write dacl mode exists to replace, so in dacl mode every object,
// directories included, goes through applyNFSv4DACL's SetDACL instead.
//
// Note the shape this forbids: a rule that would fold in acl mode carries acl:
// plus an explicit sacl: key (PreserveSACL is false only when the rule says
// something about auditing) -- and every such rule is refused in dacl mode by
// CheckDACLMode. So no dacl-legal spec can reach the fold even in acl mode,
// which is why the dacl refusal is asserted on the selector itself rather than
// observed through a folded write.
func dirACLSelector(cfg Config, matchRoot string) func(string) []byte {
	if cfg.Spec == nil || cfg.Spec.Protocol != "nfsv4" ||
		cfg.DryRun || cfg.Compare || cfg.SetOwner || cfg.ACLAttribute == "dacl" {
		return nil
	}
	return func(path string) []byte {
		// A rel error (path outside matchRoot) falls through to "":
		// a path rule then does not select this directory, no ACL is
		// folded into READDIR, and the ordinary apply path decides.
		rel, _ := spec.RelToRoot(matchRoot, path)
		perms := cfg.Spec.EffectivePerms(path, rel, true)
		// A rule that keeps auditing must read the directory before it
		// writes, which a write folded into READDIR cannot do.
		if len(perms.ACL) == 0 || perms.PreserveSACL() {
			return nil
		}
		return perms.EncodedACL()
	}
}

// Run performs one permission-repair run. The caller is responsible for
// command-line-only validation and for loading Config.Spec.
func Run(ctx context.Context, cfg Config, out io.Writer) (result Result, runErr error) {
	if out == nil {
		out = io.Discard
	}
	errOut := cfg.ErrOut
	if errOut == nil {
		errOut = io.Discard
	}
	// reachedEnd is set once the run has done everything it was going to do,
	// so the evidence can be called complete; any earlier return leaves it false.
	var reachedEnd bool
	if cfg.Evidence != nil {
		// Registered first so it runs last, after the checkpoint close. A
		// repair failure keeps precedence over the evidence verdict, as it does
		// over ErrCheckpointUnflushed.
		defer func() {
			var reasons []string
			switch {
			case result.EvidenceStopped:
				reasons = append(reasons, "run stopped making changes after an evidence or log write failed")
			case result.Interrupted:
				reasons = append(reasons, "run interrupted")
			case !reachedEnd:
				reasons = append(reasons, "run ended before it finished")
			}
			m, err := cfg.Evidence.Close(len(reasons) == 0, reasons...)
			result.Evidence = &m
			fmt.Fprintf(out, "  Evidence:   %s (%s, %d records in %d shards, %d dropped)\n",
				cfg.Evidence.Dir(), m.Status, m.RecordsWritten, len(m.Shards), m.RecordsDropped)
			if err != nil {
				fmt.Fprintf(errOut, "ERROR: evidence: %v\n", err)
				if runErr == nil {
					runErr = fmt.Errorf("%w: %w", ErrEvidenceIncomplete, err)
				}
			}
		}()
	}
	if cfg.Spec == nil {
		return result, errors.New("nil permission spec")
	}
	if ctx == nil {
		return result, errors.New("nil context")
	}

	// The exclude list is compiled before the transport is constructed: a bad
	// pattern is an operator typo and must be refused before a session is
	// established or anything is read.
	effectiveExcludes := spec.MergeExcludes(cfg.Spec.Exclude, cfg.Exclude)
	excludeRoot := cfg.ExcludeRoot
	if excludeRoot == "" {
		excludeRoot = cfg.Root
	}
	excluder, err := spec.NewExcluder(excludeRoot, effectiveExcludes)
	if err != nil {
		fmt.Fprintf(errOut, "ERROR: %v\n", err)
		return result, errRunFailed
	}
	matchRoot := cfg.MatchRoot
	if matchRoot == "" {
		matchRoot = cfg.Root
	}
	result.Excludes = effectiveExcludes
	handoff, err := newHandoff(cfg)
	if err != nil {
		fmt.Fprintf(errOut, "ERROR: %v\n", err)
		return result, errRunFailed
	}

	// dacl mode is a different attribute family, and every guard it needs runs
	// here -- before the transport is constructed, before the walk, and on dry
	// runs and --validate alike, so an impossible invocation is refused with
	// nothing touched and no session opened.
	daclMode := cfg.ACLAttribute == "dacl"
	if daclMode {
		if err := CheckDACLMode(cfg, evidenceProfile(cfg.Evidence), errOut); err != nil {
			return result, errRunFailed
		}
	} else if cfg.Spec.UsesDACLFlags() {
		// dacl_flags names a word of the dacl attribute; an acl-attribute write
		// has nowhere to put it, so ignoring the key would silently change what
		// the operator asked for. Refuse instead.
		fmt.Fprintln(errOut, "ERROR: dacl_flags needs --nfs4-acl-attribute=dacl: the acl attribute has no flags word to write it into")
		return result, errRunFailed
	}

	// SACL mode is opt-in. Without --sacl, a spec naming sacl: is refused, so
	// audit ACEs are never written by accident, and runPreflight refuses an
	// acl: spec whose target root already carries audit ACEs: FlashBlade
	// returns them in system.nfs4_acl too (#51), so the write would delete them. With --sacl, the
	// SACL guard runs before the transport is constructed, let alone the
	// walk: an NFSv4 rule that sets acl: but names no sacl: key at all would
	// have its write delete the object's existing audit ACEs on FlashArray,
	// silently and at every object the rule matches. sacl: [] says an empty
	// audit ACL is intended, and a rule that sets it is not reported by
	// MissingSACL at all.
	if !cfg.Sacl {
		if rules := cfg.Spec.SaclRules(); len(rules) > 0 {
			fmt.Fprintln(errOut, "ERROR: the following NFSv4 rule(s) set sacl: (audit ACEs):")
			for _, label := range rules {
				fmt.Fprintf(errOut, "  %s\n", label)
			}
			fmt.Fprintln(errOut, "Writing audit ACEs is SACL mode. Pass --sacl to turn it on.")
			return result, errRunFailed
		}
	} else {
		if missing := cfg.Spec.MissingSACL(); len(missing) > 0 {
			fmt.Fprintln(errOut, "ERROR: the following NFSv4 rule(s) set acl: with no sacl: key:")
			for _, label := range missing {
				fmt.Fprintf(errOut, "  %s\n", label)
			}
			fmt.Fprintln(errOut, "On FlashArray, writing the DACL without a SACL deletes the object's existing audit ACEs.")
			fmt.Fprintln(errOut, "Add sacl: [] to that rule to say an empty audit ACL is intended, or run without --sacl if this is not a FlashArray SACL run.")
			return result, errRunFailed
		}
		// A DACL-keeping apply writes each object's DACL back, and FlashArray
		// stores what it gets as explicit ACEs: its NFS view has no inherited
		// marker to send. Only a real apply writes, so a dry run and --validate
		// (whose preflight probes a throwaway file) are not refused.
		if rules := cfg.Spec.KeepDACLRules(); len(rules) > 0 && cfg.Apply && !cfg.DryRun && !cfg.Validate && !cfg.AcceptDACLFlattening {
			fmt.Fprintln(errOut, "ERROR: the following NFSv4 rule(s) keep each object's DACL (sacl: with no acl:):")
			for _, label := range rules {
				fmt.Fprintf(errOut, "  %s\n", label)
			}
			fmt.Fprintln(errOut, "Adding the SACL rewrites the whole ACL, and FlashArray's NFS view does not say which ACEs")
			fmt.Fprintln(errOut, "are inherited. Every inherited ACE comes back as an explicit one, and the DACL is marked")
			fmt.Fprintln(errOut, "protected (D:P). Effective access is kept, but Windows inheritance is not: a later change on a")
			fmt.Fprintln(errOut, "parent folder no longer flows down the way it did.")
			fmt.Fprintln(errOut, "For SMB-written data, add the SACL from the SMB side instead. If flattened DACLs are")
			fmt.Fprintln(errOut, "acceptable (an NFS-written tree, say), pass --accept-dacl-flattening.")
			fmt.Fprintln(errOut, "See RISKS.md #11 and benchmarks/sacl-unmapped-sid-20261020/RESULTS.md.")
			return result, fmt.Errorf("%w: %w", errRunFailed, ErrDACLFlattening)
		}
	}

	// A spec naming an id at or above 1e9 is refused on a real apply: on
	// FlashBlade every such ACE lands on a different SID, with exit 0 (#50
	// lab: all 10 objects). Dry run and --validate write nothing, so they only
	// warn, and --allow-high-ids is the operator saying the target is not FB.
	if high := cfg.Spec.SyntheticRangePrincipals(highIDLookup); len(high) > 0 {
		refuse := cfg.Apply && !cfg.DryRun && !cfg.Validate && !cfg.AllowHighIDs
		switch {
		case cfg.AllowHighIDs:
			// The operator has already said the target is a FlashArray (or a
			// FlashBlade using the array's own 1000000000 + RID form), so the
			// FlashBlade warning would only be noise on the run it was meant for.
			fmt.Fprintf(errOut, "NOTE: --allow-high-ids: %d spec principal(s) at or above 1000000000 are written as given.\n", len(high))
		default:
			if refuse {
				fmt.Fprintln(errOut, "ERROR: the spec names principals with ids at or above 1000000000:")
			} else {
				fmt.Fprintln(errOut, "WARNING: the spec names principals with ids at or above 1000000000:")
			}
			for _, h := range high {
				fmt.Fprintf(errOut, "  %s\n", h)
			}
			fmt.Fprintln(errOut, "FlashBlade reads every id that high as 1000000000 + RID on an NFS write, so these entries")
			fmt.Fprintln(errOut, "would name a different, usually nonexistent, SID as seen from SMB, with nothing reported")
			fmt.Fprintln(errOut, "(RISKS.md #12). This applies to FlashBlade only. For a FlashBlade target, use RFC 2307 ids")
			fmt.Fprintln(errOut, "below 1000000000; for a FlashArray target, pass --allow-high-ids.")
		}
		if refuse {
			fmt.Fprintln(errOut, "Nothing was written. Pass --allow-high-ids only if the target is a FlashArray, or a")
			fmt.Fprintln(errOut, "FlashBlade where each listed id is the array's own 1000000000 + RID form of a domain SID.")
			return result, fmt.Errorf("%w: %w", errRunFailed, ErrHighIDPrincipal)
		}
	}

	// This NOTE is unconditional, printed before anything is touched and on
	// every path that reaches here -- apply, dry run and --validate alike --
	// because it is true regardless of what the preflight below finds: sacl:
	// writes audit ACEs, but an object only gets logged against if the
	// managed directory also has an audit policy turned on, and that is
	// server-side configuration this tool has no way to read over NFS.
	if cfg.Spec.UsesSacl() {
		fmt.Fprintln(errOut, "NOTE: sacl: writes audit ACEs, but logging them still needs an audit policy turned")
		fmt.Fprintln(errOut, "      on for the managed directory -- permissionreset cannot check that over NFS.")
	}

	var writerMu sync.Mutex
	out = lockedWriter{mu: &writerMu, w: out}
	errOut = lockedWriter{mu: &writerMu, w: errOut}
	// Two sinks, one mutex. The error log is bounded by how much went wrong; the
	// audit log has one line per object and is what makes a 100-million-object
	// run produce a multi-gigabyte file, so it is opt-in and separate. The mutex
	// is shared because the caller is allowed to point both at the same file --
	// interleaved writes to one descriptor must still be whole lines.
	//
	// Every write is checked. The first failure sets stopMutations, which every
	// write site consults before changing anything: the walk stops descending
	// and fixing, and the apply workers skip what is left. A change already in
	// flight finishes; its record lands in the manifest as dropped.
	var logMu sync.Mutex
	var stopMutations atomic.Bool
	stop := func(what string, err error) {
		if stopMutations.CompareAndSwap(false, true) {
			fmt.Fprintf(errOut, "ERROR: %s failed: %v; making no further changes\n", what, err)
		}
	}
	writeLog := func(msg string) {
		if msg == "" {
			return
		}
		if cfg.Evidence != nil && !cfg.Evidence.Write(msg) {
			stop("evidence write", cfg.Evidence.Err())
		}
		if cfg.Log == nil {
			return
		}
		logMu.Lock()
		_, err := fmt.Fprintln(cfg.Log, msg)
		logMu.Unlock()
		if err != nil {
			stop("error log write", err)
		}
	}
	writeAudit := func(msg string) {
		if cfg.Evidence == nil || msg == "" {
			return
		}
		if !cfg.Evidence.Write(msg) {
			stop("evidence write", cfg.Evidence.Err())
		}
	}
	// routeLog splits a sink that carries both kinds -- the pre-pass Fix result,
	// which is an ERR line or a per-directory OK/WOULD/FALLBACK line depending on
	// what happened. Only the error form is classified by prefix; everything else
	// is an audit record.
	routeLog := func(msg string) {
		if isErrorLine(msg) {
			writeLog(msg)
			return
		}
		writeAudit(msg)
	}

	var tr transport.Transport
	switch cfg.Transport {
	case "kernel":
		tr, err = transport.NewKernel(cfg.Root)
	case "userspace":
		// The transport's own messages -- the server gate, the session slot
		// grant, a session rebuild, the unsafe-override WARNINGs -- are about
		// the run, not about any object, so they go to stderr only. --log
		// holds failures, and the evidence holds per-object records of the
		// documented kinds; neither may carry them (#47).
		transportLog := func(msg string) {
			fmt.Fprintln(errOut, msg)
		}
		tr, err = newUserspaceTransport(ctx, nfs41.Config{
			Server:             cfg.Server,
			Export:             cfg.Export,
			Target:             cfg.Root,
			Connections:        cfg.Connections,
			Slots:              cfg.Slots,
			MaxOpsPerCompound:  cfg.MaxOpsPerCompound,
			RPCTimeout:         cfg.RPCTimeout,
			RetryBudget:        cfg.RetryBudget,
			RetryBaseDelay:     cfg.RetryBaseDelay,
			AllowNonPureServer: cfg.AllowNonPureServer,
			// dacl mode refuses a FlashArray even under the unsafe server
			// override: the override exists for protocol probes, and dacl mode
			// has nothing to do on a server that does not offer the attribute.
			// See nfs41.Config.RefuseFlashArray.
			RefuseFlashArray: daclMode,
			Auth:             cfg.Auth,
			Log:              transportLog,
		})
	default:
		return result, fmt.Errorf("unknown transport %q (want kernel or userspace)", cfg.Transport)
	}
	if err != nil {
		// The command renders the two product-gate sentinels itself so their
		// deliberately opaque wording cannot be changed by an error wrapper.
		if !errors.Is(err, nfs41.ErrNotPureServer) && !errors.Is(err, nfs41.ErrFlashArrayNotSupported) {
			fmt.Fprintf(errOut, "ERROR: %v\n", err)
		}
		if daclMode && errors.Is(err, nfs41.ErrFlashArrayNotSupported) {
			// The command renders the sentinel itself; this line adds the part
			// specific to the mode: FlashArray offers no dacl attribute at all,
			// so the refusal is the attribute, not only the transport.
			fmt.Fprintln(errOut, "FlashArray does not offer the NFSv4.1 dacl attribute, so --nfs4-acl-attribute=dacl cannot run against one; the tool does not fall back to the acl attribute")
		}
		rootSquashHint(errOut, cfg)
		return result, err
	}
	// Closing the transport is advisory. On the userspace transport it sends
	// DESTROY_SESSION, and a session the client never destroys expires
	// server-side on its own, so a failed close costs nothing that the server
	// does not clean up by itself: nothing on disk depends on it, and no work
	// the run reported as done becomes untrue. Hence WARNING and not ERROR --
	// an ERROR line printed beside exit 0 is self-contradictory and teaches
	// operators that the prefix means nothing -- and hence no effect on runErr.
	//
	// This deliberately does NOT share a helper with the checkpoint close below.
	// The two were collapsed into one once and it was wrong: see that defer.
	defer func() {
		if err := closeTransport(tr); err != nil {
			fmt.Fprintf(errOut, "WARNING: close transport: %v (the session expires server-side, so a failed DESTROY_SESSION costs nothing)\n", err)
		}
	}()

	// dacl mode proves the server's capability HERE -- after the userspace
	// client has connected, before the walk's first write and before any
	// compare/validate read -- so a server without the dacl attribute is
	// refused with zero writes sent and no fallback to attribute 12. A run
	// that degraded to attribute 12 would drop the flags word the mode exists
	// to write, so refusal is the only honest outcome.
	if daclMode {
		dt, isDACL := tr.(transport.DACLTransport)
		if !isDACL {
			fmt.Fprintln(errOut, "ERROR: --nfs4-acl-attribute=dacl needs --transport=userspace: this transport cannot write the NFSv4.1 dacl attribute, and the tool never falls back to the acl attribute")
			return result, errRunFailed
		}
		supported, err := dt.SupportsDACL(ctx)
		if err != nil {
			fmt.Fprintf(errOut, "ERROR: --nfs4-acl-attribute=dacl: %v\n", err)
			return result, errRunFailed
		}
		if !supported {
			fmt.Fprintln(errOut, "ERROR: --nfs4-acl-attribute=dacl: the server does not offer the NFSv4.1 dacl attribute; nothing was written, and the tool does not fall back to the acl attribute")
			return result, errRunFailed
		}
		// A dacl write removes the object's audit ACEs on FlashBlade, so every
		// object is checked against the acl attribute (12) before it is
		// written. A server that does not report that attribute makes the
		// check impossible, and the run would silently drop audit entries, so
		// the run is refused here too, still with zero writes sent.
		aclRead, err := dt.SupportsACLRead(ctx)
		if err != nil {
			fmt.Fprintf(errOut, "ERROR: --nfs4-acl-attribute=dacl: %v\n", err)
			return result, errRunFailed
		}
		if !aclRead {
			fmt.Fprintln(errOut, "ERROR: --nfs4-acl-attribute=dacl: the server does not report the acl attribute, so audit entries cannot be checked before a dacl write; nothing was written")
			return result, errRunFailed
		}
	}

	workersExplicit := cfg.Workers != 0
	if !workersExplicit {
		cfg.Workers = defaultWorkers(cfg.Transport, transportPlatform(tr))
	}
	if cfg.Workers < 1 {
		fmt.Fprintf(errOut, "ERROR: --workers must be >= 1 (got %d)\n", cfg.Workers)
		return result, errRunFailed
	}
	if cfg.BatchSize < 1 {
		fmt.Fprintf(errOut, "ERROR: --batch-size must be >= 1 (got %d)\n", cfg.BatchSize)
		return result, errRunFailed
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}

	// The reporting metadata is recorded only past the argument checks and the
	// cancellation check, so a run that never started reports a zero Result
	// rather than a run's worth of identity with no counts under it.
	result.Platform = platformLabel(transportPlatform(tr))
	result.FilesystemID, result.FilesystemIDSource = filesystemIdentity(tr, cfg.Transport)
	result.Workers, result.WorkersDefaulted = cfg.Workers, !workersExplicit
	result.Fused = !cfg.Pfind

	if cfg.Resume && cfg.CheckpointPath == "" {
		fmt.Fprintln(errOut, "ERROR: --resume requires --checkpoint")
		return result, errRunFailed
	}
	if cfg.CheckpointPath != "" && cfg.Pfind {
		fmt.Fprintln(errOut, "ERROR: --checkpoint is not supported with --pfind")
		return result, errRunFailed
	}
	// !cfg.Apply is the load-bearing term: the default invocation names neither
	// --apply nor --dry-run, and only becomes a dry run below, well past this
	// guard. Testing cfg.DryRun alone would let the commonest form of a
	// write-nothing run straight through.
	if cfg.CheckpointPath != "" && (cfg.DryRun || cfg.Validate || !cfg.Apply) {
		fmt.Fprintln(errOut, "ERROR: --checkpoint cannot be used with --dry-run or --validate, or without --apply: a run that writes nothing would still record every directory as complete, and a later --resume would skip the whole tree unrepaired")
		return result, errRunFailed
	}

	var ckpt *checkpoint.Checkpoint
	if cfg.CheckpointPath != "" {
		binding := handoff.binding(effectiveExcludes, excludeRoot != cfg.Root, excludeRoot)
		specHash, err := checkpoint.RunHashMode(cfg.SpecPath, cfg.Root, cfg.Spec.Protocol, cfg.Version, binding, cfg.OneFilesystem, cfg.ACLAttribute)
		if err != nil {
			fmt.Fprintf(errOut, "ERROR: hash spec file: %v\n", err)
			return result, errRunFailed
		}
		// A pre-binding-v2 header matches LegacyRunHash. The old stream cannot
		// say whether the run used --one-filesystem, so when this run sets the
		// flag the conservative answer is to refuse; without the flag the
		// checkpoint means exactly what it always did, so it opens as before.
		// In dacl mode the legacy hash is not offered at all: a legacy header
		// was written by an acl-attribute run -- dacl mode did not exist when
		// the pre-binding-v2 format did -- and opening one here would resume
		// acl-attribute progress under a dacl run, mixing the two attribute
		// families under one progress record. A zero legacyHash can match no
		// header, so OpenResume refuses such a file as a binding change.
		legacyHash := [32]byte{}
		if !daclMode {
			legacyHash, err = checkpoint.LegacyRunHash(cfg.SpecPath, cfg.Root, cfg.Spec.Protocol, cfg.Version, binding)
			if err != nil {
				fmt.Fprintf(errOut, "ERROR: hash spec file: %v\n", err)
				return result, errRunFailed
			}
		}
		ckpt, err = checkpoint.OpenResume(cfg.CheckpointPath, specHash, legacyHash, !cfg.OneFilesystem, cfg.Resume)
		if err != nil {
			if daclMode {
				// Name the attribute: in this mode a checkpoint written by the
				// other attribute family -- or by a release older than the
				// mode field -- is never resumable, and the plain binding
				// message does not say why.
				fmt.Fprintf(errOut, "ERROR: --nfs4-acl-attribute=dacl: %v\n", err)
			} else {
				fmt.Fprintf(errOut, "ERROR: %v\n", err)
			}
			return result, errRunFailed
		}
		// The durability invariant: a checkpoint must never record a
		// directory as done before the evidence records for it are durable.
		// The apply workers writeAudit (which only queues) before they report
		// the completion, so every flush of completions has to push the sink
		// through Sync first. That is also why the evidence Close is
		// deferred before this one: it runs after, so even the final flush
		// at checkpoint close barriers against a still-open sink.
		if cfg.Evidence != nil {
			ckpt.SetBarrier(cfg.Evidence.Sync)
		}
		// Closing the checkpoint is not advisory: it is the flush that turns
		// buffered completion records into the file a later --resume reads. If it
		// fails, the run may well have repaired everything correctly while the
		// file on disk claims something else, and resuming from it skips
		// directories that were never finished. That is a durable, silent wrong
		// answer, so it is fatal and carries its own sentinel -- unlike the
		// transport close above, which loses nothing.
		//
		// The guard on runErr is the precedence rule and not defensive noise. A
		// deferred assignment runs after the run's own verdict is known, so
		// without the guard a flush failure would overwrite a real repair failure
		// and downgrade "the repair failed" to "the checkpoint is stale" -- the
		// command maps the sentinel to a different exit code, so automation would
		// read a failed run as a successful one. A repair failure always wins;
		// ErrCheckpointUnflushed means specifically that the repair succeeded.
		defer func() {
			err := closeCheckpoint(ckpt)
			if err == nil {
				return
			}
			fmt.Fprintf(errOut, "ERROR: close checkpoint: %v\n", err)
			if runErr != nil {
				return
			}
			if errors.Is(err, checkpoint.ErrBarrier) {
				// The final flush died at the evidence barrier: the
				// evidence is what failed, and the evidence Close
				// registered earlier (so it runs after this defer) turns
				// that into ErrEvidenceIncomplete. Labeling it
				// ErrCheckpointUnflushed here would classify the run as
				// "repair succeeded, checkpoint stale" while the sink's
				// own verdict — incomplete evidence — is the true one.
				return
			}
			runErr = fmt.Errorf("%w: %w", ErrCheckpointUnflushed, err)
		}()
		if cfg.Resume {
			cfg.Compare = true
			fmt.Fprintf(out, "Resuming from checkpoint: %d directories already completed\n", ckpt.CompletedCount())
		}
	}

	if cfg.Pfind {
		fmt.Fprintln(out, "Using pfind for enumeration (parallel)")
	} else {
		fmt.Fprintln(out, "Using built-in parallel walk for enumeration")
	}
	fmt.Fprintf(out, "Protocol: %s\n", cfg.Spec.Protocol)
	if workersExplicit {
		fmt.Fprintf(out, "Workers: %d\n", cfg.Workers)
	} else {
		fmt.Fprintf(out, "Workers: %d (default for transport=%s, platform=%s)\n",
			cfg.Workers, cfg.Transport, platformLabel(transportPlatform(tr)))
	}
	fmt.Fprintf(out, "Target: %s\n", cfg.Root)
	if cfg.Validate {
		fmt.Fprintln(out, "VALIDATE — checking permissions against spec (read-only)")
	} else if cfg.DryRun {
		fmt.Fprintln(out, "DRY RUN — no changes will be made")
	}
	if cfg.Compare {
		fmt.Fprintln(out, "COMPARE — will skip files whose permissions already match spec")
	}
	if len(effectiveExcludes) > 0 {
		fmt.Fprintf(out, "Excluding: %s\n", strings.Join(effectiveExcludes, " "))
		if cfg.Pfind {
			fmt.Fprintln(out, "NOTE: --pfind still walks excluded subtrees; excluded paths are dropped from its output")
		}
	}

	// FlashArray refuses an ACL write carrying more ACEs than
	// nfs4acl.FlashArrayDefaultMaxACEs with NFS4ERR_INVAL (an array setting
	// can raise the limit; FlashBlade accepts more). The tool cannot tell the
	// array types apart, so it never refuses a spec: a dry run and --validate
	// warn once per rule here, where the operator is deciding what the run
	// will do, and a real write the array refuses is mapped to a clear error
	// by apply.SetACLError. Rules whose total is unknowable (a DACL-keeping
	// rule writes each object's own DACL) warn on the ACEs that are known,
	// which is a lower bound, not the count the array will see.
	warnOversizedACLRules(cfg, errOut)

	result.DryRun, result.Compare = cfg.DryRun, cfg.Compare

	if cfg.Validate {
		fmt.Fprintln(out)
		r, err := runValidate(ctx, tr, cfg, result, excluder, handoff, out, errOut, writeLog)
		reachedEnd = true
		return r, err
	}

	if !cfg.Apply && !cfg.DryRun {
		cfg.DryRun = true
		fmt.Fprintln(out, "DRY RUN (pass --apply to make changes)")
	}
	result.DryRun = cfg.DryRun
	// Review item 7: a dry run of a DACL-keeping rule reads nothing, because
	// before Purity//FA 6.12.1 a read without the audit bypass empties an
	// inheriting SACL and a dry run has no preflight to prove the bypass.
	// A dry run reads no NFSv4 ACL at all (PS-02), so --compare cannot skip an
	// object that already matches: every object is counted as applied, and the
	// count is an upper bound, not a prediction.
	if cfg.DryRun && cfg.Compare && cfg.Spec.Protocol == "nfsv4" {
		fmt.Fprintln(errOut, "NOTE: --compare has no effect on an nfsv4 dry run: a dry run reads no ACL, because a")
		fmt.Fprintln(errOut, "      read without the proven audit bypass can empty inherited auditing. Objects that")
		fmt.Fprintln(errOut, "      already match are counted as applied; use --validate to see what would change.")
	}
	if cfg.DryRun && len(cfg.Spec.KeepDACLRules()) > 0 {
		fmt.Fprintln(errOut, "NOTE: dry run does not read objects under a DACL-keeping (sacl:-only) rule: before")
		fmt.Fprintln(errOut, "      Purity//FA 6.12.1 a read without the audit bypass empties inheriting SACLs.")
		fmt.Fprintln(errOut, "      Every such object is reported as WOULD; use --validate to check them.")
	}

	// Verify directory permissions preserve traverse for the running identity.
	// This runs before the identity pre-resolve, and before ProbePreflight, so a
	// spec that would lock the walk out of its own descent is refused while
	// nothing has been modified yet. --validate returns above and never reaches
	// this, which is correct: a read-only comparison cannot lock anyone out.
	if err := apply.CheckTraversePreserved(cfg.Spec); err != nil {
		fmt.Fprintf(errOut, "ERROR: %v\n", err)
		return result, fmt.Errorf("%w: %w", ErrTraverseNotPreserved, err)
	}

	if !cfg.SkipIdentityCheck {
		if errs := apply.PreResolveIdentities(cfg.Spec); len(errs) > 0 {
			if !cfg.LocalIdentityAuthoritative {
				fmt.Fprintln(errOut, "WARNING: some named principals do not resolve on this host:")
				for _, err := range errs {
					fmt.Fprintf(errOut, "  %v\n", err)
				}
				fmt.Fprintln(errOut, "  This host is not the authority for them -- the array resolves the")
				fmt.Fprintln(errOut, "  principal string from the wire -- so the run continues. Check the")
				fmt.Fprintln(errOut, "  spelling if the repair reports permission failures.")
			} else {
				fmt.Fprintln(errOut, "ERROR: identity pre-resolution failed:")
				for _, err := range errs {
					fmt.Fprintf(errOut, "  %v\n", err)
				}
				fmt.Fprintln(errOut, "Fix the identities or use --skip-identity-check with numeric UIDs/GIDs")
				return result, errRunFailed
			}
		}
	}

	// One resolver for the whole run: it memoizes, and the apply workers all
	// share it rather than each rediscovering the same handful of principals.
	resolver := idmap.NewNSS()
	opts := apply.Options{DryRun: cfg.DryRun, Compare: cfg.Compare, SetOwner: cfg.SetOwner, Idmap: resolver, AllowAuditedDACLReset: cfg.AllowAuditedDACLReset, MatchRoot: matchRoot, DACLMode: daclMode}
	fmt.Fprintln(out)

	if !cfg.DryRun {
		// dacl mode runs only the audit-bypass proof, not the full preflight:
		// its audit check reads each object's acl attribute (12) before the
		// write, and bit 12's presence proves only that the attribute exists,
		// not that this identity's read is unfiltered -- an unprivileged read
		// can come back without the audit entries, which would pass the check
		// and then lose them to the write. The rest of the preflight is skipped
		// because its probe would write the spec ACL through attribute 12,
		// which is exactly the write dacl mode exists to replace. The identity
		// checks above and the high-id guard below still run in this mode.
		if daclMode {
			if err := proveAuditBypass(tr, cfg, errOut); err != nil {
				return result, err
			}
		} else {
			if err := runPreflight(tr, cfg, errOut); err != nil {
				return result, err
			}
		}
	}

	// The same limit as --restore-from --apply's NOTE (issue #137): an nfsv4
	// write through this tool lands as explicit ACEs on a protected object,
	// and only a write does that -- a dry run and --validate touch nothing.
	// Printed here, after every guard that can refuse the run before it
	// writes (high-id, DACL-flattening, traverse-lockout, identity, the
	// preflight's proof and probe) and before the walk's first live write: a
	// refused run wrote nothing, and its objects kept their links. A driver
	// of several Runs in one invocation (the --partitions command) shares one
	// InheritanceNoted flag, so the NOTE is said once, at the first run that
	// reaches here. NoInheritanceNote (--no-inheritance-note, and sweep, which
	// sets it) skips the NOTE: the target is not shared over SMB, or is not a
	// target an operator cares about that way, so there is nothing to warn.
	if cfg.Apply && !cfg.DryRun && !cfg.Validate && !cfg.NoInheritanceNote && cfg.Spec.Protocol == "nfsv4" &&
		(cfg.InheritanceNoted == nil || cfg.InheritanceNoted.CompareAndSwap(false, true)) {
		// Same once-per-invocation flag as the attribute-12 NOTE below, and the
		// same silence rules; the words are the dacl mode's own, because what
		// this mode can claim is narrower: whether a later parent change
		// reaches an object written this way is unverified, so the NOTE
		// claims nothing about propagation.
		if daclMode {
			fmt.Fprintln(errOut, applyDACLInheritanceNote)
		} else {
			fmt.Fprintln(errOut, applyInheritanceNote)
		}
	}

	st := &stats.Stats{}
	var auditKept atomic.Int64
	started := time.Now()
	// finish assigns fields rather than replacing result: the transport identity
	// and the effective options were resolved above and are still wanted on every
	// early-return path below.
	finish := func(walkErrs *walk.WalkErrors) {
		result.Stats = st.Snapshot()
		result.AuditKept = auditKept.Load()
		result.Elapsed = time.Since(started)
		if walkErrs != nil {
			result.WalkErrors = walkErrs.Count()
		}
	}

	if cfg.Pfind {
		fmt.Fprintln(out, "Pre-pass: fixing directory permissions top-down...")
	} else {
		fmt.Fprintln(out, "Single pass: fixing directories and applying permissions...")
	}
	// countingExclude is the predicate the enumerator that owns the count uses;
	// walk consults it exactly once per candidate path. In the fused shape that
	// is the pre-pass walk. Under --pfind two enumerators run over the same tree
	// -- the fix-only pre-pass and pfind itself -- so only pfind counts, or every
	// excluded directory would be counted twice.
	countingExclude := func(path string) bool {
		if handoff.take(path) {
			writeAudit(fmt.Sprintf("HANDOFF: %s", path))
			return true
		}
		if !excluder.Match(path) {
			return false
		}
		st.IncExcluded()
		writeAudit(fmt.Sprintf("EXCLUDE: %s", path))
		return true
	}
	countingExcludeAncestor := func(path string) bool {
		if !excluder.MatchOrUnder(path) {
			return false
		}
		st.IncExcluded()
		writeAudit(fmt.Sprintf("EXCLUDE: %s", path))
		return true
	}
	popts := walk.PrepassOptions{
		Transport: tr,
		Fix: func(ref transport.Ref) (bool, string, walk.FixResult) {
			out := apply.FixDirPerms(tr, ref, cfg.Spec, opts)
			if out.AuditKept > 0 {
				auditKept.Add(1)
			}
			return out.OK, out.Msg, walk.FixResult{Done: out.RealApply, Applied: out.Applied, LogMsg: out.Msg}
		},
		Log:     routeLog,
		Workers: cfg.Workers,
		Exclude: countingExclude,
		Stop:    stopMutations.Load,
	}
	popts.DirACL = dirACLSelector(cfg, matchRoot)
	if cfg.Pfind {
		popts.Exclude = excluder.Match
	}

	if ckpt != nil {
		popts.SkipDir = ckpt.SkipCompleted
		popts.RegisterDir = ckpt.RegisterDir
	}
	if cfg.OneFilesystem {
		rootRef, err := tr.Root()
		if err != nil {
			finish(nil)
			fmt.Fprintf(errOut, "ERROR: resolve target for --one-filesystem: %v\n", err)
			return result, errRunFailed
		}
		rootAttr, err := tr.Stat(rootRef)
		if err != nil {
			finish(nil)
			fmt.Fprintf(errOut, "ERROR: stat target for filesystem ID: %v\n", err)
			return result, errRunFailed
		}
		if rootAttr.FSID == 0 {
			finish(nil)
			fmt.Fprintln(errOut, "ERROR: target reports filesystem ID 0; --one-filesystem cannot be enforced")
			return result, errRunFailed
		}
		popts.RootFSID = rootAttr.FSID
	}

	stopProgress := make(chan struct{})
	var progressWG sync.WaitGroup
	if !cfg.Quiet {
		progressWG.Add(1)
		go func() {
			defer progressWG.Done()
			st.Reporter(errOut, time.Second, stopProgress)
		}()
	}

	entryCh := make(chan walk.Entry, cfg.Workers*100)
	walkErrs := &walk.WalkErrors{}

	tPre := time.Now()
	var (
		pre            walk.PrepassResult
		prepassElapsed time.Duration
		walkErr        error
		producerWG     sync.WaitGroup
	)
	producerWG.Add(1)
	go func() {
		defer producerWG.Done()
		defer close(entryCh)
		if cfg.Pfind {
			pre = walk.Prepass(cfg.Root, nil, walkErrs, popts)
			prepassElapsed = time.Since(tPre)
			fmt.Fprintf(out, "Pre-pass complete: %d fixed, %d errors in %.1fs\n\n", pre.Fixed, pre.Errors, prepassElapsed.Seconds())
			walkErr = walk.Pfind(cfg.Root, entryCh, walkErrs, countingExcludeAncestor)
			return
		}
		pre = walk.Prepass(cfg.Root, entryCh, walkErrs, popts)
	}()

	tMain := time.Now()
	var wg sync.WaitGroup
	sem := make(chan struct{}, cfg.Workers)

	// useACLBatch gates the KeepDACL pre-fetch below the same way runValidate
	// gates its own ACL batch: GetACLBatch only exists for nfsv4, and only a
	// DACL-keeping rule's apply (applyKeepDACL) ever reads the current ACL
	// before writing, so a non-nfsv4 spec has nothing to pre-fetch.
	// A dry run never reads a KeepDACL object (applyKeepDACL returns before
	// its read; see the NOTE in Run), so it has nothing to pre-fetch either.
	// Not in dacl mode: GetACLBatch reads the acl attribute (attribute 12),
	// which is not the attribute this mode writes, and a dacl spec cannot name
	// a DACL-keeping rule anyway. Every object's read, when its rule needs
	// one, happens inside applyNFSv4DACL via GetDACL.
	useACLBatch := cfg.Spec.Protocol == "nfsv4" && !cfg.DryRun && !daclMode
	// The detailed evidence profile records each object's state before the
	// write. For nfsv4 that is a read the compact profile does not make,
	// batched with the pre-fetch above; it is only handed to the apply for the
	// rules that would have read anyway, so the write itself is unchanged.
	// detailedRead rides the same batch read as useACLBatch, and the state it
	// records is the acl attribute's; dacl mode records no such before-state.
	detailedRead := cfg.Evidence != nil && cfg.Evidence.Profile() == evidence.ProfileDetailed &&
		cfg.Spec.Protocol == "nfsv4" && !daclMode
	var notAttempted atomic.Int64

	batch := make([]walk.Entry, 0, cfg.BatchSize)
	processBatch := func(entries []walk.Entry) {
		defer wg.Done()
		defer func() { <-sem }()

		// pending holds the entries that still need the real ProcessPath call
		// below, in original order, after the lstat/symlink/already-applied
		// cases above have been handled inline.
		type pending struct {
			idx int
			e   *walk.Entry
		}
		pendingEntries := make([]pending, 0, len(entries))

		for i := range entries {
			e := &entries[i]
			if !e.Stat() {
				st.IncError()
				writeLog(fmt.Sprintf("ERR: lstat %s failed", e.Path))
				continue
			}
			if e.IsSymlink {
				st.IncSymlinks()
				writeAudit(fmt.Sprintf("SKIP: symlink %s", e.Path))
				if ckpt != nil {
					ckpt.EntryDone(e.DirPath)
				}
				continue
			}
			if e.ACLApplied && e.IsDir {
				st.IncApplied()
				writeAudit(fmt.Sprintf("OK: setxattr nfs4_acl %s (readdir-fold)", e.Path))
				if ckpt != nil {
					ckpt.DirApplyDone(e.Path)
				}
				continue
			}
			if e.IsDir && e.Fix.Done {
				// The prepass's Fix call already ran the real spec apply for this
				// directory (readdir failed, so Fix repaired it before the retry
				// below succeeded) -- reprocessing it here would just repeat the
				// same GETATTR+SETATTR (or chmod) with the same result. The audit
				// line for a real change was already written by Fix's own log
				// route; only the no-op "already correct" case has nothing to show
				// for it yet, so that one is written here.
				if e.Fix.Applied {
					st.IncApplied()
				} else {
					st.IncSkipped()
				}
				if e.Fix.LogMsg == "" {
					writeAudit(fmt.Sprintf("SKIP: %s already correct (pre-pass)", e.Path))
				}
				if ckpt != nil {
					ckpt.DirApplyDone(e.Path)
				}
				continue
			}
			pendingEntries = append(pendingEntries, pending{idx: i, e: e})
		}

		// Pre-fetch ACLs in batch for the entries whose effective rule keeps
		// the object's existing DACL (sacl: with no acl:): applyKeepDACL always
		// has to read the current ACL before it can write one, and batching
		// that read the way runValidate already does for ValidatePath turns N
		// per-object GETATTRs into N/4 COMPOUNDs on the userspace transport. A
		// rule that replaces the DACL outright never reads before writing, so
		// it is left out of the batch -- there is nothing for it to use the
		// read for.
		cachedACLs := make(map[int][]byte, len(pendingEntries))
		applyReads := make(map[int]bool, len(pendingEntries))
		if useACLBatch || detailedRead {
			var refs []transport.Ref
			var refIdx []int
			for _, p := range pendingEntries {
				// A rel error gives "", under which a path rule does not
				// select the object; applyKeepDACL's own per-object GetACL is
				// the fallback when this batch then reads nothing for it.
				rel, _ := spec.RelToRoot(matchRoot, p.e.Path)
				perms := cfg.Spec.EffectivePerms(p.e.Path, rel, p.e.IsDir)
				reads := useACLBatch && (perms.KeepDACL() || perms.PreserveSACL())
				if reads || detailedRead {
					refs = append(refs, p.e.Ref())
					refIdx = append(refIdx, p.idx)
					applyReads[p.idx] = reads
				}
			}
			if len(refs) > 0 {
				acls, err := tr.GetACLBatch(refs)
				if err != nil {
					// A missing read must never turn into a write: leave
					// cachedACLs empty and let applyKeepDACL fall back to its
					// own per-object GetACL (or fail that object on its own)
					// below, same as if no batch had been attempted.
					writeLog(fmt.Sprintf("ERR: batch GetACL (%d entries): %v; falling back to per-object read", len(refs), err))
				} else {
					for i, idx := range refIdx {
						cachedACLs[idx] = acls[i]
					}
				}
			}
		}

		for _, p := range pendingEntries {
			e := p.e
			if stopMutations.Load() {
				notAttempted.Add(1)
				continue
			}
			o := opts
			acl, haveACL := cachedACLs[p.idx]
			if haveACL && applyReads[p.idx] {
				o.CachedACL = acl
			}
			r := apply.ProcessPath(tr, e.Ref(), e.IsDir, cfg.Spec, o, e.Mode)
			if detailedRead && r.Error == nil && r.LogMsg != "" {
				r.LogMsg += "\t" + beforeState(acl, haveACL)
			}
			if r.AuditKept > 0 {
				auditKept.Add(1)
			}
			if r.Applied {
				st.IncApplied()
			} else if r.Skipped {
				st.IncSkipped()
			}
			if r.Error != nil {
				st.IncError()
				writeLog(fmt.Sprintf("ERR: %v", r.Error))
			} else {
				writeAudit(r.LogMsg)
				if ckpt != nil {
					if e.IsDir {
						ckpt.DirApplyDone(e.Path)
					} else {
						ckpt.EntryDone(e.DirPath)
					}
				}
			}
		}
	}

	interrupted := false
	for entry := range entryCh {
		if ctx.Err() != nil {
			interrupted = true
			// Keep receiving without applying so the producer can finish and Run
			// still owns every goroutine that can use its transport. On the apply
			// path Prepass keeps fixing directory permissions while it drains, so
			// cancellation can still enumerate and write every remaining directory.
			continue
		}
		if stopMutations.Load() {
			// Unlike cancellation, a failed evidence write also stops the walk
			// (popts.Stop), so this drains only what was already queued.
			notAttempted.Add(1)
			continue
		}
		st.IncEnumerated()
		batch = append(batch, entry)
		if len(batch) >= cfg.BatchSize {
			wg.Add(1)
			sem <- struct{}{}
			b := make([]walk.Entry, len(batch))
			copy(b, batch)
			go processBatch(b)
			batch = batch[:0]
		}
	}
	if len(batch) > 0 && !interrupted && !stopMutations.Load() {
		wg.Add(1)
		sem <- struct{}{}
		b := make([]walk.Entry, len(batch))
		copy(b, batch)
		go processBatch(b)
	} else if len(batch) > 0 && stopMutations.Load() {
		notAttempted.Add(int64(len(batch)))
	}

	producerWG.Wait()
	wg.Wait()
	close(stopProgress)
	progressWG.Wait()

	mainElapsed := time.Since(tMain)
	finish(walkErrs)
	applyErrors := result.Stats.Errors
	totalErrors := applyErrors + result.WalkErrors + int64(pre.Errors) + int64(pre.ReaddirErrors)
	result.PrepassSeconds = prepassElapsed.Seconds()
	result.ApplySeconds = mainElapsed.Seconds()
	result.DirsFixed, result.DirFixErrors = pre.Fixed, pre.Errors
	result.ReaddirErrors = pre.ReaddirErrors
	result.FixSeconds, result.ReaddirSeconds = pre.FixTime.Seconds(), pre.ReaddirTime.Seconds()
	result.Interrupted = interrupted
	result.EvidenceStopped = stopMutations.Load()
	result.NotAttempted = notAttempted.Load()
	result.HandedOff = handoff.reached()
	reachedEnd = true

	fmt.Fprintln(out, "\n"+summaryHeading("Complete", "Incomplete", result.Interrupted, result.EvidenceStopped))
	fmt.Fprintf(out, "  Enumerated: %d\n", result.Stats.Enumerated)
	fmt.Fprintf(out, "  Applied:    %d\n", result.Stats.Applied)
	fmt.Fprintf(out, "  Skipped:    %d (already correct)\n", result.Stats.Skipped)
	if result.Stats.Symlinks > 0 {
		fmt.Fprintf(out, "  Symlinks:   %d (not followed)\n", result.Stats.Symlinks)
	}
	if result.Stats.Excluded > 0 {
		fmt.Fprintf(out, "  Excluded:   %d (matched an exclude pattern)\n", result.Stats.Excluded)
	}
	fmt.Fprintf(out, "  Dirs fixed: %d\n", pre.Fixed)
	if result.AuditKept > 0 {
		fmt.Fprintf(out, "  Audit kept: %d (existing audit ACEs written back with the new DACL, as NFS shows them; SMB inheritance state not checked)\n", result.AuditKept)
	}
	fmt.Fprintf(out, "  Errors:     %d", totalErrors)
	if totalErrors > 0 {
		fmt.Fprintf(out, " (fix %d, walk %d, apply %d", pre.Errors, result.WalkErrors, applyErrors)
		if pre.ReaddirErrors > 0 {
			fmt.Fprintf(out, ", readdir %d — %d directories skipped due to file descriptor exhaustion, raise ulimit -n",
				pre.ReaddirErrors, pre.ReaddirErrors)
		}
		fmt.Fprint(out, ")")
	}
	fmt.Fprintln(out)
	if cfg.Pfind {
		fmt.Fprintf(out, "  Elapsed:    %.1fs (pre-pass %.1fs, main pass %.1fs)\n",
			result.Elapsed.Seconds(), prepassElapsed.Seconds(), mainElapsed.Seconds())
	} else {
		fmt.Fprintf(out, "  Elapsed:    %.1fs (single fused pass)\n", result.Elapsed.Seconds())
		fmt.Fprintf(out, "  Walk time:  readdir %.1fs, fix %.1fs (summed across %d workers)\n",
			pre.ReaddirTime.Seconds(), pre.FixTime.Seconds(), cfg.Workers)
	}
	if result.Elapsed.Seconds() > 0 {
		fmt.Fprintf(out, "  Rate:       %.0f ops/sec overall\n", float64(result.Stats.Applied)/result.Elapsed.Seconds())
	}
	if cfg.Pfind && mainElapsed.Seconds() > 0 {
		fmt.Fprintf(out, "  Main pass:  %.0f ops/sec\n", float64(result.Stats.Applied)/mainElapsed.Seconds())
	}
	// The write-path report, and the one decision it exists to settle. See
	// lingerverdict.go for why a shallow gather depth is not on its own an
	// argument for making writeLoop wait.
	if cfg.RPCStats {
		if cl, ok := tr.(*nfs41.Client); ok {
			batches, records := cl.WriteStats()
			cpu, cpuKnown := processCPU()
			for _, line := range lingerVerdict(lingerInputs{
				Batches:  batches,
				Records:  records,
				Conns:    cfg.Connections,
				Workers:  cfg.Workers,
				Wall:     result.Elapsed,
				CPU:      cpu,
				CPUKnown: cpuKnown,
				Cores:    runtime.NumCPU(),
			}) {
				fmt.Fprintln(out, line)
			}
		}
	}
	if named, ok := cfg.Log.(namedWriter); ok {
		fmt.Fprintf(out, "  Error log:  %s\n", named.Name())
	}

	if interrupted {
		fmt.Fprintf(errOut, "INTERRUPTED: run did not complete — %d applied before signal\n", result.Stats.Applied)
	}
	if result.EvidenceStopped {
		fmt.Fprintf(errOut, "ERROR: run stopped making changes after an evidence or log write failed — %d applied, "+
			"%d reached but not attempted, the rest of the tree not walked; free space and re-run with --resume\n",
			result.Stats.Applied, result.NotAttempted)
		totalErrors++
	}
	if walkErr != nil {
		fmt.Fprintf(errOut, "ERROR: walker failed: %v\n", walkErr)
		totalErrors++
	}
	if ckpt != nil {
		if duplicates, sample := ckpt.DuplicateCompletions(); duplicates > 0 {
			result.DuplicateCompletions = int64(duplicates)
			fmt.Fprintf(errOut, "ERROR: %d duplicate completion signals (e.g. %s); "+
				"this is a bug in permissionreset, not a problem with the tree. The affected "+
				"directories were deliberately left incomplete, so re-running with "+
				"--resume re-does them; do not trust this run's counts.\n",
				duplicates, sample)
			totalErrors++
		}
	}
	result.TotalErrors = totalErrors
	if totalErrors > 0 || interrupted {
		if result.WalkErrors > 0 {
			fmt.Fprintf(errOut, "WARNING: %d enumeration errors — walk may be incomplete\n", result.WalkErrors)
		}
		if pre.Errors > 0 {
			fmt.Fprintf(errOut, "WARNING: %d directory fix errors — subtrees under unfixed directories were not walked\n", pre.Errors)
		}
		if pre.ReaddirErrors > 0 {
			fmt.Fprintf(errOut, "WARNING: %d directories could not be read (file descriptor exhaustion) — their subtrees were not walked; raise ulimit -n\n", pre.ReaddirErrors)
		}
		if interrupted {
			return result, fmt.Errorf("run interrupted: %w", context.Canceled)
		}
		return result, errRunFailed
	}
	return result, nil
}

const defaultWorkersFallback = 128

type workerDefault struct {
	transport string
	platform  nfs41.Platform
}

// workerDefaults holds concurrency defaults that a measurement justifies. Any
// combination absent from the table falls back to defaultWorkersFallback.
//
// MEASURED on the lab S200 (userspace NFSv4.1 against a FlashBlade), objects/s
// by worker count: 128 -> 54,371; 512 -> 63,128; 1024 -> 64,535 and 68,037;
// 2048 -> 59,092; 4096 -> 54,019. The curve peaks at 1024 and falls off on
// either side, which is worth roughly 17-25% over the historical 128.
//
// FlashArray has no row because FlashArray is not a supported target for the
// userspace transport: an FA runs the kernel path. The client can reach one --
// CREATE_SESSION completes, and the FlashArray rows in RFC-Deviations.md came
// through it -- but only behind the non-Pure server override, and a worker
// default measured on a FlashBlade would not transfer anyway. FA file services
// are active/passive and the array saturates near 2,240 objects/s, two orders
// off the numbers above, so the curve that peaks at 1024 here is a FlashBlade
// curve. When FA is supported, its row is one line and its own measurement.
var workerDefaults = map[workerDefault]int{
	{transport: "userspace", platform: nfs41.PlatformFlashBlade}: 1024,
}

func defaultWorkers(transportName string, platform nfs41.Platform) int {
	if n, ok := workerDefaults[workerDefault{transport: transportName, platform: platform}]; ok {
		return n
	}
	return defaultWorkersFallback
}

func transportPlatform(tr transport.Transport) nfs41.Platform {
	if c, ok := tr.(*nfs41.Client); ok {
		return c.Platform()
	}
	return nfs41.PlatformUnknown
}

// filesystemIdentity reads the filesystem identity of the tree being operated
// on: st_dev on the kernel transport, FATTR4_FSID in userspace. Both come from
// the same transport call, so the only thing that differs is what the number is
// called -- and that label matters, since the two are not comparable.
//
// Which filesystem answered is part of a run's identity: two runs against the
// same path can hit different filesystems across a remount or a nested mount,
// and the counts alone cannot tell them apart.
//
// A failure returns (0, "unknown") rather than an error: this is reporting
// metadata, and no run should fail for want of it.
func filesystemIdentity(tr transport.Transport, transportName string) (uint64, string) {
	root, err := tr.Root()
	if err != nil {
		return 0, "unknown"
	}
	attr, err := tr.Stat(root)
	if err != nil || attr.FSID == 0 {
		return 0, "unknown"
	}
	if transportName == "userspace" {
		return attr.FSID, "fsid"
	}
	return attr.FSID, "st_dev"
}

func platformLabel(p nfs41.Platform) string {
	if p == nfs41.PlatformUnknown {
		return "unknown"
	}
	return string(p)
}

// runValidate takes the partially filled Result from Run -- transport identity
// and effective options -- and adds its own counts to it, so a --validate run
// reports the same identifying facts as a repair run.
//
// Enumeration goes through walk.Prepass with a no-op fix, so it uses the
// transport for readdir — which is what makes --validate work under
// --transport=userspace. The earlier implementation used ParallelWalk/Pfind
// (local filesystem only) and was therefore refused under userspace.
func runValidate(ctx context.Context, tr transport.Transport, cfg Config, base Result, excluder *spec.Excluder, handoff *handoffSet, out, errOut io.Writer, writeLog func(string)) (result Result, runErr error) {
	// Shared across the validate workers for the same reason the apply path
	// shares one: the resolver memoizes, and a spec names a handful of
	// principals however many objects it touches.
	resolver := idmap.NewNSS()
	validateMatchRoot := cfg.MatchRoot
	if validateMatchRoot == "" {
		validateMatchRoot = cfg.Root
	}

	result = base
	st := &stats.Stats{}
	started := time.Now()
	if err := ctx.Err(); err != nil {
		result.Stats, result.Elapsed = st.Snapshot(), time.Since(started)
		return result, err
	}

	// --validate is read-only over the tree, but a sacl: spec still needs the
	// privilege proven before telling the operator every object matches: a
	// run lacking the audit bypass would otherwise report ErrAuditPrivilege
	// nowhere, since validate never attempts the write a real run would have
	// failed on. The probe itself writes a throwaway object (see
	// apply.ProbePreflight) -- "read-only" describes what happens to cfg.Root,
	// not to the probe target. Keyed on any sacl: key, sacl: [] included: a
	// DACL-keeping sacl: [] rule still reads every object, and on Purity//FA
	// before 6.12.1 that read without the bypass empties an inheriting SACL.
	// Any other nfsv4 spec still reads every object, so it proves the audit
	// bypass alone before the walk; a posix spec reads no ACLs.
	if len(cfg.Spec.SaclRules()) > 0 {
		if err := runPreflight(tr, cfg, errOut); err != nil {
			result.Stats, result.Elapsed = st.Snapshot(), time.Since(started)
			return result, err
		}
	} else if needsAuditBypassProof(cfg) {
		if err := proveAuditBypass(tr, cfg, errOut); err != nil {
			result.Stats, result.Elapsed = st.Snapshot(), time.Since(started)
			return result, err
		}
	}

	entryCh := make(chan walk.Entry, cfg.Workers*100)
	walkErrs := &walk.WalkErrors{}

	countingExclude := func(path string) bool {
		if handoff.take(path) {
			return true
		}
		if !excluder.Match(path) {
			return false
		}
		st.IncExcluded()
		return true
	}
	defer func() { result.HandedOff = handoff.reached() }()

	popts := walk.PrepassOptions{
		Transport: tr,
		Fix:       func(_ transport.Ref) (bool, string, walk.FixResult) { return false, "", walk.FixResult{} },
		Workers:   cfg.Workers,
		Exclude:   countingExclude,
	}
	if cfg.OneFilesystem {
		rootRef, err := tr.Root()
		if err != nil {
			result.Stats, result.Elapsed = st.Snapshot(), time.Since(started)
			fmt.Fprintf(errOut, "ERROR: resolve target for --one-filesystem: %v\n", err)
			return result, errRunFailed
		}
		rootAttr, err := tr.Stat(rootRef)
		if err != nil {
			result.Stats, result.Elapsed = st.Snapshot(), time.Since(started)
			fmt.Fprintf(errOut, "ERROR: stat target for filesystem ID: %v\n", err)
			return result, errRunFailed
		}
		if rootAttr.FSID == 0 {
			result.Stats, result.Elapsed = st.Snapshot(), time.Since(started)
			fmt.Fprintln(errOut, "ERROR: target reports filesystem ID 0; --one-filesystem cannot be enforced")
			return result, errRunFailed
		}
		popts.RootFSID = rootAttr.FSID
	}

	var producerWG sync.WaitGroup
	producerWG.Add(1)
	var prepassResult walk.PrepassResult
	go func() {
		defer producerWG.Done()
		prepassResult = walk.Prepass(cfg.Root, entryCh, walkErrs, popts)
		close(entryCh)
	}()

	stopProgress := make(chan struct{})
	var progressWG sync.WaitGroup
	if !cfg.Quiet {
		progressWG.Add(1)
		go func() {
			defer progressWG.Done()
			st.Reporter(errOut, time.Second, stopProgress)
		}()
	}

	var mismatches sync.Map
	var mismatchCount, matchCount, errCount int64
	var mu sync.Mutex

	var wg sync.WaitGroup
	sem := make(chan struct{}, cfg.Workers)

	batch := make([]walk.Entry, 0, cfg.BatchSize)
	useACLBatch := cfg.Spec.Protocol == "nfsv4"

	processBatch := func(entries []walk.Entry) {
		defer wg.Done()
		defer func() { <-sem }()

		// Filter to statable, non-symlink entries and record their indices.
		type validEntry struct {
			idx int
			e   *walk.Entry
		}
		valid := make([]validEntry, 0, len(entries))
		for i := range entries {
			e := &entries[i]
			if !e.Stat() {
				mu.Lock()
				errCount++
				mu.Unlock()
				writeLog(fmt.Sprintf("ERR: lstat %s failed", e.Path))
				continue
			}
			if e.IsSymlink {
				st.IncSymlinks()
				continue
			}
			valid = append(valid, validEntry{i, e})
		}

		// Pre-fetch ACLs in batch for NFSv4 validation.
		var cachedACLs [][]byte
		if useACLBatch && len(valid) > 0 {
			refs := make([]transport.Ref, len(valid))
			for i, v := range valid {
				refs[i] = v.e.Ref()
			}
			var err error
			cachedACLs, err = tr.GetACLBatch(refs)
			if err != nil {
				mu.Lock()
				errCount += int64(len(valid))
				mu.Unlock()
				writeLog(fmt.Sprintf("ERR: batch GetACL: %v", err))
				return
			}
		}

		for i, v := range valid {
			var acl []byte
			if cachedACLs != nil {
				acl = cachedACLs[i]
			}
			r := apply.ValidatePath(tr, v.e.Ref(), v.e.IsDir, cfg.Spec, v.e.Mode, acl, resolver, validateMatchRoot)
			if r.Error != nil {
				mu.Lock()
				errCount++
				mu.Unlock()
				writeLog(fmt.Sprintf("ERR: %v", r.Error))
			} else if r.Matches {
				mu.Lock()
				matchCount++
				mu.Unlock()
			} else {
				mu.Lock()
				mismatchCount++
				sample := mismatchCount <= maxMismatchSamples
				mu.Unlock()
				// Only the printed sample is kept: a map of every mismatch would
				// grow with the tree.
				if sample {
					mismatches.Store(v.e.Path, r.Detail)
				}
				writeLog(r.Detail)
			}
		}
	}

	interrupted := false
	for entry := range entryCh {
		if ctx.Err() != nil {
			interrupted = true
			// Keep receiving without validating so the producer can finish and Run
			// still owns every goroutine that can use its transport. Unlike the apply
			// path, this producer is read-only while it drains.
			continue
		}
		st.IncEnumerated()
		batch = append(batch, entry)
		if len(batch) >= cfg.BatchSize {
			wg.Add(1)
			sem <- struct{}{}
			b := make([]walk.Entry, len(batch))
			copy(b, batch)
			go processBatch(b)
			batch = batch[:0]
		}
	}
	if len(batch) > 0 && !interrupted {
		wg.Add(1)
		sem <- struct{}{}
		b := make([]walk.Entry, len(batch))
		copy(b, batch)
		go processBatch(b)
	}

	producerWG.Wait()
	wg.Wait()
	close(stopProgress)
	progressWG.Wait()

	result.Stats, result.Elapsed, result.WalkErrors = st.Snapshot(), time.Since(started), walkErrs.Count()
	result.Interrupted = interrupted
	result.IsValidate = true
	result.MatchCount = matchCount
	result.MismatchCount = mismatchCount
	result.UnreadableCount = errCount
	result.ReaddirErrors = prepassResult.ReaddirErrors
	totalErrs := errCount + result.WalkErrors
	result.TotalErrors = totalErrs

	fmt.Fprintln(out, "\n"+summaryHeading("Validation complete", "Validation incomplete", result.Interrupted, result.EvidenceStopped))
	fmt.Fprintf(out, "  Checked:    %d\n", result.Stats.Enumerated)
	fmt.Fprintf(out, "  Match:      %d\n", matchCount)
	fmt.Fprintf(out, "  Mismatch:   %d\n", mismatchCount)
	if result.Stats.Symlinks > 0 {
		fmt.Fprintf(out, "  Symlinks:   %d (not checked)\n", result.Stats.Symlinks)
	}
	if result.Stats.Excluded > 0 {
		fmt.Fprintf(out, "  Excluded:   %d (matched an exclude pattern)\n", result.Stats.Excluded)
	}
	fmt.Fprintf(out, "  Errors:     %d\n", totalErrs)
	fmt.Fprintf(out, "  Elapsed:    %.1fs\n", result.Elapsed.Seconds())
	checked := matchCount + mismatchCount
	if result.Elapsed.Seconds() > 0 && checked > 0 {
		fmt.Fprintf(out, "  Rate:       %.0f checks/sec\n", float64(checked)/result.Elapsed.Seconds())
	}

	if !cfg.Quiet && mismatchCount > 0 {
		fmt.Fprintf(out, "\nFirst mismatches (up to %d):\n", maxMismatchSamples)
		mismatches.Range(func(_, v any) bool {
			fmt.Fprintf(out, "  %s\n", v.(string))
			return true
		})
	}

	if interrupted {
		return result, fmt.Errorf("run interrupted: %w", context.Canceled)
	}
	if mismatchCount > 0 || totalErrs > 0 {
		return result, errRunFailed
	}
	return result, nil
}

// beforeState renders an object's NFSv4 ACL before the write for the detailed
// evidence profile. A state the run did not read says so rather than guessing.
// Other protocols get nothing: their apply line already names the old mode
// ("(was 0600)"), and the walk does not stat every object to know it here.
func beforeState(acl []byte, haveACL bool) string {
	if !haveACL {
		return "before=unread"
	}
	lines, err := nfs4acl.FormatACL(acl)
	if err != nil {
		return "before=unparseable"
	}
	return "before=" + strings.Join(lines, ",")
}
