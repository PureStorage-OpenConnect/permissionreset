package repair

import (
	"errors"
	"fmt"
	"path"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/cmdflags"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/spec"
)

// GuardError is a refusal raised before any transport is touched. The GUI
// renders Plain -- a complete operator sentence with no CLI jargon -- while
// Reason carries the underlying words (for a log line or a Details panel), and
// the error text itself is Reason so logs from a GUI run read like CLI refusals.
//
// It implements error with Unwrap so an exported sentinel below is recoverable
// with errors.Is/As without parsing text.
type GuardError struct {
	// Reason is the technical or inherited refusal text (often the exact
	// command line error it reproduces).
	Reason string
	// Plain is the operator sentence the GUI shows, per the design doc's rule
	// that the app "refuses and says why" in plain words.
	Plain string
	// Err is the sentinel this refusal reports (one of the Err* values below),
	// for tests and for a GUI that switches on the cause rather than the text.
	Err error
}

func (g *GuardError) Error() string { return g.Reason }

// Unwrap lets errors.Is match the sentinel carried in Err.
func (g *GuardError) Unwrap() error { return g.Err }

// The guard sentinels. Each GuardError produced by checkRequest wraps exactly
// one of them.
var (
	// ErrEmptyRoot: the folder field is blank; a repair must name its folder.
	ErrEmptyRoot = errors.New("repair: no folder chosen")
	// ErrRootNotAbsolute wraps the shared userspace root guard's absolute-path
	// refusal (cmdflags.ErrTargetNotAbsolute).
	ErrRootNotAbsolute = cmdflags.ErrTargetNotAbsolute
	// ErrWholeServerRoot wraps the shared whole-server refusal
	// (cmdflags.ErrServerRootExport): TARGET / with export /.
	ErrWholeServerRoot = cmdflags.ErrServerRootExport
	// ErrWholeExportUnconfirmed: the folder IS the export root and the extra
	// confirmation checkbox was not set.
	ErrWholeExportUnconfirmed = errors.New("repair: whole-export repair not confirmed")
	// ErrSpecNotACL: the spec sets owner, group, mode, or audit (sacl:) state
	// somewhere; v1 writes DACLs only.
	ErrSpecNotACL = errors.New("repair: spec is not ACL-only")
	// ErrBothSpecForms: the Request supplies both Spec and SpecYAML. Run
	// refuses it before any transport use: two specs is an ambiguous request,
	// and silently preferring one would let a caller believe the other ran.
	ErrBothSpecForms = errors.New("repair: request supplies both Spec and SpecYAML")
)

// checkRequest runs every pure guard for req against the parsed spec sp, in
// order, and returns the first refusal as a *GuardError. It issues no I/O and
// touches no transport; Run calls it before configuring a run at all.
//
// The order matters twice over. The absolute-path/whole-server pair runs
// through cmdflags.TargetForUserspace -- the CLI's own check, one definition
// shared with cmd/permissionreset -- so a GUI and a CLI refuse the same roots
// with the same words (design section 4). And the whole-server refusal precedes
// the whole-export confirmation because TARGET / under export / is refused even
// with WholeExport set: the checkbox widens the blast radius to an export, not
// to the server.
//
// SetOwner needs no check: the repair engine wrapper never sets
// run.Config.SetOwner, so the ownership write path cannot be reached from here;
// guard 4 refuses the spec-side half (owner/group fields on any rule).
func checkRequest(req Request, sp *spec.Spec) error {
	// Guard 1: the folder must be named and absolute on the server. The empty
	// case gets its own sentence before the shared guard, because the shared
	// guard's wording ("TARGET ... : \"\"") is CLI jargon the GUI must not show.
	if req.Root == "" {
		return &GuardError{
			Reason: ErrEmptyRoot.Error(),
			Plain:  "choose the folder to repair",
			Err:    ErrEmptyRoot,
		}
	}
	if _, err := cmdflags.TargetForUserspace(req.Root, req.Export); err != nil {
		plain := "the folder must be an absolute server-side path"
		switch {
		case errors.Is(err, cmdflags.ErrServerRootExport):
			plain = "this would repair the server itself, not a folder in an export; choose a folder under an export"
		case errors.Is(err, cmdflags.ErrTargetNotAbsolute):
		default:
			// An unrecognised refusal (a future narrowing of the shared guard):
			// show its words rather than mislabel them.
			plain = err.Error()
		}
		return &GuardError{Reason: err.Error(), Plain: plain, Err: err}
	}

	// Guard 3: folder == export root needs the deliberate confirmation. An
	// EMPTY export counts as "/" here, matching the shared guard above and the
	// transport (nfs41.normalizeConfig defaults an empty export to "/"): the
	// server root is refused by guard 2 either way, and leaving "" unhandled
	// would let the two whole-export guards disagree about what the export is.
	export := req.Export
	if export == "" {
		export = "/"
	}
	if path.Clean(req.Root) == path.Clean(export) && !req.WholeExport {
		return &GuardError{
			Reason: fmt.Sprintf("%s: %s", ErrWholeExportUnconfirmed, req.Root),
			Plain:  "repairing the whole export needs its own confirmation",
			Err:    ErrWholeExportUnconfirmed,
		}
	}

	// Guard 4: ACL-only v1 (design section 7): ownership is not one action --
	// the tool writes the ACL, then chowns, and a failed chown leaves a changed
	// ACL on an object that reports an error -- and audit rules are out too.
	if ref, why := firstNonACLSetting(sp); ref != "" {
		return &GuardError{
			Reason: fmt.Sprintf("%s: %s %s", ErrSpecNotACL, ref, why),
			Plain:  "this spec changes more than ACLs (it sets owner, group, mode, or audit rules); rebuild or edit the spec to set only an ACL",
			Err:    ErrSpecNotACL,
		}
	}
	return nil
}

// firstNonACLSetting names the first place the spec reaches beyond the DACL:
// the default stanza or a numbered rule, and which key is at fault. It returns
// ("", "") when the spec is ACL-only.
func firstNonACLSetting(sp *spec.Spec) (ref, why string) {
	if sp == nil {
		return "spec", "is missing"
	}
	if bad := permsFault(sp.Default); bad != "" {
		return "the default rule", bad
	}
	for i := range sp.Rules {
		if bad := permsFault(sp.Rules[i].RulePerms); bad != "" {
			return fmt.Sprintf("rule %d", i+1), bad
		}
	}
	return "", ""
}

// permsFault describes the first beyond-DACL key on one rule's perms, or ""
// when the rule is ACL-only. Sacl is a *[]string so "sacl: []" -- a deliberate
// empty audit ACL -- still counts as naming audit.
func permsFault(p spec.RulePerms) string {
	switch {
	case p.Owner != "":
		return fmt.Sprintf("sets owner %q", p.Owner)
	case p.Group != "":
		return fmt.Sprintf("sets group %q", p.Group)
	case p.Mode != "":
		return fmt.Sprintf("sets mode %q", p.Mode)
	case p.Sacl != nil:
		return "sets audit rules (sacl:)"
	}
	return ""
}

// guardPlain extracts the operator sentence from a checkRequest error: the
// GuardError's Plain when there is one, the error text otherwise (so the
// Report can never be handed a half-sentence).
func guardPlain(err error) string {
	var ge *GuardError
	if errors.As(err, &ge) {
		return ge.Plain
	}
	return err.Error()
}
