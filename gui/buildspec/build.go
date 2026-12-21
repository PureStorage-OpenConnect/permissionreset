package main

import (
	"errors"
	"strconv"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/auditproof"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/session"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/speccapture"
)

// errProbeRequired is the refusal for a BuildSpec with no probe folder. The
// linear-flow design (docs/design-gui-linear-flow.md section 4) makes the
// safe-read proof mandatory: the app proves the audit bypass by creating and
// removing a temporary test folder under ProbeDir before it reads any
// exemplar ACL, so there is no unproven-read fallback and no way to run the
// step without one. The frontend defaults the field to the folder to repair.
var errProbeRequired = errors.New("pick a probe folder: an existing folder on the export where a temporary test folder can be created and removed")

// refusalSaclUnsupported is the Build spec refusal for exemplars carrying
// audit (SACL) entries (design section 8, example 7). v1 of the linear flow
// applies DACLs only; the spec is still returned so the operator can save it
// and use the command line, and the audit entries are never silently stripped.
const refusalSaclUnsupported = "These examples carry audit entries (SACL). Applying audit entries is not supported in the app yet: choose different examples, or save the spec and use the command line."

// BuildRequest is the Build spec step's form: the two exemplars and the probe
// folder the audit-bypass proof runs under.
type BuildRequest struct {
	Folder   string `json:"folder"`
	File     string `json:"file"`
	ProbeDir string `json:"probeDir"`
}

// BuildResult is a spec produced by BuildSpec. The embedded CaptureResult's
// JSON field names are unchanged, so the frontend reads the spec block the
// same way it reads Capture's result. DACLOnly is true when the produced spec
// carries only DACL rules and the flow may continue. Refusal is a plain
// sentence to show instead of continuing; it is set exactly when DACLOnly is
// false and a nil error was returned (the spec is still handed back so the
// operator can save it for the command line).
type BuildResult struct {
	CaptureResult
	DACLOnly bool   `json:"daclOnly"`
	Refusal  string `json:"refusal"`
}

// BuildSpec produces the linear-flow spec: it proves the audit bypass on the
// operator's probe folder first, then reads the exemplars, and accepts the
// result only as a DACL-only spec. WithDACL is forced off and
// AcceptUnprovenRead is never set — the probe is the proof, and an audit-
// carrying result comes back refused rather than flattened into a DACL spec.
// Errors route through handleSessionErr like Capture's, so a lost session
// detaches and announces itself the same way.
func (a *App) BuildSpec(req BuildRequest) (BuildResult, error) {
	// Exemplars AND the probe are read EXACTLY as sent: a name padded with
	// whitespace ("/data/projects /") is a different object than the clean
	// one, and the UI refuses it before launch too (folder.mjs). Review round
	// 2, item 4 brings the probe under the same rule: a padded probe would
	// have the safe-read proof create and remove its folder under a name the
	// operator did not write. Refuse here rather than act on the sibling,
	// with the same sentence the field shows.
	for _, ex := range []string{req.Folder, req.File, req.ProbeDir} {
		if ex != "" && hasPaddedPathSegment(ex) {
			return BuildResult{}, errors.New(paddedPathMessage)
		}
	}
	if req.ProbeDir == "" {
		return BuildResult{}, errProbeRequired
	}
	a.mu.Lock()
	s := a.sess
	gen := a.connGen.Load()
	a.mu.Unlock()
	if s == nil {
		return BuildResult{}, errNoSession
	}
	if s.Transport() == session.Kernel {
		return BuildResult{}, session.ErrBrowseNeedsUserspace
	}
	a.emit("busy", "capturing")
	defer a.emit("busy", "")

	a.addLog("proof: start dir=" + strconv.Quote(req.ProbeDir))
	res, err := s.Capture(req.Folder, req.File, speccapture.Options{
		ProbeDir:           req.ProbeDir,
		WithDACL:           false,
		AcceptUnprovenRead: false,
	}, func() {
		// Session invokes this while its lock is still held. Only proofMu may be
		// taken here; a.mu/scanMu would invert the established lock order.
		a.dropProofForCapture(gen, s)
	})
	if err != nil {
		a.addLog("proof: failed dir=" + strconv.Quote(req.ProbeDir))
		if errors.Is(err, speccapture.ErrProofReplaced) {
			// Session.Capture revoked the record under its lock, before a newer
			// proof could be admitted. The frontend's existing no-proof path ends
			// the browse proof UI as well.
			return BuildResult{}, errNoProof
		}
		if errors.Is(err, auditproof.ErrAuditPrivilege) || errors.Is(err, auditproof.ErrAuditNotRetained) {
			a.dropProofForSession(gen, s)
		}
		return BuildResult{}, a.handleSessionErr(s, err)
	}
	a.addLog("proof: passed dir=" + strconv.Quote(req.ProbeDir))
	a.addLog("read: path=" + strconv.Quote(req.Folder) + " result=passed")
	a.addLog("read: path=" + strconv.Quote(req.File) + " result=passed")
	out := BuildResult{CaptureResult: toCaptureResult(res)}
	if res.HasSACL() {
		// Hand the spec back so "save the spec and use the command line" is
		// possible from this very result, but refuse the flow. Never strip
		// the audit entries silently.
		out.DACLOnly = false
		out.Refusal = refusalSaclUnsupported
		return out, nil
	}
	out.DACLOnly = true
	return out, nil
}
