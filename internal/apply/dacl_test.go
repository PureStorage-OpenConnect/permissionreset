package apply

import (
	"fmt"
	"strings"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs4acl"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/spec"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// daclACELine is the one ALLOW line the dacl-mode tests write: a plain owner
// grant, the same list attribute 12 would encode for the same rule.
const daclACELine = "A::OWNER@:rwaDxtTnNcCoy"

// daclSpec loads an nfsv4 spec whose default rule is body (already carrying
// protocol: nfsv4 from loadNFSv4Spec).
func daclSpec(t *testing.T, body string) *spec.Spec {
	t.Helper()
	return loadNFSv4Spec(t, body)
}

// TestApplyDACLWritesFlagsAndACEs covers the full dacl-mode write: the rule's
// dacl_flags: become the flags word, the rule's acl: list becomes the ACE
// array, and attribute 12 is never touched.
func TestApplyDACLWritesFlagsAndACEs(t *testing.T) {
	s := daclSpec(t, `
default:
  acl:
    - "`+daclACELine+`"
  dacl_flags:
    - protected
    - defaulted
`)
	rec := &recordingTransport{}
	r := ProcessPath(rec, transport.Ref{Path: "/tree/obj"}, false, s, Options{DACLMode: true}, 0)
	if r.Error != nil {
		t.Fatalf("apply error: %v", r.Error)
	}
	if !r.Applied {
		t.Fatalf("Applied = false, want true")
	}
	if len(rec.daclSetCalls) != 1 {
		t.Fatalf("SetDACL calls = %d, want 1", len(rec.daclSetCalls))
	}
	got := rec.daclSetCalls[0]
	wantFlags := uint32(nfs4acl.ACL4FlagProtected | nfs4acl.ACL4FlagDefaulted)
	if got.Flags != wantFlags {
		t.Errorf("written flags = 0x%x, want 0x%x", got.Flags, wantFlags)
	}
	wantACE, err := nfs4acl.ParseACELine(daclACELine)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.ACEs) != 1 || got.ACEs[0] != wantACE {
		t.Errorf("written ACEs = %+v, want [%+v]", got.ACEs, wantACE)
	}
	if len(rec.setACLCalls) != 0 {
		t.Errorf("SetACL called %d times in dacl mode, want 0", len(rec.setACLCalls))
	}
	if r.LogMsg != "OK: setdacl /tree/obj" {
		t.Errorf("LogMsg = %q, want %q", r.LogMsg, "OK: setdacl /tree/obj")
	}
}

// TestApplyDACLOmittedFlagsKeepsCurrent covers the no-dacl_flags: rule: the
// object is read first and its current flags word (here PROTECTED) is written
// back, so only the ACE list changes.
func TestApplyDACLOmittedFlagsKeepsCurrent(t *testing.T) {
	s := daclSpec(t, `
default:
  acl:
    - "`+daclACELine+`"
`)
	rec := &recordingTransport{
		daclGet: nfs4acl.DACL{Flags: nfs4acl.ACL4FlagProtected},
	}
	r := ProcessPath(rec, transport.Ref{Path: "/tree/obj"}, false, s, Options{DACLMode: true}, 0)
	if r.Error != nil {
		t.Fatalf("apply error: %v", r.Error)
	}
	if rec.daclGetCalls != 1 {
		t.Errorf("GetDACL calls = %d, want 1 (the flags word must come from the object)", rec.daclGetCalls)
	}
	if len(rec.daclSetCalls) != 1 {
		t.Fatalf("SetDACL calls = %d, want 1", len(rec.daclSetCalls))
	}
	if got := rec.daclSetCalls[0].Flags; got != nfs4acl.ACL4FlagProtected {
		t.Errorf("written flags = 0x%x, want the object's 0x%x", got, nfs4acl.ACL4FlagProtected)
	}
}

// TestApplyDACLEmptyFlagsListClears covers `dacl_flags: []`: an explicit,
// deliberate empty list is presence, not absence, so the flags word is
// written as zero and the object is never read for its current word.
func TestApplyDACLEmptyFlagsListClears(t *testing.T) {
	s := daclSpec(t, `
default:
  acl:
    - "`+daclACELine+`"
  dacl_flags: []
`)
	rec := &recordingTransport{
		daclGet: nfs4acl.DACL{Flags: nfs4acl.ACL4FlagProtected},
	}
	r := ProcessPath(rec, transport.Ref{Path: "/tree/obj"}, false, s, Options{DACLMode: true}, 0)
	if r.Error != nil {
		t.Fatalf("apply error: %v", r.Error)
	}
	if len(rec.daclSetCalls) != 1 {
		t.Fatalf("SetDACL calls = %d, want 1", len(rec.daclSetCalls))
	}
	if got := rec.daclSetCalls[0].Flags; got != 0 {
		t.Errorf("written flags = 0x%x, want 0 (the empty list clears all three)", got)
	}
	if rec.daclGetCalls != 0 {
		t.Errorf("GetDACL calls = %d, want 0 (an explicit flags list needs no read)", rec.daclGetCalls)
	}
}

// TestApplyDACLBeforeReadFailureBlocksWrite covers the failed before-read: a
// rule that omits dacl_flags: cannot write without the object's current flags
// word, so a failed GetDACL is an error and no write is attempted.
func TestApplyDACLBeforeReadFailureBlocksWrite(t *testing.T) {
	s := daclSpec(t, `
default:
  acl:
    - "`+daclACELine+`"
`)
	rec := &recordingTransport{
		daclGetErr: fmt.Errorf("getdacl failed"),
	}
	r := ProcessPath(rec, transport.Ref{Path: "/tree/obj"}, false, s, Options{DACLMode: true}, 0)
	if r.Error == nil {
		t.Fatal("apply error = nil, want the before-read failure")
	}
	if len(rec.daclSetCalls) != 0 {
		t.Errorf("SetDACL calls = %d, want 0 (a failed before-read blocks the write)", len(rec.daclSetCalls))
	}
}

// TestApplyDACLCompareFlagsOnlyDifferenceWrites covers --compare on a rule
// that sets dacl_flags: the ACEs already match but the object's flags word
// does not, and the flags word is part of DACLEqual, so the write happens.
func TestApplyDACLCompareFlagsOnlyDifferenceWrites(t *testing.T) {
	s := daclSpec(t, `
default:
  acl:
    - "`+daclACELine+`"
  dacl_flags:
    - protected
`)
	wantACE, err := nfs4acl.ParseACELine(daclACELine)
	if err != nil {
		t.Fatal(err)
	}
	rec := &recordingTransport{
		daclGet: nfs4acl.DACL{Flags: 0, ACEs: []nfs4acl.ACE{wantACE}},
	}
	r := ProcessPath(rec, transport.Ref{Path: "/tree/obj"}, false, s, Options{DACLMode: true, Compare: true}, 0)
	if r.Error != nil {
		t.Fatalf("apply error: %v", r.Error)
	}
	if r.Skipped {
		t.Fatal("Skipped = true, want a write (the flags word differs)")
	}
	if len(rec.daclSetCalls) != 1 {
		t.Fatalf("SetDACL calls = %d, want 1", len(rec.daclSetCalls))
	}
	if got := rec.daclSetCalls[0].Flags; got != nfs4acl.ACL4FlagProtected {
		t.Errorf("written flags = 0x%x, want 0x%x", got, nfs4acl.ACL4FlagProtected)
	}
}

// TestApplyDACLCompareEqualSkips covers --compare on a converged object: the
// flags word and the ordered ACEs are equal, so the object is skipped and
// nothing is written.
func TestApplyDACLCompareEqualSkips(t *testing.T) {
	s := daclSpec(t, `
default:
  acl:
    - "`+daclACELine+`"
  dacl_flags:
    - protected
`)
	wantACE, err := nfs4acl.ParseACELine(daclACELine)
	if err != nil {
		t.Fatal(err)
	}
	rec := &recordingTransport{
		daclGet: nfs4acl.DACL{Flags: nfs4acl.ACL4FlagProtected, ACEs: []nfs4acl.ACE{wantACE}},
	}
	r := ProcessPath(rec, transport.Ref{Path: "/tree/obj"}, false, s, Options{DACLMode: true, Compare: true}, 0)
	if r.Error != nil {
		t.Fatalf("apply error: %v", r.Error)
	}
	if !r.Skipped {
		t.Fatalf("Skipped = false, want true")
	}
	if len(rec.daclSetCalls) != 0 {
		t.Errorf("SetDACL calls = %d, want 0 (equal objects are skipped)", len(rec.daclSetCalls))
	}
}

// TestApplyDACLRefusesSaclRule covers the mode boundary: dacl mode writes only
// the DACL, so a rule that names sacl: is refused with an error that says so,
// and nothing is written.
func TestApplyDACLRefusesSaclRule(t *testing.T) {
	s := daclSpec(t, `
default:
  acl:
    - "`+daclACELine+`"
  sacl:
    - "U:SF:EVERYONE@:rwaD"
`)
	rec := &recordingTransport{}
	r := ProcessPath(rec, transport.Ref{Path: "/tree/obj"}, false, s, Options{DACLMode: true}, 0)
	if r.Error == nil {
		t.Fatal("apply error = nil, want the sacl: refusal")
	}
	if !strings.Contains(r.Error.Error(), "sacl") {
		t.Errorf("error = %q, want it to name the sacl: limitation", r.Error)
	}
	if len(rec.daclSetCalls) != 0 || len(rec.setACLCalls) != 0 {
		t.Errorf("writes recorded: SetDACL %d, SetACL %d; want none", len(rec.daclSetCalls), len(rec.setACLCalls))
	}
}

// bareTransport implements transport.Transport and deliberately nothing else:
// it is the stand-in for the kernel transport, which cannot carry the NFSv4.1
// dacl attribute and must therefore be refused, not degraded.
type bareTransport struct{}

func (bareTransport) Root() (transport.Ref, error) { return transport.Ref{Path: "/"}, nil }
func (bareTransport) ReadDir(transport.Ref) ([]transport.Dirent, error) {
	return nil, nil
}
func (bareTransport) ReadDirSetACL(transport.Ref, []byte) ([]transport.Dirent, bool, error) {
	return nil, false, nil
}
func (bareTransport) Stat(transport.Ref) (transport.Attr, error) { return transport.Attr{}, nil }
func (bareTransport) SetACL(transport.Ref, []byte) error         { return nil }
func (bareTransport) GetACL(transport.Ref) ([]byte, error)       { return nil, nil }
func (bareTransport) GetACLBatch(refs []transport.Ref) ([][]byte, error) {
	return make([][]byte, len(refs)), nil
}
func (bareTransport) Chmod(transport.Ref, uint32) error   { return nil }
func (bareTransport) Chown(transport.Ref, int, int) error { return nil }
func (bareTransport) ProbeTarget(transport.Ref) (transport.Ref, bool, func() error, error) {
	return transport.Ref{}, false, func() error { return nil }, nil
}
func (bareTransport) Close() error { return nil }

// TestApplyDACLRefusesTransportWithoutDACL covers the transport boundary: a
// transport with no dacl support is refused with an error that names the
// userspace transport and says there is no fallback, and nothing is written.
func TestApplyDACLRefusesTransportWithoutDACL(t *testing.T) {
	s := daclSpec(t, `
default:
  acl:
    - "`+daclACELine+`"
`)
	r := ProcessPath(bareTransport{}, transport.Ref{Path: "/tree/obj"}, false, s, Options{DACLMode: true}, 0)
	if r.Error == nil {
		t.Fatal("apply error = nil, want the transport refusal")
	}
	for _, want := range []string{"userspace", "does not fall back"} {
		if !strings.Contains(r.Error.Error(), want) {
			t.Errorf("error = %q, want it to mention %q", r.Error, want)
		}
	}
}

// TestApplyDACLNeverCallsSetACL is the whole-mode guarantee: every attribute
// 12 entry point (SetACL, and the folded ReadDirSetACL this fake routes
// through SetACL) stays untouched in dacl mode.
func TestApplyDACLNeverCallsSetACL(t *testing.T) {
	s := daclSpec(t, `
default:
  acl:
    - "`+daclACELine+`"
`)
	rec := &recordingTransport{}
	r := ProcessPath(rec, transport.Ref{Path: "/tree/obj"}, true, s, Options{DACLMode: true}, 0)
	if r.Error != nil {
		t.Fatalf("apply error: %v", r.Error)
	}
	if !r.Applied {
		t.Fatal("Applied = false, want true")
	}
	if len(rec.setACLCalls) != 0 {
		t.Errorf("SetACL calls = %d, want 0 (dacl mode never writes attribute 12)", len(rec.setACLCalls))
	}
}

// TestApplyDACLDryRunReadsNothing covers the dry run: it reports WOULD and
// touches the object not at all -- no read, no write -- the way every other
// dry run here behaves.
func TestApplyDACLDryRunReadsNothing(t *testing.T) {
	s := daclSpec(t, `
default:
  acl:
    - "`+daclACELine+`"
`)
	rec := &recordingTransport{}
	r := ProcessPath(rec, transport.Ref{Path: "/tree/obj"}, false, s, Options{DACLMode: true, DryRun: true, Compare: true}, 0)
	if r.Error != nil {
		t.Fatalf("apply error: %v", r.Error)
	}
	if r.LogMsg != "WOULD: setdacl /tree/obj" {
		t.Errorf("LogMsg = %q, want %q", r.LogMsg, "WOULD: setdacl /tree/obj")
	}
	if rec.daclGetCalls != 0 {
		t.Errorf("GetDACL calls = %d, want 0 (a dry run reads nothing)", rec.daclGetCalls)
	}
	if len(rec.daclSetCalls) != 0 {
		t.Errorf("SetDACL calls = %d, want 0 (a dry run writes nothing)", len(rec.daclSetCalls))
	}
}

// TestApplyDefaultModeUnchanged pins the other half of the seam: with
// DACLMode off, the attribute-12 path runs exactly as before -- one SetACL
// carrying the same encoded bytes the rule always encoded, and no dacl
// traffic at all.
func TestApplyDefaultModeUnchanged(t *testing.T) {
	lines := []string{daclACELine}
	s := loadNFSv4Spec(t, `
default:
  acl:
    - "`+daclACELine+`"
`)
	want, err := nfs4acl.ParseACLSpec(lines)
	if err != nil {
		t.Fatal(err)
	}
	// The attribute-12 path reads the object first (an acl:-only rule is a
	// PreserveSACL-shaped reset there), so the fake carries a current ACL.
	rec := &recordingTransport{getACL: want}
	r := ProcessPath(rec, transport.Ref{Path: "/tree/obj"}, false, s, Options{}, 0)
	if r.Error != nil {
		t.Fatalf("apply error: %v", r.Error)
	}
	if len(rec.setACLCalls) != 1 {
		t.Fatalf("SetACL calls = %d, want 1", len(rec.setACLCalls))
	}
	if got := rec.setACLCalls[0].acl; string(got) != string(want) {
		t.Errorf("SetACL bytes = %q, want the unchanged attribute-12 encoding %q", got, want)
	}
	if len(rec.daclSetCalls) != 0 || rec.daclGetCalls != 0 {
		t.Errorf("dacl traffic in default mode: SetDACL %d, GetDACL %d; want none", len(rec.daclSetCalls), rec.daclGetCalls)
	}
}
