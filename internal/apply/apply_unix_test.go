//go:build unix

package apply

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs4acl"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

func TestProbePreflightEPERMGivesAuditPrivilege(t *testing.T) {
	s := loadNFSv4Spec(t, `
default:
  acl:
    - "A::OWNER@:rwaDxtTnNcCoy"
  sacl:
    - "U:SF:EVERYONE@:rwaD"
`)
	orig := plainACL
	rec := &recordingTransport{getACL: orig, setACLErr: fmt.Errorf("setxattr /probe-target: %w", unix.EPERM)}
	err := ProbePreflight(rec, transport.Ref{Path: "/tree"}, s, "")
	if !errors.Is(err, ErrAuditPrivilege) {
		t.Fatalf("ProbePreflight error = %v, want ErrAuditPrivilege", err)
	}
}

// TestProbePreflightRestoresAfterAuditPrivilegeFailure is the coordinator's
// fix: a probe write that fails is still a write that was issued (the server
// may have state about the attempt even if it refused it), and more
// importantly a later write in the same probe may have already landed before
// this one was attempted. The restore must still run and still put back the
// probe target's original ACL -- verified here with a transport that fails
// only the SECOND SetACL (the audit-ACE fallback write), after the first
// (ordinary DACL) write already landed for real.
func TestProbePreflightRestoresAfterAuditPrivilegeFailure(t *testing.T) {
	s := loadNFSv4Spec(t, `
default:
  acl:
    - "A::OWNER@:rwaDxtTnNcCoy"
  sacl: []
rules:
  - match: {type: directory}
    acl:
      - "A:fd:OWNER@:rwaDxtTnNcCoy"
    sacl:
      - "U:fdSF:EVERYONE@:rwaD"
`)
	orig, err := nfs4acl.ParseACLSpec([]string{"A::OWNER@:rwaDxtTnNcCoy"})
	if err != nil {
		t.Fatal(err)
	}
	rec := &recordingTransport{getACL: orig, failSetACLOnAttempt: 2, setACLErr: fmt.Errorf("setxattr /probe-target: %w", unix.EACCES)}
	gotErr := ProbePreflight(rec, transport.Ref{Path: "/tree"}, s, "")
	if !errors.Is(gotErr, ErrAuditPrivilege) {
		t.Fatalf("ProbePreflight error = %v, want ErrAuditPrivilege", gotErr)
	}
	if len(rec.setACLCalls) != 2 {
		t.Fatalf("SetACL recorded %d calls, want 2 (the ordinary DACL write, then the restore) -- the audit probe write that failed is not recorded by this fake", len(rec.setACLCalls))
	}
	if !bytes.Equal(rec.setACLCalls[1].acl, orig) {
		t.Errorf("restore write = %q, want the probe target's original ACL %q back even after the audit probe write was refused", rec.setACLCalls[1].acl, orig)
	}
}

// TestProbePreflightRestoresAfterAuditNotRetained is the same requirement for
// the other sentinel: the array accepted the probe write (so it is real, on
// userspace, on a live object) and the preflight still has to put the
// original ACL back even though it is reporting ErrAuditNotRetained.
