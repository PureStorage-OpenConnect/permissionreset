package auditproof_test

import (
	"errors"
	"syscall"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/auditproof"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs4acl"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

type auditRejectCleanupProber struct {
	cleanupErr error
	acl        []byte
}

func (p *auditRejectCleanupProber) ProbeTarget(dir transport.Ref) (transport.Ref, bool, func() error, error) {
	target := transport.Ref{Path: dir.Path + "/.probe"}
	return target, false, func() error { return p.cleanupErr }, nil
}

func (p *auditRejectCleanupProber) GetACL(transport.Ref) ([]byte, error) {
	return append([]byte(nil), p.acl...), nil
}

func (p *auditRejectCleanupProber) SetACL(transport.Ref, []byte) error {
	return syscall.EACCES
}

func TestProveFailureAndCleanupLossPreserveBothCauses(t *testing.T) {
	acl, err := nfs4acl.ParseACLSpec([]string{"A::OWNER@:r"})
	if err != nil {
		t.Fatal(err)
	}
	loss := &nfs41.StatusError{Op: "REMOVE", Status: nfs41.NFS4ERR_DEADSESSION}
	p := &auditRejectCleanupProber{cleanupErr: loss, acl: acl}
	proof, err := auditproof.Prove(p, transport.Ref{Path: "/probe"})
	if !errors.Is(err, auditproof.ErrAuditPrivilege) {
		t.Fatalf("Prove = (%+v, %v), want ErrAuditPrivilege retained", proof, err)
	}
	var gotLoss *nfs41.StatusError
	if !errors.As(err, &gotLoss) || gotLoss != loss {
		t.Fatalf("Prove error = %v, want cleanup DEADSESSION retained", err)
	}
	if proof.Probe != "" {
		t.Fatalf("failed proof returned a probe: %+v", proof)
	}
}
