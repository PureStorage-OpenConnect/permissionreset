package speccapture

import (
	"errors"
	"fmt"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/auditproof"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs4acl"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// ProveReads proves the audit bypass with a disposable probe under probeDir.
// An empty probeDir returns ErrUnprovenRead, and a Reader that cannot probe is
// refused; no live object's ACL is read by the proof.
func ProveReads(r Reader, probeDir string) (auditproof.Proof, error) {
	var proof auditproof.Proof
	_, _, err := proveReadSafe(r, Options{
		ProbeDir: probeDir,
		OnProof: func(p auditproof.Proof) {
			proof = p
		},
	})
	if err != nil {
		return auditproof.Proof{}, err
	}
	return proof, nil
}

// ObjectView is one object's permission data for display.
type ObjectView struct {
	Kind   transport.Kind
	Mode   uint32
	DACL   []string
	SACL   []string
	Owner  OwnerInfo
	Alarms int
}

// ErrSymlinkObject reports an attempt to read through a symbolic link.
var ErrSymlinkObject = errors.New("is a symlink, which is never read")

// ReadObject reads one object's attributes, ACL and owner ids. The caller must
// hold a successful audit-bypass proof before calling it. It follows no
// symbolic link and never writes: it sets no ACL and creates or removes no
// object. If the ACL changes during the post-owner re-read, only the owner ids
// become unavailable; the formatted ACL remains from the first read.
func ReadObject(r Reader, ref transport.Ref) (ObjectView, error) {
	attr, err := r.Stat(ref)
	if err != nil {
		return ObjectView{}, fmt.Errorf("stat object %q: %w", ref.Path, err)
	}
	if attr.Kind == transport.KindSymlink {
		return ObjectView{}, fmt.Errorf("object %q %w", ref.Path, ErrSymlinkObject)
	}

	raw, err := r.GetACL(ref)
	if err != nil {
		return ObjectView{}, fmt.Errorf("get ACL for object %q: %w", ref.Path, err)
	}
	owner := readOwnerInfo(r, ref)
	owner = recheckOwnerACL(r, ref, raw, owner)

	lines, err := nfs4acl.FormatACL(raw)
	if err != nil {
		return ObjectView{}, fmt.Errorf("object ACL %q: %w", ref.Path, err)
	}
	dacl, sacl, alarms, err := splitByType(raw, lines)
	if err != nil {
		return ObjectView{}, fmt.Errorf("object ACL %q: %w", ref.Path, err)
	}
	return ObjectView{
		Kind:   attr.Kind,
		Mode:   attr.Mode,
		DACL:   dacl,
		SACL:   sacl,
		Owner:  owner,
		Alarms: alarms,
	}, nil
}
