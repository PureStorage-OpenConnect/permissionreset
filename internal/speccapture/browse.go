package speccapture

import (
	"errors"
	"fmt"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/auditproof"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs4acl"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// ProofDomain identifies the filesystem covered by a successful browse proof.
// FSID zero is unknown and never authorizes a read.
type ProofDomain struct {
	FSID  uint64
	Epoch uint64
}

// ProveReads proves the audit bypass with a disposable probe under probeDir and
// returns the probe folder's filesystem domain. An empty probeDir returns
// ErrUnprovenRead, and a Reader that cannot probe is refused; no live object's
// ACL is read by the proof. An unavailable filesystem id fails before a probe is
// created because no later object could be checked against that domain.
func ProveReads(r Reader, probeDir string) (auditproof.Proof, ProofDomain, error) {
	if probeDir == "" {
		return auditproof.Proof{}, ProofDomain{}, ErrUnprovenRead
	}
	epochReader, hasEpoch := r.(EpochReader)
	var epoch uint64
	if hasEpoch {
		epoch = epochReader.ProofEpoch()
	}
	attr, err := r.Stat(transport.Ref{Path: probeDir})
	if err != nil {
		if isNotExist(err) {
			return auditproof.Proof{}, ProofDomain{}, fmt.Errorf("probe directory %q %w", probeDir, ErrDirMissing)
		}
		return auditproof.Proof{}, ProofDomain{}, fmt.Errorf("probe directory %q: %w", probeDir, err)
	}
	if attr.IsSymlink {
		return auditproof.Proof{}, ProofDomain{}, fmt.Errorf("probe directory %q %w (it is a symlink, which is never followed)", probeDir, ErrNotDir)
	}
	if !attr.IsDir {
		return auditproof.Proof{}, ProofDomain{}, fmt.Errorf("probe directory %q %w", probeDir, ErrNotDir)
	}
	if attr.FSID == 0 {
		return auditproof.Proof{}, ProofDomain{}, fmt.Errorf("probe directory %q: filesystem id is unavailable", probeDir)
	}

	var proof auditproof.Proof
	_, _, err = proveReadSafe(r, Options{
		ProbeDir: probeDir,
		OnProof: func(p auditproof.Proof) {
			proof = p
		},
	})
	if err != nil {
		return auditproof.Proof{}, ProofDomain{}, err
	}
	if hasEpoch {
		if err := requireProofEpoch(epochReader, epoch); err != nil {
			return auditproof.Proof{}, ProofDomain{}, err
		}
	}
	return proof, ProofDomain{FSID: attr.FSID, Epoch: epoch}, nil
}

// ObjectView is one object's permission data for display.
type ObjectView struct {
	Kind   transport.Kind
	Mode   uint32
	DACL   []string
	SACL   []string
	Owner  OwnerInfo
	Alarms int

	// OwnerErr and RecheckErr preserve transport failures hidden by the
	// display-level "unavailable" owner state. The session wrapper needs them
	// to distinguish a dead connection from an ordinary owner-read failure.
	OwnerErr   error `json:"-"`
	RecheckErr error `json:"-"`
}

// ErrSymlinkObject reports an attempt to read through a symbolic link.
var ErrSymlinkObject = errors.New("is a symlink, which is never read")

// ErrDifferentFilesystem reports an object outside the successful proof's
// filesystem domain, including an object whose filesystem id is unavailable.
var ErrDifferentFilesystem = errors.New("object is outside the proof's filesystem or has an unknown filesystem id")

// ReadObject reads one object's attributes, ACL and owner ids. The caller must
// hold a successful audit-bypass proof before calling it. It follows no
// symbolic link and never writes: it sets no ACL and creates or removes no
// object. If the ACL changes during the post-owner re-read, only the owner ids
// become unavailable; the formatted ACL remains from the first read. admit,
// when non-nil, must approve immediately before the ACL read and again before
// the owner read plus ACL re-read; its error aborts that transport stage.
func ReadObject(r Reader, ref transport.Ref, domain ProofDomain, admit func() error) (ObjectView, error) {
	epochReader, hasEpoch := r.(EpochReader)
	if hasEpoch {
		epochReader.FenceACLReads(domain.Epoch)
		defer epochReader.ClearACLFence()
	}
	attr, err := r.Stat(ref)
	if err != nil {
		return ObjectView{}, fmt.Errorf("stat object %q: %w", ref.Path, err)
	}
	if attr.Kind == transport.KindSymlink {
		return ObjectView{}, fmt.Errorf("object %q %w", ref.Path, ErrSymlinkObject)
	}
	if domain.FSID == 0 || attr.FSID != domain.FSID {
		return ObjectView{}, fmt.Errorf("object %q (filesystem %d, proof filesystem %d): %w", ref.Path, attr.FSID, domain.FSID, ErrDifferentFilesystem)
	}

	if admit != nil {
		if err := admit(); err != nil {
			return ObjectView{}, err
		}
	}
	if hasEpoch {
		if err := requireProofEpoch(epochReader, domain.Epoch); err != nil {
			return ObjectView{}, err
		}
	}
	raw, err := r.GetACL(ref)
	if err != nil {
		return ObjectView{}, fmt.Errorf("get ACL for object %q: %w", ref.Path, mapProofReadError(err))
	}
	// Owner and the ACL re-read are another proof-authorized transport stage.
	// Re-vet immediately before either can reach the reader.
	if admit != nil {
		if err := admit(); err != nil {
			return ObjectView{}, err
		}
	}
	if hasEpoch {
		if err := requireProofEpoch(epochReader, domain.Epoch); err != nil {
			return ObjectView{}, err
		}
	}
	owner, ownerErr := readOwnerInfo(r, ref)
	owner, recheckErr := recheckOwnerACL(r, ref, raw, owner)
	if err := mapProofReadError(recheckErr); errors.Is(err, ErrProofReplaced) {
		return ObjectView{}, err
	}

	lines, err := nfs4acl.FormatACL(raw)
	if err != nil {
		return ObjectView{}, fmt.Errorf("object ACL %q: %w", ref.Path, err)
	}
	dacl, sacl, alarms, err := splitByType(raw, lines)
	if err != nil {
		return ObjectView{}, fmt.Errorf("object ACL %q: %w", ref.Path, err)
	}
	return ObjectView{
		Kind:       attr.Kind,
		Mode:       attr.Mode,
		DACL:       dacl,
		SACL:       sacl,
		Owner:      owner,
		Alarms:     alarms,
		OwnerErr:   ownerErr,
		RecheckErr: recheckErr,
	}, nil
}
