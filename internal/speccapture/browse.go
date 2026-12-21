package speccapture

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/auditproof"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs4acl"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// ProofDomain identifies the filesystem covered by a successful browse proof.
// FSID zero is unknown and never authorizes a read.
type ProofDomain struct {
	FSID      uint64
	FSIDMajor uint64
	FSIDMinor uint64
	FSIDKnown bool
	Server    string
	Epoch     uint64
}

// HandlePinner resolves a fresh handle that cannot be replaced by a later
// path-to-filehandle cache lookup or stale-handle name recovery.
type HandlePinner interface {
	ResolveFresh(string) (transport.Ref, error)
}

// ServerKeyReader exposes a stable server-incarnation key for full proof-domain
// comparisons. A redial must change the key.
type ServerKeyReader interface {
	ServerKey() string
}

func pinnedReadRef(r Reader, ref transport.Ref) (transport.Ref, error) {
	pinner, ok := r.(HandlePinner)
	if !ok {
		return ref, nil
	}
	return pinner.ResolveFresh(ref.Path)
}

func proofDomainFor(r Reader, attr transport.Attr, epoch uint64) (ProofDomain, error) {
	domain := ProofDomain{
		FSID: attr.FSID, FSIDMajor: attr.FSIDMajor, FSIDMinor: attr.FSIDMinor,
		FSIDKnown: attr.FSIDKnown, Epoch: epoch,
	}
	keyReader, hasServerKey := r.(ServerKeyReader)
	if !attr.FSIDKnown {
		if hasServerKey {
			return ProofDomain{}, errors.New("full fsid4 is unavailable")
		}
		if attr.FSID == 0 {
			return ProofDomain{}, errors.New("filesystem id is unavailable")
		}
		return domain, nil
	}
	if !hasServerKey {
		return ProofDomain{}, errors.New("server identity is unavailable for full fsid4 proof binding")
	}
	domain.Server = keyReader.ServerKey()
	if domain.Server == "" {
		return ProofDomain{}, errors.New("server identity is unavailable")
	}
	if attr.FSIDMajor == 0 && attr.FSIDMinor == 0 {
		return ProofDomain{}, errors.New("full fsid4 is zero")
	}
	return domain, nil
}

func currentServerKey(r Reader) string {
	if keyReader, ok := r.(ServerKeyReader); ok {
		return keyReader.ServerKey()
	}
	return ""
}

func proofDomainMatches(r Reader, attr transport.Attr, domain ProofDomain) bool {
	if !domain.FSIDKnown {
		return domain.FSID != 0 && attr.FSID == domain.FSID
	}
	if !attr.FSIDKnown || (attr.FSIDMajor == 0 && attr.FSIDMinor == 0) ||
		attr.FSIDMajor != domain.FSIDMajor || attr.FSIDMinor != domain.FSIDMinor {
		return false
	}
	keyReader, ok := r.(ServerKeyReader)
	return ok && domain.Server != "" && keyReader.ServerKey() == domain.Server
}

func verifyPinnedHandle(r Reader, ref transport.Ref) error {
	pinner, ok := r.(HandlePinner)
	if !ok {
		return nil
	}
	fresh, err := pinner.ResolveFresh(ref.Path)
	if err != nil {
		return err
	}
	if !bytes.Equal(fresh.FH, ref.FH) {
		return ErrObjectChanged
	}
	return nil
}

// ProveReads proves the audit bypass with a disposable probe under probeDir and
// returns the probe folder's filesystem domain. An empty probeDir returns
// ErrUnprovenRead, and a Reader that cannot probe is refused; no live object's
// ACL is read by the proof. An unavailable filesystem id fails before a probe is
// created because no later object could be checked against that domain.
func ProveReads(r Reader, probeDir string) (proof auditproof.Proof, domain ProofDomain, err error) {
	var epochReader EpochReader
	var epoch uint64
	var hasEpoch bool
	defer func() {
		if err == nil {
			return
		}
		if hasEpoch && !errors.Is(err, ErrProofReplaced) {
			err = proofEpochAfterFinalLookup(epochReader, epoch, err)
		}
		if !errors.Is(err, ErrProofReplaced) {
			err = mapProofReadError(err)
		}
	}()

	if probeDir == "" {
		return auditproof.Proof{}, ProofDomain{}, ErrUnprovenRead
	}
	epochReader, hasEpoch = r.(EpochReader)
	if hasEpoch {
		epoch = epochReader.ProofEpoch()
		epochReader.FenceACLReads(epoch)
		defer epochReader.ClearACLFence()
	}
	probeRef, err := pinnedReadRef(r, transport.Ref{Path: probeDir})
	if err != nil {
		if isNotExist(err) {
			return auditproof.Proof{}, ProofDomain{}, fmt.Errorf("probe directory %q %w", probeDir, ErrDirMissing)
		}
		return auditproof.Proof{}, ProofDomain{}, fmt.Errorf("resolve probe directory %q: %w", probeDir, err)
	}
	attr, err := r.Stat(probeRef)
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
	domain, err = proofDomainFor(r, attr, epoch)
	if err != nil {
		return auditproof.Proof{}, ProofDomain{}, fmt.Errorf("probe directory %q: %w", probeDir, err)
	}

	_, _, err = proveReadSafe(r, Options{
		ProbeDir:    probeDir,
		probeDirRef: probeRef,
		OnProof: func(p auditproof.Proof) {
			proof = p
		},
	})
	if err != nil {
		return auditproof.Proof{}, ProofDomain{}, mapProofReadError(err)
	}
	if hasEpoch {
		if err := requireProofEpoch(epochReader, epoch); err != nil {
			return auditproof.Proof{}, ProofDomain{}, err
		}
	}
	return proof, domain, nil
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
func ReadObject(r Reader, ref transport.Ref, domain ProofDomain, admit func() error) (view ObjectView, err error) {
	var ownerErr, recheckErr error
	epochReader, hasEpoch := r.(EpochReader)
	defer func() {
		if err == nil {
			return
		}
		err = withReadStageErrors(err, ownerErr, recheckErr)
		if hasEpoch && !errors.Is(err, ErrProofReplaced) {
			err = proofEpochAfterFinalLookup(epochReader, domain.Epoch, err)
		}
		if !errors.Is(err, ErrProofReplaced) {
			err = mapProofReadError(err)
		}
	}()

	if hasEpoch {
		epochReader.FenceACLReads(domain.Epoch)
		defer epochReader.ClearACLFence()
		// Epoch identity precedes every other proof-domain fact. A rebuild changes
		// ServerKey too, but that later mismatch must not hide ErrProofReplaced.
		if err := requireProofEpoch(epochReader, domain.Epoch); err != nil {
			return ObjectView{}, err
		}
	}
	pinnedRef, err := pinnedReadRef(r, ref)
	if err != nil {
		return ObjectView{}, fmt.Errorf("resolve object %q: %w", ref.Path, err)
	}
	ref = pinnedRef
	if hasEpoch {
		if err := requireProofEpoch(epochReader, domain.Epoch); err != nil {
			return ObjectView{}, err
		}
	}
	attr, err := r.Stat(ref)
	if err != nil {
		return ObjectView{}, fmt.Errorf("stat object %q: %w", ref.Path, err)
	}
	if attr.Kind == transport.KindSymlink {
		return ObjectView{}, fmt.Errorf("object %q %w", ref.Path, ErrSymlinkObject)
	}
	if hasEpoch {
		if err := requireProofEpoch(epochReader, domain.Epoch); err != nil {
			return ObjectView{}, err
		}
	}
	if !proofDomainMatches(r, attr, domain) {
		return ObjectView{}, fmt.Errorf("object %q (filesystem %d:%d on %q, proof filesystem %d:%d on %q): %w",
			ref.Path, attr.FSIDMajor, attr.FSIDMinor, currentServerKey(r), domain.FSIDMajor, domain.FSIDMinor, domain.Server, ErrDifferentFilesystem)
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
	owner, recheckErr = recheckOwnerACL(r, ref, raw, owner)
	for _, stageErr := range []error{ownerErr, recheckErr} {
		err := mapProofReadError(stageErr)
		if errors.Is(err, ErrProofReplaced) || errors.Is(err, ErrObjectChanged) {
			return ObjectView{}, err
		}
	}
	finalErr := verifyPinnedHandle(r, ref)
	if hasEpoch {
		finalErr = proofEpochAfterFinalLookup(epochReader, domain.Epoch, finalErr)
	}
	if finalErr != nil {
		if errors.Is(finalErr, ErrProofReplaced) {
			return ObjectView{}, finalErr
		}
		return ObjectView{}, fmt.Errorf("object %q changed while being read: %w", ref.Path, finalErr)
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
