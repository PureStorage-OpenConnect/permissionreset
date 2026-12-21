package speccapture

import (
	"errors"
	"fmt"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41"
)

// EpochReader is implemented by readers whose sessions can be rebuilt
// transparently. A successful proof is valid only at the epoch that made it.
type EpochReader interface {
	ProofEpoch() uint64
	FenceACLReads(uint64)
	ClearACLFence()
}

// ErrProofReplaced reports that the connection session changed after the
// audit-bypass proof. The proof no longer authorizes ACL reads.
var ErrProofReplaced = errors.New("safe-read proof belongs to a replaced connection session")

// ErrObjectChanged reports that the selected object's identity changed during a
// read, or that its pinned handle became stale. It is an object-local failure,
// not a revocation of the browse proof.
var ErrObjectChanged = nfs41.ErrObjectChanged

func requireProofEpoch(r EpochReader, epoch uint64) error {
	if current := r.ProofEpoch(); current != epoch {
		return fmt.Errorf("%w: proof epoch %d, current epoch %d", ErrProofReplaced, epoch, current)
	}
	return nil
}

func mapProofReadError(err error) error {
	if errors.Is(err, nfs41.ErrSessionReplaced) {
		return fmt.Errorf("%w: %w", ErrProofReplaced, err)
	}
	return err
}

// withReadStageErrors keeps owner and ACL-recheck diagnostics attached to a
// later terminal error. The session wrapper classifies those saved transport
// losses before the final error can hide them.
func withReadStageErrors(err error, saved ...error) error {
	joined := []error{err}
	for _, stageErr := range saved {
		if stageErr != nil {
			joined = append(joined, stageErr)
		}
	}
	return errors.Join(joined...)
}
