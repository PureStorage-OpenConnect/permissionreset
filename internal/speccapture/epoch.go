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

// proofEpochAfterFinalLookup gives session replacement precedence over every
// final-lookup result, including an error or a changed handle. The lookup cause
// remains available to errors.Is/As after ErrProofReplaced.
func proofEpochAfterFinalLookup(r EpochReader, epoch uint64, lookupErr error) error {
	if epochErr := requireProofEpoch(r, epoch); epochErr != nil {
		return errors.Join(epochErr, lookupErr)
	}
	return lookupErr
}

func mapProofReadError(err error) error {
	if errors.Is(err, nfs41.ErrSessionReplaced) {
		return fmt.Errorf("%w: %w", ErrProofReplaced, err)
	}
	return err
}

type readStageError struct {
	joined error
	saved  []error
}

func (e *readStageError) Error() string { return e.joined.Error() }
func (e *readStageError) Unwrap() error { return e.joined }

// ReadStageErrors returns owner and ACL-recheck errors saved beneath a later
// terminal read error. Session wrappers classify these errors independently so
// an earlier lookup StatusError cannot mask a saved terminal session loss.
func ReadStageErrors(err error) []error {
	var carrier interface{ ReadStageErrors() []error }
	if errors.As(err, &carrier) {
		return carrier.ReadStageErrors()
	}
	return nil
}

func (e *readStageError) ReadStageErrors() []error {
	return append([]error(nil), e.saved...)
}

// withReadStageErrors keeps owner and ACL-recheck diagnostics attached to a
// later terminal error. The session wrapper classifies those saved transport
// losses before the final error can hide them.
func withReadStageErrors(err error, saved ...error) error {
	joined := []error{err}
	kept := make([]error, 0, len(saved))
	for _, stageErr := range saved {
		if stageErr != nil {
			joined = append(joined, stageErr)
			kept = append(kept, stageErr)
		}
	}
	if len(kept) == 0 {
		return err
	}
	return &readStageError{joined: errors.Join(joined...), saved: kept}
}
