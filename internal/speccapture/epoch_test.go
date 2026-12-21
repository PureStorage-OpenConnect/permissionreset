package speccapture_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/auditproof"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/speccapture"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

type epochReader struct {
	*readObjectReader
	epoch            uint64
	advanceOnProbe   bool
	advanceOnResolve string
	fenceSet         bool
	fencedEpoch      uint64
	fenceCalls       int
	clearCalls       int
	sessionErrOnRead bool
}

func newEpochReader(t *testing.T) (*epochReader, transport.Ref, transport.Ref) {
	t.Helper()
	r, dir, file := newReadObjectReader(t)
	return &epochReader{readObjectReader: r, epoch: 7}, dir, file
}

func (r *epochReader) ProofEpoch() uint64 { return r.epoch }

func (r *epochReader) FenceACLReads(epoch uint64) {
	r.fenceCalls++
	r.fenceSet = true
	r.fencedEpoch = epoch
}

func (r *epochReader) ClearACLFence() {
	r.clearCalls++
	r.fenceSet = false
}

func (r *epochReader) ResolveFresh(p string) (transport.Ref, error) {
	if r.advanceOnResolve == p {
		r.epoch++
		r.advanceOnResolve = ""
	}
	return transport.Ref{Path: p, FH: []byte("pinned:" + p), Pinned: true}, nil
}

func (r *epochReader) ProbeTarget(dir transport.Ref) (transport.Ref, bool, func() error, error) {
	if r.advanceOnProbe {
		r.epoch++
	}
	return r.readObjectReader.ownerProber.ProbeTarget(dir)
}

func (r *epochReader) GetACL(ref transport.Ref) ([]byte, error) {
	if r.fenceSet && r.epoch != r.fencedEpoch {
		r.calls = append(r.calls, "GetACL:"+ref.Path)
		return nil, nfs41.ErrSessionReplaced
	}
	return r.readObjectReader.ownerProber.GetACL(ref)
}

func TestProveReadsBindsProofEpoch(t *testing.T) {
	r, _, _ := newEpochReader(t)
	_, domain, err := speccapture.ProveReads(r, "/vol/scratch")
	if err != nil {
		t.Fatalf("ProveReads: %v", err)
	}
	if domain.Epoch != r.epoch {
		t.Fatalf("domain.Epoch = %d, want %d", domain.Epoch, r.epoch)
	}
}

func TestProveReadsRefusesEpochChangeDuringProof(t *testing.T) {
	r, _, _ := newEpochReader(t)
	r.advanceOnProbe = true
	proof, _, err := speccapture.ProveReads(r, "/vol/scratch")
	if !errors.Is(err, speccapture.ErrProofReplaced) {
		t.Fatalf("ProveReads error = %v, want ErrProofReplaced", err)
	}
	if proof.Probe != "" {
		t.Fatalf("proof returned after its session changed: %+v", proof)
	}
}

func TestReadObjectRefusesProofFromEarlierEpoch(t *testing.T) {
	r, _, file := newEpochReader(t)
	_, domain, err := speccapture.ProveReads(r, "/vol/scratch")
	if err != nil {
		t.Fatalf("ProveReads: %v", err)
	}
	r.epoch++
	before := exemplarReads(r.calls)

	_, err = speccapture.ReadObject(r, file, domain, nil)
	if !errors.Is(err, speccapture.ErrProofReplaced) {
		t.Fatalf("ReadObject error = %v, want ErrProofReplaced", err)
	}
	if got := exemplarReads(r.calls) - before; got != 0 {
		t.Fatalf("exemplar GetACL calls = %d, want 0; calls = %v", got, r.calls)
	}
	if r.fenceCalls != 1 || r.fencedEpoch != domain.Epoch {
		t.Fatalf("fence calls/epoch = %d/%d, want 1/%d", r.fenceCalls, r.fencedEpoch, domain.Epoch)
	}
	if r.clearCalls != 1 || r.fenceSet {
		t.Fatalf("fence was not cleared: clearCalls=%d fenceSet=%v", r.clearCalls, r.fenceSet)
	}
}

func TestCaptureRefusesEpochChangeBetweenResolveAndRead(t *testing.T) {
	r, dir, file := newEpochReader(t)
	r.advanceOnResolve = file.Path

	result, err := speccapture.CaptureWithOptions(r, dir, file, speccapture.Options{ProbeDir: "/vol/scratch"})
	if !errors.Is(err, speccapture.ErrProofReplaced) {
		t.Fatalf("Capture = (%+v, %v), want ErrProofReplaced", result, err)
	}
	aclReads := 0
	for _, call := range r.calls {
		if strings.HasPrefix(call, "GetACL:") {
			aclReads++
		}
	}
	if aclReads != 0 {
		t.Fatalf("ACL reads after the epoch changed = %d, want 0; calls = %v", aclReads, r.calls)
	}
}

type rebuildingPinningReader struct {
	*pinningReader
	epoch uint64
}

func (r *rebuildingPinningReader) ProofEpoch() uint64   { return r.epoch }
func (r *rebuildingPinningReader) FenceACLReads(uint64) {}
func (r *rebuildingPinningReader) ClearACLFence()       {}

func TestReadObjectRebuildReportsProofReplacedBeforeDomainMismatch(t *testing.T) {
	base, _, file := newPinningReader(t)
	r := &rebuildingPinningReader{pinningReader: base, epoch: 7}
	domain := r.domain()
	domain.Epoch = r.epoch
	r.epoch++
	r.server = "server-b"

	_, err := speccapture.ReadObject(r, file, domain, nil)
	if !errors.Is(err, speccapture.ErrProofReplaced) {
		t.Fatalf("ReadObject error = %v, want ErrProofReplaced, not ErrDifferentFilesystem", err)
	}
	if errors.Is(err, speccapture.ErrDifferentFilesystem) {
		t.Fatalf("ReadObject error = %v, domain mismatch hid the replaced proof", err)
	}
	if got := exemplarReads(r.calls); got != 0 {
		t.Fatalf("exemplar GetACL calls = %d, want 0", got)
	}
}

func TestCaptureRefusesEpochChangeAfterProof(t *testing.T) {
	r, dir, file := newEpochReader(t)
	before := exemplarReads(r.calls)
	_, err := speccapture.CaptureWithOptions(r, dir, file, speccapture.Options{
		ProbeDir: "/vol/scratch",
		OnProof: func(auditproof.Proof) {
			r.epoch++
		},
	})
	if !errors.Is(err, speccapture.ErrProofReplaced) {
		t.Fatalf("Capture error = %v, want ErrProofReplaced", err)
	}
	if got := exemplarReads(r.calls) - before; got != 0 {
		t.Fatalf("exemplar GetACL calls = %d, want 0; calls = %v", got, r.calls)
	}
}
