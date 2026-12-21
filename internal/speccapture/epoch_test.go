package speccapture_test

import (
	"errors"
	"fmt"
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
	probeErr         error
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
	if r.probeErr != nil {
		return transport.Ref{}, false, nil, r.probeErr
	}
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

func TestProveReadsFencesWholeProbeAndClearsOnReturn(t *testing.T) {
	r, _, _ := newEpochReader(t)
	if _, _, err := speccapture.ProveReads(r, "/vol/scratch"); err != nil {
		t.Fatalf("ProveReads: %v", err)
	}
	if r.fenceCalls != 1 || r.fencedEpoch != 7 {
		t.Fatalf("fence calls/epoch = %d/%d, want 1/7", r.fenceCalls, r.fencedEpoch)
	}
	if r.clearCalls != 1 || r.fenceSet {
		t.Fatalf("fence was not cleared: clearCalls=%d fenceSet=%v", r.clearCalls, r.fenceSet)
	}
}

type panicOnProbeEpochReader struct{ *epochReader }

func (r *panicOnProbeEpochReader) ProbeTarget(transport.Ref) (transport.Ref, bool, func() error, error) {
	panic("probe panic")
}

func TestProveReadsClearsFenceOnProbePanic(t *testing.T) {
	r := &panicOnProbeEpochReader{epochReader: func() *epochReader {
		base, _, _ := newEpochReader(t)
		return base
	}()}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("ProveReads did not propagate the probe panic")
			}
		}()
		_, _, _ = speccapture.ProveReads(r, "/vol/scratch")
	}()
	if r.fenceCalls != 1 || r.clearCalls != 1 || r.fenceSet {
		t.Fatalf("fence after panic: calls=%d clears=%d set=%v; want one set and one clear", r.fenceCalls, r.clearCalls, r.fenceSet)
	}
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
	if r.fenceCalls != 2 || r.fencedEpoch != domain.Epoch {
		t.Fatalf("fence calls/epoch = %d/%d, want proof and read fences at 2/%d", r.fenceCalls, r.fencedEpoch, domain.Epoch)
	}
	if r.clearCalls != 2 || r.fenceSet {
		t.Fatalf("fences were not cleared: clearCalls=%d fenceSet=%v, want 2/false", r.clearCalls, r.fenceSet)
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
	epoch             uint64
	resolveCalls      map[string]int
	advanceOnResolveN map[string]int
	resolveErr        error
	resolveErrOnN     map[string]int
}

func (r *rebuildingPinningReader) ResolveFresh(p string) (transport.Ref, error) {
	if r.resolveCalls == nil {
		r.resolveCalls = make(map[string]int)
	}
	r.resolveCalls[p]++
	if r.resolveCalls[p] == r.advanceOnResolveN[p] {
		r.epoch++
	}
	if r.resolveErr != nil && r.resolveCalls[p] == r.resolveErrOnN[p] {
		return transport.Ref{}, r.resolveErr
	}
	return r.pinningReader.ResolveFresh(p)
}

func (r *rebuildingPinningReader) ProofEpoch() uint64   { return r.epoch }
func (r *rebuildingPinningReader) FenceACLReads(uint64) {}
func (r *rebuildingPinningReader) ClearACLFence()       {}

type epochOwnerReader struct {
	*rebuildingPinningReader
	ownerErr           map[string]error
	advanceEpochOnRead bool
}

func (r *epochOwnerReader) Owner(ref transport.Ref) (int64, int64, error) {
	if err := r.ownerErr[ref.Path]; err != nil {
		if r.advanceEpochOnRead {
			r.epoch++
		}
		return 0, 0, err
	}
	return r.pinningReader.Owner(ref)
}

func TestReadObjectOwnerRebuildOutranksStale(t *testing.T) {
	base, _, file := newPinningReader(t)
	stale := &nfs41.StatusError{Op: "GETATTR", Status: nfs41.NFS4ERR_STALE}
	r := &epochOwnerReader{
		rebuildingPinningReader: &rebuildingPinningReader{pinningReader: base, epoch: 7},
		ownerErr: map[string]error{
			file.Path: fmt.Errorf("owner read: %w: %w", speccapture.ErrObjectChanged, stale),
		},
		advanceEpochOnRead: true,
	}
	domain := r.domain()
	domain.Epoch = r.epoch

	_, err := speccapture.ReadObject(r, file, domain, nil)
	if !errors.Is(err, speccapture.ErrProofReplaced) {
		t.Fatalf("ReadObject error = %v, want ErrProofReplaced after owner-triggered rebuild", err)
	}
	if !errors.Is(err, stale) {
		t.Fatalf("ReadObject error = %v, want owner STALE retained", err)
	}
}

func TestCaptureOwnerStaleDoesNotHideRecheckReplacement(t *testing.T) {
	base, dir, file := newPinningReader(t)
	stale := &nfs41.StatusError{Op: "GETATTR", Status: nfs41.NFS4ERR_STALE}
	base.secondErr = map[string]error{file.Path: nfs41.ErrSessionReplaced}
	r := &epochOwnerReader{
		rebuildingPinningReader: &rebuildingPinningReader{pinningReader: base, epoch: 7},
		ownerErr: map[string]error{
			dir.Path: fmt.Errorf("directory owner: %w: %w", speccapture.ErrObjectChanged, stale),
		},
	}

	result, err := speccapture.CaptureWithOptions(r, dir, file, speccapture.Options{ProbeDir: "/vol/scratch"})
	if !errors.Is(err, speccapture.ErrProofReplaced) {
		t.Fatalf("Capture = (%+v, %v), want recheck replacement to outrank stale owner", result, err)
	}
	if !errors.Is(err, nfs41.ErrSessionReplaced) || !errors.Is(err, stale) {
		t.Fatalf("Capture error = %v, want both replacement and stale causes retained", err)
	}
}

func TestReadStageErrorsAttachedOnce(t *testing.T) {
	for _, capture := range []bool{false, true} {
		name := "ReadObject"
		if capture {
			name = "Capture"
		}
		t.Run(name, func(t *testing.T) {
			base, dir, file := newPinningReader(t)
			target := file.Path
			if capture {
				target = dir.Path
			}
			ownerErr := errors.New("unique owner diagnostic")
			lookupErr := errors.New("final lookup failed")
			r := &epochOwnerReader{
				rebuildingPinningReader: &rebuildingPinningReader{
					pinningReader: base,
					epoch:         7,
					resolveErr:    lookupErr,
					resolveErrOnN: map[string]int{target: 2},
				},
				ownerErr: map[string]error{target: ownerErr},
			}

			var err error
			if capture {
				_, err = speccapture.CaptureWithOptions(r, dir, file, speccapture.Options{ProbeDir: "/vol/scratch"})
			} else {
				domain := r.domain()
				domain.Epoch = r.epoch
				_, err = speccapture.ReadObject(r, file, domain, nil)
			}
			if !errors.Is(err, ownerErr) || !errors.Is(err, lookupErr) {
				t.Fatalf("error = %v, want owner and final lookup causes", err)
			}
			if got := strings.Count(err.Error(), ownerErr.Error()); got != 1 {
				t.Fatalf("owner diagnostic occurrences = %d, want 1; error = %v", got, err)
			}
		})
	}
}

func TestReadObjectFinalLookupEpochChangeReturnsProofReplaced(t *testing.T) {
	base, _, file := newPinningReader(t)
	r := &rebuildingPinningReader{
		pinningReader: base, epoch: 7,
		advanceOnResolveN: map[string]int{file.Path: 2},
	}
	domain := r.domain()
	domain.Epoch = r.epoch
	view, err := speccapture.ReadObject(r, file, domain, nil)
	if !errors.Is(err, speccapture.ErrProofReplaced) {
		t.Fatalf("ReadObject = (%+v, %v), want ErrProofReplaced after final lookup", view, err)
	}
	if errors.Is(err, speccapture.ErrObjectChanged) {
		t.Fatalf("epoch change was reported as object-local: %v", err)
	}
	if view.Owner.Uid != 0 || len(view.DACL) != 0 {
		t.Fatalf("ReadObject returned old data after replacement: %+v", view)
	}
}

func TestCaptureFinalLookupEpochChangeReturnsProofReplaced(t *testing.T) {
	base, dir, file := newPinningReader(t)
	r := &rebuildingPinningReader{
		pinningReader: base, epoch: 7,
		advanceOnResolveN: map[string]int{file.Path: 2},
	}
	result, err := speccapture.CaptureWithOptions(r, dir, file, speccapture.Options{ProbeDir: "/vol/scratch"})
	if !errors.Is(err, speccapture.ErrProofReplaced) {
		t.Fatalf("Capture = (%+v, %v), want ErrProofReplaced after final lookup", result, err)
	}
	if errors.Is(err, speccapture.ErrObjectChanged) {
		t.Fatalf("epoch change was reported as object-local: %v", err)
	}
	if result != nil {
		t.Fatalf("Capture returned old data after replacement: %+v", result)
	}
}

func TestReadObjectFinalLookupErrorAfterRebuildReturnsProofReplaced(t *testing.T) {
	base, _, file := newPinningReader(t)
	lookupErr := &nfs41.StatusError{Op: "LOOKUP", Status: nfs41.NFS4ERR_NOENT}
	r := &rebuildingPinningReader{
		pinningReader: base, epoch: 7,
		advanceOnResolveN: map[string]int{file.Path: 2},
		resolveErr:        lookupErr,
		resolveErrOnN:     map[string]int{file.Path: 2},
	}
	domain := r.domain()
	domain.Epoch = r.epoch
	view, err := speccapture.ReadObject(r, file, domain, nil)
	if !errors.Is(err, speccapture.ErrProofReplaced) {
		t.Fatalf("ReadObject = (%+v, %v), want ErrProofReplaced", view, err)
	}
	if !errors.Is(err, lookupErr) {
		t.Fatalf("ReadObject error = %v, want the final NOENT retained as a second cause", err)
	}
}

func TestReadObjectFinalHandleChangeAfterRebuildReturnsProofReplaced(t *testing.T) {
	base, _, file := newPinningReader(t)
	base.changeOn[file.Path] = 2
	r := &rebuildingPinningReader{
		pinningReader: base, epoch: 7,
		advanceOnResolveN: map[string]int{file.Path: 2},
	}
	domain := r.domain()
	domain.Epoch = r.epoch
	_, err := speccapture.ReadObject(r, file, domain, nil)
	if !errors.Is(err, speccapture.ErrProofReplaced) || !errors.Is(err, speccapture.ErrObjectChanged) {
		t.Fatalf("ReadObject error = %v, want ErrProofReplaced with ErrObjectChanged retained", err)
	}
}

func TestCaptureFinalLookupErrorAfterRebuildReturnsProofReplaced(t *testing.T) {
	base, dir, file := newPinningReader(t)
	lookupErr := &nfs41.StatusError{Op: "LOOKUP", Status: nfs41.NFS4ERR_NOENT}
	r := &rebuildingPinningReader{
		pinningReader: base, epoch: 7,
		advanceOnResolveN: map[string]int{file.Path: 2},
		resolveErr:        lookupErr,
		resolveErrOnN:     map[string]int{file.Path: 2},
	}
	result, err := speccapture.CaptureWithOptions(r, dir, file, speccapture.Options{ProbeDir: "/vol/scratch"})
	if !errors.Is(err, speccapture.ErrProofReplaced) {
		t.Fatalf("Capture = (%+v, %v), want ErrProofReplaced", result, err)
	}
	if !errors.Is(err, lookupErr) {
		t.Fatalf("Capture error = %v, want the final NOENT retained as a second cause", err)
	}
}

func TestCaptureFinalHandleChangeAfterRebuildReturnsProofReplaced(t *testing.T) {
	base, dir, file := newPinningReader(t)
	base.changeOn[file.Path] = 2
	r := &rebuildingPinningReader{
		pinningReader: base, epoch: 7,
		advanceOnResolveN: map[string]int{file.Path: 2},
	}
	result, err := speccapture.CaptureWithOptions(r, dir, file, speccapture.Options{ProbeDir: "/vol/scratch"})
	if !errors.Is(err, speccapture.ErrProofReplaced) || !errors.Is(err, speccapture.ErrObjectChanged) {
		t.Fatalf("Capture = (%+v, %v), want ErrProofReplaced with ErrObjectChanged retained", result, err)
	}
}

func TestCaptureProbeSessionReplacementMapsToProofReplacement(t *testing.T) {
	r, dir, file := newEpochReader(t)
	r.probeErr = nfs41.ErrSessionReplaced
	result, err := speccapture.CaptureWithOptions(r, dir, file, speccapture.Options{ProbeDir: "/vol/scratch"})
	if !errors.Is(err, speccapture.ErrProofReplaced) {
		t.Fatalf("Capture = (%+v, %v), want wrapped ErrProofReplaced", result, err)
	}
	if result != nil {
		t.Fatalf("Capture returned data after probe replacement: %+v", result)
	}
}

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

func TestEarlyResolveReplacementMapsToProofReplacement(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target func(transport.Ref, transport.Ref) string
		run    func(*rebuildingPinningReader, transport.Ref, transport.Ref) error
	}{
		{
			name:   "ReadObject",
			target: func(_, file transport.Ref) string { return file.Path },
			run: func(r *rebuildingPinningReader, _, file transport.Ref) error {
				domain := r.domain()
				domain.Epoch = r.epoch
				_, err := speccapture.ReadObject(r, file, domain, nil)
				return err
			},
		},
		{
			name:   "ProveReads",
			target: func(_, _ transport.Ref) string { return "/vol/scratch" },
			run: func(r *rebuildingPinningReader, _, _ transport.Ref) error {
				_, _, err := speccapture.ProveReads(r, "/vol/scratch")
				return err
			},
		},
		{
			name:   "Capture",
			target: func(dir, _ transport.Ref) string { return dir.Path },
			run: func(r *rebuildingPinningReader, dir, file transport.Ref) error {
				_, err := speccapture.CaptureWithOptions(r, dir, file, speccapture.Options{ProbeDir: "/vol/scratch"})
				return err
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, dir, file := newPinningReader(t)
			r := &rebuildingPinningReader{pinningReader: base, epoch: 7}
			r.resolveErr = nfs41.ErrSessionReplaced
			r.resolveErrOnN = map[string]int{tc.target(dir, file): 1}
			err := tc.run(r, dir, file)
			if !errors.Is(err, speccapture.ErrProofReplaced) {
				t.Fatalf("error = %v, want ErrProofReplaced", err)
			}
			if !errors.Is(err, nfs41.ErrSessionReplaced) {
				t.Fatalf("error = %v, want original ErrSessionReplaced retained", err)
			}
		})
	}
}

func TestEarlyStatReplacementMapsToProofReplacement(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target func(transport.Ref, transport.Ref) string
		run    func(*rebuildingPinningReader, transport.Ref, transport.Ref) error
	}{
		{
			name:   "ReadObject",
			target: func(_, file transport.Ref) string { return file.Path },
			run: func(r *rebuildingPinningReader, _, file transport.Ref) error {
				domain := r.domain()
				domain.Epoch = r.epoch
				_, err := speccapture.ReadObject(r, file, domain, nil)
				return err
			},
		},
		{
			name:   "ProveReads",
			target: func(_, _ transport.Ref) string { return "/vol/scratch" },
			run: func(r *rebuildingPinningReader, _, _ transport.Ref) error {
				_, _, err := speccapture.ProveReads(r, "/vol/scratch")
				return err
			},
		},
		{
			name:   "Capture",
			target: func(dir, _ transport.Ref) string { return dir.Path },
			run: func(r *rebuildingPinningReader, dir, file transport.Ref) error {
				_, err := speccapture.CaptureWithOptions(r, dir, file, speccapture.Options{ProbeDir: "/vol/scratch"})
				return err
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, dir, file := newPinningReader(t)
			r := &rebuildingPinningReader{pinningReader: base, epoch: 7}
			r.statErr[tc.target(dir, file)] = nfs41.ErrSessionReplaced
			err := tc.run(r, dir, file)
			if !errors.Is(err, speccapture.ErrProofReplaced) {
				t.Fatalf("error = %v, want ErrProofReplaced", err)
			}
			if !errors.Is(err, nfs41.ErrSessionReplaced) {
				t.Fatalf("error = %v, want original ErrSessionReplaced retained", err)
			}
		})
	}
}

func TestUnprovenCaptureDoesNotFenceRebuild(t *testing.T) {
	r, dir, file := newEpochReader(t)
	r.advanceOnResolve = file.Path
	result, err := speccapture.CaptureWithOptions(r, dir, file, speccapture.Options{AcceptUnprovenRead: true})
	if err != nil {
		t.Fatalf("unproven Capture after rebuild: %v", err)
	}
	if result == nil {
		t.Fatal("unproven Capture returned no result after a transparent rebuild")
	}
	if r.fenceCalls != 0 || r.clearCalls != 0 || r.fenceSet {
		t.Fatalf("unproven Capture installed a fence: set=%d clear=%d active=%v", r.fenceCalls, r.clearCalls, r.fenceSet)
	}
}
