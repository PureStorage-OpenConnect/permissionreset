package speccapture_test

import (
	"errors"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/speccapture"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

const testFoldMultiplier = uint64(0x9E3779B97F4A7C15)

type pinnedACLCall struct {
	path   string
	pinned bool
	fh     string
}

type pinningReader struct {
	*readObjectReader
	server       string
	serverOnCall map[int]string
	serverCalls  int
	resolves     map[string]int
	changeOn     map[string]int
	pinnedStats  map[string]bool
	pinnedACLs   map[string]bool
	aclCalls     []pinnedACLCall
	pinnedOwners map[string]bool
}

func newPinningReader(t *testing.T) (*pinningReader, transport.Ref, transport.Ref) {
	t.Helper()
	r, dir, file := newReadObjectReader(t)
	for p, attr := range r.attrs {
		attr.FSID = 41
		attr.FSIDMajor = 41
		attr.FSIDMinor = 0
		attr.FSIDKnown = true
		r.attrs[p] = attr
	}
	return &pinningReader{
		readObjectReader: r,
		server:           "server-a",
		serverOnCall:     map[int]string{},
		resolves:         map[string]int{},
		changeOn:         map[string]int{},
		pinnedStats:      map[string]bool{},
		pinnedACLs:       map[string]bool{},
		pinnedOwners:     map[string]bool{},
	}, dir, file
}

func (r *pinningReader) ResolveFresh(p string) (transport.Ref, error) {
	r.resolves[p]++
	fh := []byte("pinned:" + p)
	if r.resolves[p] == r.changeOn[p] {
		fh = []byte("replacement:" + p)
	}
	return transport.Ref{Path: p, FH: fh, Pinned: true}, nil
}

func (r *pinningReader) ServerKey() string {
	r.serverCalls++
	if key, ok := r.serverOnCall[r.serverCalls]; ok {
		return key
	}
	return r.server
}

func (r *pinningReader) Stat(ref transport.Ref) (transport.Attr, error) {
	r.pinnedStats[ref.Path] = ref.Pinned
	return r.readObjectReader.Stat(ref)
}

func (r *pinningReader) GetACL(ref transport.Ref) ([]byte, error) {
	r.aclCalls = append(r.aclCalls, pinnedACLCall{path: ref.Path, pinned: ref.Pinned, fh: string(ref.FH)})
	if ref.Path == "/vol/dir" || ref.Path == "/vol/file.txt" {
		r.pinnedACLs[ref.Path] = ref.Pinned
	}
	return r.readObjectReader.ownerProber.GetACL(ref)
}

func (r *pinningReader) Owner(ref transport.Ref) (int64, int64, error) {
	r.pinnedOwners[ref.Path] = ref.Pinned
	return r.readObjectReader.ownerProber.Owner(ref)
}

func (r *pinningReader) domain() speccapture.ProofDomain {
	return speccapture.ProofDomain{
		FSID: 41, FSIDMajor: 41, FSIDMinor: 0, FSIDKnown: true, Server: r.server,
	}
}

func TestReadObjectPinnedHandleChangeFailsClosed(t *testing.T) {
	r, _, file := newPinningReader(t)
	r.changeOn[file.Path] = 2
	view, err := speccapture.ReadObject(r, file, r.domain(), nil)
	if !errors.Is(err, speccapture.ErrObjectChanged) {
		t.Fatalf("ReadObject = (%+v, %v), want ErrObjectChanged", view, err)
	}
	if view.Kind != transport.KindOther || len(view.DACL) != 0 || len(view.SACL) != 0 {
		t.Fatalf("ReadObject returned view data after a handle change: %+v", view)
	}
	if r.resolves[file.Path] != 2 {
		t.Fatalf("ResolveFresh calls = %d, want initial and final calls", r.resolves[file.Path])
	}
}

func TestReadObjectUsesPinnedHandleForEveryStage(t *testing.T) {
	r, _, file := newPinningReader(t)
	if _, err := speccapture.ReadObject(r, file, r.domain(), nil); err != nil {
		t.Fatalf("ReadObject: %v", err)
	}
	if !r.pinnedStats[file.Path] || !r.pinnedACLs[file.Path] || !r.pinnedOwners[file.Path] {
		t.Fatalf("pinned stages = stat %v, ACL %v, owner %v; want all true", r.pinnedStats[file.Path], r.pinnedACLs[file.Path], r.pinnedOwners[file.Path])
	}
	if len(r.aclCalls) != 2 {
		t.Fatalf("ACL calls = %+v, want first read and re-read", r.aclCalls)
	}
	for i, call := range r.aclCalls {
		if call.path != file.Path || !call.pinned || call.fh != "pinned:"+file.Path {
			t.Errorf("ACL call %d = %+v, want pinned handle %q", i+1, call, "pinned:"+file.Path)
		}
	}
}

func TestReadObjectFullProofDomain(t *testing.T) {
	for _, tc := range []struct {
		name       string
		major      uint64
		minor      uint64
		server     string
		fsid       uint64
		wantChange bool
	}{
		{name: "identical", major: 41, minor: 0, server: "server-a", fsid: 41},
		{name: "equal folded collision", major: 41 + testFoldMultiplier, minor: 1, server: "server-a", fsid: 41, wantChange: true},
		{name: "major differs alone", major: 42, minor: 0, server: "server-a", fsid: 42, wantChange: true},
		{name: "minor differs alone", major: 41, minor: 1, server: "server-a", fsid: 41 ^ testFoldMultiplier, wantChange: true},
		{name: "different server", major: 41, minor: 0, server: "server-b", fsid: 41, wantChange: true},
		{name: "unknown full fsid", major: 0, minor: 0, server: "server-a", fsid: 0, wantChange: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _, file := newPinningReader(t)
			attr := r.attrs[file.Path]
			attr.FSIDMajor, attr.FSIDMinor, attr.FSID = tc.major, tc.minor, tc.fsid
			r.attrs[file.Path] = attr
			r.server = tc.server
			domain := r.domain()
			domain.Server = "server-a"
			_, err := speccapture.ReadObject(r, file, domain, nil)
			if tc.wantChange {
				if !errors.Is(err, speccapture.ErrDifferentFilesystem) {
					t.Fatalf("ReadObject error = %v, want ErrDifferentFilesystem", err)
				}
				if got := exemplarReads(r.calls); got != 0 {
					t.Fatalf("exemplar GetACL calls = %d, want 0", got)
				}
			} else if err != nil {
				t.Fatalf("identical full proof domain refused: %v", err)
			}
		})
	}
}

func TestCaptureFullProofDomain(t *testing.T) {
	for _, tc := range []struct {
		name       string
		major      uint64
		minor      uint64
		server     string
		fsid       uint64
		wantChange bool
	}{
		{name: "identical", major: 41, minor: 0, server: "server-a", fsid: 41},
		{name: "equal folded collision", major: 41 + testFoldMultiplier, minor: 1, server: "server-a", fsid: 41, wantChange: true},
		{name: "major differs alone", major: 42, minor: 0, server: "server-a", fsid: 42, wantChange: true},
		{name: "minor differs alone", major: 41, minor: 1, server: "server-a", fsid: 41 ^ testFoldMultiplier, wantChange: true},
		{name: "different server", major: 41, minor: 0, server: "server-b", fsid: 41, wantChange: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, dir, file := newPinningReader(t)
			attr := r.attrs[file.Path]
			attr.FSIDMajor, attr.FSIDMinor, attr.FSID = tc.major, tc.minor, tc.fsid
			r.attrs[file.Path] = attr
			if tc.server != "server-a" {
				// The first ServerKey establishes the probe domain. A changed key
				// on the next call models a different server incarnation before
				// any proof or exemplar ACL read.
				r.serverOnCall[2] = tc.server
			}
			result, err := speccapture.CaptureWithOptions(r, dir, file, speccapture.Options{ProbeDir: "/vol/scratch"})
			if tc.wantChange {
				if !errors.Is(err, speccapture.ErrDifferentFilesystem) {
					t.Fatalf("Capture = (%+v, %v), want ErrDifferentFilesystem", result, err)
				}
				if got := exemplarReads(r.calls); got != 0 {
					t.Fatalf("exemplar GetACL calls = %d, want 0; calls = %v", got, r.calls)
				}
				for _, call := range r.calls {
					if len(call) >= 6 && call[:6] == "GetACL" {
						t.Fatalf("capture made a probe or exemplar ACL read before refusing: %v", r.calls)
					}
				}
			} else {
				if err != nil {
					t.Fatalf("identical full proof domain refused: %v", err)
				}
				if !r.pinnedStats[dir.Path] || !r.pinnedStats[file.Path] || !r.pinnedACLs[dir.Path] || !r.pinnedACLs[file.Path] || !r.pinnedOwners[dir.Path] || !r.pinnedOwners[file.Path] {
					t.Fatalf("not every exemplar stage used a pinned ref: stats %v ACLs %v owners %v", r.pinnedStats, r.pinnedACLs, r.pinnedOwners)
				}
			}
		})
	}
}

func TestCapturePinnedHandleChangeFailsClosed(t *testing.T) {
	r, dir, file := newPinningReader(t)
	r.changeOn[dir.Path] = 2
	result, err := speccapture.CaptureWithOptions(r, dir, file, speccapture.Options{ProbeDir: "/vol/scratch"})
	if !errors.Is(err, speccapture.ErrObjectChanged) {
		t.Fatalf("Capture = (%+v, %v), want ErrObjectChanged", result, err)
	}
	if result != nil {
		t.Fatalf("Capture returned a result after a handle change: %+v", result)
	}
}
