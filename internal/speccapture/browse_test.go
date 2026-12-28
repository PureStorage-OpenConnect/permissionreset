package speccapture_test

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs4acl"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/speccapture"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// readObjectReader adds Stat to ownerProber's ordered call log.
type readObjectReader struct {
	*ownerProber
}

func (r *readObjectReader) Stat(ref transport.Ref) (transport.Attr, error) {
	r.calls = append(r.calls, "Stat:"+ref.Path)
	return r.fakeReader.Stat(ref)
}

func newReadObjectReader(t *testing.T) (*readObjectReader, transport.Ref, transport.Ref) {
	t.Helper()
	p, dir, file := ownerProberFor(t, 1000, 100, nil)
	return &readObjectReader{ownerProber: p}, dir, file
}

func TestProveReadsNeedsProbeDir(t *testing.T) {
	p, _, _ := newProber(t)
	_, _, err := speccapture.ProveReads(p, "")
	if !errors.Is(err, speccapture.ErrUnprovenRead) {
		t.Fatalf("err = %v, want ErrUnprovenRead", err)
	}
	if len(p.calls) != 0 {
		t.Fatalf("calls = %v, want none", p.calls)
	}
}

func TestProveReadsRefusesMissingDir(t *testing.T) {
	p, _, _ := newProber(t)
	p.statErr["/vol/scratch"] = fs.ErrNotExist
	_, _, err := speccapture.ProveReads(p, "/vol/scratch")
	if !errors.Is(err, speccapture.ErrDirMissing) {
		t.Fatalf("err = %v, want ErrDirMissing", err)
	}
	for _, call := range p.calls {
		if strings.HasPrefix(call, "ProbeTarget:") {
			t.Fatalf("probe create ran for a missing directory; calls = %v", p.calls)
		}
	}
}

func TestProveReadsRunsProof(t *testing.T) {
	p, _, _ := newProber(t)
	proof, domain, err := speccapture.ProveReads(p, "/vol/scratch")
	if err != nil {
		t.Fatalf("err = %v; calls = %v", err, p.calls)
	}
	if proof.Probe != "/vol/scratch/.probe" {
		t.Errorf("proof.Probe = %q, want /vol/scratch/.probe", proof.Probe)
	}
	if domain.FSID != 41 {
		t.Errorf("proof domain FSID = %d, want 41", domain.FSID)
	}
	want := []string{
		"ProbeTarget:/vol/scratch",
		"GetACL:/vol/scratch/.probe",
		"SetACL:/vol/scratch/.probe",
		"GetACL:/vol/scratch/.probe",
		"cleanup",
	}
	if strings.Join(p.calls, ",") != strings.Join(want, ",") {
		t.Fatalf("calls = %v, want probe create, read, set, read-back, remove in order %v", p.calls, want)
	}
}

func TestProveReadsRefusesZeroFilesystem(t *testing.T) {
	p, _, _ := newProber(t)
	p.attrs["/vol/scratch"] = transport.Attr{Kind: transport.KindDirectory, IsDir: true}
	_, _, err := speccapture.ProveReads(p, "/vol/scratch")
	if err == nil {
		t.Fatal("ProveReads error = nil, want unknown probe filesystem refusal")
	}
	for _, call := range p.calls {
		if strings.HasPrefix(call, "ProbeTarget:") {
			t.Fatalf("probe Create ran with an unknown filesystem: calls = %v", p.calls)
		}
	}
}

func TestReadObjectProofDomain(t *testing.T) {
	for _, tc := range []struct {
		name       string
		objectFSID uint64
		wantErr    bool
	}{
		{name: "same filesystem", objectFSID: 41},
		{name: "different filesystem", objectFSID: 42, wantErr: true},
		{name: "unknown object filesystem", objectFSID: 0, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _, file := newReadObjectReader(t)
			attr := p.attrs[file.Path]
			attr.FSID = tc.objectFSID
			p.attrs[file.Path] = attr
			_, err := speccapture.ReadObject(p, file, speccapture.ProofDomain{FSID: 41}, nil)
			if tc.wantErr && !errors.Is(err, speccapture.ErrDifferentFilesystem) {
				t.Fatalf("ReadObject error = %v, want ErrDifferentFilesystem", err)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("ReadObject same-filesystem error = %v", err)
			}
			aclReads := 0
			for _, call := range p.calls {
				if strings.HasPrefix(call, "GetACL:") {
					aclReads++
				}
			}
			if tc.wantErr && aclReads != 0 {
				t.Fatalf("GetACL calls = %d, want 0; calls = %v", aclReads, p.calls)
			}
			if !tc.wantErr && aclReads == 0 {
				t.Fatal("same-filesystem read made no GetACL call")
			}
		})
	}
}

func TestReadObjectRefusesSymlink(t *testing.T) {
	p, _, file := newReadObjectReader(t)
	p.attrs[file.Path] = transport.Attr{Kind: transport.KindSymlink, IsSymlink: true}
	_, err := speccapture.ReadObject(p, file, speccapture.ProofDomain{FSID: 41}, nil)
	if !errors.Is(err, speccapture.ErrSymlinkObject) {
		t.Fatalf("err = %v, want ErrSymlinkObject", err)
	}
	for _, call := range p.calls {
		if strings.HasPrefix(call, "GetACL:") {
			t.Fatalf("GetACL ran for a symlink; calls = %v", p.calls)
		}
	}
}

func TestReadObjectSplitsAuditLines(t *testing.T) {
	p, _, file := newReadObjectReader(t)
	p.acls[file.Path] = mustEncode(t, []string{
		"A::OWNER@:rwaTcCoy",
		"A:g:GROUP@:rncy",
		"U:SF:EVERYONE@:rwadxTNcCoy",
	})
	view, err := speccapture.ReadObject(p, file, speccapture.ProofDomain{FSID: 41}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(view.DACL) != 2 || len(view.SACL) != 1 {
		t.Fatalf("DACL/SACL lengths = %d/%d, want 2/1; view = %+v", len(view.DACL), len(view.SACL), view)
	}
}

func TestReadObjectOwnerAfterACL(t *testing.T) {
	p, _, file := newReadObjectReader(t)
	if _, err := speccapture.ReadObject(p, file, speccapture.ProofDomain{FSID: 41}, nil); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"Stat:" + file.Path,
		"GetACL:" + file.Path,
		"Owner:" + file.Path,
		"GetACL:" + file.Path,
	}
	if strings.Join(p.calls, ",") != strings.Join(want, ",") {
		t.Fatalf("calls = %v, want %v", p.calls, want)
	}
}

func TestReadObjectOwnerDroppedOnChange(t *testing.T) {
	p, _, file := newReadObjectReader(t)
	firstRaw := p.acls[file.Path]
	p.secondACL = map[string][]byte{
		file.Path: mustEncode(t, append(goldenFileACEs, "A::EVERYONE@:r")),
	}
	view, err := speccapture.ReadObject(p, file, speccapture.ProofDomain{FSID: 41}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if view.Owner.UidState != speccapture.OwnerStateUnavailable || view.Owner.GidState != speccapture.OwnerStateUnavailable {
		t.Errorf("owner = %+v, want both fields unavailable", view.Owner)
	}
	if view.Owner.Uid != 0 || view.Owner.Gid != 0 {
		t.Errorf("owner = %+v, want zero ids", view.Owner)
	}
	wantDACL, err := nfs4acl.FormatACL(firstRaw)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(view.DACL, "\n") != strings.Join(wantDACL, "\n") {
		t.Errorf("DACL = %v, want first read %v", view.DACL, wantDACL)
	}
}

func TestReadObjectNoWrites(t *testing.T) {
	p, _, file := newReadObjectReader(t)
	if _, err := speccapture.ReadObject(p, file, speccapture.ProofDomain{FSID: 41}, nil); err != nil {
		t.Fatal(err)
	}
	for _, call := range p.calls {
		if strings.HasPrefix(call, "SetACL:") || strings.HasPrefix(call, "ProbeTarget:") || call == "cleanup" {
			t.Fatalf("write or probe call %q recorded; calls = %v", call, p.calls)
		}
	}
}

func TestReadObjectAdmissionBeforeEveryACLRequest(t *testing.T) {
	for _, failAt := range []int{1, 2} {
		t.Run(fmt.Sprintf("admission call %d", failAt), func(t *testing.T) {
			p, _, file := newReadObjectReader(t)
			revoked := errors.New("proof revoked")
			calls := 0
			_, err := speccapture.ReadObject(p, file, speccapture.ProofDomain{FSID: 41}, func() error {
				calls++
				if calls == failAt {
					return revoked
				}
				return nil
			})
			if !errors.Is(err, revoked) {
				t.Fatalf("ReadObject error = %v, want admission error", err)
			}
			aclReads, ownerReads := 0, 0
			for _, call := range p.calls {
				if strings.HasPrefix(call, "GetACL:") {
					aclReads++
				}
				if strings.HasPrefix(call, "Owner:") {
					ownerReads++
				}
			}
			wantACL := failAt - 1
			if aclReads != wantACL {
				t.Errorf("GetACL calls = %d, want %d; calls = %v", aclReads, wantACL, p.calls)
			}
			if ownerReads != 0 {
				t.Errorf("Owner calls = %d, want 0 after revoked admission; calls = %v", ownerReads, p.calls)
			}
		})
	}
}
