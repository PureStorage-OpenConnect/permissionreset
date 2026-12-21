package speccapture_test

import (
	"errors"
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
	_, err := speccapture.ProveReads(p, "")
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
	_, err := speccapture.ProveReads(p, "/vol/scratch")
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
	proof, err := speccapture.ProveReads(p, "/vol/scratch")
	if err != nil {
		t.Fatalf("err = %v; calls = %v", err, p.calls)
	}
	if proof.Probe != "/vol/scratch/.probe" {
		t.Errorf("proof.Probe = %q, want /vol/scratch/.probe", proof.Probe)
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

func TestReadObjectRefusesSymlink(t *testing.T) {
	p, _, file := newReadObjectReader(t)
	p.attrs[file.Path] = transport.Attr{Kind: transport.KindSymlink, IsSymlink: true}
	_, err := speccapture.ReadObject(p, file)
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
	view, err := speccapture.ReadObject(p, file)
	if err != nil {
		t.Fatal(err)
	}
	if len(view.DACL) != 2 || len(view.SACL) != 1 {
		t.Fatalf("DACL/SACL lengths = %d/%d, want 2/1; view = %+v", len(view.DACL), len(view.SACL), view)
	}
}

func TestReadObjectOwnerAfterACL(t *testing.T) {
	p, _, file := newReadObjectReader(t)
	if _, err := speccapture.ReadObject(p, file); err != nil {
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
	view, err := speccapture.ReadObject(p, file)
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
	if _, err := speccapture.ReadObject(p, file); err != nil {
		t.Fatal(err)
	}
	for _, call := range p.calls {
		if strings.HasPrefix(call, "SetACL:") || strings.HasPrefix(call, "ProbeTarget:") || call == "cleanup" {
			t.Fatalf("write or probe call %q recorded; calls = %v", call, p.calls)
		}
	}
}
