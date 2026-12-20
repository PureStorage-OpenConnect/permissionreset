package speccapture_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/auditproof"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/speccapture"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// ownerReader is a fakeReader that also implements transport.OwnerReader,
// answering every Owner call with one configured (uid, gid, err) triple —
// which is enough to drive every field state: numeric ids, the -1 name
// sentinel, and a failed read.
type ownerReader struct {
	*fakeReader
	uid  int64
	gid  int64
	err  error
	refs []string // paths Owner was asked for, in call order
}

func (o *ownerReader) Owner(ref transport.Ref) (int64, int64, error) {
	o.refs = append(o.refs, ref.Path)
	if o.err != nil {
		return 0, 0, o.err
	}
	return o.uid, o.gid, nil
}

var _ transport.OwnerReader = (*ownerReader)(nil)

func ownerTestReader(t *testing.T, uid, gid int64, err error) (*ownerReader, transport.Ref, transport.Ref) {
	t.Helper()
	r, dir, file := simpleReader(goldenDirACEs, goldenFileACEs, t)
	return &ownerReader{fakeReader: r, uid: uid, gid: gid, err: err}, dir, file
}

// TestCaptureOwnerNumeric: a reader answering numerically lands both ids on
// both exemplars with state "ok" for both fields.
func TestCaptureOwnerNumeric(t *testing.T) {
	r, dir, file := ownerTestReader(t, 1000, 100, nil)
	res, err := captureUnproven(r, dir, file)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name  string
		owner speccapture.OwnerInfo
	}{{"dir", res.DirOwner}, {"file", res.FileOwner}} {
		if c.owner.Uid != 1000 || c.owner.UidState != speccapture.OwnerStateOK {
			t.Errorf("%s owner = %+v, want uid 1000 state ok", c.name, c.owner)
		}
		if c.owner.Gid != 100 || c.owner.GidState != speccapture.OwnerStateOK {
			t.Errorf("%s owner = %+v, want gid 100 state ok", c.name, c.owner)
		}
	}
	if strings.Join(r.refs, ",") != "/vol/dir,/vol/file.txt" {
		t.Errorf("Owner calls = %v, want one per exemplar in dir,file order", r.refs)
	}
}

// TestCaptureOwnerUidNameGidNumeric: the -1 sentinel names ONE field. The
// uid becomes state "name" (and the sentinel is never kept as an id) while
// the numeric gid passes through as "ok" — the fields are independent.
func TestCaptureOwnerUidNameGidNumeric(t *testing.T) {
	r, dir, file := ownerTestReader(t, -1, 100, nil)
	res, err := captureUnproven(r, dir, file)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range []speccapture.OwnerInfo{res.DirOwner, res.FileOwner} {
		if o.UidState != speccapture.OwnerStateName {
			t.Errorf("UidState = %q, want %q", o.UidState, speccapture.OwnerStateName)
		}
		if o.Uid != 0 {
			t.Errorf("Uid = %d, want 0: the -1 sentinel is never carried as an id", o.Uid)
		}
		if o.Gid != 100 || o.GidState != speccapture.OwnerStateOK {
			t.Errorf("group = %d/%q, want 100/ok while the uid is a name", o.Gid, o.GidState)
		}
	}
}

// TestCaptureOwnerBothNames: both fields -1 is two "name" states, not a
// failed read; the capture still succeeds.
func TestCaptureOwnerBothNames(t *testing.T) {
	r, dir, file := ownerTestReader(t, -1, -1, nil)
	res, err := captureUnproven(r, dir, file)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range []speccapture.OwnerInfo{res.DirOwner, res.FileOwner} {
		if o.UidState != speccapture.OwnerStateName || o.GidState != speccapture.OwnerStateName {
			t.Errorf("owner = %+v, want both fields state %q", o, speccapture.OwnerStateName)
		}
		if o.Uid != 0 || o.Gid != 0 {
			t.Errorf("owner = %+v, want both ids 0 (never shown, never invented)", o)
		}
	}
}

// TestCaptureOwnerErrorDoesNotFailCapture: a failed Owner read marks every
// field unavailable and changes NOTHING else — the capture succeeds and its
// YAML and ACE lines are byte-identical to the same capture through a reader
// that cannot read owner at all.
func TestCaptureOwnerErrorDoesNotFailCapture(t *testing.T) {
	boom := errors.New("stale filehandle")
	r, dir, file := ownerTestReader(t, 0, 0, boom)
	res, err := captureUnproven(r, dir, file)
	if err != nil {
		t.Fatalf("an Owner error must not fail the capture, got: %v", err)
	}
	for _, o := range []speccapture.OwnerInfo{res.DirOwner, res.FileOwner} {
		if o.UidState != speccapture.OwnerStateUnavailable || o.GidState != speccapture.OwnerStateUnavailable {
			t.Errorf("owner = %+v, want both fields state %q", o, speccapture.OwnerStateUnavailable)
		}
		if o.Uid != 0 || o.Gid != 0 {
			t.Errorf("owner = %+v, want ids 0 on a failed read", o)
		}
	}
	plain, dir2, file2 := simpleReader(goldenDirACEs, goldenFileACEs, t)
	resPlain, err := captureUnproven(plain, dir2, file2)
	if err != nil {
		t.Fatal(err)
	}
	if string(res.YAML) != string(resPlain.YAML) {
		t.Errorf("YAML differs from a no-OwnerReader capture:\n%q\n%q", res.YAML, resPlain.YAML)
	}
	if strings.Join(res.DirACEs, "\n") != strings.Join(resPlain.DirACEs, "\n") ||
		strings.Join(res.FileACEs, "\n") != strings.Join(resPlain.FileACEs, "\n") {
		t.Errorf("ACE lines differ from a no-OwnerReader capture: %v / %v vs %v / %v",
			res.DirACEs, res.FileACEs, resPlain.DirACEs, resPlain.FileACEs)
	}
}

// TestCaptureReaderWithoutOwnerReader: a reader that cannot answer the
// question at all reports every field unavailable — the same state a failed
// read produces — and the capture succeeds.
func TestCaptureReaderWithoutOwnerReader(t *testing.T) {
	r, dir, file := simpleReader(goldenDirACEs, goldenFileACEs, t)
	if _, ok := speccapture.Reader(r).(transport.OwnerReader); ok {
		t.Fatal("fakeReader must not implement OwnerReader for this test to mean anything")
	}
	res, err := captureUnproven(r, dir, file)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range []speccapture.OwnerInfo{res.DirOwner, res.FileOwner} {
		if o.UidState != speccapture.OwnerStateUnavailable || o.GidState != speccapture.OwnerStateUnavailable {
			t.Errorf("owner = %+v, want both fields state %q", o, speccapture.OwnerStateUnavailable)
		}
	}
}

// ownerProber records Owner calls into the same ordered call list the prober
// fake keeps, so the test can pin where the owner reads land in the sequence.
type ownerProber struct {
	*proberReader
	ownerErr error
	uid      int64
	gid      int64
}

func (o *ownerProber) Owner(ref transport.Ref) (int64, int64, error) {
	o.calls = append(o.calls, "Owner:"+ref.Path)
	if o.ownerErr != nil {
		return 0, 0, o.ownerErr
	}
	return o.uid, o.gid, nil
}

var (
	_ transport.OwnerReader = (*ownerProber)(nil)
	_ auditproof.Prober     = (*ownerProber)(nil)
)

// TestCaptureOwnerReadsOnlyAfterTheProof: with a probe directory, every
// Owner call must land after the probe was cleaned up and after both
// exemplar ACL reads — the same PS-02 guarantee the ACL reads have. A failed
// proof must reach no Owner call at all.
func TestCaptureOwnerReadsOnlyAfterTheProof(t *testing.T) {
	base, dir, file := newProber(t)
	p := &ownerProber{proberReader: base, uid: 1000, gid: 100}
	if _, err := speccapture.CaptureWithOptions(p, dir, file, speccapture.Options{ProbeDir: "/vol/scratch"}); err != nil {
		t.Fatalf("err = %v; calls = %v", err, p.calls)
	}
	cleanup, firstACL, lastACL, firstOwner := -1, -1, -1, -1
	for i, c := range p.calls {
		if c == "cleanup" && cleanup == -1 {
			cleanup = i
		}
		if c == "GetACL:/vol/dir" || c == "GetACL:/vol/file.txt" {
			if firstACL == -1 {
				firstACL = i
			}
			lastACL = i
		}
		if strings.HasPrefix(c, "Owner:") && firstOwner == -1 {
			firstOwner = i
		}
	}
	if firstOwner == -1 {
		t.Fatalf("no Owner call recorded; calls = %v", p.calls)
	}
	if cleanup == -1 || firstOwner < cleanup || firstOwner < lastACL {
		t.Fatalf("Owner read before the proof cleanup or the exemplar ACL reads; calls = %v", p.calls)
	}
	if firstACL == -1 || firstACL < cleanup {
		t.Fatalf("ACL read before the proof; calls = %v", p.calls)
	}

	// A failed proof: no exemplar read of any kind, owner included.
	base2, dir2, file2 := newProber(t)
	p2 := &ownerProber{proberReader: base2, ownerErr: errors.New("must not be reached")}
	p2.probeErr = errors.New("create denied")
	if _, err := speccapture.CaptureWithOptions(p2, dir2, file2, speccapture.Options{ProbeDir: "/vol/scratch"}); err == nil {
		t.Fatal("err = nil, want the proof failure")
	}
	for _, c := range p2.calls {
		if strings.HasPrefix(c, "Owner:") {
			t.Fatalf("Owner read ran despite the failed proof; calls = %v", p2.calls)
		}
	}
}

// TestCaptureOwnerZeroIdsAreReal: uid/gid 0 (root) is a numeric answer, not
// the sentinel — it must land as state "ok" with the id, never as missing.
func TestCaptureOwnerZeroIdsAreReal(t *testing.T) {
	r, dir, file := ownerTestReader(t, 0, 0, nil)
	res, err := captureUnproven(r, dir, file)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range []speccapture.OwnerInfo{res.DirOwner, res.FileOwner} {
		if o.UidState != speccapture.OwnerStateOK || o.GidState != speccapture.OwnerStateOK {
			t.Errorf("owner = %+v, want id 0 treated as a real numeric id (root)", o)
		}
	}
}
