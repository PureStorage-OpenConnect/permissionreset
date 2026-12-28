package speccapture_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/auditproof"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/speccapture"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// The owner ids may be read only through a PROVEN capture: the audit-bypass
// proof under ProbeDir actually ran and passed. On the accepted unproven read
// (the --accept-unproven-read path) no Owner call runs at all and every owner
// field stays "unavailable". The tests below pin both paths, and the ACL
// re-read after a successful Owner call that marks a changed exemplar's ids
// unavailable (the TOCTOU check).

// ownerReader is a fakeReader that also implements transport.OwnerReader,
// answering every Owner call with one configured (uid, gid, err) triple.
// It is NOT a prober, so it can only drive the unproven path — which is
// exactly what the "no Owner read without a proof" test needs.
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

// ownerProber is a proberReader (proof-capable, records every call in order)
// that also implements transport.OwnerReader, so the proven path can be
// driven end to end. secondACL / secondErr take effect from a path's SECOND
// GetACL call onward — that is the capture's post-Owner ACL re-read — and are
// keyed by exemplar path only, so probe traffic is untouched.
type ownerProber struct {
	*proberReader
	ownerErr  error
	uid       int64
	gid       int64
	secondACL map[string][]byte
	secondErr map[string]error
	aclN      map[string]int
}

func (o *ownerProber) Owner(ref transport.Ref) (int64, int64, error) {
	o.calls = append(o.calls, "Owner:"+ref.Path)
	if o.ownerErr != nil {
		return 0, 0, o.ownerErr
	}
	return o.uid, o.gid, nil
}

func (o *ownerProber) GetACL(ref transport.Ref) ([]byte, error) {
	if o.aclN == nil {
		o.aclN = map[string]int{}
	}
	n := o.aclN[ref.Path]
	o.aclN[ref.Path] = n + 1
	b, err := o.proberReader.GetACL(ref)
	if n >= 1 {
		if e := o.secondErr[ref.Path]; e != nil {
			return nil, e
		}
		if acl := o.secondACL[ref.Path]; acl != nil {
			return acl, nil
		}
	}
	return b, err
}

var (
	_ transport.OwnerReader = (*ownerProber)(nil)
	_ auditproof.Prober     = (*ownerProber)(nil)
)

// ownerProberFor builds a proof-capable owner reader for the golden exemplar
// pair (/vol/dir, /vol/file.txt).
func ownerProberFor(t *testing.T, uid, gid int64, ownerErr error) (*ownerProber, transport.Ref, transport.Ref) {
	t.Helper()
	base, dir, file := newProber(t)
	return &ownerProber{proberReader: base, uid: uid, gid: gid, ownerErr: ownerErr}, dir, file
}

// captureProven runs CaptureWithOptions the way a proven capture runs it: a
// probe directory, proof passing.
func captureProven(r *ownerProber, dir, file transport.Ref) (*speccapture.Result, error) {
	return speccapture.CaptureWithOptions(r, dir, file, speccapture.Options{ProbeDir: "/vol/scratch"})
}

func ownerCalls(calls []string) []string {
	var out []string
	for _, c := range calls {
		if strings.HasPrefix(c, "Owner:") {
			out = append(out, c)
		}
	}
	return out
}

// TestCaptureOwnerNumeric: on the proven path, a reader answering numerically
// lands both ids on both exemplars with state "ok" for both fields — once per
// exemplar, in dir,file order.
func TestCaptureOwnerNumeric(t *testing.T) {
	p, dir, file := ownerProberFor(t, 1000, 100, nil)
	res, err := captureProven(p, dir, file)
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
	if got := strings.Join(ownerCalls(p.calls), ","); got != "Owner:/vol/dir,Owner:/vol/file.txt" {
		t.Errorf("Owner calls = %v, want one per exemplar in dir,file order", got)
	}
}

// TestCaptureOwnerUidNameGidNumeric: the -1 sentinel names ONE field. The
// uid becomes state "name" (and the sentinel is never kept as an id) while
// the numeric gid passes through as "ok" — the fields are independent.
func TestCaptureOwnerUidNameGidNumeric(t *testing.T) {
	p, dir, file := ownerProberFor(t, -1, 100, nil)
	res, err := captureProven(p, dir, file)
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
	p, dir, file := ownerProberFor(t, -1, -1, nil)
	res, err := captureProven(p, dir, file)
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

// TestCaptureOwnerZeroIdsAreReal: uid/gid 0 (root) is a numeric answer, not
// the sentinel — it must land as state "ok" with the id, never as missing.
func TestCaptureOwnerZeroIdsAreReal(t *testing.T) {
	p, dir, file := ownerProberFor(t, 0, 0, nil)
	res, err := captureProven(p, dir, file)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range []speccapture.OwnerInfo{res.DirOwner, res.FileOwner} {
		if o.UidState != speccapture.OwnerStateOK || o.GidState != speccapture.OwnerStateOK {
			t.Errorf("owner = %+v, want id 0 treated as a real numeric id (root)", o)
		}
	}
}

// TestCaptureOwnerErrorDoesNotFailCapture: on the proven path, a failed Owner
// read marks every field unavailable and changes NOTHING else — the capture
// succeeds and its YAML and ACE lines are byte-identical to the same proven
// capture through a reader that cannot read owner at all.
func TestCaptureOwnerErrorDoesNotFailCapture(t *testing.T) {
	boom := errors.New("stale filehandle")
	p, dir, file := ownerProberFor(t, 0, 0, boom)
	res, err := captureProven(p, dir, file)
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
	base, dir2, file2 := newProber(t)
	resPlain, err := speccapture.CaptureWithOptions(base, dir2, file2, speccapture.Options{ProbeDir: "/vol/scratch"})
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
	// The failed Owner call must not trigger the ACL re-read: there is no id
	// claim to defend, so the exemplars stay at their two first reads.
	if n := exemplarReads(base.calls); n != 2 {
		t.Errorf("proven no-Owner capture made %d exemplar ACL reads, want 2 (no re-read without an Owner read)", n)
	}
}

// TestCaptureReaderWithoutOwnerReader: on the proven path, a reader that
// cannot answer the question at all reports every field unavailable — the
// same state a failed read produces — and the capture succeeds.
func TestCaptureReaderWithoutOwnerReader(t *testing.T) {
	base, dir, file := newProber(t)
	if _, ok := speccapture.Reader(base).(transport.OwnerReader); ok {
		t.Fatal("proberReader must not implement OwnerReader for this test to mean anything")
	}
	res, err := speccapture.CaptureWithOptions(base, dir, file, speccapture.Options{ProbeDir: "/vol/scratch"})
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range []speccapture.OwnerInfo{res.DirOwner, res.FileOwner} {
		if o.UidState != speccapture.OwnerStateUnavailable || o.GidState != speccapture.OwnerStateUnavailable {
			t.Errorf("owner = %+v, want both fields state %q", o, speccapture.OwnerStateUnavailable)
		}
	}
}

// TestCaptureOwnerReadsOnlyWhenTheProofSucceeded: the owner read is gated on
// the proof ACTUALLY SUCCEEDING, not merely on the ACL reads having run.
//
//   - the accepted unproven path: the reader CAN answer Owner, yet no Owner
//     call runs and every field of both exemplars stays "unavailable";
//   - the proven path (same fixtures, same capability): the calls run and
//     the ids land.
//
// Without the gate the first half fails (the ids would show beside data the
// skipped proof cannot vouch for).
func TestCaptureOwnerReadsOnlyWhenTheProofSucceeded(t *testing.T) {
	// Unproven path: Owner capability present, proof skipped — no read.
	fr, dir, file := simpleReader(goldenDirACEs, goldenFileACEs, t)
	r := &ownerReader{fakeReader: fr, uid: 1000, gid: 100}
	res, err := captureUnproven(r, dir, file)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.refs) != 0 {
		t.Errorf("Owner called on the unproven path: %v — ids must only come from a proven read", r.refs)
	}
	for _, c := range []struct {
		name  string
		owner speccapture.OwnerInfo
	}{{"dir", res.DirOwner}, {"file", res.FileOwner}} {
		if c.owner.UidState != speccapture.OwnerStateUnavailable || c.owner.GidState != speccapture.OwnerStateUnavailable {
			t.Errorf("%s owner on the unproven path = %+v, want both fields %q", c.name, c.owner, speccapture.OwnerStateUnavailable)
		}
		if c.owner.Uid != 0 || c.owner.Gid != 0 {
			t.Errorf("%s owner on the unproven path = %+v, want ids 0", c.name, c.owner)
		}
	}

	// Proven path: the same capability now runs and lands.
	p, pdir, pfile := ownerProberFor(t, 1000, 100, nil)
	resProven, err := captureProven(p, pdir, pfile)
	if err != nil {
		t.Fatal(err)
	}
	if len(ownerCalls(p.calls)) != 2 {
		t.Fatalf("Owner calls on the proven path = %v, want one per exemplar", p.calls)
	}
	for _, o := range []speccapture.OwnerInfo{resProven.DirOwner, resProven.FileOwner} {
		if o.UidState != speccapture.OwnerStateOK || o.Uid != 1000 || o.GidState != speccapture.OwnerStateOK || o.Gid != 100 {
			t.Errorf("owner on the proven path = %+v, want 1000/100 both ok", o)
		}
	}
}

// TestCaptureOwnerReadsOnlyAfterTheProof: with a probe directory, every
// Owner call must land after the probe was cleaned up and after BOTH
// exemplar ACL reads — the same PS-02 guarantee the ACL reads have. (The
// capture's own ACL re-reads land after the Owner calls and are not a
// violation: they are the TOCTOU comparison, made against an owner answer
// the proof already authorized.) A failed proof must reach no Owner call.
func TestCaptureOwnerReadsOnlyAfterTheProof(t *testing.T) {
	base, dir, file := newProber(t)
	p := &ownerProber{proberReader: base, uid: 1000, gid: 100}
	if _, err := speccapture.CaptureWithOptions(p, dir, file, speccapture.Options{ProbeDir: "/vol/scratch"}); err != nil {
		t.Fatalf("err = %v; calls = %v", err, p.calls)
	}
	cleanup, firstACL, secondACL, aclReads, firstOwner := -1, -1, -1, 0, -1
	for i, c := range p.calls {
		if c == "cleanup" && cleanup == -1 {
			cleanup = i
		}
		if c == "GetACL:/vol/dir" || c == "GetACL:/vol/file.txt" {
			if firstACL == -1 {
				firstACL = i
			}
			aclReads++
			if aclReads == 2 {
				secondACL = i
			}
		}
		if strings.HasPrefix(c, "Owner:") && firstOwner == -1 {
			firstOwner = i
		}
	}
	if firstOwner == -1 {
		t.Fatalf("no Owner call recorded; calls = %v", p.calls)
	}
	if cleanup == -1 || firstOwner < cleanup {
		t.Fatalf("Owner read before the proof cleanup; calls = %v", p.calls)
	}
	if firstACL == -1 || firstACL < cleanup {
		t.Fatalf("ACL read before the proof; calls = %v", p.calls)
	}
	if secondACL == -1 || firstOwner < secondACL {
		t.Fatalf("Owner read before both exemplar ACL reads; calls = %v", p.calls)
	}
	// The proven path with a successful Owner read re-reads both exemplars
	// (the TOCTOU comparison): 2 first reads + 2 re-reads.
	if aclReads != 4 {
		t.Errorf("exemplar ACL reads = %d, want 4 (first reads plus the post-Owner re-reads); calls = %v", aclReads, p.calls)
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

// TestCaptureOwnerACLChangedMarksUnavailable: an exemplar whose ACL bytes
// differ on the capture's post-Owner re-read loses its owner ids — both
// fields "unavailable" — while the OTHER exemplar keeps its ids and the
// capture keeps the YAML and ACE lines built from the first reads. Without
// the re-read this fails: the ids would describe an object the capture no
// longer describes.
func TestCaptureOwnerACLChangedMarksUnavailable(t *testing.T) {
	p, dir, file := ownerProberFor(t, 1000, 100, nil)
	// The file exemplar's SECOND read (the re-read) returns a different ACL.
	p.secondACL = map[string][]byte{
		"/vol/file.txt": mustEncode(t, append(goldenFileACEs, "A::EVERYONE@:r")),
	}
	res, err := captureProven(p, dir, file)
	if err != nil {
		t.Fatalf("a changed exemplar must not fail the capture: %v", err)
	}
	if p.aclN["/vol/file.txt"] < 2 || p.aclN["/vol/dir"] < 2 {
		t.Errorf("ACL re-read did not run on both exemplars: %v", p.aclN)
	}
	if res.FileOwner.UidState != speccapture.OwnerStateUnavailable || res.FileOwner.GidState != speccapture.OwnerStateUnavailable {
		t.Errorf("changed exemplar owner = %+v, want both fields %q", res.FileOwner, speccapture.OwnerStateUnavailable)
	}
	if res.FileOwner.Uid != 0 || res.FileOwner.Gid != 0 {
		t.Errorf("changed exemplar carries ids: %+v, want 0/0", res.FileOwner)
	}
	if res.DirOwner.UidState != speccapture.OwnerStateOK || res.DirOwner.GidState != speccapture.OwnerStateOK ||
		res.DirOwner.Uid != 1000 || res.DirOwner.Gid != 100 {
		t.Errorf("unchanged exemplar owner = %+v, want 1000/100 both ok", res.DirOwner)
	}
	// The captured ACL stays the FIRST read: the ACE lines and YAML match a
	// capture through a reader whose re-read is identical.
	base, dir2, file2 := newProber(t)
	resPlain, err := speccapture.CaptureWithOptions(base, dir2, file2, speccapture.Options{ProbeDir: "/vol/scratch"})
	if err != nil {
		t.Fatal(err)
	}
	if string(res.YAML) != string(resPlain.YAML) {
		t.Errorf("YAML differs from the unchanged capture:\n%q\n%q", res.YAML, resPlain.YAML)
	}
	if strings.Join(res.FileACEs, "\n") != strings.Join(resPlain.FileACEs, "\n") {
		t.Errorf("file ACEs = %v, want the first read %v", res.FileACEs, resPlain.FileACEs)
	}
	if strings.Contains(string(res.YAML), "EVERYONE@") || len(res.FileACEs) != len(resPlain.FileACEs) {
		t.Error("the changed re-read leaked into the captured lines")
	}
}

// TestCaptureOwnerReReadErrorMarksUnavailable: a re-read that fails is not a
// capture failure and cannot be compared, so that exemplar's ids go
// "unavailable" while the other exemplar keeps its ids.
func TestCaptureOwnerReReadErrorMarksUnavailable(t *testing.T) {
	p, dir, file := ownerProberFor(t, 1000, 100, nil)
	p.secondErr = map[string]error{"/vol/dir": errors.New("stale filehandle")}
	res, err := captureProven(p, dir, file)
	if err != nil {
		t.Fatalf("a re-read error must not fail the capture: %v", err)
	}
	if res.DirOwner.UidState != speccapture.OwnerStateUnavailable || res.DirOwner.GidState != speccapture.OwnerStateUnavailable {
		t.Errorf("re-read-failed exemplar owner = %+v, want both fields %q", res.DirOwner, speccapture.OwnerStateUnavailable)
	}
	if res.FileOwner.UidState != speccapture.OwnerStateOK || res.FileOwner.GidState != speccapture.OwnerStateOK {
		t.Errorf("other exemplar owner = %+v, want both fields ok", res.FileOwner)
	}
}

// TestCaptureOwnerReReadKeepsUnchangedIds: when both re-reads return the
// same bytes, nothing is degraded — the ids survive the comparison.
func TestCaptureOwnerReReadKeepsUnchangedIds(t *testing.T) {
	p, dir, file := ownerProberFor(t, 4242, 42, nil)
	res, err := captureProven(p, dir, file)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range []speccapture.OwnerInfo{res.DirOwner, res.FileOwner} {
		if o.UidState != speccapture.OwnerStateOK || o.Uid != 4242 || o.GidState != speccapture.OwnerStateOK || o.Gid != 42 {
			t.Errorf("owner = %+v, want 4242/42 both ok after identical re-reads", o)
		}
	}
}
