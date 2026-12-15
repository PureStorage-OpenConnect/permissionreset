package nfs41

import (
	"context"
	"strings"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// TestOwnerReadsNumericIds pins transport.OwnerReader on the userspace client:
// the ids come off the wire as FATTR4_OWNER / FATTR4_OWNER_GROUP on the ref's
// filehandle, so ownership validation works without a kernel mount.
func TestOwnerReadsNumericIds(t *testing.T) {
	srv := startFakeServer(t, withMaxFileSize(1<<46))
	srv.AddTree(map[string][]fakeEntry{
		"/": {{Name: "f.txt", FH: "fh-f", Owner: "1000", OwnerGroup: "1001"}},
	})
	defer srv.Close()

	cl := newTestClient(t, srv, Config{Connections: 1, Export: "/"})
	ref, err := cl.Root()
	if err != nil {
		t.Fatal(err)
	}
	fh, err := cl.resolvePath(context.Background(), "/f.txt")
	if err != nil {
		t.Fatal(err)
	}
	ref = transport.Ref{Path: "/f.txt", FH: fh}
	uid, gid, err := cl.Owner(ref)
	if err != nil {
		t.Fatalf("Owner: %v", err)
	}
	if uid != 1000 || gid != 1001 {
		t.Errorf("Owner = (%d, %d), want (1000, 1001)", uid, gid)
	}
}

// TestOwnerRejectsNameValue pins the -1 sentinel when the server reports names
// rather than ids: a name-valued field reads as -1 with NO error, so a rule
// naming only the other field still gets its numeric id and validates. The
// clear refusal detail lives in apply.validateOwnership, which sees the
// request; Owner itself cannot know which field the caller asked about.
func TestOwnerRejectsNameValue(t *testing.T) {
	srv := startFakeServer(t, withMaxFileSize(1<<46))
	srv.AddTree(map[string][]fakeEntry{
		"/": {{Name: "f.txt", FH: "fh-f"}}, // fake default: "nobody@fakeserver"
	})
	defer srv.Close()

	cl := newTestClient(t, srv, Config{Connections: 1, Export: "/"})
	fh, err := cl.resolvePath(context.Background(), "/f.txt")
	if err != nil {
		t.Fatal(err)
	}
	uid, gid, err := cl.Owner(transport.Ref{Path: "/f.txt", FH: fh})
	if err != nil {
		t.Fatalf("Owner of name-valued ids = error %v, want nil with -1 sentinels", err)
	}
	if uid != -1 || gid != -1 {
		t.Errorf("Owner = (%d, %d), want (-1, -1) for name-valued attributes", uid, gid)
	}
}

// TestOwnerMixedNameAndNumeric pins the shape that made an owner-only rule
// over a staff-grouped export fail before: owner numeric, group a name. The
// numeric field must arrive as its id and the name-valued field as -1, with no
// error, so validateOwnership can compare the owner and ignore the group.
func TestOwnerMixedNameAndNumeric(t *testing.T) {
	srv := startFakeServer(t, withMaxFileSize(1<<46))
	srv.AddTree(map[string][]fakeEntry{
		"/": {{Name: "f.txt", FH: "fh-f", Owner: "1000", OwnerGroup: "staff@example.com"}},
	})
	defer srv.Close()

	cl := newTestClient(t, srv, Config{Connections: 1, Export: "/"})
	fh, err := cl.resolvePath(context.Background(), "/f.txt")
	if err != nil {
		t.Fatal(err)
	}
	uid, gid, err := cl.Owner(transport.Ref{Path: "/f.txt", FH: fh})
	if err != nil {
		t.Fatalf("Owner = error %v, want nil (the group name is not a read failure)", err)
	}
	if uid != 1000 {
		t.Errorf("uid = %d, want 1000", uid)
	}
	if gid != -1 {
		t.Errorf(`gid = %d, want -1 for the name "staff@example.com"`, gid)
	}
}

// TestOwnerOmittedAttributeStillErrors pins what a real read failure still
// looks like: an attribute the server omits is an error, not a -1 -- the
// operator has to see that the ids were never returned at all.
func TestOwnerOmittedAttributeStillErrors(t *testing.T) {
	srv := startFakeServer(t, withMaxFileSize(1<<46))
	srv.AddTree(map[string][]fakeEntry{
		"/": {{Name: "f.txt", FH: "fh-f", Owner: "1000", OwnerGroup: "1001", NoOwnerAttrs: true}},
	})
	defer srv.Close()

	cl := newTestClient(t, srv, Config{Connections: 1, Export: "/"})
	fh, err := cl.resolvePath(context.Background(), "/f.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = cl.Owner(transport.Ref{Path: "/f.txt", FH: fh})
	if err == nil {
		t.Fatal("Owner with omitted FATTR4_OWNER = nil error, want a refusal")
	}
	for _, want := range []string{"FATTR4_OWNER", "omitted"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %q", err, want)
		}
	}
}
