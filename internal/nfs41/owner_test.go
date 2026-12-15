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

// TestOwnerRejectsNameValue pins the refusal when the server reports names
// rather than ids: numeric ids are what gets compared, and a name silently
// treated as a mismatch would misreport every object. The error names the
// value so the operator can see what the server sent.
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
	_, _, err = cl.Owner(transport.Ref{Path: "/f.txt", FH: fh})
	if err == nil {
		t.Fatal("Owner of a name-valued owner = nil error, want a refusal naming the value")
	}
	for _, want := range []string{"nobody@fakeserver", "not a numeric id"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %q", err, want)
		}
	}
}
