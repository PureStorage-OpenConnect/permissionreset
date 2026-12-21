package nfs41

import (
	"bytes"
	"errors"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41/xdr"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

func TestResolveFreshPinnedReadIgnoresCachedHandle(t *testing.T) {
	srv := startFakeServer(t)
	defer srv.Close()
	srv.AddTree(map[string][]fakeEntry{
		"/": {
			{Name: "moved", FH: "old", Mode: 0o600},
			{Name: "chosen", FH: "fresh", Mode: 0o640},
		},
	})
	cl := newTestClient(t, srv, Config{Export: "/"})
	cl.cacheFilehandle("/chosen", []byte("old"))

	ref, err := cl.ResolveFresh("/chosen")
	if err != nil {
		t.Fatalf("ResolveFresh: %v", err)
	}
	if !ref.Pinned || string(ref.FH) != "fresh" {
		t.Fatalf("ResolveFresh ref = %+v, want the fresh handle pinned", ref)
	}
	attr, err := cl.Stat(ref)
	if err != nil {
		t.Fatalf("Stat pinned replacement: %v", err)
	}
	if attr.Mode != 0o640 {
		t.Fatalf("Stat mode = %04o, want the replacement's 0640, not the renamed object's 0600", attr.Mode)
	}
	if !attr.FSIDKnown || attr.FSIDMajor != 1 || attr.FSIDMinor != 2 {
		t.Fatalf("Stat fsid4 = known %v, major %d, minor %d; want 1:2", attr.FSIDKnown, attr.FSIDMajor, attr.FSIDMinor)
	}
	cached, ok := cl.cachedFilehandle("/chosen")
	if !ok || !bytes.Equal(cached, []byte("old")) {
		t.Fatalf("ResolveFresh changed fhCache to %q (present %v), want the old entry untouched", cached, ok)
	}
}

func TestPinnedStaleHandleFailsClosedWithoutNameRecovery(t *testing.T) {
	srv := startFakeServer(t)
	defer srv.Close()
	cl := newTestClient(t, srv, Config{Export: "/"})
	before := srv.CallCount(uint32(xdr.OP_LOOKUP))

	attr, err := cl.Stat(transport.Ref{Path: "/renamed", FH: []byte("vanished"), Pinned: true})
	if !errors.Is(err, ErrObjectChanged) {
		t.Fatalf("Stat pinned stale handle = (%+v, %v), want ErrObjectChanged", attr, err)
	}
	if got := srv.CallCount(uint32(xdr.OP_LOOKUP)) - before; got != 0 {
		t.Fatalf("stale recovery issued %d LOOKUP operations, want 0", got)
	}
}
