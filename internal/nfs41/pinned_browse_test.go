package nfs41

import (
	"bytes"
	"context"
	"errors"
	"strings"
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

func TestResolveFreshWalksFromRootAfterExportReplacement(t *testing.T) {
	srv := startFakeServer(t)
	defer srv.Close()
	srv.AddTree(map[string][]fakeEntry{
		"/": {{Name: "export", IsDir: true, FH: "old-export"}},
	})
	cl := newTestClient(t, srv, Config{Export: "/export"})

	srv.mu.Lock()
	oldTarget := srv.byFH["old-export"]
	srv.mu.Unlock()
	if !srv.ReplaceChild("/", "export", fakeEntry{IsDir: true, FH: "new-export"}) {
		t.Fatal("fake export replacement failed")
	}
	// The renamed object remains readable through its old handle. Only a fresh
	// walk from PUTROOTFH can discover the object now occupying the export path.
	srv.mu.Lock()
	srv.byFH["old-export"] = oldTarget
	srv.mu.Unlock()

	ref, err := cl.ResolveFresh("/export")
	if err != nil {
		t.Fatalf("ResolveFresh: %v", err)
	}
	if string(ref.FH) != "new-export" || !ref.Pinned {
		t.Fatalf("ResolveFresh ref = %+v, want pinned new-export handle", ref)
	}
}

func TestPinnedRefWithEmptyHandleIsRejected(t *testing.T) {
	cl := &Client{fhCache: map[string][]byte{"/chosen": []byte("cached")}}
	fh, err := cl.filehandleForRef(context.Background(), transport.Ref{Path: "/chosen", Pinned: true})
	if err == nil || !strings.Contains(err.Error(), "pinned") || !strings.Contains(err.Error(), "empty filehandle") {
		t.Fatalf("filehandleForRef = (%q, %v), want a pinned empty-filehandle refusal", fh, err)
	}
}

func TestResolveFreshRefusesEmptyGETFH(t *testing.T) {
	srv := startFakeServer(t)
	defer srv.Close()
	cl := newTestClient(t, srv, Config{Export: "/"})
	srv.emptyGetFH = true

	ref, err := cl.ResolveFresh("/")
	if err == nil || !strings.Contains(err.Error(), "empty filehandle") {
		t.Fatalf("ResolveFresh = (%+v, %v), want empty-filehandle refusal", ref, err)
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
