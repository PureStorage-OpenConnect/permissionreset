package session

import (
	"errors"
	"strings"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/speccapture"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

type renamedStatDirBackend struct {
	*fakeBackend
}

func (b *renamedStatDirBackend) ResolveFresh(p string) (transport.Ref, error) {
	b.record("ResolveFresh:" + p)
	return transport.Ref{Path: p, FH: []byte("fresh:" + p), Pinned: true}, nil
}

func (b *renamedStatDirBackend) Stat(ref transport.Ref) (transport.Attr, error) {
	if ref.Pinned {
		b.record("FreshStat:" + ref.Path)
		return transport.Attr{}, &nfs41.StatusError{Op: "LOOKUP", Status: nfs41.NFS4ERR_NOENT}
	}
	// A cached handle can still name the directory after its old pathname moved.
	return b.fakeBackend.Stat(ref)
}

func TestStatDirCachedHandleOfRenamedDirectoryIsRefused(t *testing.T) {
	b := &renamedStatDirBackend{fakeBackend: newFakeSessionBackend("/vol")}
	s := connectFake(t, b, "/vol", Userspace, 0, nil)
	b.calls = nil

	if err := s.StatDir("/vol/dir"); !errors.Is(err, speccapture.ErrDirMissing) {
		t.Fatalf("StatDir(renamed) = %v, want ErrDirMissing from a fresh pathname lookup", err)
	}
	for _, call := range b.calls {
		if strings.HasPrefix(call, "GetACL:") || strings.HasPrefix(call, "SetACL:") {
			t.Fatalf("StatDir accessed an ACL: %v", b.calls)
		}
	}
}

func TestStatDirChecksDirectoryWithoutACLRead(t *testing.T) {
	b := newFakeSessionBackend("/vol")
	s := connectFake(t, b, "/vol", Userspace, 0, nil)
	b.calls = nil

	if err := s.StatDir("/vol/../vol/dir"); err != nil {
		t.Fatalf("StatDir: %v", err)
	}
	if got := strings.Join(b.calls, ","); got != "Stat:/vol/dir" {
		t.Fatalf("backend calls = %q, want only Stat:/vol/dir", got)
	}
}

func TestStatDirRefusesMissingAndNonDirectory(t *testing.T) {
	b := newFakeSessionBackend("/vol")
	b.statErr = map[string]error{
		"/vol/missing": &nfs41.StatusError{Op: "LOOKUP", Status: nfs41.NFS4ERR_NOENT},
	}
	s := connectFake(t, b, "/vol", Userspace, 0, nil)

	if err := s.StatDir("/vol/missing"); !errors.Is(err, speccapture.ErrDirMissing) {
		t.Fatalf("StatDir(missing) = %v, want ErrDirMissing", err)
	}
	if err := s.StatDir("/vol/file.txt"); !errors.Is(err, speccapture.ErrNotDir) {
		t.Fatalf("StatDir(file) = %v, want ErrNotDir", err)
	}
	for _, call := range b.calls {
		if strings.HasPrefix(call, "GetACL:") || strings.HasPrefix(call, "Create:") {
			t.Fatalf("StatDir read an ACL or created a probe: %v", b.calls)
		}
	}
}

func TestStatDirUsesBrowsePathAndTransportRules(t *testing.T) {
	b := newFakeSessionBackend("/vol")
	s := connectFake(t, b, "/vol", Userspace, 0, nil)
	if err := s.StatDir("/outside"); err == nil {
		t.Fatal("StatDir outside the session root succeeded")
	}
	if len(b.calls) != 0 {
		t.Fatalf("outside-root StatDir backend calls = %v, want none", b.calls)
	}

	root := t.TempDir()
	kernelBackend := newFakeSessionBackend(root)
	kernel := connectFake(t, kernelBackend, root, Kernel, 0, nil)
	if err := kernel.StatDir(root); !errors.Is(err, ErrBrowseNeedsUserspace) {
		t.Fatalf("kernel StatDir = %v, want ErrBrowseNeedsUserspace", err)
	}
	if len(kernelBackend.calls) != 0 {
		t.Fatalf("kernel StatDir backend calls = %v, want none", kernelBackend.calls)
	}
}
