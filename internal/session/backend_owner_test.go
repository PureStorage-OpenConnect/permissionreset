//go:build !windows

package session

import (
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/speccapture"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// TestKernelBackendIsNotAnOwnerReader: the kernel transport's id read is a
// local Lstat — the client's idmap view, not the server's on-the-wire ids —
// so kernelBackend must NOT expose transport.OwnerReader. speccapture's
// assertion then fails on this backend and a kernel capture reports the
// exemplars' owner ids as "unavailable" rather than presenting client-mapped
// numbers as server facts. This fails if a kernelBackend.Owner method is
// (re)introduced.
func TestKernelBackendIsNotAnOwnerReader(t *testing.T) {
	var b any = &kernelBackend{}
	if _, ok := b.(transport.OwnerReader); ok {
		t.Error("kernelBackend implements transport.OwnerReader: kernel Lstat ids are the client's mapped view, never server ids")
	}
}

// TestUserspaceBackendIsAnOwnerReader: the userspace transport GETATTRs
// FATTR4_OWNER / FATTR4_OWNER_GROUP off the filehandle — the server's own
// answer — so userspaceBackend keeps Owner and the exemplar ids come through.
// The compile-time assertion is the pin: delete userspaceBackend.Owner and
// this file stops building; the runtime check mirrors it for readers of the
// test list.
var _ transport.OwnerReader = (*userspaceBackend)(nil)
var _ speccapture.EpochReader = (*userspaceBackend)(nil)

func TestUserspaceBackendIsAnOwnerReader(t *testing.T) {
	var b any = &userspaceBackend{}
	if _, ok := b.(transport.OwnerReader); !ok {
		t.Error("userspaceBackend lost transport.OwnerReader: userspace captures must still report owner ids")
	}
}
