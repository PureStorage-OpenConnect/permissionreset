//go:build windows

package run

import (
	"errors"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// newKernelTransport refuses the kernel transport on this platform: it is
// built only where the kernel NFS client exposes the system.nfs4_acl extended
// attribute, which Windows does not. The userspace transport is the only one
// available here, and the platform layer already defaults to it.
func newKernelTransport(root string) (transport.Transport, error) {
	return nil, errors.New("the kernel transport is not available on this platform; use the userspace transport")
}
