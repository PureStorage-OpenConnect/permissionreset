//go:build windows

package main

import (
	"errors"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// newKernelTransport refuses the kernel transport on this platform: it is
// built only where the kernel NFS client exposes system.nfs4_acl, which
// Windows does not. runRestore already refuses to run here before reaching
// this seam, and the userspace transport stays the only available mode.
func newKernelTransport(root string) (transport.Transport, error) {
	return nil, errors.New("the kernel transport is not available on this platform; use the userspace transport")
}
