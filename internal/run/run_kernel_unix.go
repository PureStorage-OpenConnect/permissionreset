//go:build !windows

package run

import (
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// newKernelTransport opens the kernel transport (a mounted NFS export operated
// through the local kernel client). The call sits behind a seam because the
// kernel transport only builds where system.nfs4_acl exists; the windows build
// gets run_kernel_windows.go's refusal instead.
func newKernelTransport(root string) (transport.Transport, error) {
	return transport.NewKernel(root)
}
