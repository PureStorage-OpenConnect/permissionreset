//go:build !windows

package main

import "github.com/PureStorage-OpenConnect/permissionreset/internal/transport"

// newKernelTransport opens the kernel transport over a local path. It sits
// behind a seam because the kernel transport only builds where
// system.nfs4_acl exists; the windows build gets kernel_windows.go's refusal.
func newKernelTransport(root string) (transport.Transport, error) {
	return transport.NewKernel(root)
}
