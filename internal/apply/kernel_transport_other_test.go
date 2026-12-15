//go:build !unix

package apply

import (
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// kernelTransport is the !unix twin of the helper in kernel_transport_test.go:
// the kernel transport does not build on this platform, so the tests that call
// it are compiled for a Unix build only. Returning nil (the tests it serves are
// also unix-tagged, so nothing reaches it at run time) keeps the package's
// shared test files compiling here.
func kernelTransport(t *testing.T) transport.Transport {
	t.Helper()
	t.Skip("kernel transport needs a Unix build")
	return nil
}
