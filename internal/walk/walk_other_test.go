//go:build !unix

package walk

import (
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// kernelTransport is the !unix twin of the helper in walk_test_unix.go: the
// kernel transport does not exist on this build, so any test reaching it is
// unreachable here. Returning nil keeps the package compiling; the tests that
// call it are the unix-tagged ones.
func kernelTransport(t *testing.T, root string) transport.Transport {
	t.Helper()
	t.Skip("kernel transport needs a Unix build")
	return nil
}
