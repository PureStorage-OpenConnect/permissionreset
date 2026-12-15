//go:build !unix

package partition

import (
	"errors"
	"strings"
	"syscall"
	"testing"
)

// TestPlatformSupportedRefusedOffUnix pins the !unix seam: the driver refuses
// before it creates state, with a message that says partitioned runs are the
// limitation, not lock contention against some other run.
func TestPlatformSupportedRefusedOffUnix(t *testing.T) {
	err := PlatformSupported()
	if err == nil {
		t.Fatal("PlatformSupported() = nil on !unix, want refusal")
	}
	if !strings.Contains(err.Error(), "partitioned runs are not supported on this platform yet") {
		t.Errorf("refusal %q does not say partitioned runs are unsupported", err)
	}
	if errors.Is(err, syscall.EWOULDBLOCK) {
		t.Error("refusal must not be the lock-contention error (EWOULDBLOCK)")
	}
}
