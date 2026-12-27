//go:build !unix && !windows

package partition

import (
	"errors"
	"strings"
	"syscall"
	"testing"
)

// TestPlatformSupportedRefusedOffMainstream pins the seam on a platform with
// no partition state lock (neither Unix nor Windows): the driver refuses
// before it creates state, with a message that says the lock is the
// limitation, not lock contention against some other run.
func TestPlatformSupportedRefusedOffMainstream(t *testing.T) {
	err := PlatformSupported()
	if err == nil {
		t.Fatal("PlatformSupported() = nil without a partition state lock, want refusal")
	}
	if !strings.Contains(err.Error(), "partition state locking is not available on this platform") {
		t.Errorf("refusal %q does not say the platform lock is missing", err)
	}
	if errors.Is(err, syscall.EWOULDBLOCK) {
		t.Error("refusal must not be the lock-contention error (EWOULDBLOCK)")
	}
}
