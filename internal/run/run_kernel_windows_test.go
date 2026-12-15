//go:build windows

package run

import (
	"strings"
	"testing"
)

// TestNewKernelTransportRefusedOnWindows pins the run-side transport seam:
// the kernel transport has no implementation on this platform, so the helper
// reports the refusal and Run's userspace path is the only mode left.
func TestNewKernelTransportRefusedOnWindows(t *testing.T) {
	tr, err := newKernelTransport(`C:\tree`)
	if err == nil {
		t.Fatal("newKernelTransport() = nil error on Windows, want the refusal")
	}
	if tr != nil {
		t.Errorf("newKernelTransport() transport = %+v, want nil", tr)
	}
	if !strings.Contains(err.Error(), "kernel transport is not available on this platform") {
		t.Errorf("newKernelTransport() error = %v, want the userspace-transport advice", err)
	}
}
