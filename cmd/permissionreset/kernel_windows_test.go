//go:build windows

package main

import (
	"strings"
	"testing"
)

// TestNewKernelTransportRefusedOnWindows pins the cmd-side transport seam:
// restore and any other kernel-transport caller gets the refusal rather than
// a nil transport with a nil error.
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
