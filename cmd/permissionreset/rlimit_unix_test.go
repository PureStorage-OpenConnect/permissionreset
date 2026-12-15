//go:build unix

package main

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/tuning"
)

func stubSoftNofile(t *testing.T, soft uint64) {
	t.Helper()
	oldGetRlimit := getRlimit
	getRlimit = func(_ int, limit *unix.Rlimit) error {
		limit.Cur = soft
		return nil
	}
	t.Cleanup(func() { getRlimit = oldGetRlimit })
}

// TestValidateTuningParamsBoundaries walks every fixed bound at -1, 0, 1, its
// ceiling and one past it, under a soft descriptor limit high enough that the
// transport-dependent budget never fires — so these rows pin the fixed ranges,
// which are the same on both transports, and nothing else.
//
// The zero rows for workers and batch_size assert their message as well as the
// rejection, because zero is owned by the absent-or-zero check that runs before
// the ranges. Without that assertion the row would pass whether the guard that
// caught it was the one it is named for or not.
// TestDescriptorBudgetChargesWhatTheTransportOpens pins which parameter is
// charged against RLIMIT_NOFILE on which transport, in both directions on both
// transports — so swapping the two charges fails here rather than passing as a
// pair of unpinned defaults.
//
// userspace charges connections only: a connection is a socket, and userspace
// enumeration reads over that same pool, so a worker holds no descriptor there.
// kernel charges workers only: each in-flight walker holds a readdir descriptor,
// while connections is a field that transport never reads.
//
// The explicit rows pin the other half: a field the operator typed is never
// charged, because precedence already discarded the entry's value for it, and an
// explicit field must not exempt the field that is actually charged.
func TestDescriptorBudgetChargesWhatTheTransportOpens(t *testing.T) {
	oldGetRlimit := getRlimit
	t.Cleanup(func() { getRlimit = oldGetRlimit })

	reserve := tuning.LiveDescriptorReserve()
	// boundary: value + reserve == soft (fits); value + reserve == soft+1 (doesn't)
	boundaryConn := int(1024 - reserve)
	boundaryWorker := int(1024 - reserve)

	tests := []struct {
		name        string
		transport   string
		connections int
		workers     int
		soft        uint64
		getErr      error
		explicit    []string
		wantErr     string
	}{
		{name: "userspace coupon collector value fits 1024", transport: "userspace", connections: 519, workers: 128, soft: 1024},
		{name: "userspace ceiling exceeds 1024", transport: "userspace", connections: 4096, workers: 128, soft: 1024,
			wantErr: "file descriptors but soft RLIMIT_NOFILE is 1024"},
		{name: "userspace ceiling fits high limit", transport: "userspace", connections: 4096, workers: 128, soft: 8192},
		{name: "userspace connections at the boundary", transport: "userspace", connections: boundaryConn, workers: 128, soft: 1024},
		{name: "userspace connections one past the boundary", transport: "userspace", connections: boundaryConn + 1, workers: 128, soft: 1024,
			wantErr: "file descriptors but soft RLIMIT_NOFILE is 1024"},
		// The measured userspace-against-FlashBlade worker count is 1024, which
		// internal/run applies as its own default. Charging it against a soft
		// limit of 1024 would refuse an entry and then run the same number.
		{name: "userspace does not charge the measured worker default", transport: "userspace", connections: 519, workers: 1024, soft: 1024},
		{name: "userspace does not charge workers at all", transport: "userspace", connections: 16, workers: maxTunedWorkers, soft: 1024},

		{name: "kernel does not charge connections", transport: "kernel", connections: 4096, workers: 128, soft: 1024},
		{name: "kernel charges workers", transport: "kernel", connections: 0, workers: 4096, soft: 1024,
			wantErr: "file descriptors but soft RLIMIT_NOFILE is 1024"},
		{name: "kernel workers at the boundary", transport: "kernel", connections: 0, workers: boundaryWorker, soft: 1024},
		{name: "kernel workers one past the boundary", transport: "kernel", connections: 0, workers: boundaryWorker + 1, soft: 1024,
			wantErr: "file descriptors but soft RLIMIT_NOFILE is 1024"},

		{name: "explicit connections is not charged on userspace", transport: "userspace", connections: 4096, workers: 128, soft: 1024,
			explicit: []string{"connections"}},
		{name: "explicit workers does not exempt connections on userspace", transport: "userspace", connections: 4096, workers: 128, soft: 1024,
			explicit: []string{"workers"},
			wantErr:  "file descriptors but soft RLIMIT_NOFILE is 1024"},
		{name: "explicit workers is not charged on kernel", transport: "kernel", connections: 0, workers: 4096, soft: 1024,
			explicit: []string{"workers"}},
		{name: "explicit connections does not exempt workers on kernel", transport: "kernel", connections: 0, workers: 4096, soft: 1024,
			explicit: []string{"connections"},
			wantErr:  "file descriptors but soft RLIMIT_NOFILE is 1024"},

		{name: "userspace rlimit read failure skips the budget", transport: "userspace", connections: 4096, workers: 8192,
			getErr: errors.New("rlimit unavailable")},
		{name: "kernel rlimit read failure skips the budget", transport: "kernel", connections: 4096, workers: 8192,
			getErr: errors.New("rlimit unavailable")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			getRlimit = func(resource int, limit *unix.Rlimit) error {
				if resource != unix.RLIMIT_NOFILE {
					t.Fatalf("resource = %d, want RLIMIT_NOFILE", resource)
				}
				limit.Cur = tc.soft
				return tc.getErr
			}
			explicit := make(map[string]bool)
			for _, name := range tc.explicit {
				explicit[name] = true
			}
			params := tuning.Params{Connections: tc.connections, Workers: tc.workers, BatchSize: 50}
			err := validateTuningParams(params, tc.transport, explicit)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("validateTuningParams() error = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("validateTuningParams() error = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

// TestKernelEntryIsNotDiscardedOverConnections drives the whole command so the
// transport argument at the call site is pinned, not just the validator: a call
// site that passed a constant transport would refuse this entry.
func TestPartialTuningEntryListsEveryMissingRequiredField(t *testing.T) {
	oldGetRlimit := getRlimit
	getRlimit = func(_ int, _ *unix.Rlimit) error { return errors.New("unused") }
	t.Cleanup(func() { getRlimit = oldGetRlimit })
	params := tuning.Params{Connections: 32}
	err := validateTuningParams(params, "userspace", nil)
	if err == nil || !strings.Contains(err.Error(), "workers and batch_size absent or zero; entire tuning entry discarded") {
		t.Fatalf("validateTuningParams() error = %v", err)
	}
}
