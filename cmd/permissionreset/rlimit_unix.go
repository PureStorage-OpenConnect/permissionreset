//go:build !windows

package main

import "golang.org/x/sys/unix"

// getRlimit is the test seam over unix.Getrlimit (swapped by
// rlimit_unix_test.go).
var getRlimit = unix.Getrlimit

// nofileSoftLimit reads the process's RLIMIT_NOFILE soft limit. ok is false
// when the read fails, which validateTuningParams treats as "skip the
// live-host check": fixed schema and range validation still run.
func nofileSoftLimit() (cur uint64, ok bool) {
	var nofile unix.Rlimit
	if err := getRlimit(unix.RLIMIT_NOFILE, &nofile); err != nil {
		return 0, false
	}
	return nofile.Cur, true
}
