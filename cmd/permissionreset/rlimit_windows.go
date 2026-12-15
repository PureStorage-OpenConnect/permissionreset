//go:build windows

package main

// nofileSoftLimit is the windows twin of the Getrlimit read in
// rlimit_unix.go: Windows has no RLIMIT_NOFILE, so the live-host half of
// validateTuningParams is skipped the same way a failed Getrlimit is, and
// schema and range validation still run.
func nofileSoftLimit() (cur uint64, ok bool) { return 0, false }
