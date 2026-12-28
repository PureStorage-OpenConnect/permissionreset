//go:build windows

package main

// isReadOnlyFS is the windows twin of the EROFS check in readonly_unix.go:
// this build cannot see the errno a Linux mount reports, so a failed probe
// falls through to referenceWritable's "could not tell, treated as writable"
// branch.
func isReadOnlyFS(err error) bool { return false }
