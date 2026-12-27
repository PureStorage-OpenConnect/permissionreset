//go:build !unix

package main

import "testing"

// stubSoftNofile is the !unix twin of the seam stub in rlimit_unix_test.go:
// this build has no descriptor-limit seam (nofileSoftLimit always reports
// "unavailable"), so the stub is a no-op and the tests that call it compile
// without reaching a Unix-only symbol.
func stubSoftNofile(t *testing.T, soft uint64) { t.Helper() }
