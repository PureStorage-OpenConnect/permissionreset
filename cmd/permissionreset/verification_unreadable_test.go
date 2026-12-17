package main

import (
	"testing"

	runpkg "github.com/PureStorage-OpenConnect/permissionreset/internal/run"
)

// A validation that could not read a directory has not seen the whole tree,
// so its summary must not claim a complete enumeration or a verified verdict.
func TestVerificationForUnreadableDirectoryIsNotComplete(t *testing.T) {
	res := runpkg.Result{IsValidate: true, DirFixErrors: 1}
	res.Stats.Enumerated = 3
	res.MatchCount = 3
	acc, ver := verificationFor(res)
	if acc.EnumerationComplete {
		t.Fatalf("EnumerationComplete = true with an unreadable directory")
	}
	if ver.Verdict == "verified" {
		t.Fatalf("verdict = %q with an unreadable directory", ver.Verdict)
	}
}
