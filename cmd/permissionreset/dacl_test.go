package main

import (
	"strings"
	"testing"
)

// TestRestoreFromWithDACLRefused: a restore writes the reference's raw acl
// attribute bytes; there is no dacl form of a restore, so the combination is
// refused, not ignored.
func TestRestoreFromWithDACLRefused(t *testing.T) {
	captureRestoreConfig(t)
	ref, target := restoreRoots(t)
	code, _, errOut := runArgs(t, "--restore-from", ref, "--nfs4-acl-attribute=dacl", target)
	if code == 0 {
		t.Fatal("--restore-from with --nfs4-acl-attribute=dacl was accepted")
	}
	if !strings.Contains(errOut, "--nfs4-acl-attribute") || !strings.Contains(errOut, "--restore-from") {
		t.Errorf("refusal does not name both flags:\n%s", errOut)
	}
}

// TestFlagACLAttributeInvalidValueRejected: --nfs4-acl-attribute names one of
// two attributes; anything else is a typo and a usage error, not a run
// failure.
func TestFlagACLAttributeInvalidValueRejected(t *testing.T) {
	for _, v := range []string{"bogus", "DACL", "attr12", ""} {
		code, _, errOut := runArgs(t, "--nfs4-acl-attribute="+v, "/tmp")
		if code != 2 {
			t.Errorf("--nfs4-acl-attribute=%q: exit %d, want 2 (usage error)", v, code)
		}
		if !strings.Contains(errOut, "--nfs4-acl-attribute must be acl or dacl") {
			t.Errorf("--nfs4-acl-attribute=%q: unexpected output:\n%s", v, errOut)
		}
	}
	// The two documented values parse.
	for _, v := range []string{"acl", "dacl"} {
		if code, _, errOut := runArgs(t, "--nfs4-acl-attribute="+v, "--version"); code != 0 {
			t.Errorf("--nfs4-acl-attribute=%q --version: exit %d: %s", v, code, errOut)
		}
	}
}
