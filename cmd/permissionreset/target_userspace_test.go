package main

import (
	"strings"
	"testing"
)

// TestTargetForUserspaceKeepsSlashPaths pins the server-path contract for
// every client OS: a native Windows run reported "nfs41: target path must be
// absolute" after a host-separator path reached the server slot, so the
// userspace canonicalizer must emit slash paths only, and must refuse a
// Windows-style TARGET outright rather than hand it to the array as a
// filename with backslashes in it.

func TestTargetForUserspaceCleansWithoutBackslash(t *testing.T) {
	// The lexical clean that a native run needs to keep working: ".."
	// collapses with forward slashes, on a client whose separator is not.
	got, err := targetForUserspace("/a/b/../c", "/")
	if err != nil {
		t.Fatalf("targetForUserspace: %v", err)
	}
	if got != "/a/c" {
		t.Errorf("target = %q, want %q", got, "/a/c")
	}
	// A table of accepted inputs, each proving the output never carries a
	// backslash, which is the property the nfs41 client and walk.Prepass
	// matching both rest on.
	for _, in := range []string{
		"/a/b/../c",
		"/export//sub/../sub/./data/",
		"/a",
		"/", // allowed here when the export is not "/"; refused by the client
	} {
		export := "/export"
		if in == "/" {
			export = "/data" // any export other than "/": containment is nfs41's, not this function's
		}
		out, err := targetForUserspace(in, export)
		if err != nil {
			t.Errorf("targetForUserspace(%q): %v", in, err)
			continue
		}
		if strings.ContainsRune(out, '\\') {
			t.Errorf("targetForUserspace(%q) = %q: output carries a backslash", in, out)
		}
	}
}

func TestTargetForUserspaceRefusesWindowsStylePaths(t *testing.T) {
	// Each input is a path only a Windows client could produce in the
	// server-side slot. All must be refused with a message that says what
	// to type instead; none may be passed on cleaned or otherwise.
	for _, tc := range []struct {
		in   string
		want string // substring of the refusal
	}{
		{`\x`, "absolute"},                  // rooted-looking to filepath, not to path
		{`C:\x`, "absolute"},                // drive-qualified local path
		{`\\server\share\data`, "absolute"}, // UNC
	} {
		got, err := targetForUserspace(tc.in, "/")
		if err == nil {
			t.Errorf("targetForUserspace(%q) = %q, want a refusal", tc.in, got)
			continue
		}
		if got != "" {
			t.Errorf("targetForUserspace(%q) returned %q alongside the error, want empty", tc.in, got)
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("error for %q = %v, want it to mention %q", tc.in, err, tc.want)
		}
	}
}

// A backslash inside an absolute server path is a legal NFS file name byte and
// must pass through untouched.
func TestTargetForUserspaceKeepsLiteralBackslashInName(t *testing.T) {
	got, err := targetForUserspace(`/data/old\backup`, "/data")
	if err != nil {
		t.Fatalf("targetForUserspace: %v", err)
	}
	if got != `/data/old\backup` {
		t.Errorf("target = %q, want the name kept as typed", got)
	}
}
