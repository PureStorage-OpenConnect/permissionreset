package session

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestUnderRootExportRoot pins the root "/" case for the userspace (server
// slash path) check. A session connected at export "/" is a whole-server
// connection, and every absolute slash path is inside it; the generic
// root+"/" prefix ("//") matched none of them, so the check rejected the
// entire tree it was meant to admit.
func TestUnderRootExportRoot(t *testing.T) {
	tests := []struct {
		name      string
		p         string
		allowRoot bool
		wantErr   bool
	}{
		{"child of root export", "/a", false, false},
		{"grandchild of root export", "/a/b/c", false, false},
		{"the root export itself, allowed", "/", true, false},
		{"the root export itself, not allowed", "/", false, true},
		{"unclean child", "/a/../b", false, false}, // cleans to /b, still inside
		{"relative path refused", "a", false, true},
		{"backslashes refused", `\a`, false, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := underRoot(tc.p, "/", tc.allowRoot)
			if (err != nil) != tc.wantErr {
				t.Errorf("underRoot(%q, \"/\", %v) = %v, wantErr=%v", tc.p, tc.allowRoot, err, tc.wantErr)
			}
		})
	}
}

// TestCheckPathUserspaceExportRoot drives the same case through the session
// entry point the GUI calls, for a userspace session whose root is "/".
func TestCheckPathUserspaceExportRoot(t *testing.T) {
	s := &Session{transport: Userspace, root: "/"}
	if err := s.checkPath("/some/dir", true); err != nil {
		t.Errorf("a path under a root-\"/\" userspace session must pass checkPath: %v", err)
	}
	if err := s.checkPath("/", false); err == nil || !strings.Contains(err.Error(), "session root") {
		t.Errorf("the root with allowRoot=false must be refused with the root message, got %v", err)
	}
}

// TestUnderRootOrdinaryRoot still rejects siblings and escapes; tightening
// root "/" must not have relaxed the ordinary export case.
func TestKernelRootSlashAndEscapeContainment(t *testing.T) {
	s := &Session{transport: Kernel, root: string(filepath.Separator)}
	probe := t.TempDir()
	nested := filepath.Join(probe, "a", "b")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	if clean, err := s.browsePath(nested, true); err != nil || clean != nested {
		t.Fatalf("browsePath(%q) = %q, %v; want the nested path accepted", nested, clean, err)
	}
	if clean, err := s.browsePath(nested, false); err != nil || clean != nested {
		t.Fatalf("object browsePath(%q) = %q, %v; want the nested path accepted", nested, clean, err)
	}
	if !resolvedInsideRoot(nested, string(filepath.Separator), false) {
		t.Fatal("resolvedInsideRoot rejected a descendant of /")
	}

	// Root-aware handling must not weaken containment for an ordinary root.
	s.root = probe
	if _, err := s.browsePath(filepath.Join(probe, "a", "..", "..", "escape"), true); err == nil {
		t.Fatal("browsePath accepted a '..' escape from an ordinary root")
	}
	outside := t.TempDir()
	jump := filepath.Join(probe, "jump")
	if err := os.Symlink(outside, jump); err != nil {
		t.Fatal(err)
	}
	if _, err := s.browsePath(filepath.Join(jump, "escape"), false); err == nil {
		t.Fatal("browsePath accepted a parent symlink outside an ordinary root")
	}
	if resolvedInsideRoot(filepath.Join(probe+"-sibling", "x"), probe, false) {
		t.Fatal("resolvedInsideRoot accepted a sibling sharing the root prefix")
	}
}

func TestUnderRootOrdinaryRoot(t *testing.T) {
	tests := []struct {
		name      string
		p, root   string
		allowRoot bool
		wantErr   bool
	}{
		{"child", "/export/sub", "/export", false, false},
		{"the root", "/export", "/export", true, false},
		{"sibling with shared prefix", "/exportx/y", "/export", true, true},
		{"outside", "/other", "/export", true, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := underRoot(tc.p, tc.root, tc.allowRoot)
			if (err != nil) != tc.wantErr {
				t.Errorf("underRoot(%q, %q, %v) = %v, wantErr=%v", tc.p, tc.root, tc.allowRoot, err, tc.wantErr)
			}
		})
	}
}
