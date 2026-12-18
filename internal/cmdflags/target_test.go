package cmdflags

import (
	"errors"
	"testing"
)

// TestTargetForUserspaceEmptyExportIsServerRoot: an EMPTY export is "/" to
// the transport -- nfs41.normalizeConfig defaults it there -- so target "/"
// with no export named IS the whole-server case and must be refused. Before
// this rule the guard compared "/" against path.Clean("") == "." and passed
// it, and the scan/preview/apply then walked the entire server.
func TestTargetForUserspaceEmptyExportIsServerRoot(t *testing.T) {
	if _, err := TargetForUserspace("/", ""); !errors.Is(err, ErrServerRootExport) {
		t.Errorf("TargetForUserspace(\"/\", \"\") = %v, want the whole-server refusal (nfs41 defaults an empty export to \"/\")", err)
	}
	// The spelled forms of the same server root are refused too.
	for _, export := range []string{"", "/", "//", "/."} {
		if _, err := TargetForUserspace("/", export); !errors.Is(err, ErrServerRootExport) {
			t.Errorf("TargetForUserspace(\"/\", %q) = %v, want ErrServerRootExport", export, err)
		}
	}
}

// TestTargetForUserspaceEmptyExportAllowsSubfolder: the empty-export rule
// narrows nothing else -- a real folder under an unnamed export still passes
// (containment is the transport's check, as the doc comment states).
func TestTargetForUserspaceEmptyExportAllowsSubfolder(t *testing.T) {
	got, err := TargetForUserspace("/data/team", "")
	if err != nil {
		t.Fatalf("TargetForUserspace(\"/data/team\", \"\") = %v, want a pass", err)
	}
	if got != "/data/team" {
		t.Errorf("clean target = %q, want %q", got, "/data/team")
	}
	if _, err := TargetForUserspace("/x", "/"); err != nil {
		t.Errorf("target /x under export / = %v, want a pass (only bare / is the whole-server case)", err)
	}
}
