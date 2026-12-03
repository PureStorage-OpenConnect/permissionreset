package apply

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// pathrule_test.go is match.path through the apply path: EffectivePerms
// selected with Options.MatchRoot as the run root, per the design's
// folder-vs-children rule (a rule matching "Finance" touches the folder only;
// "Finance/**" touches it and every descendant).

func TestProcessPathAppliesPathRulesRelativeToMatchRoot(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"Finance/Payroll", "Finance/TR", "Legal"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o777); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"Finance/Payroll/pay.txt", "Finance/readme.txt", "top.txt"} {
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(f)), []byte("x"), 0o666); err != nil {
			t.Fatal(err)
		}
	}
	// The departments shape (docs/spec-guide.md "Path rules"): each subtree
	// exception is a directory rule plus a file rule on the same path, so a
	// file under the exception selects the exception's file rule instead of
	// falling to the baseline -- a directory-only rule would leave it there.
	s := loadSpec(t, `
protocol: posix
default:
  mode: "0644"
rules:
  - match: {type: directory, path: "Finance/Payroll/**"}
    mode: "0711"
  - match: {type: file, path: "Finance/Payroll/**"}
    mode: "0600"
  - match: {type: directory, path: "Finance/**"}
    mode: "0700"
  - match: {type: file}
    mode: "0640"
`)
	opts := Options{MatchRoot: root}
	chmod := func(rel string, isDir bool, want uint32) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(rel))
		r := ProcessPath(kernelTransport(t), transport.Ref{Path: p}, isDir, s, opts, 0)
		if r.Error != nil {
			t.Fatalf("%s: %v", rel, r.Error)
		}
		if !r.Applied {
			t.Fatalf("%s: not applied (%+v)", rel, r)
		}
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if got := uint32(fi.Mode().Perm()); got != want {
			t.Errorf("%s mode = 0%o, want 0%o", rel, got, want)
		}
	}
	chmod("Finance/Payroll", true, 0o711) // the exception listed first wins
	chmod("Finance/TR", true, 0o700)      // under Finance/** but not the exception
	chmod("Finance", true, 0o700)         // Finance/** covers the folder itself
	chmod("Legal", true, 0o644)           // outside every path rule: the default
	// Files: path ANDs with type, so pay.txt matches the exception's file
	// rule -- not its directory rule -- and a file outside every path rule
	// takes the baseline file rule.
	chmod("Finance/Payroll/pay.txt", false, 0o600)
	chmod("Finance/readme.txt", false, 0o640)
	chmod("top.txt", false, 0o640)
}

func TestProcessPathRefusesPathRulesWithoutMatchRoot(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "Finance")
	if err := os.Mkdir(p, 0o777); err != nil {
		t.Fatal(err)
	}
	s := loadSpec(t, `
protocol: posix
default:
  mode: "0644"
rules:
  - match: {type: directory, path: "Finance/**"}
    mode: "0700"
`)
	r := ProcessPath(kernelTransport(t), transport.Ref{Path: p}, true, s, Options{}, 0)
	if r.Error == nil {
		t.Fatal("ProcessPath without a MatchRoot applied a path-rule spec; it must refuse")
	}
	if !strings.Contains(r.Error.Error(), "match.path") {
		t.Errorf("error = %q, want it to name match.path", r.Error)
	}
	// The same spec through the validate path refuses too, naming the same key.
	v := ValidatePath(kernelTransport(t), transport.Ref{Path: p}, true, s, 0, nil, nil, "")
	if v.Error == nil || !strings.Contains(v.Error.Error(), "match.path") {
		t.Errorf("ValidatePath error = %v, want a match.path refusal", v.Error)
	}
}
