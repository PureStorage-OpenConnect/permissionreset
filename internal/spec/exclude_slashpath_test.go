package spec

import (
	"strings"
	"testing"
)

// exclude_slashpath_test.go pins the SERVER path semantics of the exclude
// matcher and the path rules: every path a run enumerates is slash-separated
// whatever the client OS, so these tests exercise the `path`-package behavior
// with a server-shaped root ("/export/data") and assert the results from any
// platform. On a host where filepath.Clean would have rewritten separators or
// anchors differently (Windows), the old code produced backslash separators
// and base-name misclassification; these assertions fail there and pass on
// every platform now that the matcher uses slash paths exclusively.

func TestExcludeServerPathsUseSlashSemantics(t *testing.T) {
	const root = "/export/data"

	t.Run("slash pattern is a path glob, not a base-name glob", func(t *testing.T) {
		e, err := NewExcluder(root, []string{"logs/*.gz"})
		if err != nil {
			t.Fatal(err)
		}
		if !e.Match(root + "/logs/old.gz") {
			t.Error("Match(/export/data/logs/old.gz) = false, want true")
		}
		// The Windows failure mode: with host separators the pattern became
		// "logs\\*.gz" and fell into the base-name bucket, matching any
		// *.gz anywhere -- so this asserted MATCH would have failed there.
		if e.Match(root + "/else/old.gz") {
			t.Error("slash pattern matched a base name at another depth; it must be anchored at the root")
		}
		if e.Match(root + "/logs/deep/old.gz") {
			t.Error("path.Match wildcards must not cross a separator")
		}
	})

	t.Run("private/* excludes the children of the root's private, not elsewhere", func(t *testing.T) {
		e, err := NewExcluder(root, []string{"private/*"})
		if err != nil {
			t.Fatal(err)
		}
		if !e.Match(root + "/private/x") {
			t.Error("Match(/export/data/private/x) = false, want true (child of the root's private)")
		}
		if e.Match(root + "/other/private/x") {
			t.Error("private/* matched /export/data/other/private/x; the pattern is anchored at the root")
		}
		if !e.MatchOrUnder(root + "/private/x/keep") {
			t.Error("MatchOrUnder must catch the descendants of an excluded child")
		}
		if e.MatchOrUnder(root + "/other/private/x") {
			t.Error("MatchOrUnder matched under /export/data/other/private; anchored, not at any depth")
		}
	})

	t.Run("** as a whole segment", func(t *testing.T) {
		s := mustParseSpec(t, `
protocol: nfsv4
default:
  acl: ["A::OWNER@:rwaD"]
rules:
  - match: {path: "Finance/**"}
    acl: ["A::OWNER@:rxtncy"]
`)
		for _, rel := range []string{"Finance", "Finance/Payroll", "Finance/Payroll/q.pdf"} {
			if r := s.MatchRule(root+"/data/"+rel, rel, true); r == nil || len(r.ACL) != 1 || r.ACL[0] != "A::OWNER@:rxtncy" {
				t.Errorf("rel %q did not match Finance/**; rel is the slash form of the server path", rel)
			}
		}
		if r := s.MatchRule(root+"/data/Legal", "Legal", true); r != nil {
			t.Error("Legal matched Finance/**; the glob is anchored at the root")
		}
	})

	t.Run("trailing slash on the root is cleaned away", func(t *testing.T) {
		e, err := NewExcluder(root+"/", []string{"logs/*.gz"})
		if err != nil {
			t.Fatal(err)
		}
		if e.Match(root) {
			t.Error("the root itself must never be excluded (trailing slash cleaned from it first)")
		}
		if !e.Match(root + "/logs/old.gz") {
			t.Error("root given with a trailing slash must still anchor the pattern")
		}
	})

	t.Run("trailing slash on a matched path is cleaned away", func(t *testing.T) {
		e, err := NewExcluder(root, []string{"archive"})
		if err != nil {
			t.Fatal(err)
		}
		if !e.Match(root + "/archive/") {
			t.Error("Match(/export/data/archive/) = false, want true: the path is cleaned before matching")
		}
		if !e.MatchOrUnder(root + "/archive/deep/file") {
			t.Error("MatchOrUnder must treat the trailing-slash form as the same directory")
		}
	})

	t.Run("ExcludeRoot anchoring for slash excludes", func(t *testing.T) {
		// The run's ExcludeRoot may differ from the walk root (a partition's
		// manifest root): the pattern is relative to the root the Excluder is
		// compiled with, and paths outside it never match.
		e, err := NewExcluder(root+"/deploy", []string{"logs/*.gz", "*.tmp"})
		if err != nil {
			t.Fatal(err)
		}
		if !e.Match(root + "/deploy/logs/old.gz") {
			t.Error("pattern anchored at /export/data/deploy did not match its own logs/old.gz")
		}
		if e.Match(root + "/other/logs/old.gz") {
			t.Error("a path under a different root matched; excludes are anchored at ExcludeRoot")
		}
		// A base-name glob still matches at any depth under the anchor.
		if !e.Match(root + "/deploy/a/b/c.tmp") {
			t.Error("base-name glob must match at any depth under the anchor")
		}
	})
}

func TestPathRuleServerPathsUseSlashSemantics(t *testing.T) {
	const root = "/export/data"
	s := mustParseSpec(t, `
protocol: nfsv4
default:
  acl: ["A::OWNER@:rwaD"]
rules:
  - match: {type: directory, path: "Finance/Payroll/**"}
    acl: ["A::OWNER@:rwaDxtncy"]
  - match: {path: "Finance/**"}
    acl: ["A::OWNER@:rxtncy"]
`)
	// rel is the server path relative to the run root, slash-separated, ""
	// for the root itself -- on every client OS. MatchRule's own path
	// argument is the enumerated form; both are slash paths here.
	if r := s.MatchRule(root+"/Finance/Payroll", "Finance/Payroll", true); r == nil || len(r.ACL) != 1 || r.ACL[0] != "A::OWNER@:rwaDxtncy" {
		t.Errorf("Payroll dir matched %+v, want the Finance/Payroll/** exception rule", r)
	}
	if r := s.MatchRule(root+"/Finance/TR", "Finance/TR", true); r == nil || len(r.ACL) != 1 || r.ACL[0] != "A::OWNER@:rxtncy" {
		t.Errorf("Finance/TR matched %+v, want the Finance/** rule", r)
	}
	if r := s.MatchRule(root+"/Legal", "Legal", true); r != nil {
		t.Error("Legal matched a Finance rule; path rules are anchored at the run root")
	}
	if r := s.MatchRule(root, "", true); r != nil {
		t.Errorf("the root itself matched %+v; only a pattern covering zero segments may match rel \"\"", r)
	}

	// RelToRoot produces that rel form from slash paths, refusing a path
	// outside the root, on every platform.
	for _, tc := range []struct{ root, p, want string }{
		{root, root, ""},
		{root, root + "/Finance", "Finance"},
		{root, root + "/Finance/Payroll/q.pdf", "Finance/Payroll/q.pdf"},
	} {
		got, err := RelToRoot(tc.root, tc.p)
		if err != nil || got != tc.want {
			t.Errorf("RelToRoot(%q, %q) = %q, %v; want %q", tc.root, tc.p, got, err, tc.want)
		}
	}
	if _, err := RelToRoot(root, root+"/../outside"); err == nil {
		t.Error("RelToRoot .. escape = nil error, want a refusal")
	}
	if _, err := RelToRoot(root, "/elsewhere/x"); err == nil {
		t.Error("RelToRoot outside the root = nil error, want a refusal")
	}
	if !strings.Contains(func() string { _, err := RelToRoot(root, "/elsewhere/x"); return err.Error() }(), "not under the run root") {
		t.Error("the outside-the-root error must name the condition")
	}
}
