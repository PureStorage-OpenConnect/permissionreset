package spec

import (
	"strings"
	"testing"
)

// root_slash_test.go pins root-relative matching when the run root is "/":
// an export whose root is the slash itself (a whole NFS export tree, the
// common SMB-over-NFS and qualification layout). The prefix logic builds
// root+"/" for containment, which for root "/" is "//" -- so relToRoot must
// treat "/" as a distinct case or every slash-pattern exclude and every
// match.path rule silently matches nothing under it.

func TestRelToRootSlashRoot(t *testing.T) {
	for _, tc := range []struct{ root, p, want string }{
		{"/", "/", ""},
		{"/", "/private", "private"},
		{"/", "/private/secret", "private/secret"},
		{"/", "/private/secret/deep/file.txt", "private/secret/deep/file.txt"},
		{"/", "//private/secret", "private/secret"}, // cleaned on the way in
	} {
		got, err := RelToRoot(tc.root, tc.p)
		if err != nil || got != tc.want {
			t.Errorf("RelToRoot(%q, %q) = %q, %v; want %q", tc.root, tc.p, got, err, tc.want)
		}
	}
	// A relative path is not under any root, "/" included.
	if _, err := RelToRoot("/", "private/secret"); err == nil {
		t.Error(`RelToRoot("/", "private/secret") = nil error, want a refusal`)
	}
	// The ordinary root still refuses a sibling that merely extends it.
	if _, err := RelToRoot("/export/data", "/export/dataset/x"); err == nil {
		t.Error("RelToRoot accepted a sibling of the root")
	}
}

func TestExcludeSlashRoot(t *testing.T) {
	e, err := NewExcluder("/", []string{"private/*", ".snapshot"})
	if err != nil {
		t.Fatal(err)
	}
	if !e.Match("/private/secret") {
		t.Error(`Match("/private/secret") = false with root "/", want true: "private/*" is relative to the root`)
	}
	if !e.Match("/private/x") {
		t.Error(`Match("/private/x") = false with root "/"`)
	}
	if e.Match("/other/private/x") {
		t.Error("private/* matched /other/private/x; the pattern is anchored at the root")
	}
	if !e.MatchOrUnder("/private/secret/deep/file") {
		t.Error("MatchOrUnder must catch descendants under the slash root")
	}
	if e.Match("/") {
		t.Error("the root itself must never be excluded")
	}
	// Base-name patterns are unaffected by the root's shape.
	if !e.Match("/a/b/.snapshot") {
		t.Error("base-name .snapshot must still match at any depth under /")
	}
}

func TestPathRuleSlashRoot(t *testing.T) {
	s := mustParseSpec(t, `
protocol: nfsv4
default:
  acl: ["A::OWNER@:rwaD"]
rules:
  - match: {type: directory, path: "private/secret"}
    acl: ["A::OWNER@:rxtncy"]
`)
	rel, err := RelToRoot("/", "/private/secret")
	if err != nil {
		t.Fatal(err)
	}
	r := s.MatchRule("/private/secret", rel, true)
	if r == nil || len(r.ACL) != 1 || r.ACL[0] != "A::OWNER@:rxtncy" {
		t.Errorf(`MatchRule("/private/secret", %q, dir) = %+v, want the private/secret rule`, rel, r)
	}
	otherRel, _ := RelToRoot("/", "/private/other")
	if r := s.MatchRule("/private/other", otherRel, true); r != nil {
		t.Errorf("the root /'s /private/other matched %+v; the rule names private/secret", r)
	}
	// A nested path under a deeper rule reaches the same rel form.
	if _, err := RelToRoot("/", "/private/secret/deep/file.txt"); err != nil {
		t.Errorf("RelToRoot with root \"/\" refused a nested path: %v", err)
	} else {
		rel, _ := RelToRoot("/", "/private/secret/deep/file.txt")
		if rel != "private/secret/deep/file.txt" {
			t.Errorf("rel = %q, want private/secret/deep/file.txt", rel)
		}
	}
	// relToRoot's own error text for a path outside the root is unchanged.
	if _, err := relToRoot("/", "relative/path"); err == nil || !strings.Contains(err.Error(), "not under root") {
		t.Errorf(`relToRoot("/", relative) = %v, want "not under root"`, err)
	}
}
