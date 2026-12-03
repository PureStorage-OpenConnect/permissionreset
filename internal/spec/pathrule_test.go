package spec

import (
	"strings"
	"testing"
)

// pathrule_test.go covers match.path at spec level: load-time validation,
// MatchRule's type/pattern/path AND, first-match order, the shadow refusal,
// and the smb-only case fold. pathglob_test.go covers the matcher itself.

func parseSpec(t *testing.T, y string) (*Spec, error) {
	t.Helper()
	return Parse([]byte(y), "test.yaml")
}

func mustParseSpec(t *testing.T, y string) *Spec {
	t.Helper()
	s, err := parseSpec(t, y)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSpecLoadRefusesBadPathPatterns(t *testing.T) {
	for _, y := range []string{
		"protocol: posix\ndefault: {mode: \"0644\"}\nrules:\n  - match: {path: \"a\\\\b\"}\n    mode: \"0600\"\n",
		"protocol: posix\ndefault: {mode: \"0644\"}\nrules:\n  - match: {path: \"/a\"}\n    mode: \"0600\"\n",
		"protocol: posix\ndefault: {mode: \"0644\"}\nrules:\n  - match: {path: \"a//b\"}\n    mode: \"0600\"\n",
		"protocol: posix\ndefault: {mode: \"0644\"}\nrules:\n  - match: {path: \"a/../b\"}\n    mode: \"0600\"\n",
		"protocol: posix\ndefault: {mode: \"0644\"}\nrules:\n  - match: {path: \"a**\"}\n    mode: \"0600\"\n",
		"protocol: posix\ndefault: {mode: \"0644\"}\nrules:\n  - match: {path: \"a[b\"}\n    mode: \"0600\"\n",
	} {
		s, err := parseSpec(t, y)
		if err == nil {
			t.Errorf("Parse(%q) = %+v, want a refusal", y, s)
			continue
		}
		if !strings.Contains(err.Error(), "rule[0]") {
			t.Errorf("Parse error = %q, want it to name rule[0]", err)
		}
	}
}

func TestSpecLoadRefusesTypoPathKey(t *testing.T) {
	// KnownFields(true) must keep rejecting a typo next to the new key.
	_, err := parseSpec(t, "protocol: posix\ndefault: {mode: \"0644\"}\nrules:\n  - match: {paht: \"Finance\"}\n    mode: \"0600\"\n")
	if err == nil {
		t.Fatal("a spec with match.paht parsed; KnownFields stopped rejecting typos")
	}
}

func TestMatchRulePathAndTypeAndPattern(t *testing.T) {
	s := mustParseSpec(t, `
protocol: nfsv4
default:
  acl: ["A::OWNER@:rwaD"]
rules:
  - match: {type: directory, path: "Finance/**"}
    mode: ""
    acl: ["A::OWNER@:rxtncy"]
  - match: {pattern: "*.pdf", path: "Finance/**"}
    acl: ["D::EVERYONE@:r"]
  - match: {path: "**"}
    acl: ["A:g:GROUP@:r"]
`)
	dirRule := s.MatchRule("/root/Finance", "Finance", true)
	if dirRule == nil || dirRule.ACL[0] != "A::OWNER@:rxtncy" {
		t.Errorf("Finance dir matched %+v, want the Finance/** rule", dirRule)
	}
	// type: directory keeps the file out of rule 0; pattern keeps it out of
	// rule 1; rule 2's "**" catches everything else.
	f := s.MatchRule("/root/Finance/x.txt", "Finance/x.txt", false)
	if f == nil || f.ACL[0] != "A:g:GROUP@:r" {
		t.Errorf("Finance/x.txt matched %+v, want the ** rule", f)
	}
	// path ANDs with pattern: the .pdf under Finance beats the ** rule.
	pdf := s.MatchRule("/root/Finance/q.pdf", "Finance/q.pdf", false)
	if pdf == nil || pdf.ACL[0] != "D::EVERYONE@:r" {
		t.Errorf("Finance/q.pdf matched %+v, want the pattern+path rule", pdf)
	}
	// The same name elsewhere falls to the ** rule: path is anchored.
	outside := s.MatchRule("/root/Legal/q.pdf", "Legal/q.pdf", false)
	if outside == nil || outside.ACL[0] != "A:g:GROUP@:r" {
		t.Errorf("Legal/q.pdf matched %+v, want the ** rule", outside)
	}
	// The root itself matches only a pattern that covers zero segments.
	root := s.MatchRule("/root", "", true)
	if root == nil || root.ACL[0] != "A:g:GROUP@:r" {
		t.Errorf("root matched %+v, want the ** rule", root)
	}
}

func TestMatchRuleFirstMatchOrderUnchanged(t *testing.T) {
	first := mustParseSpec(t, `
protocol: posix
default: {mode: "0644"}
rules:
  - match: {path: "Finance/*"}
    mode: "0600"
  - match: {path: "Finance/x"}
    mode: "0700"
`)
	if p := first.EffectivePerms("/r/Finance/x", "Finance/x", true); p.Mode != "0600" {
		t.Errorf("Finance/x mode = %q, want 0600: first match wins, not most specific", p.Mode)
	}
	ordered := mustParseSpec(t, `
protocol: posix
default: {mode: "0644"}
rules:
  - match: {path: "Finance/Payroll/**"}
    mode: "0700"
  - match: {path: "Finance/**"}
    mode: "0600"
`)
	if p := ordered.EffectivePerms("/r/Finance/Payroll/q", "Finance/Payroll/q", true); p.Mode != "0700" {
		t.Errorf("Payroll mode = %q, want 0700: the exception listed first applies", p.Mode)
	}
	if p := ordered.EffectivePerms("/r/Finance/j", "Finance/j", true); p.Mode != "0600" {
		t.Errorf("Finance/j mode = %q, want 0600", p.Mode)
	}
}

func TestSpecLoadRefusesShadowedRule(t *testing.T) {
	_, err := parseSpec(t, `
protocol: posix
default: {mode: "0644"}
rules:
  - match: {type: directory, path: "Finance/**"}
    mode: "0600"
  - match: {type: directory, path: "Finance/Payroll/**"}
    mode: "0700"
`)
	if err == nil {
		t.Fatal("a shadowed rule parsed")
	}
	for _, want := range []string{"rule[0]", "rule[1]", "move the more specific rule first"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("shadow error = %q, want it to name %q", err, want)
		}
	}
}

func TestSpecLoadShadowCheckAllows(t *testing.T) {
	for name, y := range map[string]string{
		// Later pattern rule: the earlier one having a pattern keeps it out of the check.
		"earlier has a pattern": "protocol: posix\ndefault: {mode: \"0644\"}\nrules:\n  - match: {path: \"Finance/**\", pattern: \"*.sh\"}\n    mode: \"0600\"\n  - match: {path: \"Finance/x\"}\n    mode: \"0700\"\n",
		// A file rule cannot shadow what only a directory rule selects later.
		"types differ": "protocol: posix\ndefault: {mode: \"0644\"}\nrules:\n  - match: {type: file, path: \"Finance/**\"}\n    mode: \"0600\"\n  - match: {type: directory, path: \"Finance/x\"}\n    mode: \"0700\"\n",
		// A glob in the later path is an ordinary overlap; first match decides.
		"glob overlap": "protocol: posix\ndefault: {mode: \"0644\"}\nrules:\n  - match: {path: \"Finance/**\"}\n    mode: \"0600\"\n  - match: {path: \"Finance/*/Payroll\"}\n    mode: \"0700\"\n",
		// A sibling subtree is not under the earlier literal prefix.
		"sibling subtree": "protocol: posix\ndefault: {mode: \"0644\"}\nrules:\n  - match: {path: \"Finance/**\"}\n    mode: \"0600\"\n  - match: {path: \"Legal/**\"}\n    mode: \"0700\"\n",
		// The correct order: the more specific rule first.
		"exception first": "protocol: posix\ndefault: {mode: \"0644\"}\nrules:\n  - match: {path: \"Finance/Payroll/**\"}\n    mode: \"0700\"\n  - match: {path: \"Finance/**\"}\n    mode: \"0600\"\n",
	} {
		if _, err := parseSpec(t, y); err != nil {
			t.Errorf("%s: Parse = %v, want nil", name, err)
		}
	}
}

func TestSpecLoadRefusesShadowUnderStarStar(t *testing.T) {
	// "**" is L/** with an empty L: it covers every later rule with no pattern.
	_, err := parseSpec(t, "protocol: posix\ndefault: {mode: \"0644\"}\nrules:\n  - match: {path: \"**\"}\n    mode: \"0600\"\n  - match: {path: \"Finance/x\"}\n    mode: \"0700\"\n")
	if err == nil || !strings.Contains(err.Error(), "shadowed") {
		t.Errorf("Parse = %v, want a shadow refusal for a rule under **", err)
	}
}

func TestMatchRulePathCaseByProtocol(t *testing.T) {
	yamlFor := func(proto string) string {
		return "protocol: " + proto + "\ndefault:\n  acl: [\"A::OWNER@:rwaD\"]\nrules:\n  - match: {path: \"finance/**\"}\n    acl: [\"A:g:GROUP@:r\"]\n"
	}
	// Struct literals: validate() refuses a loaded smb spec today, so the
	// case fold is exercised through MatchRule directly.
	nfs := &Spec{Protocol: "nfsv4", Rules: []Rule{{Match: RuleMatch{Path: "finance/**"}}}}
	if r := nfs.MatchRule("/r/Finance/x", "Finance/x", true); r != nil {
		t.Error("nfsv4: \"finance/**\" matched \"Finance/x\"; NFS names are case-sensitive")
	}
	smb := &Spec{Protocol: "smb", Rules: []Rule{{Match: RuleMatch{Path: "finance/**"}}}}
	if r := smb.MatchRule("/r/Finance/x", "Finance/x", true); r == nil {
		t.Error("smb: \"finance/**\" did not match \"Finance/x\"; SMB names fold case")
	}
	if r := smb.MatchRule("/r/FINANCE/Payroll", "FINANCE/Payroll", true); r == nil {
		t.Error("smb: \"finance/**\" did not match \"FINANCE/Payroll\"")
	}
	if _, err := parseSpec(t, yamlFor("nfsv4")); err != nil {
		t.Errorf("nfsv4 path spec: %v", err)
	}
}

func TestHasPathRules(t *testing.T) {
	if mustParseSpec(t, "protocol: posix\ndefault: {mode: \"0644\"}\n").HasPathRules() {
		t.Error("spec without path: HasPathRules = true")
	}
	if !mustParseSpec(t, "protocol: posix\ndefault: {mode: \"0644\"}\nrules:\n  - match: {path: \"**\"}\n    mode: \"0600\"\n").HasPathRules() {
		t.Error("spec with a path rule: HasPathRules = false")
	}
}

func TestRelToRoot(t *testing.T) {
	for _, tc := range []struct {
		root, path, want string
	}{
		{"/data", "/data", ""},
		{"/data", "/data/Finance", "Finance"},
		{"/data", "/data/Finance/Payroll", "Finance/Payroll"},
		{"/mnt/fs/x", "/mnt/fs/x/a", "a"},
	} {
		got, err := RelToRoot(tc.root, tc.path)
		if err != nil || got != tc.want {
			t.Errorf("RelToRoot(%q, %q) = %q, %v; want %q", tc.root, tc.path, got, err, tc.want)
		}
	}
	if _, err := RelToRoot("/data", "/elsewhere/x"); err == nil {
		t.Error("RelToRoot outside the root = nil error, want a refusal")
	}
}

// The rule-pair requirement behind the docs warning: with only a
// type: directory exception, a file under the exception matches no exception
// rule and falls to later rules or the default; the file rule on the same
// path is what selects it.
func TestMatchRulePairSelectsFilesUnderAnException(t *testing.T) {
	s := mustParseSpec(t, `
protocol: posix
default: {mode: "0644"}
rules:
  - match: {type: directory, path: "Finance/Payroll/**"}
    mode: "0711"
  - match: {type: file, path: "Finance/Payroll/**"}
    mode: "0600"
`)
	if p := s.EffectivePerms("/r/Finance/Payroll/pay.txt", "Finance/Payroll/pay.txt", false); p.Mode != "0600" {
		t.Errorf("pay.txt mode = %q, want the exception's file rule 0600", p.Mode)
	}
	if p := s.EffectivePerms("/r/Finance/Payroll", "Finance/Payroll", true); p.Mode != "0711" {
		t.Errorf("Payroll mode = %q, want the exception's directory rule 0711", p.Mode)
	}

	dirOnly := mustParseSpec(t, `
protocol: posix
default: {mode: "0644"}
rules:
  - match: {type: directory, path: "Finance/Payroll/**"}
    mode: "0711"
`)
	if p := dirOnly.EffectivePerms("/r/Finance/Payroll/pay.txt", "Finance/Payroll/pay.txt", false); p.Mode != "0644" {
		t.Errorf("pay.txt mode = %q, want the default 0644: a directory-only rule skips files (the trap)", p.Mode)
	}
}
