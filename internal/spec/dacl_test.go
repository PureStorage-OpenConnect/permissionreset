package spec

import (
	"strings"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs4acl"
)

// TestDACLRuleFlagsPresenceSensitive pins the *[]string distinction the
// dacl_flags: key exists for: the key absent is "keep the object's current
// flags word", an explicit empty list is "clear all three flags", and a set
// list is the word the operator named.
func TestDACLRuleFlagsPresenceSensitive(t *testing.T) {
	// Key absent, via YAML.
	s, err := Load(writeSpec(t, `
protocol: nfsv4
default:
  acl:
    - "A::OWNER@:rwaDxtTnNcCoy"
`))
	if err != nil {
		t.Fatal(err)
	}
	if flags, set := s.Default.DACLFlags(); set {
		t.Errorf("absent dacl_flags: DACLFlags() = (0x%x, true), want set=false", flags)
	}

	// Key absent, via a struct literal: same answer, no validation involved.
	var p RulePerms
	if _, set := p.DACLFlags(); set {
		t.Errorf("zero RulePerms: DACLFlags() set = true, want false")
	}

	// Explicit empty list: presence with a zero word.
	empty := []string{}
	if flags, set := (&RulePerms{DaclFlags: &empty}).DACLFlags(); !set || flags != 0 {
		t.Errorf("dacl_flags: []: DACLFlags() = (0x%x, %v), want (0x0, true)", flags, set)
	}

	// A set list: the named flags, no more.
	s, err = Load(writeSpec(t, `
protocol: nfsv4
default:
  acl:
    - "A::OWNER@:rwaDxtTnNcCoy"
  dacl_flags:
    - protected
    - defaulted
`))
	if err != nil {
		t.Fatal(err)
	}
	flags, set := s.Default.DACLFlags()
	if !set {
		t.Fatal("dacl_flags set: DACLFlags() set = false, want true")
	}
	want := uint32(nfs4acl.ACL4FlagProtected | nfs4acl.ACL4FlagDefaulted)
	if flags != want {
		t.Errorf("DACLFlags() = 0x%x, want 0x%x", flags, want)
	}
}

// TestDACLFlagsUnknownNameRejected covers the typo guard: a name that is not
// one of the three RFC 8881 flags is refused at load, so it cannot silently
// drop a bit from the written word.
func TestDACLFlagsUnknownNameRejected(t *testing.T) {
	_, err := Load(writeSpec(t, `
protocol: nfsv4
default:
  acl:
    - "A::OWNER@:rwaDxtTnNcCoy"
  dacl_flags:
    - protected
    - inheritable
`))
	if err == nil || !strings.Contains(err.Error(), "unknown dacl_flags name") {
		t.Fatalf("error = %v, want the unknown-name refusal", err)
	}
}

// TestDACLFlagsDuplicateRejected covers the duplicate guard: a repeated name
// is a spec mistake, not a stronger one.
func TestDACLFlagsDuplicateRejected(t *testing.T) {
	_, err := Load(writeSpec(t, `
protocol: nfsv4
default:
  acl:
    - "A::OWNER@:rwaDxtTnNcCoy"
  dacl_flags:
    - protected
    - protected
`))
	if err == nil || !strings.Contains(err.Error(), "duplicate dacl_flags name") {
		t.Fatalf("error = %v, want the duplicate-name refusal", err)
	}
}

// TestDACLFlagsRequiresACL covers the pairing rule: the flags word describes
// the ACL the rule writes, so a rule without acl: is refused.
func TestDACLFlagsRequiresACL(t *testing.T) {
	_, err := Load(writeSpec(t, `
protocol: nfsv4
default:
  dacl_flags:
    - protected
`))
	if err == nil || !strings.Contains(err.Error(), "dacl_flags requires acl:") {
		t.Fatalf("error = %v, want the requires-acl refusal", err)
	}
}

// TestDACLFlagsNotAllowedInPosixSpec covers the protocol boundary: posix mode
// bits carry no flags word, so the key is refused outside protocol nfsv4.
func TestDACLFlagsNotAllowedInPosixSpec(t *testing.T) {
	_, err := Load(writeSpec(t, `
protocol: posix
default:
  mode: "0664"
  dacl_flags:
    - protected
`))
	if err == nil || !strings.Contains(err.Error(), "only valid for protocol nfsv4") {
		t.Fatalf("error = %v, want the protocol refusal", err)
	}
}

// TestSpecUsesDACLFlags covers the run-layer helper: it answers true when any
// rule (default included) names the key, empty list included, and false
// otherwise.
func TestSpecUsesDACLFlags(t *testing.T) {
	s, err := Load(writeSpec(t, `
protocol: nfsv4
default:
  acl:
    - "A::OWNER@:rwaDxtTnNcCoy"
`))
	if err != nil {
		t.Fatal(err)
	}
	if s.UsesDACLFlags() {
		t.Error("no dacl_flags anywhere: UsesDACLFlags() = true, want false")
	}

	s, err = Load(writeSpec(t, `
protocol: nfsv4
default:
  acl:
    - "A::OWNER@:rwaDxtTnNcCoy"
rules:
  - match: {type: directory}
    acl:
      - "A:fd:OWNER@:rwaDxtTnNcCoy"
    dacl_flags: []
`))
	if err != nil {
		t.Fatal(err)
	}
	if !s.UsesDACLFlags() {
		t.Error("a rule sets dacl_flags: []: UsesDACLFlags() = false, want true")
	}
}

// TestDACLFlagsNullRejected: a null value for dacl_flags is not a legal
// spelling of anything. yaml.v3 decodes a null key value into the Go zero
// value without an error, which would make a bare `dacl_flags:` mean the same
// as the key absent; the spec refuses it instead, at the node level before
// the typed decode. Both spellings of null -- an empty value and an explicit
// tilde -- are refused.
func TestDACLFlagsNullRejected(t *testing.T) {
	for name, body := range map[string]string{
		"empty value": `
protocol: nfsv4
default:
  acl:
    - "A::OWNER@:rwaDxtTnNcCoy"
  dacl_flags:
`,
		"explicit tilde": `
protocol: nfsv4
default:
  acl:
    - "A::OWNER@:rwaDxtTnNcCoy"
  dacl_flags: ~
`,
		"explicit null": `
protocol: nfsv4
default:
  acl:
    - "A::OWNER@:rwaDxtTnNcCoy"
  dacl_flags: null
`,
	} {
		_, err := Load(writeSpec(t, body))
		if err == nil {
			t.Errorf("%s: accepted; want refusal", name)
			continue
		}
		if !strings.Contains(err.Error(), "dacl_flags: a null value is not a flag list") {
			t.Errorf("%s: unexpected error: %v", name, err)
		}
	}
}

// TestDACLFlagsNullElementRejected: a null inside the list is not a flag
// name, and yaml.v3 would decode it into the empty string without an error.
// The list form is refused element by element, with the position named.
func TestDACLFlagsNullElementRejected(t *testing.T) {
	for name, el := range map[string]string{
		"empty":     "",
		"tilde":     "~",
		"null word": "null",
	} {
		body := `
protocol: nfsv4
default:
  acl:
    - "A::OWNER@:rwaDxtTnNcCoy"
  dacl_flags:
    - protected
    - ` + el + `
`
		_, err := Load(writeSpec(t, body))
		if err == nil {
			t.Errorf("%s: accepted; want refusal", name)
			continue
		}
		if !strings.Contains(err.Error(), "dacl_flags: element 2 is null") {
			t.Errorf("%s: unexpected error: %v", name, err)
		}
	}
}

// TestDACLFlagsEmptyListStillLegal: the null guards must not take the explicit
// empty list with them. `dacl_flags: []` is the deliberate "clear the flags
// word" spelling and stays accepted.
func TestDACLFlagsEmptyListStillLegal(t *testing.T) {
	s, err := Load(writeSpec(t, `
protocol: nfsv4
default:
  acl:
    - "A::OWNER@:rwaDxtTnNcCoy"
  dacl_flags: []
`))
	if err != nil {
		t.Fatalf("dacl_flags: [] refused: %v", err)
	}
	if _, set := s.Default.DACLFlags(); !set {
		t.Fatal("dacl_flags: [] decoded as the key absent")
	}
}
