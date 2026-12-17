package apply

import (
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/spec"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// TestValidatePathFlagsNoConstraint pins the counting input the validate loop
// uses: an object whose effective rule says NOTHING (a `{}` default that no
// rule ever replaces) is reported NoConstraint so run.Scan-style tallies can
// keep it out of the match column. A rule that says anything -- a mode, an
// owner -- is a real comparison even when it passes.

func TestValidatePathFlagsNoConstraint(t *testing.T) {
	s := loadSpec(t, `
protocol: posix
default: {}
rules:
  - match:
      type: directory
    mode: "0755"
`)
	rec := &recordingTransport{attr: transport.Attr{Mode: 0o644}}

	// File: no rule matches (type: directory only), default {} says nothing.
	r := ValidatePath(rec, transport.Ref{Path: "/root/f1"}, false, s, 0o644, nil, nil, "")
	if r.Error != nil {
		t.Fatalf("validate file: %v", r.Error)
	}
	if !r.Matches || !r.NoConstraint {
		t.Errorf("unconstrained file: Matches=%v NoConstraint=%v, want true/true", r.Matches, r.NoConstraint)
	}

	// Directory: mode 0755 compared and satisfied -- a real comparison.
	r = ValidatePath(rec, transport.Ref{Path: "/root/d1"}, true, s, 0o755, nil, nil, "")
	if r.Error != nil {
		t.Fatalf("validate dir: %v", r.Error)
	}
	if !r.Matches || r.NoConstraint {
		t.Errorf("constrained dir: Matches=%v NoConstraint=%v, want true/false", r.Matches, r.NoConstraint)
	}
}

func TestValidatePathOwnerOnlyIsAConstraint(t *testing.T) {
	// owner-only posix rule: validateOwnership asks the transport, which does
	// not implement OwnerReader here -- a real (failed) comparison, and
	// mismatch detail, not a free pass.
	s := loadSpec(t, `
protocol: posix
default:
  owner: "1000"
`)
	rec := &recordingTransport{attr: transport.Attr{Mode: 0o644}}
	r := ValidatePath(rec, transport.Ref{Path: "/root/f1"}, false, s, 0o644, nil, nil, "")
	if r.Matches || r.NoConstraint {
		t.Errorf("owner-only rule must be a constraint: Matches=%v NoConstraint=%v", r.Matches, r.NoConstraint)
	}
}

// TestHasConstraintTable is the predicate directly, including the NFSv4
// shapes: KeepDACL (any sacl: key) is a constraint, an empty perms is not,
// and an acl: rule always is.
func TestHasConstraintTable(t *testing.T) {
	emptySacl := []string{}
	tests := []struct {
		name  string
		perms spec.RulePerms
		want  bool
	}{
		{"empty", spec.RulePerms{}, false},
		{"mode", spec.RulePerms{Mode: "0644"}, true},
		{"owner", spec.RulePerms{Owner: "1000"}, true},
		{"group", spec.RulePerms{Group: "1000"}, true},
		{"sacl empty list keeps nothing? no -- says no audit entries", spec.RulePerms{Sacl: &emptySacl}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.perms
			if got := hasConstraint(&p); got != tc.want {
				t.Errorf("hasConstraint(%+v) = %v, want %v", tc.perms, got, tc.want)
			}
		})
	}

	// An acl: rule via a loaded spec has EncodedACL bytes and constrains.
	s := loadSpec(t, `
protocol: nfsv4
default:
  acl:
    - "A::OWNER@:rwatTcCy"
`)
	if !hasConstraint(&s.Default) {
		t.Error("an acl: rule must be a constraint")
	}
}
