package apply

import (
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// TestProcessPathFlagsNoRule is the counting input the apply and dry-run
// paths use: an object whose effective rule says NOTHING (a `{}` default that
// no rule ever replaces) is skipped with NoRule set, so run can keep it out
// of the "already correct" column. A rule that says anything -- a mode, an
// owner -- is a real constraint, and passing it earns the plain Skipped.
func TestProcessPathFlagsNoRule(t *testing.T) {
	s := loadSpec(t, `
protocol: posix
default: {}
rules:
  - match:
      type: file
    mode: "0644"
`)
	rec := &recordingTransport{attr: transport.Attr{Mode: 0o644}}

	// File, mode 0644 compared and satisfied: a real "already correct" skip.
	r := ProcessPath(rec, transport.Ref{Path: "/root/f1"}, false, s, Options{DryRun: true}, 0o644)
	if r.Error != nil {
		t.Fatalf("file: %v", r.Error)
	}
	if !r.Skipped || r.NoRule {
		t.Errorf("already-matching file: Skipped=%v NoRule=%v, want true/false", r.Skipped, r.NoRule)
	}

	// Directory: type: file matches nothing and default {} says nothing --
	// skipped without a comparison, which "already correct" would overstate.
	r = ProcessPath(rec, transport.Ref{Path: "/root/d1"}, true, s, Options{DryRun: true}, 0o755)
	if r.Error != nil {
		t.Fatalf("dir: %v", r.Error)
	}
	if !r.Skipped || !r.NoRule {
		t.Errorf("unconstrained dir: Skipped=%v NoRule=%v, want true/true", r.Skipped, r.NoRule)
	}

	// An owner-only posix rule IS a constraint (same predicate --validate
	// uses), so its skip is not a no-rule skip.
	s2 := loadSpec(t, `
protocol: posix
default:
  owner: "1000"
`)
	r = ProcessPath(rec, transport.Ref{Path: "/root/d1"}, true, s2, Options{DryRun: true}, 0o755)
	if r.Error != nil {
		t.Fatalf("owner-only dir: %v", r.Error)
	}
	if !r.Skipped || r.NoRule {
		t.Errorf("owner-only rule: Skipped=%v NoRule=%v, want true/false", r.Skipped, r.NoRule)
	}
}

// TestProcessPathFlagsNoRuleNFSv4: an nfsv4 object no rule reaches (an empty
// default is all it gets) is skipped with NoRule set; an object a real acl:
// rule covers is not.
func TestProcessPathFlagsNoRuleNFSv4(t *testing.T) {
	s := loadSpec(t, `
protocol: nfsv4
default: {}
rules:
  - match:
      type: directory
    acl:
      - "A::OWNER@:rwatTcCy"
`)
	rec := &recordingTransport{attr: transport.Attr{Mode: 0o644}}
	r := ProcessPath(rec, transport.Ref{Path: "/root/f1"}, false, s, Options{DryRun: true}, 0)
	if r.Error != nil {
		t.Fatalf("nfsv4 unconstrained: %v", r.Error)
	}
	if !r.Skipped || !r.NoRule {
		t.Errorf("nfsv4 unconstrained: Skipped=%v NoRule=%v, want true/true", r.Skipped, r.NoRule)
	}

	sAcl := loadSpec(t, `
protocol: nfsv4
default:
  acl:
    - "A::OWNER@:rwatTcCy"
`)
	if r := ProcessPath(rec, transport.Ref{Path: "/root/f1"}, false, sAcl, Options{DryRun: true}, 0); !r.Applied || r.Skipped {
		t.Errorf("nfsv4 acl rule on a dry run: %+v, want Applied", r)
	}
}
