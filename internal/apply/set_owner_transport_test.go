package apply

import (
	"strings"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// --set-owner over the userspace transport must work from the spec alone:
// numeric ids bypass the local directory entirely (strconv, not NSS), so a
// Windows or macOS client sends exactly the ids the operator wrote. A name
// that cannot be resolved says so, and the message points at the numeric
// form -- the operator's alternative that never needs the local directory.

// TestSetOwnerNumericIDsGoToTransportWithoutLocalLookup: ids no local
// directory is likely to know, delivered to the transport untouched. Had a
// lookup been attempted on this host's NSS, the test would fail before
// reaching Chown.
func TestSetOwnerNumericIDsGoToTransportWithoutLocalLookup(t *testing.T) {
	rec := &recordingTransport{attr: transport.Attr{Mode: 0o644}}
	s := loadSpec(t, `
protocol: posix
default:
  owner: "424242"
  group: "424243"
`)
	r := ProcessPath(rec, transport.Ref{Path: "/set-owner-numeric"}, false, s, Options{SetOwner: true}, 0)
	if r.Error != nil {
		t.Fatalf("numeric owner/group must not need a local lookup: %v", r.Error)
	}
	if len(rec.chownCalls) != 1 {
		t.Fatalf("chown calls = %v, want exactly one", rec.chownCalls)
	}
	call := rec.chownCalls[0]
	if call.uid != 424242 || call.gid != 424243 {
		t.Errorf("chown(uid=%d, gid=%d), want (424242, 424243)", call.uid, call.gid)
	}
	if call.ref.Path != "/set-owner-numeric" {
		t.Errorf("chown path = %q", call.ref.Path)
	}
	for _, op := range rec.opOrder {
		if op == "chmod" {
			t.Error("a rule with no mode must not chmod; owner-only rules still apply through --set-owner")
		}
	}
}

// TestSetOwnerUnresolvableNameRefusesWithTheNumericHint: the failure a name
// lookup can hit (no NSS on the client, principal only known to the array)
// must name the user that failed AND tell the operator numeric ids skip the
// lookup. That message is the whole interface on a platform without the
// directory.
func TestSetOwnerUnresolvableNameRefusesWithTheNumericHint(t *testing.T) {
	rec := &recordingTransport{attr: transport.Attr{Mode: 0o644}}
	const ghost = "nosuchuser-zqx9"
	s := loadSpec(t, `
protocol: posix
default:
  owner: "`+ghost+`"
`)
	r := ProcessPath(rec, transport.Ref{Path: "/set-owner-name"}, false, s, Options{SetOwner: true}, 0)
	if r.Error == nil {
		t.Fatalf("an unresolvable owner name must fail, not be dropped")
	}
	msg := r.Error.Error()
	if !strings.Contains(msg, `lookup user "`+ghost+`"`) {
		t.Errorf("error %q must name the user that failed to resolve", msg)
	}
	if !strings.Contains(msg, "numeric uid needs no local directory") {
		t.Errorf("error %q must carry the numeric-id hint", msg)
	}
	if len(rec.chownCalls) != 0 {
		t.Errorf("a failed resolve must not reach Chown: %v", rec.chownCalls)
	}
}

// TestSetOwnerGroupUnresolvableNameRefusesWithTheNumericHint is the group
// twin: the hint text differs (gid), and a bad group must not silently
// become "leave the group alone".
func TestSetOwnerGroupUnresolvableNameRefusesWithTheNumericHint(t *testing.T) {
	rec := &recordingTransport{attr: transport.Attr{Mode: 0o644}}
	const ghost = "nosuchgroup-zqx9"
	s := loadSpec(t, `
protocol: posix
default:
  group: "`+ghost+`"
`)
	r := ProcessPath(rec, transport.Ref{Path: "/set-owner-group"}, false, s, Options{SetOwner: true}, 0)
	if r.Error == nil {
		t.Fatal("an unresolvable group name must fail")
	}
	msg := r.Error.Error()
	if !strings.Contains(msg, `lookup group "`+ghost+`"`) || !strings.Contains(msg, "numeric gid needs no local directory") {
		t.Errorf("error %q must name the group and carry the gid hint", msg)
	}
}
