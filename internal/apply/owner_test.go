package apply

import (
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/spec"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// ownerRead is one OwnerReader result the fake returns.
type ownerRead struct {
	uid int64
	gid int64
	err error
}

// fakeOwnerTransport is a transport that implements transport.OwnerReader and
// counts the reads, so a test can prove a rule naming neither owner nor group
// never asks the transport for ids.
type fakeOwnerTransport struct {
	transport.Transport
	mu    sync.Mutex
	read  ownerRead
	calls int
}

func (f *fakeOwnerTransport) Owner(ref transport.Ref) (int64, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.read.uid, f.read.gid, f.read.err
}

// recordingTransport does not implement OwnerReader, which is exactly what
// TestValidateOwnershipTransportWithoutOwnerReaderRefuses pins: the refusal
// must come from the missing interface, not from a silent pass.

func TestValidateOwnershipThroughTransport(t *testing.T) {
	tests := []struct {
		name  string
		perms spec.RulePerms
		read  ownerRead
		want  string
	}{
		{
			name:  "both match",
			perms: spec.RulePerms{Owner: "1000", Group: "1001"},
			read:  ownerRead{uid: 1000, gid: 1001},
			want:  "",
		},
		{
			name:  "owner mismatches",
			perms: spec.RulePerms{Owner: "1000", Group: "1001"},
			read:  ownerRead{uid: 0, gid: 1001},
			want:  "uid=0 want=1000",
		},
		{
			name:  "group mismatches",
			perms: spec.RulePerms{Owner: "1000", Group: "1001"},
			read:  ownerRead{uid: 1000, gid: 0},
			want:  "gid=0 want=1001",
		},
		{
			name:  "both mismatch",
			perms: spec.RulePerms{Owner: "1000", Group: "1001"},
			read:  ownerRead{uid: 5, gid: 6},
			want:  "uid=5 want=1000, gid=6 want=1001",
		},
		{
			name:  "owner only compared when named",
			perms: spec.RulePerms{Owner: "1000"},
			read:  ownerRead{uid: 1000, gid: 999999},
			want:  "",
		},
		{
			name:  "group only compared when named",
			perms: spec.RulePerms{Group: "1001"},
			read:  ownerRead{uid: 999999, gid: 1001},
			want:  "",
		},
		// The -1 sentinel (transport.OwnerReader): the server reported a
		// name for that field, not a numeric id. A requested -1 must never
		// print as a numeric comparison over the sentinel.
		{
			name:  "requested owner is a name on the server",
			perms: spec.RulePerms{Owner: "1000"},
			read:  ownerRead{uid: -1, gid: 1001},
			want:  "owner/group read: server returned a name for owner, not a numeric id",
		},
		{
			name:  "requested group is a name on the server",
			perms: spec.RulePerms{Group: "1001"},
			read:  ownerRead{uid: 1000, gid: -1},
			want:  "owner/group read: server returned a name for group, not a numeric id",
		},
		{
			name:  "both requested both names",
			perms: spec.RulePerms{Owner: "1000", Group: "1001"},
			read:  ownerRead{uid: -1, gid: -1},
			want:  "owner/group read: server returned names for owner and group, not numeric ids",
		},
		{
			// The finding this guards: group "staff@example.com" on an
			// export without id mapping must not sink an owner-only rule.
			name:  "name-valued group ignored when rule names only owner",
			perms: spec.RulePerms{Owner: "1000"},
			read:  ownerRead{uid: 1000, gid: -1},
			want:  "",
		},
		{
			name:  "name-valued owner ignored when rule names only group",
			perms: spec.RulePerms{Group: "1001"},
			read:  ownerRead{uid: -1, gid: 1001},
			want:  "",
		},
		{
			name:  "numeric field still compares beside a name-valued one",
			perms: spec.RulePerms{Owner: "1000", Group: "1001"},
			read:  ownerRead{uid: 5, gid: -1},
			want:  "owner/group read: server returned a name for group, not a numeric id, uid=5 want=1000",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ft := &fakeOwnerTransport{read: tt.read}
			got := validateOwnership(ft, transport.Ref{Path: "/obj"}, &tt.perms)
			if got != tt.want {
				t.Errorf("validateOwnership = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestValidateOwnershipNoOwnerGroupSkipsRead pins that a rule naming neither
// owner nor group never asks the transport for ids at all: the check is
// vacuous there, and a read it does not need is a round trip it does not need.
func TestValidateOwnershipNoOwnerGroupSkipsRead(t *testing.T) {
	ft := &fakeOwnerTransport{}
	if got := validateOwnership(ft, transport.Ref{Path: "/obj"}, &spec.RulePerms{}); got != "" {
		t.Errorf("validateOwnership without owner/group = %q, want \"\"", got)
	}
	ft.mu.Lock()
	calls := ft.calls
	ft.mu.Unlock()
	if calls != 0 {
		t.Errorf("Owner called %d times for a rule naming neither owner nor group, want 0", calls)
	}
}

// TestValidateOwnershipTransportWithoutOwnerReaderRefuses pins the seam the
// old !unix build carried as a whole-file twin: a transport that cannot read
// owner and group is refused as a mismatch, never silently passed -- a spec
// naming owner/group that validates green without the ids being read is a run
// reporting success over objects it never checked.
func TestValidateOwnershipTransportWithoutOwnerReaderRefuses(t *testing.T) {
	// recordingTransport satisfies Transport but not transport.OwnerReader.
	var t0 transport.Transport = &recordingTransport{}
	if _, ok := t0.(transport.OwnerReader); ok {
		t.Fatal("recordingTransport implements OwnerReader; the refusal test needs one that does not")
	}
	got := validateOwnership(t0, transport.Ref{Path: "/obj"}, &spec.RulePerms{Owner: "jdoe"})
	if got == "" || !strings.Contains(got, "owner/group validation: this transport cannot read owner and group") {
		t.Errorf("validateOwnership without OwnerReader = %q, want the transport refusal", got)
	}
	// A spec without owner/group still validates identically, as the old
	// !unix build's vacuous twin did.
	if got := validateOwnership(t0, transport.Ref{Path: "/obj"}, &spec.RulePerms{}); got != "" {
		t.Errorf("validateOwnership without owner/group = %q, want \"\"", got)
	}
}

// TestValidateOwnershipReadFailureReported pins that a failed read surfaces as
// a mismatch detail carrying the transport's error, not as a silent pass and
// not as a panic.
func TestValidateOwnershipReadFailureReported(t *testing.T) {
	ft := &fakeOwnerTransport{read: ownerRead{err: fmt.Errorf("nfs41: get owner /obj: GETATTR result status %s (%d)", "NFS4ERR_STALE", 10026)}}
	got := validateOwnership(ft, transport.Ref{Path: "/obj"}, &spec.RulePerms{Owner: "1000"})
	if !strings.HasPrefix(got, "owner/group read: ") {
		t.Fatalf("validateOwnership read failure = %q, want it prefixed \"owner/group read: \"", got)
	}
	if !strings.Contains(got, "NFS4ERR_STALE") {
		t.Errorf("validateOwnership read failure = %q, want it to carry the transport's error", got)
	}
}
