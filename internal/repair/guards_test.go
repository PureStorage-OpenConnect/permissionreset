package repair

import (
	"errors"
	"strings"
	"testing"
)

// okSpec is the ACL-only baseline the guard tests mutate one key at a time.
const okSpec = "protocol: nfsv4\ndefault:\n  acl:\n    - \"A::EVERYONE@:rxtncy\"\nrules:\n"

// TestCheckRequestPassesCleanRequest: a named absolute folder under a
// different export, with an ACL-only spec, is refused by nothing here.
func TestCheckRequestPassesCleanRequest(t *testing.T) {
	err := checkRequest(Request{Root: "/data/team", Export: "/data", Spec: mustParseSpec(t, okSpec)}, mustParseSpec(t, okSpec))
	if err != nil {
		t.Fatalf("clean request refused: %v", err)
	}
}

// TestCheckRequestRoots pins the root guards, including the ordering contract:
// the server root (/ under /) is refused even with WholeExport set, while a
// folder that merely IS its export needs the confirmation.
func TestCheckRequestRoots(t *testing.T) {
	sp := mustParseSpec(t, okSpec)
	cases := []struct {
		name    string
		req     Request
		wantErr error
		plain   string // "" = any non-empty Plain
	}{
		{"empty", Request{Root: ""}, ErrEmptyRoot, "choose the folder to repair"},
		{"relative", Request{Root: "data"}, ErrRootNotAbsolute, ""},
		{"windows host path", Request{Root: `C:\data`}, ErrRootNotAbsolute, ""},
		{"server root, unconfirmed", Request{Root: "/", Export: "/"}, ErrWholeServerRoot, ""},
		{"server root, confirmed", Request{Root: "/", Export: "/", WholeExport: true}, ErrWholeServerRoot, ""},
		{"export root, unconfirmed", Request{Root: "/data", Export: "/data"}, ErrWholeExportUnconfirmed, "repairing the whole export needs its own confirmation"},
		{"export root via trailing slash, unconfirmed", Request{Root: "/data/", Export: "/data"}, ErrWholeExportUnconfirmed, ""},
		{"export root via dot segment, unconfirmed", Request{Root: "/data/sub/..", Export: "/data"}, ErrWholeExportUnconfirmed, ""},
		{"export root, confirmed", Request{Root: "/data", Export: "/data", WholeExport: true}, nil, ""},
		{"subfolder of export", Request{Root: "/data/team", Export: "/data"}, nil, ""},
	}
	for _, c := range cases {
		err := checkRequest(c.req, sp)
		if c.wantErr == nil {
			if err != nil {
				t.Errorf("%s: refused %v, want pass", c.name, err)
			}
			continue
		}
		if !errors.Is(err, c.wantErr) {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.wantErr)
			continue
		}
		var ge *GuardError
		if !errors.As(err, &ge) {
			t.Errorf("%s: error is not a *GuardError: %T", c.name, err)
			continue
		}
		if ge.Plain == "" {
			t.Errorf("%s: GuardError has no Plain sentence", c.name)
		}
		if c.plain != "" && ge.Plain != c.plain {
			t.Errorf("%s: Plain = %q, want exactly %q", c.name, ge.Plain, c.plain)
		}
	}
}

// TestCheckRequestSharedCLIText: the root guard reuses the CLI's refusal words
// verbatim (the shared cmdflags helper is the ONE definition), so a GUI log
// and a CLI stderr name the same refusal.
func TestCheckRequestSharedCLIText(t *testing.T) {
	err := checkRequest(Request{Root: "data", Export: "/data"}, mustParseSpec(t, okSpec))
	if err == nil || !strings.Contains(err.Error(), "TARGET must be an absolute server-side path") {
		t.Errorf("relative-root refusal = %v, want the CLI's exact words", err)
	}
	err = checkRequest(Request{Root: "/", Export: "/"}, mustParseSpec(t, okSpec))
	if err == nil || !strings.Contains(err.Error(), "refusing to operate on the entire server root export (TARGET / with --export /)") {
		t.Errorf("whole-server refusal = %v, want the CLI's exact words", err)
	}
}

// TestCheckRequestSpecNotACL pins guard 4 across every beyond-DACL key and
// both spec locations (default stanza and a numbered rule), and that an
// explicit empty sacl list -- "sacl: []" -- still counts.
func TestCheckRequestSpecNotACL(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		frag string // substring the Reason must carry
	}{
		{"default mode", "protocol: posix\ndefault:\n  mode: \"0644\"\nrules:\n", "default"},
		{"rule owner", "protocol: posix\ndefault: {}\nrules:\n  - match:\n      type: file\n    owner: \"root\"\n", "rule 1"},
		{"second rule group", "protocol: posix\ndefault: {}\nrules:\n  - match:\n      type: file\n  - match:\n      type: directory\n    group: \"staff\"\n", "rule 2"},
		{"rule sacl", "protocol: nfsv4\ndefault: {}\nrules:\n  - match:\n      type: file\n    sacl:\n      - \"U:SF:EVERYONE@:rwaD\"\n", "sacl"},
		{"empty sacl counts", "protocol: nfsv4\ndefault: {}\nrules:\n  - match:\n      type: file\n    sacl: []\n", "sacl"},
	}
	for _, c := range cases {
		err := checkRequest(Request{Root: "/data/team", Export: "/data"}, mustParseSpec(t, c.yaml))
		var ge *GuardError
		if !errors.As(err, &ge) {
			t.Errorf("%s: err = %v, want *GuardError", c.name, err)
			continue
		}
		if !errors.Is(err, ErrSpecNotACL) {
			t.Errorf("%s: err %v does not wrap ErrSpecNotACL", c.name, err)
		}
		if !strings.Contains(ge.Reason, c.frag) {
			t.Errorf("%s: Reason %q does not name %q", c.name, ge.Reason, c.frag)
		}
		if ge.Plain == "" {
			t.Errorf("%s: no Plain sentence", c.name)
		}
	}

	// A clean ACL-only spec with per-type rules passes.
	good := "protocol: nfsv4\ndefault: {}\nrules:\n  - match:\n      type: file\n    acl:\n      - \"A::EVERYONE@:rxtncy\"\n  - match:\n      type: directory\n    acl:\n      - \"A:fd:EVERYONE@:rxtncy\"\n"
	if err := checkRequest(Request{Root: "/data/team", Export: "/data"}, mustParseSpec(t, good)); err != nil {
		t.Errorf("ACL-only per-type rules refused: %v", err)
	}
}
