package checkpoint

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
)

const daclModeSpecBody = "protocol: nfsv4\ndefault:\n  acl:\n    - \"A::OWNER@:rwaDxtTnNcCy\"\n"

// goldenRunHash re-derives the binding-v2 byte stream RunHash documented the
// day it was written: "binding-v2\x00", the spec bytes, "\x00", target, "\x00",
// protocol, "\x00", toolVersion, "\x00", the one-filesystem field, then for
// each exclude "\x00"+pattern. An acl-attribute run must produce exactly this
// stream, whatever fields later modes add for themselves.
func goldenRunHash(specBytes []byte, target, protocol, toolVersion string, excludes []string, oneFilesystem bool) [32]byte {
	h := sha256.New()
	h.Write([]byte("binding-v2\x00"))
	h.Write(specBytes)
	h.Write([]byte("\x00"))
	h.Write([]byte(target))
	h.Write([]byte("\x00"))
	h.Write([]byte(protocol))
	h.Write([]byte("\x00"))
	h.Write([]byte(toolVersion))
	h.Write([]byte("\x00"))
	ofs := "all-filesystems"
	if oneFilesystem {
		ofs = "one-filesystem"
	}
	h.Write([]byte(ofs))
	for _, p := range excludes {
		h.Write([]byte("\x00"))
		h.Write([]byte(p))
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// TestACLModeRunHashUnchanged: an acl-attribute run binds its checkpoint
// exactly as every release before --nfs4-acl-attribute did, byte for byte. A
// change here silently invalidates every checkpoint on disk.
func TestACLModeRunHashUnchanged(t *testing.T) {
	specPath := filepath.Join(t.TempDir(), "spec.yaml")
	specBytes := []byte(daclModeSpecBody)
	if err := os.WriteFile(specPath, specBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		excludes      []string
		oneFilesystem bool
	}{
		"plain":          {nil, false},
		"one filesystem": {nil, true},
		"excludes":       {[]string{".snapshot", "*.tmp"}, false},
	} {
		got, err := RunHash(specPath, "/mnt/t", "nfsv4", "v-test", tc.excludes, tc.oneFilesystem)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if want := goldenRunHash(specBytes, "/mnt/t", "nfsv4", "v-test", tc.excludes, tc.oneFilesystem); got != want {
			t.Errorf("%s: acl-mode RunHash = %x, want the unchanged binding-v2 value %x", name, got, want)
		}
		// Both spellings of the default produce the same bytes.
		for _, attr := range []string{"", "acl"} {
			alt, err := RunHashMode(specPath, "/mnt/t", "nfsv4", "v-test", tc.excludes, tc.oneFilesystem, attr)
			if err != nil {
				t.Fatalf("%s: %q: %v", name, attr, err)
			}
			if alt != got {
				t.Errorf("%s: RunHashMode(%q) = %x, want the legacy RunHash value %x", name, attr, alt, got)
			}
		}
	}
}

// TestDACLModeRunHashDiffers: a dacl-mode run binds a different hash, so a
// checkpoint written by one attribute family is never resumed by the other.
// The dacl field sits before the excludes behind its own "\x00", so an exclude
// pattern cannot manufacture a collision with it.
func TestDACLModeRunHashDiffers(t *testing.T) {
	specPath := filepath.Join(t.TempDir(), "spec.yaml")
	if err := os.WriteFile(specPath, []byte(daclModeSpecBody), 0o600); err != nil {
		t.Fatal(err)
	}
	acl, err := RunHash(specPath, "/mnt/t", "nfsv4", "v-test", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	dacl, err := RunHashMode(specPath, "/mnt/t", "nfsv4", "v-test", nil, false, "dacl")
	if err != nil {
		t.Fatal(err)
	}
	if acl == dacl {
		t.Error("dacl-mode RunHash equals the acl-mode hash")
	}
	// With excludes the two must still differ, and stay distinct from every
	// reordering of the same bytes.
	aclEx, _ := RunHash(specPath, "/mnt/t", "nfsv4", "v-test", []string{"dacl"}, false)
	daclEx, _ := RunHashMode(specPath, "/mnt/t", "nfsv4", "v-test", []string{"dacl"}, false, "dacl")
	if aclEx == daclEx || daclEx == acl || daclEx == dacl {
		t.Error("dacl-mode hash with an exclude pattern collides with an acl-mode hash")
	}
}

// TestDACLModeHashCannotCollideWithExclude: the mode field is a token in the
// fixed field region, so no exclude pattern -- however crafted -- can make an
// acl-mode stream hash equal to a dacl-mode one. The crafted cases matter:
// excludes are free text, so a pattern shaped like the separator framing (a
// leading "\x00") or like the mode token itself ("acl-attribute" followed by
// "dacl") would reproduce an appended marker byte for byte. Nothing an
// operator types reaches the fixed region, so every such pair must differ.
func TestDACLModeHashCannotCollideWithExclude(t *testing.T) {
	specPath := filepath.Join(t.TempDir(), "spec.yaml")
	if err := os.WriteFile(specPath, []byte(daclModeSpecBody), 0o600); err != nil {
		t.Fatal(err)
	}
	crafted := [][]string{
		{"dacl"},
		{"\x00dacl"},
		{"acl-attribute\x00dacl"},
		{"acl-attribute", "dacl"},
		{"one-filesystem", "acl-attribute", "dacl"},
	}
	for i, excludes := range crafted {
		acl, err := RunHash(specPath, "/mnt/t", "nfsv4", "v-test", excludes, false)
		if err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		dacl, err := RunHashMode(specPath, "/mnt/t", "nfsv4", "v-test", nil, false, "dacl")
		if err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		if acl == dacl {
			t.Errorf("case %d: acl-mode hash with excludes %q collides with the dacl-mode hash",
				i, excludes)
		}
		// The same excludes under dacl mode must not collapse onto the plain
		// acl-mode hash either: the mode token shifts the whole tail.
		daclEx, err := RunHashMode(specPath, "/mnt/t", "nfsv4", "v-test", excludes, false, "dacl")
		if err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		if daclEx == acl || daclEx == dacl {
			t.Errorf("case %d: dacl-mode hash with excludes %q collides with an acl-mode hash", i, excludes)
		}
	}
}
