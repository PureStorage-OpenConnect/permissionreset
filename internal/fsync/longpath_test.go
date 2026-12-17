package fsync

import (
	"strings"
	"testing"
)

// TestLongPath is the table for the extended-length prefix. It runs on any
// OS: longPath is pure string work, and dirsync_windows.go is its only
// caller. The drive, UNC, already-prefixed and relative cases are the four
// shapes syncDir can receive after filepath.Abs.
func TestLongPath(t *testing.T) {
	tests := []struct {
		name, in, want string
	}{
		{"drive path", `C:\evidence\run-0001`, `\\?\C:\evidence\run-0001`},
		{"drive path lowercase", `d:\x`, `\\?\d:\x`},
		{"drive root", `C:\`, `\\?\C:\`},
		{"drive path forward slashes", `C:/evidence/run`, `\\?\C:\evidence\run`},
		{"unc path", `\\server\share\state\lock-dir`, `\\?\UNC\server\share\state\lock-dir`},
		{"unc host only", `\\server`, `\\?\UNC\server`},
		{"already prefixed drive", `\\?\C:\evidence`, `\\?\C:\evidence`},
		{"already prefixed unc", `\\?\UNC\server\share`, `\\?\UNC\server\share`},
		{"device namespace untouched", `\\.\PhysicalDrive0`, `\\.\PhysicalDrive0`},
		{"short relative path", `evidence\run`, `evidence\run`},
		{"bare relative name", `run`, `run`},
		{"bare drive-relative refused prefix", `C:x`, `C:x`},
		{"empty", ``, ``},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := longPath(tc.in); got != tc.want {
				t.Errorf("longPath(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// TestLongPathDeepPathPrefixed is the actual regression: a path past the
// CreateFile legacy limit must come back prefixed, because that is the only
// form CreateFile resolves without ERROR_PATH_NOT_FOUND.
func TestLongPathDeepPathPrefixed(t *testing.T) {
	deep := `C:\data\` + strings.Repeat("segment\\", 40) + "evidence"
	if !strings.HasPrefix(deep, `C:\`) || len(deep) < 248 {
		t.Fatalf("fixture is not a deep drive path: len=%d", len(deep))
	}
	got := longPath(deep)
	if !strings.HasPrefix(got, `\\?\C:\`) {
		t.Errorf("deep path not prefixed: %q", got)
	}
	if strings.Count(got, `\\?\`) != 1 {
		t.Errorf("double prefix: %q", got)
	}
}

// TestLongPathNeverDoublesPrefix runs every output back through longPath:
// the function is idempotent, which is what lets syncDir stop caring
// whether its input arrived already prefixed.
func TestLongPathNeverDoublesPrefix(t *testing.T) {
	for _, in := range []string{
		`C:\a`, `\\srv\share\a`, `\\?\C:\a`, `\\?\UNC\srv\share`, `rel\a`,
	} {
		once := longPath(in)
		if twice := longPath(once); twice != once {
			t.Errorf("longPath not idempotent for %q: %q then %q", in, once, twice)
		}
	}
}
