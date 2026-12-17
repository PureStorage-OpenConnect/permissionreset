package partition

import (
	"strings"
	"testing"
)

// TestLoadRefusesStateFileNames: every partition owns a directory at
// state_dir/<name>, and the run itself keeps fixed files directly in
// state_dir (lock, state.json and its ".tmp" sibling, report.json). A name
// equal to one of those -- any case, because the volumes a manifest travels
// through fold case -- collides with the run's own files and must be refused
// in manifest validation, on every platform.
func TestLoadRefusesStateFileNames(t *testing.T) {
	for _, tc := range []struct{ name, want string }{
		{"LOCK", "collides"},
		{"lock", "collides"},
		{"Lock", "collides"},
		{"state.json", "collides"},
		{"STATE.JSON", "collides"},
		{"state.json.tmp", "collides"},
		{"report.json", "collides"},
		{"Report.JSON", "collides"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(writeManifest(t, "/data", "  - {name: "+tc.name+", path: x}\n"))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("name %q: err = %v, want a refusal mentioning %q", tc.name, err, tc.want)
			}
		})
	}
}

// TestLoadRefusesWindowsDeviceNames: CON, PRN, AUX, NUL, COM1-COM9 and
// LPT1-LPT9 are reserved in every Windows directory, with or without an
// extension, so their state_dir/<name> can never be created there. The
// refusal is platform-independent: a manifest must load on the client that
// will run it, whoever wrote it.
func TestLoadRefusesWindowsDeviceNames(t *testing.T) {
	for _, name := range []string{
		"NUL", "nul", "nul.log", "CON", "con.txt", "PRN", "AUX",
		"com1", "COM1.TXT", "com9", "LPT1", "lpt9.data",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(writeManifest(t, "/data", "  - {name: "+name+", path: x}\n"))
			if err == nil || !strings.Contains(err.Error(), "device name") {
				t.Errorf("name %q: err = %v, want a Windows device-name refusal", name, err)
			}
		})
	}
}

// TestLoadAcceptsNormalNames guards the edges of the reservations: names that
// only LOOK like a collision must load, or the rule has outgrown its reason.
func TestLoadAcceptsNormalNames(t *testing.T) {
	for _, name := range []string{
		"locks", "lock-dir", "states", "reports.json", "json.report",
		"COM0", "COM10", "LPT0", "LPT10", "NULL", "auxdata", "console",
		"a", "proj-2026", "db_01",
	} {
		t.Run(name, func(t *testing.T) {
			// Quoted in the YAML: "NULL" unquoted is a YAML null scalar, not
			// the name the manifest means to carry.
			if _, err := Load(writeManifest(t, "/data", "  - {name: \""+name+"\", path: x}\n")); err != nil {
				t.Errorf("name %q refused: %v", name, err)
			}
		})
	}
}

func TestIsWindowsDeviceNameEdges(t *testing.T) {
	// The pure predicate, including the empty and dot-only shapes the
	// manifest name rule already keeps out but the function must not panic on.
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"NUL", true}, {"nul.log", true}, {"com1.txt", true},
		{"COM10", false}, {"LPT9", true}, {"LPT99", false},
		{"", false}, {".", false}, {"..", false}, {".txt", false},
	} {
		if got := isWindowsDeviceName(tc.in); got != tc.want {
			t.Errorf("isWindowsDeviceName(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}
