package partition

import (
	"strings"
	"testing"
)

// TestLoadAcceptsFormerStateFileNames: the run's own files in state_dir (the
// lock file, the state file and its ".tmp" sibling, the aggregate report) all
// carry a leading dot now, and a partition name must start with a letter or a
// digit, so these names can never collide with a tool file -- not on a
// case-sensitive export and not on a case-folding one. Every name an earlier
// release refused for this reason must load.
func TestLoadAcceptsFormerStateFileNames(t *testing.T) {
	for _, name := range []string{
		"LOCK", "lock", "Lock",
		"state.json", "STATE.JSON", "state.json.tmp",
		"report.json", "Report.JSON",
	} {
		t.Run(name, func(t *testing.T) {
			// Quoted in the YAML and one manifest per name: an unquoted
			// "STATE.JSON" is still fine but a manifest cannot hold two names
			// that differ only by case (the duplicate check is
			// case-insensitive, on purpose, for portability).
			p, err := Load(writeManifest(t, "/data", "  - {name: \""+name+"\", path: x}\n"))
			if err != nil {
				t.Errorf("name %q refused: %v", name, err)
				return
			}
			if p.Jobs[1].Name != name {
				t.Errorf("loaded job name = %q, want %q", p.Jobs[1].Name, name)
			}
		})
	}
}

// TestToolFilesDotPrefixed: the load-bearing invariant behind the acceptance
// above -- every fixed entry the run keeps directly in state_dir starts with
// a dot, which nameRE admits no partition name to do. If a tool file name
// loses its dot, this fails and the manifest acceptance above becomes a
// collision.
func TestToolFilesDotPrefixed(t *testing.T) {
	for _, name := range []string{lockName, StateName, StateName + ".tmp", ReportName} {
		if !strings.HasPrefix(name, ".") {
			t.Errorf("tool file name %q does not start with a dot; a partition could own that name", name)
		}
		if nameRE.MatchString(name) {
			t.Errorf("nameRE admits tool file name %q, so a partition could collide with it", name)
		}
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
