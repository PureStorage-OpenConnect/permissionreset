package specjson

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/saclplan"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/spec"
)

const posixSpec = `protocol: posix
exclude: [".snapshot"]
default:
  mode: "0755"
  owner: root
  group: root
rules:
  - match: {type: file, pattern: "*.sh"}
    mode: "0750"
  - match: {type: directory}
    mode: "2775"
`

func testSpecs(t *testing.T) map[string]string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "..", "cmd", "build_spec", "testdata", "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no testdata specs found: %v", err)
	}
	out := map[string]string{"posix (inline)": posixSpec}
	for _, f := range files {
		b, err := readFile(f)
		if err != nil {
			t.Fatal(err)
		}
		out[filepath.Base(f)] = b
	}
	return out
}

// YAML -> JSON -> YAML keeps every value, and the YAML it prints is a fixed
// point: converting it again gives the same bytes.
func TestRoundTripKeepsValues(t *testing.T) {
	for name, y := range testSpecs(t) {
		t.Run(name, func(t *testing.T) {
			orig, err := spec.Parse([]byte(y), name)
			if err != nil {
				t.Skipf("not a loadable spec: %v", err)
			}
			doc := FromSpec(orig)
			js, err := doc.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := Parse(js)
			if err != nil {
				t.Fatal(err)
			}
			y1, back, err := YAML(parsed, name)
			if err != nil {
				t.Fatalf("YAML: %v\n%s", err, js)
			}
			if !samePerms(&orig.Default, &back.Default) || orig.Protocol != back.Protocol ||
				!reflect.DeepEqual(norm(orig.Exclude), norm(back.Exclude)) || len(orig.Rules) != len(back.Rules) || orig.SMB != back.SMB {
				t.Fatalf("spec differs after the round trip:\n%s", y1)
			}
			for i := range orig.Rules {
				// RuleMatch carries the parsed path glob unexported (a
				// pointer, unequal across two parses), so the match criteria
				// compare field by field.
				om, bm := orig.Rules[i].Match, back.Rules[i].Match
				if om.Type != bm.Type || om.Pattern != bm.Pattern || om.Path != bm.Path ||
					!samePerms(&orig.Rules[i].RulePerms, &back.Rules[i].RulePerms) {
					t.Errorf("rule %d differs:\n got %+v\nwant %+v", i, back.Rules[i], orig.Rules[i])
				}
			}

			doc2 := FromSpec(back)
			js2, _ := doc2.Marshal()
			if !bytes.Equal(js, js2) {
				t.Errorf("JSON is not stable:\n%s\n%s", js, js2)
			}
			p2, _ := Parse(js2)
			y2, _, err := YAML(p2, name)
			if err != nil || !bytes.Equal(y1, y2) {
				t.Errorf("YAML is not a fixed point (%v):\n%s\n%s", err, y1, y2)
			}

			// The plans built from the original and the round-tripped spec agree.
			if orig.Protocol == "nfsv4" {
				// A match.path spec is refused by --sacl-plan (schema 1 has no
				// path matcher), so errors compare symmetrically, as
				// BuildSMB's below already do.
				a, errA := saclplan.Build(orig, "x")
				b, errB := saclplan.Build(back, "x")
				if (errA == nil) != (errB == nil) {
					t.Fatalf("Build errors differ: %v / %v", errA, errB)
				}
				if errA == nil {
					ja, _ := a.Marshal()
					jb, _ := b.Marshal()
					if !bytes.Equal(ja, jb) {
						t.Errorf("sacl plans differ")
					}
				}
				sa, errA := saclplan.BuildSMB(orig, "x")
				sb, errB := saclplan.BuildSMB(back, "x")
				if (errA == nil) != (errB == nil) {
					t.Fatalf("BuildSMB errors differ: %v / %v", errA, errB)
				}
				if errA == nil {
					ja, _ := sa.Marshal()
					jb, _ := sb.Marshal()
					if !bytes.Equal(ja, jb) {
						t.Errorf("smb plans differ")
					}
				}
			}
		})
	}
}

func norm(l []string) []string {
	if len(l) == 0 {
		return nil
	}
	return l
}

func samePerms(a, b *spec.RulePerms) bool {
	if a.Mode != b.Mode || a.Owner != b.Owner || a.Group != b.Group ||
		!reflect.DeepEqual(norm(a.ACL), norm(b.ACL)) || !reflect.DeepEqual(norm(a.DACL), norm(b.DACL)) {
		return false
	}
	if (a.Sacl == nil) != (b.Sacl == nil) {
		return false
	}
	return a.Sacl == nil || reflect.DeepEqual(norm(*a.Sacl), norm(*b.Sacl))
}

// sacl: absent, empty and listed stay three different things.
func TestSaclIsThreeValued(t *testing.T) {
	const y = `protocol: nfsv4
rules:
  - match: {pattern: "a"}
    acl: ["A::EVERYONE@:rx"]
  - match: {pattern: "b"}
    acl: ["A::EVERYONE@:rx"]
    sacl: []
  - match: {pattern: "c"}
    acl: ["A::EVERYONE@:rx"]
    sacl: ["U:S:EVERYONE@:w"]
`
	s, err := spec.Parse([]byte(y), "t")
	if err != nil {
		t.Fatal(err)
	}
	js, _ := FromSpec(s).Marshal()
	for _, want := range []string{`"sacl": null`, `"sacl": []`, `"U:S:EVERYONE@:w"`} {
		if !strings.Contains(string(js), want) {
			t.Errorf("JSON lacks %s:\n%s", want, js)
		}
	}
	d, err := Parse(js)
	if err != nil {
		t.Fatal(err)
	}
	yy, back, err := YAML(d, "t")
	if err != nil {
		t.Fatal(err)
	}
	if back.Rules[0].Sacl != nil || back.Rules[1].Sacl == nil || len(*back.Rules[1].Sacl) != 0 || back.Rules[2].Sacl == nil || len(*back.Rules[2].Sacl) != 1 {
		t.Errorf("sacl states lost:\n%s", yy)
	}
	if !strings.Contains(string(yy), "sacl: []") {
		t.Errorf("YAML lost sacl: []\n%s", yy)
	}
}

func TestParseRefusals(t *testing.T) {
	good := `{"schema":1,"protocol":"nfsv4","default":{"acl":["A::EVERYONE@:rx"]}}`
	if d, err := Parse([]byte(good)); err != nil {
		t.Fatalf("a minimal document must parse (absent fields are empty): %v", err)
	} else if _, _, err := YAML(d, "t"); err != nil {
		t.Fatalf("and convert: %v", err)
	}
	for name, in := range map[string]string{
		"no schema":     `{"protocol":"nfsv4"}`,
		"schema 2":      `{"schema":2,"protocol":"nfsv4"}`,
		"schema 0":      `{"schema":0}`,
		"unknown field": `{"schema":1,"protocol":"nfsv4","bogus":1}`,
		"unknown perm":  `{"schema":1,"protocol":"nfsv4","default":{"sacl_mode":"x"}}`,
		"trailing":      good + ` {}`,
		"not json":      `protocol: nfsv4`,
		"wrong type":    `{"schema":1,"protocol":4}`,
	} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	if _, err := Parse([]byte(`{"schema":2}`)); err == nil || !strings.Contains(err.Error(), "reads schema 1") {
		t.Errorf("the error must name the version this build reads: %v", err)
	}
}

// A document the loader would refuse produces no YAML.
func TestYAMLValidatesWithTheLoader(t *testing.T) {
	for name, in := range map[string]string{
		"no protocol":    `{"schema":1,"default":{"mode":"0755"}}`,
		"bad ACE":        `{"schema":1,"protocol":"nfsv4","default":{"acl":["nonsense"]}}`,
		"posix with acl": `{"schema":1,"protocol":"posix","default":{"acl":["A::EVERYONE@:r"]}}`,
		"empty spec":     `{"schema":1,"protocol":"nfsv4"}`,
		"bad match type": `{"schema":1,"protocol":"nfsv4","rules":[{"match":{"type":"symlink"},"acl":["A::EVERYONE@:r"]}]}`,
		"recursive glob": `{"schema":1,"protocol":"nfsv4","exclude":["a/**"],"default":{"acl":["A::EVERYONE@:r"]}}`,
		"smb protocol":   `{"schema":1,"protocol":"smb","default":{"acl":["A::EVERYONE@:r"]}}`,
	} {
		d, err := Parse([]byte(in))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if y, _, err := YAML(d, "t"); err == nil {
			t.Errorf("%s: want an error, got YAML:\n%s", name, y)
		}
	}
}

func TestSMBBlockIsKept(t *testing.T) {
	const y = "protocol: nfsv4\nsmb:\n  server: srv.example.net\n  share: dept\ndefault:\n  acl: [\"A::EVERYONE@:r\"]\n"
	s, err := spec.Parse([]byte(y), "t")
	if err != nil {
		t.Fatal(err)
	}
	doc := FromSpec(s)
	if doc.SMB == nil || doc.SMB.Server != "srv.example.net" || doc.SMB.Share != "dept" {
		t.Fatalf("smb block lost: %+v", doc.SMB)
	}
	_, back, err := YAML(doc, "t")
	if err != nil || back.SMB != s.SMB {
		t.Errorf("smb block differs: %v %+v", err, back.SMB)
	}
}

func readFile(p string) (string, error) {
	b, err := os.ReadFile(p)
	return string(b), err
}

// TestSpecJSONRoundTripsDACLFlags: dacl_flags is presence-sensitive in the
// spec -- the key absent means "write back the flags value read just before
// the write", an explicit empty list means "clear the flags word", and a list
// sets the word -- so spec-JSON must carry all three apart. The JSON form is
// the same three-valued shape sacl: uses: the key absent (or null), the key
// present with an empty array, and the key present with names.
func TestSpecJSONRoundTripsDACLFlags(t *testing.T) {
	for name, y := range map[string]string{
		"omitted": "protocol: nfsv4\ndefault:\n  acl:\n    - \"A::OWNER@:rwaDxtTnNcCy\"\n",
		"empty":   "protocol: nfsv4\ndefault:\n  acl:\n    - \"A::OWNER@:rwaDxtTnNcCy\"\n  dacl_flags: []\n",
		"set":     "protocol: nfsv4\ndefault:\n  acl:\n    - \"A::OWNER@:rwaDxtTnNcCy\"\n  dacl_flags: [protected, defaulted]\n",
	} {
		t.Run(name, func(t *testing.T) {
			orig, err := spec.Parse([]byte(y), name)
			if err != nil {
				t.Fatalf("spec: %v", err)
			}
			doc := FromSpec(orig)
			js, err := doc.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := Parse(js)
			if err != nil {
				t.Fatalf("parse spec-JSON: %v\n%s", err, js)
			}
			// The JSON itself distinguishes the three shapes.
			switch name {
			case "omitted":
				if parsed.Default.DaclFlags != nil {
					t.Errorf("omitted key came back as %v", *parsed.Default.DaclFlags)
				}
				if bytes.Contains(js, []byte("dacl_flags")) {
					t.Errorf("omitted key appears in the JSON:\n%s", js)
				}
			case "empty":
				if parsed.Default.DaclFlags == nil || len(*parsed.Default.DaclFlags) != 0 {
					t.Errorf("empty list came back as %v", parsed.Default.DaclFlags)
				}
				if !bytes.Contains(js, []byte("\"dacl_flags\": []")) {
					t.Errorf("empty list not in the JSON as []:\n%s", js)
				}
			case "set":
				if parsed.Default.DaclFlags == nil || !reflect.DeepEqual(*parsed.Default.DaclFlags, []string{"protected", "defaulted"}) {
					t.Errorf("flags came back as %v", parsed.Default.DaclFlags)
				}
			}
			back, err := ToSpec(parsed, name)
			if err != nil {
				t.Fatalf("spec-JSON to spec: %v", err)
			}
			if !reflect.DeepEqual(back.Default.DaclFlags, orig.Default.DaclFlags) {
				t.Errorf("round trip: DaclFlags = %v, want %v", back.Default.DaclFlags, orig.Default.DaclFlags)
			}
		})
	}
}
