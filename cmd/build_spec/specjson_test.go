package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/saclplan"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/smbdescriptor"
)

// The contract modes' golden files. Regenerate with:
//
//	go test ./cmd/build_spec/ -run 'SpecJSON|Descriptor' -args -update
//
// The build-spec-windows CI job runs the same commands with build-spec.exe and
// compares each output with these files (.github/workflows/ci.yml).

func runOK(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	var out, errBuf bytes.Buffer
	d := deps{}
	if stdin != "" {
		d.stdin = strings.NewReader(stdin)
	}
	if code := run(args, &out, &errBuf, d); code != 0 {
		t.Fatalf("%v: exit %d, stderr:\n%s", args, code, errBuf.String())
	}
	return out.String()
}

func runFail(t *testing.T, args ...string) string {
	t.Helper()
	var out, errBuf bytes.Buffer
	if code := run(args, &out, &errBuf, deps{}); code != 1 {
		t.Fatalf("%v: exit %d, want 1 (stdout %q)", args, code, out.String())
	}
	if out.Len() != 0 {
		t.Errorf("%v: stdout must stay empty on error, got %q", args, out.String())
	}
	return errBuf.String()
}

func checkGolden(t *testing.T, golden, got string) {
	t.Helper()
	if *updateGolden {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	// Tolerate a CRLF checkout of the golden file.
	if w := strings.ReplaceAll(string(want), "\r\n", "\n"); got != w {
		t.Errorf("output differs from %s:\n--- got\n%s\n--- want\n%s", golden, got, w)
	}
}

var specJSONCases = []string{"smbplan", "smbplan-dacl", "saclplan"}

func TestSpecJSONGoldens(t *testing.T) {
	for _, name := range specJSONCases {
		t.Run(name, func(t *testing.T) {
			in := filepath.Join("testdata", name+".yaml")
			js := runOK(t, "", "--spec-json", in)
			checkGolden(t, filepath.Join("testdata", "specjson", name+".spec.golden.json"), js)

			jsPath := filepath.Join("testdata", "specjson", name+".spec.golden.json")
			y := runOK(t, "", "--from-spec-json", jsPath)
			checkGolden(t, filepath.Join("testdata", "specjson", name+".golden.yaml"), y)
		})
	}
}

// The YAML --from-spec-json prints loads, and --smb-plan / --sacl-plan build the
// same plan from it as from the original spec.
func TestSpecJSONRoundTripKeepsPlans(t *testing.T) {
	for _, name := range specJSONCases {
		t.Run(name, func(t *testing.T) {
			in := filepath.Join("testdata", name+".yaml")
			js := runOK(t, "", "--spec-json", in)
			dir := t.TempDir()
			jsonPath := filepath.Join(dir, "spec.json")
			yamlPath := filepath.Join(dir, "spec.yaml")
			if err := os.WriteFile(jsonPath, []byte(js), 0o644); err != nil {
				t.Fatal(err)
			}
			y := runOK(t, "", "--from-spec-json", jsonPath)
			if err := os.WriteFile(yamlPath, []byte(y), 0o644); err != nil {
				t.Fatal(err)
			}
			for _, mode := range []string{"--sacl-plan", "--smb-plan"} {
				var a, b, ea, eb bytes.Buffer
				ca := run([]string{mode, in}, &a, &ea, deps{})
				cb := run([]string{mode, yamlPath}, &b, &eb, deps{})
				if ca != cb {
					t.Fatalf("%s: exit %d for the original, %d for the round trip (%s / %s)", mode, ca, cb, ea.String(), eb.String())
				}
				// The plan's "source" is the spec path; blank it before comparing.
				strip := func(s string) string {
					var m map[string]any
					if err := json.Unmarshal([]byte(s), &m); err != nil {
						return s
					}
					m["source"] = ""
					out, _ := json.Marshal(m)
					return string(out)
				}
				if strip(a.String()) != strip(b.String()) {
					t.Errorf("%s differs after the round trip", mode)
				}
			}
		})
	}
}

func TestSpecJSONFromStdin(t *testing.T) {
	js := runOK(t, "", "--spec-json", filepath.Join("testdata", "smbplan-dacl.yaml"))
	got := runOK(t, js, "--from-spec-json", "-")
	want := runOK(t, "", "--from-spec-json", filepath.Join("testdata", "specjson", "smbplan-dacl.spec.golden.json"))
	if got != want {
		t.Errorf("stdin and file differ:\n%s\n%s", got, want)
	}
}

func TestSpecJSONModeRefusals(t *testing.T) {
	spec := filepath.Join("testdata", "smbplan.yaml")
	for name, args := range map[string][]string{
		"spec-json with a positional":   {"--spec-json", spec, "extra"},
		"spec-json with another flag":   {"--spec-json", spec, "--output", "-"},
		"spec-json and smb-plan":        {"--spec-json", spec, "--smb-plan", spec},
		"spec-json with a descriptor":   {"--spec-json", spec, "--from-smb-descriptor", "x"},
		"smb-plan with spec-json":       {"--smb-plan", spec, "--spec-json", spec},
		"from-spec-json with --path":    {"--from-spec-json", "x", "--path", "p"},
		"spec-json with a missing spec": {"--spec-json", filepath.Join("testdata", "nope.yaml")},
		"spec-json on a bad spec":       {"--spec-json", filepath.Join("testdata", "specjson", "smbplan.spec.golden.json")},
		"from-spec-json on YAML":        {"--from-spec-json", spec},
		"from-spec-json missing file":   {"--from-spec-json", filepath.Join("testdata", "nope.json")},
		"--path alone":                  {"--path", "p"},
		"--sid-map alone":               {"--sid-map", "m.json"},
		"--allow-unresolved alone":      {"--allow-unresolved"},
	} {
		t.Run(name, func(t *testing.T) {
			if msg := runFail(t, args...); msg == "" {
				t.Error("no message on stderr")
			}
		})
	}
}

func TestFromSpecJSONRefusesAWrongSchema(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.json")
	if err := os.WriteFile(p, []byte(`{"schema":2,"protocol":"nfsv4"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if msg := runFail(t, "--from-spec-json", p); !strings.Contains(msg, "reads schema 1") {
		t.Errorf("message %q does not name the supported schema", msg)
	}
}

func TestFromSpecJSONNeverPrintsYAMLThatDoesNotLoad(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.json")
	if err := os.WriteFile(p, []byte(`{"schema":1,"protocol":"nfsv4","default":{"acl":["not an ace"]}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if msg := runFail(t, "--from-spec-json", p); !strings.Contains(msg, "invalid ACE") {
		t.Errorf("message %q", msg)
	}
}

// ---- --from-smb-descriptor ------------------------------------------------

const deptDir = "testdata/descriptor"

// writeDescriptorInputs derives the inspect and base64 inputs from dept.sddl
// under -update, so the three input files cannot drift apart.
func writeDescriptorInputs(t *testing.T) {
	t.Helper()
	sddl, err := os.ReadFile(filepath.Join(deptDir, "dept.sddl"))
	if err != nil {
		t.Fatal(err)
	}
	d, err := smbdescriptor.ParseSDDL(string(sddl))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := d.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString(raw)
	if err := os.WriteFile(filepath.Join(deptDir, "dept.b64"), []byte(b64+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	type ace struct {
		Type     string `json:"type"`
		TypeCode byte   `json:"type_code"`
		Flags    byte   `json:"flags"`
		Mask     uint32 `json:"mask"`
		Sid      string `json:"sid"`
	}
	type acl struct {
		Revision int   `json:"revision"`
		Aces     []ace `json:"aces"`
	}
	conv := func(in []smbdescriptor.ACE) *acl {
		out := &acl{Revision: 2, Aces: []ace{}}
		for _, a := range in {
			n := map[byte]string{0: "allow", 1: "deny", 2: "audit", 3: "alarm"}[a.Type]
			out.Aces = append(out.Aces, ace{Type: n, TypeCode: a.Type, Flags: a.Flags, Mask: a.Mask, Sid: a.SID})
		}
		return out
	}
	line := struct {
		Path       string `json:"path"`
		Descriptor struct {
			Owner   string `json:"owner"`
			Group   string `json:"group"`
			Control uint16 `json:"control"`
			Dacl    *acl   `json:"dacl"`
			Sacl    *acl   `json:"sacl"`
			Raw     string `json:"raw"`
		} `json:"descriptor"`
		SaclRead bool `json:"sacl_read"`
	}{Path: `\\array.example.net\dept\finance`, SaclRead: true}
	line.Descriptor.Owner, line.Descriptor.Group, line.Descriptor.Control = d.Owner, d.Group, d.Control
	line.Descriptor.Dacl, line.Descriptor.Sacl, line.Descriptor.Raw = conv(d.Dacl), conv(d.Sacl), b64
	b, err := json.Marshal(line)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deptDir, "dept.inspect.jsonl"), append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDescriptorFragmentGoldens(t *testing.T) {
	if *updateGolden {
		writeDescriptorInputs(t)
	}
	m := filepath.Join(deptDir, "sidmap.json")
	sddl := runOK(t, "", "--from-smb-descriptor", filepath.Join(deptDir, "dept.sddl"), "--sid-map", m)
	checkGolden(t, filepath.Join(deptDir, "dept.sddl.fragment.golden.json"), sddl)

	insp := runOK(t, "", "--from-smb-descriptor", filepath.Join(deptDir, "dept.inspect.jsonl"), "--sid-map", m)
	checkGolden(t, filepath.Join(deptDir, "dept.inspect.fragment.golden.json"), insp)

	b64 := runOK(t, "", "--from-smb-descriptor", filepath.Join(deptDir, "dept.b64"), "--sid-map", m)
	checkGolden(t, filepath.Join(deptDir, "dept.b64.fragment.golden.json"), b64)

	// Without a map the fragment is incomplete: refused, or printed with perms null.
	nomap := runOK(t, "", "--from-smb-descriptor", filepath.Join(deptDir, "dept.sddl"), "--allow-unresolved")
	checkGolden(t, filepath.Join(deptDir, "dept-nomap.fragment.golden.json"), nomap)
}

// The three input forms describe the same object, so they give the same
// fragment apart from where it came from.
func TestDescriptorFormsAgree(t *testing.T) {
	m := filepath.Join(deptDir, "sidmap.json")
	decode := func(s string) map[string]any {
		var v map[string]any
		if err := json.Unmarshal([]byte(s), &v); err != nil {
			t.Fatal(err)
		}
		delete(v, "input")
		delete(v, "path")
		return v
	}
	a := decode(runOK(t, "", "--from-smb-descriptor", filepath.Join(deptDir, "dept.sddl"), "--sid-map", m))
	b := decode(runOK(t, "", "--from-smb-descriptor", filepath.Join(deptDir, "dept.inspect.jsonl"), "--sid-map", m))
	c := decode(runOK(t, "", "--from-smb-descriptor", filepath.Join(deptDir, "dept.b64"), "--sid-map", m))
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	jc, _ := json.Marshal(c)
	if string(ja) != string(jb) || string(ja) != string(jc) {
		t.Errorf("forms disagree:\nsddl    %s\ninspect %s\nb64     %s", ja, jb, jc)
	}
}

func TestDescriptorRefusesIncompleteUnlessAllowed(t *testing.T) {
	in := filepath.Join(deptDir, "dept.sddl")
	msg := runFail(t, "--from-smb-descriptor", in)
	if !strings.Contains(msg, "--sid-map") || !strings.Contains(msg, "S-1-5-21-1-2-3-1105") {
		t.Errorf("message does not name the SIDs and the map: %q", msg)
	}
}

func TestDescriptorFromStdinAndPath(t *testing.T) {
	line, err := os.ReadFile(filepath.Join(deptDir, "dept.inspect.jsonl"))
	if err != nil {
		t.Skip("inspect input not generated yet")
	}
	m := filepath.Join(deptDir, "sidmap.json")
	two := string(line) + strings.Replace(string(line), `finance`, `legal`, 1)
	var out, errBuf bytes.Buffer
	if code := run([]string{"--from-smb-descriptor", "-", "--sid-map", m}, &out, &errBuf, deps{stdin: strings.NewReader(two)}); code != 1 ||
		!strings.Contains(errBuf.String(), "--path") {
		t.Errorf("two lines without --path: exit %d, %q", code, errBuf.String())
	}
	got := runOK(t, two, "--from-smb-descriptor", "-", "--sid-map", m, "--path", `\\array.example.net\dept\legal`)
	if !strings.Contains(got, `\\array.example.net\\dept\\legal`) && !strings.Contains(got, `legal`) {
		t.Errorf("the legal line was not picked: %s", got)
	}
}

func TestSIDMapRefusals(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"not an object":   `["S-1-5-18"]`,
		"key not a SID":   `{"admins": "a@x"}`,
		"empty principal": `{"S-1-5-18": ""}`,
		"value not text":  `{"S-1-5-18": 5}`,
	} {
		p := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".json")
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if msg := runFail(t, "--from-smb-descriptor", filepath.Join(deptDir, "dept.sddl"), "--sid-map", p); !strings.Contains(msg, "sid-map") {
			t.Errorf("%s: message %q", name, msg)
		}
	}
	if msg := runFail(t, "--from-smb-descriptor", filepath.Join(deptDir, "dept.sddl"), "--sid-map", filepath.Join(dir, "missing.json")); !strings.Contains(msg, "sid-map") {
		t.Errorf("missing map: %q", msg)
	}
}

// The promise of docs/build-spec-spec-json.md 2.3 through the real command
// line: descriptor -> fragment -> spec JSON -> YAML -> --smb-plan. The plan's
// DACL and SACL are the descriptor's explicit ACEs.
func TestDescriptorToSmbPlanThroughTheCLI(t *testing.T) {
	m := filepath.Join(deptDir, "sidmap.json")
	frag := runOK(t, "", "--from-smb-descriptor", filepath.Join(deptDir, "dept.sddl"), "--sid-map", m)
	var f smbdescriptor.Fragment
	if err := json.Unmarshal([]byte(frag), &f); err != nil {
		t.Fatal(err)
	}
	if !f.Complete || f.Perms == nil {
		t.Fatalf("fragment incomplete: %s", frag)
	}
	doc := map[string]any{
		"schema": 1, "protocol": "nfsv4",
		"rules": []any{map[string]any{
			"match": map[string]any{"type": "directory"},
			"acl":   f.Perms.Acl, "sacl": f.Perms.Sacl,
		}},
	}
	b, _ := json.Marshal(doc)
	dir := t.TempDir()
	jp := filepath.Join(dir, "spec.json")
	if err := os.WriteFile(jp, b, 0o644); err != nil {
		t.Fatal(err)
	}
	y := runOK(t, "", "--from-spec-json", jp)
	yp := filepath.Join(dir, "spec.yaml")
	if err := os.WriteFile(yp, []byte(y), 0o644); err != nil {
		t.Fatal(err)
	}
	var plan saclplan.Plan
	if err := json.Unmarshal([]byte(runOK(t, "", "--smb-plan", yp)), &plan); err != nil {
		t.Fatal(err)
	}
	r := plan.Rules[0]
	explicit := func(es []smbdescriptor.Entry) []smbdescriptor.Entry { return es }
	dacl, sacl := explicit(f.Entries.Dacl), explicit(f.Entries.Sacl)
	if len(r.Dacl) != len(dacl) || len(r.Sacl) != len(sacl) {
		t.Fatalf("plan has %d DACL / %d SACL entries, fragment %d / %d", len(r.Dacl), len(r.Sacl), len(dacl), len(sacl))
	}
	cmp := func(list string, got []saclplan.ACE, want []smbdescriptor.Entry) {
		for i, e := range want {
			g := got[i]
			if g.WindowsFlags != e.Flags || g.WindowsMask != e.Mask || e.Principal == nil || g.Principal != *e.Principal {
				t.Errorf("%s[%d]: plan {0x%02x 0x%x %s} fragment {0x%02x 0x%x %v}", list, i, g.WindowsFlags, g.WindowsMask, g.Principal, e.Flags, e.Mask, e.Principal)
			}
		}
	}
	cmp("dacl", r.Dacl, dacl)
	cmp("sacl", r.Sacl, sacl)
}
