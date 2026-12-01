package smbdescriptor

import (
	"encoding/base64"
	"encoding/hex"
	"reflect"
	"strings"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs4acl"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/saclplan"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/spec"
)

const (
	sidEng    = "S-1-5-21-1-2-3-1105"
	sidBlock  = "S-1-5-21-1-2-3-1106"
	sidAdmins = "S-1-5-32-544"
)

var testMap = map[string]string{
	sidAdmins:  "Administrators@corp.example.net",
	sidEng:     "eng-rw@corp.example.net",
	sidBlock:   "eng-blocked@corp.example.net",
	"S-1-5-18": "SYSTEM@corp.example.net",
	"S-1-5-11": "Authenticated Users@corp.example.net",
}

// A descriptor assembled by hand from MS-DTYP 2.4.6, independent of Marshal:
// owner BUILTIN\Administrators, one DACL ACE allowing Everyone FILE_ALL_ACCESS.
const handBuilt = "01000480" + "14000000" + "00000000" + "00000000" + "24000000" +
	"010200000000" + "0005" + "20000000" + "20020000" + // owner S-1-5-32-544
	"02001c0001000000" + // ACL header: revision 2, size 28, 1 ACE
	"00001400" + "ff011f00" + "010100000000000100000000" // ACE: allow, size 20, mask, S-1-1-0

func TestParseSelfRelativeHandBuilt(t *testing.T) {
	raw, err := hex.DecodeString(handBuilt)
	if err != nil {
		t.Fatal(err)
	}
	d, err := ParseSelfRelative(raw)
	if err != nil {
		t.Fatal(err)
	}
	if d.Owner != sidAdmins || d.Group != "" || !d.HasDacl || d.HasSacl {
		t.Fatalf("got %+v", d)
	}
	want := []ACE{{Type: TypeAllow, Mask: 0x1f01ff, SID: "S-1-1-0", Decoded: true}}
	if !reflect.DeepEqual(d.Dacl, want) {
		t.Fatalf("dacl %+v, want %+v", d.Dacl, want)
	}
	if d.SaclRead {
		t.Error("SaclRead set for a descriptor with no SACL")
	}
}

func TestParseSelfRelativeRefusals(t *testing.T) {
	good, _ := hex.DecodeString(handBuilt)
	cut := func(n int) []byte { return good[:n] }
	badRev := append([]byte{}, good...)
	badRev[0] = 2
	notSelf := append([]byte{}, good...)
	notSelf[3] = 0x00
	bigOff := append([]byte{}, good...)
	bigOff[16] = 0xff
	for name, in := range map[string][]byte{
		"short": cut(10), "truncated ACE": cut(50), "revision": badRev, "absolute": notSelf, "offset past end": bigOff,
	} {
		if _, err := ParseSelfRelative(in); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestSIDRoundTrip(t *testing.T) {
	for _, s := range []string{"S-1-1-0", sidAdmins, sidEng, "S-1-5-18", "S-1-0x100000000-1"} {
		b, err := marshalSID(s)
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		got, n, err := parseSID(b)
		if err != nil || got != s || n != len(b) {
			t.Errorf("%s: got %q, %d, %v", s, got, n, err)
		}
	}
	for _, bad := range []string{"", "S-2-1-0", "S-1", "S-1-x", "S-1-5-" + strings.Repeat("1-", 16) + "1"} {
		if _, err := marshalSID(bad); err == nil {
			t.Errorf("%q: want an error", bad)
		}
	}
}

const deptSDDL = "O:BAG:SYD:PAI(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;" + sidEng + ")(D;CI;0x40006;;;" + sidBlock +
	")(A;;0x1200a9;;;WD)(A;OICIID;0x1200a9;;;AU)S:(AU;OICISAFA;0x120116;;;WD)(AU;CIIOSA;0x10001;;;" + sidEng + ")"

func TestSDDLAndBinaryAgree(t *testing.T) {
	d, err := ParseSDDL(deptSDDL)
	if err != nil {
		t.Fatal(err)
	}
	if d.Owner != sidAdmins || d.Group != "S-1-5-18" || len(d.Dacl) != 5 || len(d.Sacl) != 2 {
		t.Fatalf("got %+v", d)
	}
	if d.Control&CtlDaclProtected == 0 || d.Control&CtlDaclAutoInherited == 0 {
		t.Errorf("control 0x%x lacks P/AI", d.Control)
	}
	raw, err := d.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseSelfRelative(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back, d) {
		t.Errorf("binary round trip differs:\n got %+v\nwant %+v", back, d)
	}
}

func TestSDDLRefusals(t *testing.T) {
	for name, in := range map[string]string{
		"junk":           "hello",
		"object ace":     "D:(OA;;FA;;;WD)",
		"conditional":    "D:(XA;;FA;;;WD;(@User.x==1))",
		"domain alias":   "O:DA",
		"unknown right":  "D:(A;;ZZ;;;WD)",
		"object guid":    "D:(A;;FA;00000000-0000-0000-0000-000000000000;;WD)",
		"five fields":    "D:(A;;FA;;WD)",
		"unbalanced":     "D:(A;;FA;;;WD",
		"two owners":     "O:BAO:BA",
		"bad flags":      "D:XX(A;;FA;;;WD)",
		"bad ace flags":  "D:(A;ZZ;FA;;;WD)",
		"bad sid":        "O:S-1-x",
		"odd right text": "D:(A;;FAF;;;WD)",
	} {
		if _, err := ParseSDDL(in); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestInspectParse(t *testing.T) {
	line := `{"path":"\\\\a\\s\\d","descriptor":{"owner":"` + sidAdmins + `","control":4,` +
		`"dacl":{"revision":2,"aces":[{"type":"allow","type_code":0,"flags":3,"flag_names":["OI","CI"],"mask":1179817,"sid":"S-1-1-0"}]},` +
		`"raw":"AA=="},"sacl_read":true}`
	d, path, err := ParseInspect([]byte(line), "")
	if err != nil {
		t.Fatal(err)
	}
	if path != `\\a\s\d` || !d.HasDacl || d.HasSacl || !d.SaclRead || d.Dacl[0].Mask != 1179817 || d.Dacl[0].Flags != 3 {
		t.Fatalf("got %q %+v", path, d)
	}
	two := line + "\n" + strings.Replace(line, `\\\\d`, `\\\\e`, 1)
	if _, _, err := ParseInspect([]byte(two), ""); err == nil || !strings.Contains(err.Error(), "--path") {
		t.Errorf("two lines without a path: %v", err)
	}
	if _, p, err := ParseInspect([]byte(two), `\\a\s\d`); err != nil || p != `\\a\s\d` {
		t.Errorf("picking by path: %q %v", p, err)
	}
	if _, _, err := ParseInspect([]byte(line), "nope"); err == nil {
		t.Error("an unknown path must be refused")
	}
	if _, _, err := ParseInspect([]byte(`{"path":"x","error":"open: Access is denied."}`), ""); err == nil || !strings.Contains(err.Error(), "Access is denied") {
		t.Errorf("an error line must be refused with its reason: %v", err)
	}
}

func TestLoadDetectsForms(t *testing.T) {
	d, _ := ParseSDDL(deptSDDL)
	raw, _ := d.Marshal()
	b64 := base64Std(raw)
	for form, in := range map[string]string{FormSDDL: deptSDDL, FormBinary: "  " + b64 + "\n"} {
		got, f, _, err := Load([]byte(in), "")
		if err != nil || f != form || !reflect.DeepEqual(got, d) {
			t.Errorf("%s: form %q err %v equal %v", form, f, err, reflect.DeepEqual(got, d))
		}
	}
	if _, _, _, err := Load([]byte("???"), ""); err == nil {
		t.Error("junk must be refused")
	}
	if _, _, _, err := Load([]byte("  \n"), ""); err == nil {
		t.Error("empty input must be refused")
	}
}

func TestBuildDeptFragment(t *testing.T) {
	d, _ := ParseSDDL(deptSDDL)
	f := Build(d, FormSDDL, "", Options{SIDMap: testMap})
	if !f.Complete || f.Perms == nil {
		t.Fatalf("incomplete: %s", f.Problems())
	}
	wantAcl := []string{
		"A:fd:Administrators@corp.example.net:rwanNxDtTdcCoy",
		// 0x1200a9 is read data, read named attrs, execute, read attrs, read ACL, sync.
		"A:fd:eng-rw@corp.example.net:rnxtcy",
		"D:d:eng-blocked@corp.example.net:waC",
		"A::EVERYONE@:rnxtcy",
	}
	if !reflect.DeepEqual(f.Perms.Acl, wantAcl) {
		t.Errorf("acl\n got %q\nwant %q", f.Perms.Acl, wantAcl)
	}
	if f.Perms.Sacl == nil || len(*f.Perms.Sacl) != 2 || !strings.HasPrefix((*f.Perms.Sacl)[0], "U:fdSF:EVERYONE@:") ||
		!strings.HasPrefix((*f.Perms.Sacl)[1], "U:diS:eng-rw@corp.example.net:") {
		t.Errorf("sacl %v", f.Perms.Sacl)
	}
	if f.DaclForm != "protected" {
		t.Errorf("form %q", f.DaclForm)
	}
	if len(f.Entries.Dacl) != 4 || len(f.InheritedEntries.Dacl) != 1 || f.InheritedEntries.Dacl[0].Index != 4 {
		t.Errorf("entries %d inherited %d", len(f.Entries.Dacl), len(f.InheritedEntries.Dacl))
	}
	if f.Owner.Principal == nil || *f.Owner.Principal != testMap[sidAdmins] {
		t.Errorf("owner %+v", f.Owner)
	}
}

func TestDaclForms(t *testing.T) {
	cases := map[string]string{
		"none":                   "O:BA",
		"inherits":               "D:AI(A;OICIID;FA;;;WD)",
		"explicit_plus_inherits": "D:AI(A;OICI;FA;;;WD)(A;OICIID;FA;;;WD)",
		"protected":              "D:P(A;OICI;FA;;;WD)",
	}
	for want, in := range cases {
		d, err := ParseSDDL(in)
		if err != nil {
			t.Fatal(err)
		}
		if got := Build(d, FormSDDL, "", Options{}).DaclForm; got != want {
			t.Errorf("%s: form %q", in, got)
		}
	}
}

func TestSaclStates(t *testing.T) {
	// No SACL read at all: sacl is null (no key).
	d, _ := ParseSDDL("D:(A;;FA;;;WD)")
	if f := Build(d, FormSDDL, "", Options{}); f.Perms.Sacl != nil {
		t.Errorf("unread SACL gave %v", *f.Perms.Sacl)
	}
	// Read and empty: sacl is [] (clear).
	d.SaclRead = true
	if f := Build(d, FormSDDL, "", Options{}); f.Perms.Sacl == nil || len(*f.Perms.Sacl) != 0 {
		t.Errorf("empty SACL gave %v", f.Perms.Sacl)
	}
}

func TestUnresolvedAndUnrepresentable(t *testing.T) {
	d, _ := ParseSDDL("D:(A;;FA;;;" + sidEng + ")(A;;FA;;;" + sidBlock + ")(A;;FA;;;" + sidEng + ")")
	f := Build(d, FormSDDL, "", Options{SIDMap: map[string]string{sidBlock: "x@y"}})
	if f.Complete || f.Perms != nil || !reflect.DeepEqual(f.Unresolved, []string{sidEng}) {
		t.Errorf("unresolved handling: %+v", f)
	}
	if f.Entries.Dacl[1].Line == nil || f.Entries.Dacl[0].Line != nil {
		t.Error("only the resolved entry has a line")
	}

	cases := map[string]string{
		"creator owner": "D:(A;;FA;;;CO)",
		"generic mask":  "D:(A;;GA;;;WD)",
		"audit in dacl": "D:(AU;SA;FA;;;WD)",
		"alarm in sacl": "S:(AL;SA;FA;;;WD)",
		"no SA or FA":   "S:(AU;;FA;;;WD)",
		"SA on allow":   "D:(A;SA;FA;;;WD)",
		"allow in sacl": "S:(A;;FA;;;WD)",
		"acc sys sec":   "D:(A;;0x1000000;;;WD)",
		"retention bit": "D:(A;;0x200;;;WD)",
	}
	for name, in := range cases {
		d, err := ParseSDDL(in)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		f := Build(d, FormSDDL, "", Options{SIDMap: map[string]string{"S-1-3-0": "co@x"}})
		if f.Complete || len(f.Unrepresentable) != 1 {
			t.Errorf("%s: complete %v unrepresentable %v", name, f.Complete, f.Unrepresentable)
		}
	}

	d, _ = ParseSDDL("D:(A;;FA;;;" + sidEng + ")")
	f = Build(d, FormSDDL, "", Options{SIDMap: map[string]string{sidEng: "a:b@x"}})
	if f.Complete || len(f.Unrepresentable) != 1 || !strings.Contains(f.Unrepresentable[0].Reason, "principal") {
		t.Errorf("a principal with a colon: %+v", f)
	}
}

// Every flag combination a spec can carry survives descriptor -> spec line ->
// ParseACELine -> saclplan.TranslateFlags unchanged: the translation here is
// the exact inverse of the one --smb-plan uses.
func TestFlagTranslationInvertsSaclplan(t *testing.T) {
	for inh := byte(0); inh < 16; inh++ { // OI CI NP IO
		for _, audit := range []byte{0, saclplan.WinSuccessfulAccess, saclplan.WinFailedAccess,
			saclplan.WinSuccessfulAccess | saclplan.WinFailedAccess} {
			flags := inh | audit
			list, typ := "dacl", byte(TypeAllow)
			if audit != 0 {
				list, typ = "sacl", TypeAudit
			}
			who := "x@y"
			line, why := translateACE(list, ACE{Type: typ, Flags: flags, Mask: 0x1, SID: sidEng, Decoded: true}, &who)
			if why != "" {
				t.Fatalf("flags 0x%02x: %s", flags, why)
			}
			ace, err := nfs4acl.ParseACELine(line)
			if err != nil {
				t.Fatalf("%q: %v", line, err)
			}
			got, _, err := saclplan.TranslateFlags(ace.Flags)
			if err != nil || got != flags {
				t.Errorf("flags 0x%02x -> %q -> 0x%02x (%v)", flags, line, got, err)
			}
		}
	}
}

// The round trip the contract promises (docs/build-spec-spec-json.md, 2.3):
// descriptor -> fragment -> spec rule -> --smb-plan: the plan's DACL and SACL are
// the descriptor's explicit ACEs, in order, with the same type, flags, mask and
// the principal the map gave.
func TestRoundTripThroughSmbPlan(t *testing.T) {
	d, _ := ParseSDDL(deptSDDL)
	f := Build(d, FormSDDL, "", Options{SIDMap: testMap})
	if !f.Complete {
		t.Fatal(f.Problems())
	}
	var y strings.Builder
	y.WriteString("protocol: nfsv4\nrules:\n  - match: {type: directory}\n    acl:\n")
	for _, l := range f.Perms.Acl {
		y.WriteString("      - \"" + l + "\"\n")
	}
	y.WriteString("    sacl:\n")
	for _, l := range *f.Perms.Sacl {
		y.WriteString("      - \"" + l + "\"\n")
	}
	s, err := spec.Parse([]byte(y.String()), "roundtrip")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := saclplan.BuildSMB(s, "roundtrip")
	if err != nil {
		t.Fatal(err)
	}
	r := plan.Rules[0]
	check := func(list string, got []saclplan.ACE, want []ACE, wantType func(byte) int) {
		t.Helper()
		var explicit []ACE
		for _, a := range want {
			if a.Flags&saclplan.WinInherited == 0 {
				explicit = append(explicit, a)
			}
		}
		if len(got) != len(explicit) {
			t.Fatalf("%s: plan has %d entries, descriptor %d explicit", list, len(got), len(explicit))
		}
		for i, a := range explicit {
			g := got[i]
			wantWho, ok := testMap[a.SID]
			if a.SID == "S-1-1-0" {
				wantWho = Everyone
			} else if !ok {
				t.Fatalf("no map entry for %s", a.SID)
			}
			if g.WindowsType != wantType(a.Type) || g.WindowsFlags != a.Flags || g.WindowsMask != a.Mask || g.Principal != wantWho {
				t.Errorf("%s[%d]: plan {type %d flags 0x%02x mask 0x%x %s}, descriptor {type %d flags 0x%02x mask 0x%x %s}",
					list, i, g.WindowsType, g.WindowsFlags, g.WindowsMask, g.Principal, wantType(a.Type), a.Flags, a.Mask, wantWho)
			}
		}
	}
	same := func(t byte) int { return int(t) }
	check("dacl", r.Dacl, d.Dacl, same)
	check("sacl", r.Sacl, d.Sacl, same)
}

func base64Std(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
