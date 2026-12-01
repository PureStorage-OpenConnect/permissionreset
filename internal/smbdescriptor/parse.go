package smbdescriptor

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Input forms Load recognises.
const (
	FormInspect = "inspect"
	FormBinary  = "descriptor"
	FormSDDL    = "sddl"
)

// Load detects the form of data and decodes it. For inspect JSON lines, path
// picks one line by its "path" when the input has several; it is ignored for
// the other forms. The first return is the form that matched; the second is
// the path of the inspected object ("" for the other forms).
func Load(data []byte, path string) (*Descriptor, string, string, error) {
	t := bytes.TrimSpace(data)
	if len(t) == 0 {
		return nil, "", "", errors.New("input is empty")
	}
	switch {
	case t[0] == '{':
		d, p, err := ParseInspect(t, path)
		return d, FormInspect, p, err
	case isSDDLStart(t):
		d, err := ParseSDDL(string(t))
		return d, FormSDDL, "", err
	default:
		raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(t)), ""))
		if err != nil {
			return nil, "", "", errors.New("input is not inspect JSON, SDDL (O:, G:, D:, S:) or a base64 descriptor")
		}
		d, err := ParseSelfRelative(raw)
		return d, FormBinary, "", err
	}
}

func isSDDLStart(t []byte) bool {
	return len(t) >= 2 && t[1] == ':' && strings.IndexByte("OGDS", t[0]) >= 0
}

// inspectLine is the part of `permissionreset-smb inspect`'s record this
// package reads (snake_case, nulls omitted).
type inspectLine struct {
	Path       string `json:"path"`
	Error      string `json:"error"`
	SaclRead   *bool  `json:"sacl_read"`
	Descriptor *struct {
		Owner   string      `json:"owner"`
		Group   string      `json:"group"`
		Control uint16      `json:"control"`
		Dacl    *inspectACL `json:"dacl"`
		Sacl    *inspectACL `json:"sacl"`
		Raw     string      `json:"raw"`
	} `json:"descriptor"`
}

type inspectACL struct {
	Aces []struct {
		TypeCode byte    `json:"type_code"`
		Flags    byte    `json:"flags"`
		Mask     *uint32 `json:"mask"`
		Sid      string  `json:"sid"`
	} `json:"aces"`
}

// ParseInspect reads `inspect` JSON lines. With one line it is used; with
// several, path selects the line whose "path" matches exactly. A line that
// carries an error and no descriptor is refused with that error.
func ParseInspect(data []byte, path string) (*Descriptor, string, error) {
	var lines []inspectLine
	for i, raw := range bytes.Split(data, []byte("\n")) {
		raw = bytes.TrimSpace(raw)
		if len(raw) == 0 {
			continue
		}
		var l inspectLine
		if err := json.Unmarshal(raw, &l); err != nil {
			return nil, "", fmt.Errorf("inspect line %d: %w", i+1, err)
		}
		lines = append(lines, l)
	}
	if len(lines) == 0 {
		return nil, "", errors.New("no inspect lines in the input")
	}
	var pick *inspectLine
	switch {
	case path != "":
		for i := range lines {
			if lines[i].Path == path {
				pick = &lines[i]
				break
			}
		}
		if pick == nil {
			return nil, "", fmt.Errorf("no inspect line has path %q", path)
		}
	case len(lines) == 1:
		pick = &lines[0]
	default:
		return nil, "", fmt.Errorf("the input has %d inspect lines; pick one with --path", len(lines))
	}
	if pick.Descriptor == nil {
		if pick.Error != "" {
			return nil, "", fmt.Errorf("inspect could not read %q: %s", pick.Path, pick.Error)
		}
		return nil, "", fmt.Errorf("the inspect line for %q has no descriptor", pick.Path)
	}
	in := pick.Descriptor
	d := &Descriptor{Owner: in.Owner, Group: in.Group, Control: in.Control}
	conv := func(a *inspectACL, what string) ([]ACE, error) {
		out := make([]ACE, 0, len(a.Aces))
		for i, e := range a.Aces {
			ace := ACE{Type: e.TypeCode, Flags: e.Flags}
			if e.Mask != nil && e.Sid != "" {
				ace.Mask, ace.SID, ace.Decoded = *e.Mask, e.Sid, true
			}
			if ace.Decoded != (ace.Type <= TypeAlarm) {
				return nil, fmt.Errorf("%s ACE %d: type 0x%02x does not match its decoded body", what, i, ace.Type)
			}
			out = append(out, ace)
		}
		return out, nil
	}
	var err error
	if in.Dacl != nil {
		if d.Dacl, err = conv(in.Dacl, "DACL"); err != nil {
			return nil, "", err
		}
		d.HasDacl = true
	}
	if in.Sacl != nil {
		if d.Sacl, err = conv(in.Sacl, "SACL"); err != nil {
			return nil, "", err
		}
		d.HasSacl = true
	}
	d.SaclRead = d.HasSacl || (pick.SaclRead != nil && *pick.SaclRead)
	return d, pick.Path, nil
}

// sddlSIDs are the SDDL account aliases that name a fixed SID. Aliases that
// are relative to a domain (DA, DU, ...) need a domain SID and are refused.
var sddlSIDs = map[string]string{
	"WD": "S-1-1-0",      // Everyone
	"CO": "S-1-3-0",      // Creator Owner
	"CG": "S-1-3-1",      // Creator Group
	"IU": "S-1-5-4",      // Interactive
	"AN": "S-1-5-7",      // Anonymous
	"AU": "S-1-5-11",     // Authenticated Users
	"SY": "S-1-5-18",     // Local System
	"LS": "S-1-5-19",     // Local Service
	"NS": "S-1-5-20",     // Network Service
	"BA": "S-1-5-32-544", // Administrators
	"BU": "S-1-5-32-545", // Users
	"BG": "S-1-5-32-546", // Guests
}

// sddlRights are the rights tokens ParseSDDL knows. The generic ones stay
// generic bits; the translation later refuses them as unrepresentable.
var sddlRights = map[string]uint32{
	"GA": 0x10000000, "GR": 0x80000000, "GW": 0x40000000, "GX": 0x20000000,
	"RC": 0x00020000, "SD": 0x00010000, "WD": 0x00040000, "WO": 0x00080000,
	"FA": 0x001F01FF, "FR": 0x00120089, "FW": 0x00120116, "FX": 0x001200A0,
}

var sddlACETypes = map[string]byte{"A": TypeAllow, "D": TypeDeny, "AU": TypeAudit, "AL": TypeAlarm}

var sddlACEFlags = []struct {
	tok string
	bit byte
}{{"OI", 0x01}, {"CI", 0x02}, {"NP", 0x04}, {"IO", 0x08}, {"ID", 0x10}, {"SA", 0x40}, {"FA", 0x80}}

// ParseSDDL decodes an SDDL string (O:, G:, D:, S: components). Object,
// conditional, label and other ACE types are refused: nothing is guessed.
func ParseSDDL(s string) (*Descriptor, error) {
	s = strings.TrimSpace(s)
	if !isSDDLStart([]byte(s)) {
		return nil, errors.New("SDDL must start with one of the components O:, G:, D: or S")
	}
	d := &Descriptor{Control: CtlSelfRelative}
	// Split into components at top-level "X:" markers.
	type comp struct {
		kind byte
		text string
	}
	var comps []comp
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return nil, errors.New("SDDL has an unbalanced closing parenthesis")
			}
		}
		if depth == 0 && i+1 < len(s) && s[i+1] == ':' && strings.IndexByte("OGDS", s[i]) >= 0 {
			if i > start || len(comps) > 0 {
				comps[len(comps)-1].text = s[start:i]
			}
			comps = append(comps, comp{kind: s[i]})
			start = i + 2
			i++
		}
	}
	if depth != 0 {
		return nil, errors.New("SDDL has an unbalanced opening parenthesis")
	}
	comps[len(comps)-1].text = s[start:]

	seen := map[byte]bool{}
	for _, c := range comps {
		if seen[c.kind] {
			return nil, fmt.Errorf("SDDL has two %c: components", c.kind)
		}
		seen[c.kind] = true
		switch c.kind {
		case 'O', 'G':
			sid, err := sddlSID(strings.TrimSpace(c.text))
			if err != nil {
				return nil, fmt.Errorf("%c: %w", c.kind, err)
			}
			if c.kind == 'O' {
				d.Owner = sid
			} else {
				d.Group = sid
			}
		case 'D', 'S':
			ctl, aces, err := sddlACL(c.kind, c.text)
			if err != nil {
				return nil, err
			}
			d.Control |= ctl
			if c.kind == 'D' {
				d.Control |= CtlDaclPresent
				d.HasDacl, d.Dacl = true, aces
			} else {
				d.Control |= CtlSaclPresent
				d.HasSacl, d.Sacl = true, aces
			}
		}
	}
	d.SaclRead = d.HasSacl
	return d, nil
}

func sddlSID(s string) (string, error) {
	if sid, ok := sddlSIDs[s]; ok {
		return sid, nil
	}
	if strings.HasPrefix(s, "S-1-") {
		if _, err := marshalSID(s); err != nil {
			return "", err
		}
		return s, nil
	}
	return "", fmt.Errorf("account %q is not a supported alias or an S-1-... SID", s)
}

// sddlACL parses the text after "D:" or "S:": ACL flags, then (ACE)...
func sddlACL(kind byte, text string) (uint16, []ACE, error) {
	text = strings.TrimSpace(text)
	flagsText := text
	rest := ""
	if i := strings.IndexByte(text, '('); i >= 0 {
		flagsText, rest = text[:i], text[i:]
	}
	var ctl uint16
	prot, ai := uint16(CtlDaclProtected), uint16(CtlDaclAutoInherited)
	if kind == 'S' {
		prot, ai = CtlSaclProtected, CtlSaclAutoInherited
	}
	for f := strings.TrimSpace(flagsText); f != ""; {
		switch {
		case strings.HasPrefix(f, "P"):
			ctl |= prot
			f = f[1:]
		case strings.HasPrefix(f, "AI"):
			ctl |= ai
			f = f[2:]
		case strings.HasPrefix(f, "AR"):
			f = f[2:] // auto-inherit required: not stored in the ACL's ACEs
		default:
			return 0, nil, fmt.Errorf("%c: unknown ACL flags %q", kind, f)
		}
	}
	aces := []ACE{}
	for rest != "" {
		if rest[0] != '(' {
			return 0, nil, fmt.Errorf("%c: expected ( at %q", kind, rest)
		}
		end := strings.IndexByte(rest, ')')
		if end < 0 || strings.Contains(rest[1:end], "(") {
			return 0, nil, fmt.Errorf("%c: unbalanced or conditional ACE near %q", kind, rest)
		}
		a, err := sddlACE(rest[1:end])
		if err != nil {
			return 0, nil, fmt.Errorf("%c: ACE %d: %w", kind, len(aces), err)
		}
		aces = append(aces, a)
		rest = strings.TrimSpace(rest[end+1:])
	}
	return ctl, aces, nil
}

func sddlACE(s string) (ACE, error) {
	f := strings.Split(s, ";")
	if len(f) != 6 {
		return ACE{}, fmt.Errorf("%q has %d fields, want 6 (type;flags;rights;object;inherit-object;account)", s, len(f))
	}
	typ, ok := sddlACETypes[f[0]]
	if !ok {
		return ACE{}, fmt.Errorf("ACE type %q is not supported (A, D, AU, AL only)", f[0])
	}
	if f[3] != "" || f[4] != "" {
		return ACE{}, errors.New("object ACE GUIDs are not supported")
	}
	var flags byte
	for t := f[1]; t != ""; {
		hit := false
		for _, e := range sddlACEFlags {
			if strings.HasPrefix(t, e.tok) {
				flags |= e.bit
				t = t[len(e.tok):]
				hit = true
				break
			}
		}
		if !hit {
			return ACE{}, fmt.Errorf("unknown ACE flags %q", f[1])
		}
	}
	mask, err := sddlMask(f[2])
	if err != nil {
		return ACE{}, err
	}
	sid, err := sddlSID(f[5])
	if err != nil {
		return ACE{}, err
	}
	return ACE{Type: typ, Flags: flags, Mask: mask, SID: sid, Decoded: true}, nil
}

func sddlMask(s string) (uint32, error) {
	if s == "" {
		return 0, nil
	}
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") || (s[0] >= '0' && s[0] <= '9') {
		v, err := strconv.ParseUint(s, 0, 32)
		if err != nil {
			return 0, fmt.Errorf("rights %q: %w", s, err)
		}
		return uint32(v), nil
	}
	if len(s)%2 != 0 {
		return 0, fmt.Errorf("rights %q is not a list of two-letter tokens", s)
	}
	var m uint32
	for i := 0; i < len(s); i += 2 {
		bit, ok := sddlRights[s[i:i+2]]
		if !ok {
			return 0, fmt.Errorf("rights token %q is not supported", s[i:i+2])
		}
		m |= bit
	}
	return m, nil
}
