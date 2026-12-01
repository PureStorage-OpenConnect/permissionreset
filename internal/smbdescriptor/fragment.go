package smbdescriptor

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs4acl"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/saclplan"
)

// FragmentSchema is the spec-fragment version this build writes. Bump it on
// any change a consumer would have to know about.
const FragmentSchema = 1

// Everyone is the only principal this package names without a map: the spec
// form of S-1-1-0, which permissionreset-smb resolves itself.
const Everyone = "EVERYONE@"

// Options are what Build cannot learn from the descriptor.
type Options struct {
	// SIDMap names the account for a SID, as a spec principal (name@domain).
	// Go cannot resolve a SID, so every SID but S-1-1-0 needs an entry.
	SIDMap map[string]string
}

// Fragment is the result: the fields of one spec rule, plus everything a GUI
// needs to show how they were derived.
type Fragment struct {
	Schema           int           `json:"schema"`
	Kind             string        `json:"kind"`
	Input            string        `json:"input"`
	Path             string        `json:"path"`
	Complete         bool          `json:"complete"`
	Owner            Identity      `json:"owner"`
	Group            Identity      `json:"group"`
	DaclForm         string        `json:"dacl_form"`
	Control          Control       `json:"control"`
	Perms            *Perms        `json:"perms"`
	Entries          Lists         `json:"entries"`
	InheritedEntries Lists         `json:"inherited_entries"`
	Unresolved       []string      `json:"unresolved"`
	Unrepresentable  []Unrepresent `json:"unrepresentable"`
	Notes            []string      `json:"notes"`
}

// Identity is an owner or group: its SID, and its principal when the map names it.
type Identity struct {
	SID       string  `json:"sid"`
	Principal *string `json:"principal"`
}

// Control is the control-word flags a GUI shows.
type Control struct {
	DaclProtected     bool `json:"dacl_protected"`
	DaclAutoInherited bool `json:"dacl_auto_inherited"`
	SaclProtected     bool `json:"sacl_protected"`
	SaclAutoInherited bool `json:"sacl_auto_inherited"`
}

// Perms is the rule fragment. Acl is the explicit DACL as spec lines; an
// empty list means the rule says nothing about the DACL. Sacl is the explicit
// audit ACEs; nil (JSON null) means no sacl: key, an empty list means sacl: [].
type Perms struct {
	Acl  []string  `json:"acl"`
	Sacl *[]string `json:"sacl"`
}

// Lists are the DACL and SACL entries of one kind (explicit or inherited).
type Lists struct {
	Dacl []Entry `json:"dacl"`
	Sacl []Entry `json:"sacl"`
}

// Entry is one ACE with its Windows parts and, when translated, its spec line.
type Entry struct {
	Index     int     `json:"index"`
	Type      string  `json:"type"`
	Flags     byte    `json:"flags"`
	Mask      uint32  `json:"mask"`
	SID       string  `json:"sid"`
	Principal *string `json:"principal"`
	Line      *string `json:"line"`
}

// Unrepresent is an explicit ACE the spec cannot express, with the reason.
type Unrepresent struct {
	List   string `json:"list"`
	Index  int    `json:"index"`
	SID    string `json:"sid"`
	Reason string `json:"reason"`
}

// Build translates a descriptor. It never returns a partial Perms: when any
// explicit ACE is unresolved or unrepresentable, Complete is false and Perms is
// nil, so a caller cannot build a spec from half an ACL by accident.
func Build(d *Descriptor, form, path string, opt Options) *Fragment {
	f := &Fragment{
		Schema: FragmentSchema, Kind: "spec_fragment", Input: form, Path: path,
		Owner: identity(d.Owner, opt.SIDMap), Group: identity(d.Group, opt.SIDMap),
		Control: Control{
			DaclProtected:     d.Control&CtlDaclProtected != 0,
			DaclAutoInherited: d.Control&CtlDaclAutoInherited != 0,
			SaclProtected:     d.Control&CtlSaclProtected != 0,
			SaclAutoInherited: d.Control&CtlSaclAutoInherited != 0,
		},
		Entries:          Lists{Dacl: []Entry{}, Sacl: []Entry{}},
		InheritedEntries: Lists{Dacl: []Entry{}, Sacl: []Entry{}},
		Unresolved:       []string{},
		Unrepresentable:  []Unrepresent{},
		Notes:            []string{},
	}
	unresolved := map[string]bool{}
	var acl, sacl []string

	walk := func(list string, aces []ACE) []string {
		var lines []string
		for i, a := range aces {
			e := Entry{Index: i, Type: typeName(a.Type), Flags: a.Flags, Mask: a.Mask, SID: a.SID}
			if a.Decoded {
				e.Principal = principal(a.SID, opt.SIDMap)
			}
			dst := &f.Entries
			if a.Flags&saclplan.WinInherited != 0 {
				dst = &f.InheritedEntries
			}
			inherited := dst == &f.InheritedEntries
			if !inherited {
				line, why := translateACE(list, a, e.Principal)
				switch {
				case why != "":
					f.Unrepresentable = append(f.Unrepresentable, Unrepresent{List: list, Index: i, SID: a.SID, Reason: why})
				case e.Principal == nil:
					if !unresolved[a.SID] {
						unresolved[a.SID] = true
						f.Unresolved = append(f.Unresolved, a.SID)
					}
				default:
					e.Line = &line
					lines = append(lines, line)
				}
			}
			if list == "dacl" {
				dst.Dacl = append(dst.Dacl, e)
			} else {
				dst.Sacl = append(dst.Sacl, e)
			}
		}
		return lines
	}
	if d.HasDacl {
		acl = walk("dacl", d.Dacl)
	} else {
		f.Notes = append(f.Notes, "the descriptor has no DACL; a null DACL grants everyone full access")
	}
	if d.HasSacl {
		sacl = walk("sacl", d.Sacl)
	}

	f.DaclForm = "none"
	if d.HasDacl {
		switch {
		case d.Control&CtlDaclProtected != 0:
			f.DaclForm = "protected"
		case len(f.Entries.Dacl) == 0:
			f.DaclForm = "inherits"
		default:
			f.DaclForm = "explicit_plus_inherits"
		}
	}
	if len(f.InheritedEntries.Dacl) > 0 || len(f.InheritedEntries.Sacl) > 0 {
		f.Notes = append(f.Notes, "inherited ACEs (ID) are listed in inherited_entries and are not part of perms: permissionreset-smb computes inheritance from the parent")
	}
	if d.SaclRead && !d.HasSacl {
		f.Notes = append(f.Notes, "the object has no SACL: perms.sacl is [] (clear audit ACEs)")
	}

	f.Complete = len(f.Unresolved) == 0 && len(f.Unrepresentable) == 0
	if f.Complete {
		p := &Perms{Acl: orEmpty(acl)}
		switch {
		case d.HasSacl:
			l := orEmpty(sacl)
			p.Sacl = &l
		case d.SaclRead:
			l := []string{}
			p.Sacl = &l
		}
		f.Perms = p
	}
	return f
}

// Marshal renders the fragment as indented JSON with a trailing newline.
func (f *Fragment) Marshal() ([]byte, error) {
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Problems summarises why a fragment is incomplete, for an error message.
func (f *Fragment) Problems() string {
	var parts []string
	if len(f.Unresolved) > 0 {
		parts = append(parts, fmt.Sprintf("%d SID(s) have no name in the SID map: %s", len(f.Unresolved), strings.Join(f.Unresolved, ", ")))
	}
	for _, u := range f.Unrepresentable {
		parts = append(parts, fmt.Sprintf("%s ACE %d (%s): %s", u.List, u.Index, u.SID, u.Reason))
	}
	return strings.Join(parts, "; ")
}

func orEmpty(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

func identity(sid string, m map[string]string) Identity {
	return Identity{SID: sid, Principal: principal(sid, m)}
}

func principal(sid string, m map[string]string) *string {
	if sid == "S-1-1-0" {
		p := Everyone
		return &p
	}
	if p, ok := m[sid]; ok && p != "" {
		return &p
	}
	return nil
}

func typeName(t byte) string {
	switch t {
	case TypeAllow:
		return "allow"
	case TypeDeny:
		return "deny"
	case TypeAudit:
		return "audit"
	case TypeAlarm:
		return "alarm"
	}
	return fmt.Sprintf("0x%02x", t)
}

// winToNFS4Flags is the inverse of saclplan.TranslateFlags for the bits a
// spec line carries. ID is handled before this (inherited ACEs are not
// translated) and SA/FA only on audit ACEs.
var winToNFS4Flags = []struct {
	win  byte
	nfs4 uint32
}{
	{saclplan.WinObjectInherit, nfs4acl.FlagFileInherit},
	{saclplan.WinContainerInherit, nfs4acl.FlagDirInherit},
	{saclplan.WinNoPropagate, nfs4acl.FlagNoPropInherit},
	{saclplan.WinInheritOnly, nfs4acl.FlagInheritOnly},
	{saclplan.WinSuccessfulAccess, nfs4acl.FlagSuccessAccess},
	{saclplan.WinFailedAccess, nfs4acl.FlagFailedAccess},
}

// translateACE makes the spec line for one explicit ACE, or says why it
// cannot. who is the principal the SID map gave (nil when unresolved; the
// caller reports that, and the line is then not built).
func translateACE(list string, a ACE, who *string) (string, string) {
	if !a.Decoded {
		return "", fmt.Sprintf("ACE type 0x%02x has no spec form", a.Type)
	}
	var typ uint32
	switch {
	case list == "dacl" && a.Type == TypeAllow:
		typ = nfs4acl.TypeAllow
	case list == "dacl" && a.Type == TypeDeny:
		typ = nfs4acl.TypeDeny
	case list == "sacl" && a.Type == TypeAudit:
		typ = nfs4acl.TypeAudit
	default:
		return "", fmt.Sprintf("a %s ACE in the %s has no spec form (only allow and deny in a DACL, audit in a SACL)", typeName(a.Type), strings.ToUpper(list))
	}
	if creatorSIDs[a.SID] {
		return "", fmt.Sprintf("creator SID %s inherits as a different account on each object; a spec cannot name it", a.SID)
	}
	var flags uint32
	rest := a.Flags &^ (saclplan.WinInherited)
	for _, m := range winToNFS4Flags {
		if rest&m.win != 0 {
			flags |= m.nfs4
			rest &^= m.win
		}
	}
	if rest != 0 {
		return "", fmt.Sprintf("ACE flags 0x%02x carry bits with no spec form (0x%02x)", a.Flags, rest)
	}
	if list == "dacl" && flags&(nfs4acl.FlagSuccessAccess|nfs4acl.FlagFailedAccess) != 0 {
		return "", "an audit flag (SA or FA) on an allow or deny ACE"
	}
	if list == "sacl" && flags&(nfs4acl.FlagSuccessAccess|nfs4acl.FlagFailedAccess) == 0 {
		return "", "an audit ACE with neither SA nor FA audits nothing and a spec refuses it"
	}
	mask, err := saclplan.TranslateMask(a.Mask)
	if err != nil {
		return "", fmt.Sprintf("access mask 0x%08x has no spec form: %v", a.Mask, err)
	}
	if who == nil {
		return "", ""
	}
	if strings.ContainsAny(*who, ":\r\n") {
		return "", fmt.Sprintf("principal %q contains a character a spec line cannot hold (: or a line break)", *who)
	}
	line, err := nfs4acl.FormatACE(nfs4acl.ACE{Type: typ, Flags: flags, Mask: mask, Who: *who})
	if err != nil {
		return "", err.Error()
	}
	return line, ""
}

// creatorSIDs is S-1-3-0 to S-1-3-3: their inherited meaning depends on who
// created each object, so no spec line can say what they stand for.
var creatorSIDs = map[string]bool{"S-1-3-0": true, "S-1-3-1": true, "S-1-3-2": true, "S-1-3-3": true}
