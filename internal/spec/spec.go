package spec

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs4acl"
	"gopkg.in/yaml.v3"
)

type Spec struct {
	Protocol string    `yaml:"protocol"`
	Default  RulePerms `yaml:"default"`
	Rules    []Rule    `yaml:"rules"`
	SMB      SMBConfig `yaml:"smb"`

	// Exclude lists glob patterns naming objects the run must not touch. See
	// NewExcluder for the matching rules; the CLI's --exclude flag adds to this
	// list rather than replacing it.
	Exclude []string `yaml:"exclude"`
}

type Rule struct {
	Match     RuleMatch `yaml:"match"`
	RulePerms `yaml:",inline"`
}

type RuleMatch struct {
	Type    string `yaml:"type"`
	Pattern string `yaml:"pattern"`
	// Path scopes the rule to objects at a path relative to the run root, as a
	// '/'-separated glob (pathglob.go): "**" as a whole segment spans depths,
	// every other segment is one filepath.Match against one path segment. ""
	// (the key omitted) matches at any path, exactly as a spec without it
	// always has. It ANDs with Type and Pattern, and matching is
	// case-insensitive only for protocol smb.
	Path string `yaml:"path"`

	// parsedPath is Path parsed once at validate, populated like encodedACL:
	// Load-built specs carry it, struct literals parse lazily at match time.
	parsedPath *pathPattern
}

type RulePerms struct {
	Mode  string   `yaml:"mode"`
	ACL   []string `yaml:"acl"`
	DACL  []string `yaml:"dacl"`
	Owner string   `yaml:"owner"`
	Group string   `yaml:"group"`

	// Sacl is the audit ACEs ("U" lines) to write alongside acl:, as a separate
	// list rather than mixed into acl: because they go on the wire last and are
	// validated differently (every line must be type U carrying S, F, or both).
	//
	// It is *[]string, not []string, because the SACL guard (MissingSACL) needs
	// to tell "no sacl: key at all" from "sacl: []" -- an explicit, deliberate
	// empty audit ACL. A plain []string cannot: both decode to a nil/empty
	// slice. A custom UnmarshalYAML was the other option the plan considered,
	// but RulePerms is embedded with `yaml:",inline"` in Rule, and yaml.v3
	// flattens an inlined struct's fields into the parent by reflection rather
	// than calling the inlined type's UnmarshalYAML -- so a custom unmarshaler
	// here would fire for `default:` (a plain nested field) but silently not
	// fire for `rules: [...]` entries (inline). The pointer works identically
	// in both shapes and needs no custom decoder, so KnownFields(true) keeps
	// rejecting unknown keys (e.g. a typo'd sacl_mode:) exactly as it does today.
	Sacl *[]string `yaml:"sacl"`

	// DaclFlags is the dacl-mode control-flag list ("auto_inherit",
	// "protected", "defaulted") to write as the dacl attribute's flags word,
	// alongside acl:. Like Sacl it is *[]string, for the same reason: presence
	// is the meaning. The key absent means "write back the flags value read
	// just before the write"; `dacl_flags: []` is an explicit, deliberate
	// empty list that clears
	// all three flags. It is legal only for protocol nfsv4 and only on a rule
	// that also names acl:, and it is a separate key from dacl: (the SMB
	// rule's ACE list), which it does not reuse or affect.
	//
	// The pointer-not-slice reasoning is Sacl's: RulePerms is embedded with
	// `yaml:",inline"` in Rule, so a custom UnmarshalYAML here would not fire
	// for rules entries, and a plain []string cannot tell the key absent from
	// an explicit empty list.
	DaclFlags *[]string `yaml:"dacl_flags"`

	// encodedACL is ACL++SACL in wire form, encoded once when the spec is
	// validated.
	//
	// It exists because the apply path used to re-parse and re-encode these
	// strings for every object: a 1.1M-object run spent 280 MB splitting the same
	// handful of ACE lines over and over. The spec is immutable after Load, so
	// the answer is the same every time.
	//
	// Unexported and untagged so YAML neither reads nor writes it -- a spec file
	// cannot supply pre-encoded bytes, and the only way to populate it is to go
	// through the parser that validates them.
	encodedACL []byte

	// saclACEs is Sacl parsed into ACE structs, populated by validatePerms. It
	// exists so encodedACL can be built as Encode(aclACEs ++ saclACEs) without
	// re-parsing the SACL lines, and so a future caller (the privilege preflight)
	// can ask what audit ACEs a rule carries without re-parsing Sacl itself.
	saclACEs []nfs4acl.ACE

	// aclACEs is ACL parsed into ACE structs, populated by validatePerms for
	// the same reason saclACEs is: the dacl-mode apply path needs the parsed
	// ACE list (the dacl attribute carries a structured ACE array, not
	// attribute 12's wire bytes), and re-parsing the same handful of lines per
	// object is the repetition encodedACL exists to avoid.
	aclACEs []nfs4acl.ACE
}

// KeepDACL reports whether this is a DACL-keeping rule: sacl: is given and
// acl: is not. Such a rule replaces only the object's audit ACEs and leaves the
// DACL the object already has (plan v3), so it has no EncodedACL of its own.
func (p *RulePerms) KeepDACL() bool {
	return p.Sacl != nil && len(p.ACL) == 0
}

// PreserveSACL reports whether this rule replaces the DACL and keeps the
// object's existing audit ACEs: acl: is given and no sacl: key is (PS-04).
// Saying nothing about auditing preserves it; sacl: entries replace it, and
// sacl: [] clears it. Under --sacl such a rule is refused at load instead
// (MissingSACL), so this only governs a run without --sacl.
func (p *RulePerms) PreserveSACL() bool {
	return len(p.ACL) > 0 && p.Sacl == nil
}

// SaclSet reports whether this rule's spec text named a sacl: key at all,
// `sacl: []` included. It is the distinction MissingSACL and the guard act on:
// a nil Sacl means the operator said nothing about auditing, while a non-nil,
// empty Sacl means they said "no audit ACEs, on purpose."
func (p *RulePerms) SaclSet() bool {
	return p.Sacl != nil
}

// daclFlagNames maps the spec's dacl_flags: names to the NFSv4.1 aclflag4
// bits (nfs4acl.ACL4Flag*). The names are the flags spelled the way RFC 8881
// spells them, minus the ACL4_ prefix.
var daclFlagNames = map[string]uint32{
	"auto_inherit": nfs4acl.ACL4FlagAutoInherit,
	"protected":    nfs4acl.ACL4FlagProtected,
	"defaulted":    nfs4acl.ACL4FlagDefaulted,
}

// DACLFlags returns the dacl-mode control-flag word this rule names, and
// whether it named one at all.
//
// set is the presence distinction the *[]string exists for: false means the
// spec said nothing about the flags word and the caller should keep the
// object's current one; true means the word is the operator's, `[]` included
// (which yields 0: clear all three flags). Validation has already rejected
// unknown names and duplicates for a spec built by Load, so the flags word is
// a straight map of the listed names.
func (p *RulePerms) DACLFlags() (flags uint32, set bool) {
	if p.DaclFlags == nil {
		return 0, false
	}
	for _, name := range *p.DaclFlags {
		flags |= daclFlagNames[name]
	}
	return flags, true
}

// ACLACEs returns this rule's ALLOW/DENY ACEs (the acl: list), parsed. It is
// the dacl-mode apply path's input: the dacl attribute carries a structured
// ACE array, and the parsed slice is built once by validatePerms rather than
// re-parsed per object.
//
// Like SaclACEs, it falls back to an on-demand parse when aclACEs was never
// populated (a Spec built as a struct literal -- tests, and nothing stops
// future code from doing the same -- has not been through validate()).
// Returning nil there would read as "no ACEs configured" for a rule that
// plainly configures some. Lines that fail to parse return nil, matching
// SaclACEs's behavior; Load-built specs cannot reach that case.
func (p *RulePerms) ACLACEs() []nfs4acl.ACE {
	if p.aclACEs != nil {
		return p.aclACEs
	}
	if len(p.ACL) == 0 {
		return nil
	}
	aces, err := parseACELines(p.ACL)
	if err != nil {
		return nil
	}
	return aces
}

// SaclACEs returns this rule's audit ACEs, parsed. It exists so a caller
// outside this package -- the privilege preflight -- can ask what audit ACEs a
// rule carries without re-parsing Sacl itself.
//
// Like EncodedACL, it falls back to an on-demand parse when saclACEs was never
// populated: a Spec built by Load always has it precomputed by validatePerms,
// but a struct literal (tests, and nothing stops future code from doing the
// same) has not been through validate(). Returning nil there would be the
// dangerous answer for a caller probing write privilege -- it would read as
// "no audit ACEs configured" for a rule that plainly configures some.
func (p *RulePerms) SaclACEs() []nfs4acl.ACE {
	if p.saclACEs != nil {
		return p.saclACEs
	}
	if p.Sacl == nil {
		return nil
	}
	aces, err := parseACELines(*p.Sacl)
	if err != nil {
		return nil
	}
	return aces
}

// EncodedACL returns the wire-form ACL for these permissions, or nil when none
// is configured. The bytes are shared, not copied: callers must treat them as
// read-only, which every caller does -- they go straight to SetACL or to a
// structural comparison.
//
// A Spec built by Load always has this precomputed. A Spec assembled as a struct
// literal -- which tests do, and which nothing stops future code from doing --
// has not been through validate(), so this encodes on demand instead of
// returning nil. Returning nil would be the dangerous answer: the apply path
// would read it as "no ACL configured" for a rule that plainly configures one,
// and skip objects it was asked to fix.
//
// The fallback is deliberately uncached. Caching it would need a lock or a
// sync.Once here, and this is read concurrently by every apply worker; paying
// for that on every Load-built spec to speed up a path only tests take is the
// wrong trade. The encode is idempotent and the inputs are immutable, so the
// fallback is safe to run concurrently.
func (p *RulePerms) EncodedACL() []byte {
	if p.encodedACL != nil {
		return p.encodedACL
	}
	// No acl: means no fixed bytes: a DACL-keeping rule is built per object
	// from that object's DACL, never from this.
	if len(p.ACL) == 0 {
		return nil
	}
	aclACEs, err := parseACELines(p.ACL)
	if err != nil {
		return nil
	}
	var saclACEs []nfs4acl.ACE
	if p.Sacl != nil {
		saclACEs, err = parseACELines(*p.Sacl)
		if err != nil {
			return nil
		}
	}
	return nfs4acl.Encode(append(aclACEs, saclACEs...))
}

// parseACELines parses a YAML-style ACE list (blank lines and #-comments
// tolerated, same as validatePerms and countACEs) into ACE structs, in order.
func parseACELines(lines []string) ([]nfs4acl.ACE, error) {
	var aces []nfs4acl.ACE
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if t == "" || t[0] == '#' {
			continue
		}
		ace, err := nfs4acl.ParseACELine(line)
		if err != nil {
			return nil, err
		}
		aces = append(aces, ace)
	}
	return aces, nil
}

type SMBConfig struct {
	Server      string `yaml:"server"`
	Share       string `yaml:"share"`
	Credentials string `yaml:"credentials"`
}

// Parse parses and validates a spec from in-memory YAML bytes.
// source is used in error messages (e.g. a file path or "<generated>").
// It shares all validation with Load.
func Parse(data []byte, source string) (*Spec, error) {
	// dacl_flags is validated at the node level before the typed decode, for
	// one reason the typed decode cannot express: yaml.v3 answers a null
	// (a bare `dacl_flags:` or an explicit `~`, and a null element) by setting
	// the Go zero value -- nil pointer, empty string -- without an error, so
	// both shapes would decode into "key absent" and "empty name" silently.
	// Neither is a legal spelling: null is not a flag list, and no flag is
	// named by the empty string. See rejectNullDaclFlags.
	var root yaml.Node
	if err := yaml.NewDecoder(strings.NewReader(string(data))).Decode(&root); err != nil {
		return nil, fmt.Errorf("parse spec %s: %w", source, err)
	}
	if err := rejectNullDaclFlags(&root); err != nil {
		return nil, fmt.Errorf("spec %s: %w", source, err)
	}

	var s Spec
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("parse spec %s: %w", source, err)
	}
	if err := s.validate(); err != nil {
		return nil, fmt.Errorf("spec %s: %w", source, err)
	}
	return &s, nil
}

// rejectNullDaclFlags walks the parsed YAML document and refuses every
// dacl_flags: key whose value is null, or whose list carries a null element.
// Only a sequence of non-null strings -- the empty list included -- is a legal
// value. It walks every mapping, not just the shapes that hold rules today,
// so a future nesting of the same key cannot reintroduce the hole.
func rejectNullDaclFlags(n *yaml.Node) error {
	switch n.Kind {
	case yaml.DocumentNode:
		for _, c := range n.Content {
			if err := rejectNullDaclFlags(c); err != nil {
				return err
			}
		}
		return nil
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			key, val := n.Content[i], n.Content[i+1]
			if key.Value != "dacl_flags" {
				if err := rejectNullDaclFlags(val); err != nil {
					return err
				}
				continue
			}
			if val.Tag == "!!null" {
				return fmt.Errorf("dacl_flags: a null value is not a flag list; omit the key to write each object's current flags word back, or write [] to clear the flags")
			}
			if val.Kind == yaml.SequenceNode {
				for j, el := range val.Content {
					if el.Tag == "!!null" {
						return fmt.Errorf("dacl_flags: element %d is null; every element must name a flag (auto_inherit, protected, defaulted)", j+1)
					}
				}
			}
		}
		return nil
	case yaml.SequenceNode:
		for _, c := range n.Content {
			if err := rejectNullDaclFlags(c); err != nil {
				return err
			}
		}
		return nil
	default:
		return nil
	}
}

func Load(path string) (*Spec, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read spec: %w", err)
	}
	return Parse(data, path)
}

var validProtocols = map[string]bool{"posix": true, "nfsv4": true, "smb": true}

func (s *Spec) validate() error {
	if s.Protocol == "" {
		return fmt.Errorf("missing required key 'protocol'")
	}
	if !validProtocols[s.Protocol] {
		return fmt.Errorf("unknown protocol %q (valid: posix, nfsv4, smb)", s.Protocol)
	}

	if err := s.validatePerms("default", &s.Default); err != nil {
		return err
	}
	for i := range s.Rules {
		r := &s.Rules[i]
		label := fmt.Sprintf("rule[%d]", i)
		if r.Match.Type != "" && r.Match.Type != "file" && r.Match.Type != "directory" {
			return fmt.Errorf("%s: unknown match type %q (valid: file, directory)", label, r.Match.Type)
		}
		if r.Match.Pattern != "" {
			if _, err := filepath.Match(r.Match.Pattern, "test"); err != nil {
				return fmt.Errorf("%s: invalid glob pattern %q: %w", label, r.Match.Pattern, err)
			}
		}
		if r.Match.Path != "" {
			pp, err := parsePathPattern(r.Match.Path)
			if err != nil {
				return fmt.Errorf("%s: %w", label, err)
			}
			r.Match.parsedPath = pp
		}
		if err := s.validatePerms(label, &r.RulePerms); err != nil {
			return err
		}
	}

	if err := s.checkPathShadowing(); err != nil {
		return err
	}

	for i, p := range s.Exclude {
		if err := ValidateExcludePattern(p); err != nil {
			return fmt.Errorf("exclude[%d]: %w", i, err)
		}
	}

	if s.Protocol == "smb" {
		return fmt.Errorf("protocol %q is not yet supported; use posix or nfsv4", s.Protocol)
	}

	// Reject specs with no effective operation.
	if !s.hasEffectiveOp() {
		return fmt.Errorf("spec has no effective operation: default and all rules are empty")
	}

	return nil
}

func (s *Spec) hasEffectiveOp() bool {
	if s.Default.Mode != "" || len(s.Default.ACL) > 0 || len(s.Default.DACL) > 0 ||
		s.Default.Owner != "" || s.Default.Group != "" || s.Default.Sacl != nil {
		return true
	}
	for i := range s.Rules {
		r := &s.Rules[i]
		if r.Mode != "" || len(r.ACL) > 0 || len(r.DACL) > 0 ||
			r.Owner != "" || r.Group != "" || r.Sacl != nil {
			return true
		}
	}
	return false
}

func (s *Spec) validatePerms(label string, p *RulePerms) error {
	if p.Owner != "" || p.Group != "" {
		fmt.Fprintf(os.Stderr, "NOTE: %s sets owner/group — use --set-owner to apply (requires root or CAP_CHOWN)\n", label)
	}

	// dacl_flags is a dacl-mode key: it names the flags word of the NFSv4.1
	// dacl attribute, which the acl-attribute write cannot carry, so it is
	// meaningless outside protocol nfsv4 (posix mode bits and SMB specs have
	// no such word).
	if p.DaclFlags != nil && s.Protocol != "nfsv4" {
		return fmt.Errorf("%s: dacl_flags is only valid for protocol nfsv4", label)
	}

	switch s.Protocol {
	case "posix":
		if len(p.ACL) > 0 || len(p.DACL) > 0 {
			return fmt.Errorf("%s: acl/dacl fields are not valid for protocol posix", label)
		}
		if p.Sacl != nil {
			return fmt.Errorf("%s: sacl field is not valid for protocol posix -- posix mode bits have no audit ACEs", label)
		}
		if p.Mode != "" {
			m, err := strconv.ParseUint(p.Mode, 8, 32)
			if err != nil {
				return fmt.Errorf("%s: invalid mode %q: must be octal (e.g. \"0755\")", label, p.Mode)
			}
			if m > 07777 {
				return fmt.Errorf("%s: mode %q exceeds 07777", label, p.Mode)
			}
		}
	case "nfsv4":
		if p.Mode != "" {
			return fmt.Errorf("%s: mode field is not valid for protocol nfsv4", label)
		}
		var aclACEs []nfs4acl.ACE
		for j, line := range p.ACL {
			if strings.TrimSpace(line) == "" || line[0] == '#' {
				continue
			}
			ace, err := nfs4acl.ParseACELine(line)
			if err != nil {
				return fmt.Errorf("%s: acl[%d]: %w", label, j, err)
			}
			switch ace.Type {
			case nfs4acl.TypeAudit:
				return fmt.Errorf("%s: acl[%d]: U (audit) ACEs belong in sacl:, not acl: -- move this line to the sacl list", label, j)
			case nfs4acl.TypeAlarm:
				return fmt.Errorf("%s: acl[%d]: L (alarm) ACEs belong in sacl:, not acl: -- move this line to the sacl list", label, j)
			}
			aclACEs = append(aclACEs, ace)
		}

		// dacl_flags is presence-sensitive like sacl: (the key absent keeps the
		// object's current flags word; `[]` is a deliberate clear), it needs an
		// ACL to describe, and a name that is not one of the three RFC 8881
		// aclflag4 bits is a typo that would otherwise silently write a flags
		// word missing that bit -- so it is refused here, at load, with the
		// same labels the errors above use. Duplicates are refused for the same
		// reason: a repeated name is a spec mistake, not a stronger one.
		if p.DaclFlags != nil {
			if len(p.ACL) == 0 {
				return fmt.Errorf("%s: dacl_flags requires acl: -- the flags word describes the ACL the rule writes", label)
			}
			seen := map[string]bool{}
			for _, name := range *p.DaclFlags {
				if _, ok := daclFlagNames[name]; !ok {
					return fmt.Errorf("%s: unknown dacl_flags name %q (valid: auto_inherit, protected, defaulted)", label, name)
				}
				if seen[name] {
					return fmt.Errorf("%s: duplicate dacl_flags name %q", label, name)
				}
				seen[name] = true
			}
		}

		var saclACEs []nfs4acl.ACE
		if p.Sacl != nil {
			for j, line := range *p.Sacl {
				if strings.TrimSpace(line) == "" || line[0] == '#' {
					continue
				}
				ace, err := nfs4acl.ParseACELine(line)
				if err != nil {
					return fmt.Errorf("%s: sacl[%d]: %w", label, j, err)
				}
				if ace.Type != nfs4acl.TypeAudit {
					return fmt.Errorf("%s: sacl[%d]: only U (audit) ACEs are valid in a sacl list", label, j)
				}
				if ace.Flags&(nfs4acl.FlagSuccessAccess|nfs4acl.FlagFailedAccess) == 0 {
					return fmt.Errorf("%s: sacl[%d]: a U ACE must carry S, F, or both", label, j)
				}
				saclACEs = append(saclACEs, ace)
			}
		}
		p.saclACEs = saclACEs
		p.aclACEs = aclACEs

		// Encode once, here, where a failure is still a spec error reported
		// before traversal rather than a per-object error 400,000 objects in.
		// The loops above have already established every line parses, so the
		// only failures left are the size limits EncodeChecked enforces -- an
		// acl:/sacl: list beyond MaxACEs entries, or a who field beyond
		// MaxWhoLen bytes -- and those are spec errors like any other, named
		// with the rule's label the way the line errors above are.
		//
		// The SACL goes last because FA stores it last: the positional ACLEqual
		// comparison --compare and --validate use holds only if this spec's
		// wire order matches what the array hands back.
		//
		// A DACL-keeping rule (sacl: with no acl:) gets no encodedACL: its wire
		// form depends on each object's own DACL, so there is no one set of bytes
		// to cache, and a SACL-only ACL written blind would remove all access.
		if len(aclACEs) > 0 {
			encoded, err := nfs4acl.EncodeChecked(append(aclACEs, saclACEs...))
			if err != nil {
				return fmt.Errorf("%s: %w", label, err)
			}
			p.encodedACL = encoded
		} else if len(saclACEs) > 0 {
			// A DACL-keeping rule skips the encode above, but its SACL ACEs are
			// still encoded later, per object, by JoinACL -- which applies no
			// limits. Check them here so an oversized sacl: entry is a load-time
			// spec error naming the rule, not a per-object surprise.
			if _, err := nfs4acl.EncodeChecked(saclACEs); err != nil {
				return fmt.Errorf("%s: %w", label, err)
			}
		}
	}

	return nil
}

// MissingSACL returns the label of every nfsv4 rule -- "default" or
// "rule[N]", matching the labels validate's own errors use -- that sets acl:
// but names no sacl: key at all. It is empty for a posix spec, since the guard
// only concerns the NFSv4 write that replaces DACL and SACL together.
//
// This is the SACL guard's data: on FlashArray, writing a DACL with no SACL
// deletes whatever audit ACEs the object already carries. internal/run refuses
// a spec with a non-empty MissingSACL() when the operator passes --sacl,
// and a rule that already has sacl: (even sacl: []) is not reported here --
// that is the operator saying what they want, empty or not.
func (s *Spec) MissingSACL() []string {
	if s.Protocol != "nfsv4" {
		return nil
	}
	var out []string
	check := func(label string, p *RulePerms) {
		if len(p.ACL) > 0 && p.Sacl == nil {
			out = append(out, label)
		}
	}
	check("default", &s.Default)
	for i := range s.Rules {
		check(fmt.Sprintf("rule[%d]", i), &s.Rules[i].RulePerms)
	}
	return out
}

// SyntheticRangePrincipals returns "label: who" for every acl: and sacl:
// entry of an nfsv4 rule whose principal is an id at or above
// nfs4acl.SyntheticIDFloor. FlashBlade decodes such ids as 1000000000+RID on
// write (#52, #50), so internal/run refuses an apply that names one.
//
// A numeric who is checked as written. A name@domain who is checked only when
// lookup is non-nil and resolves it, and is reported as "label: who=id". A
// special (OWNER@, EVERYONE@) is never checked.
func (s *Spec) SyntheticRangePrincipals(lookup func(who string, isGroup bool) (string, bool)) []string {
	if s.Protocol != "nfsv4" {
		return nil
	}
	var out []string
	checkLine := func(label, line string) {
		a, err := nfs4acl.ParseACELine(line)
		if err != nil {
			return
		}
		switch {
		case nfs4acl.IsSyntheticRangeWho(a.Who):
			out = append(out, label+": "+a.Who)
		case lookup != nil && strings.Contains(a.Who, "@") && !strings.HasSuffix(a.Who, "@"):
			if id, ok := lookup(a.Who, a.Flags&nfs4acl.FlagGroup != 0); ok && nfs4acl.IsSyntheticRangeWho(id) {
				out = append(out, label+": "+a.Who+"="+id)
			}
		}
	}
	check := func(label string, p *RulePerms) {
		for _, line := range p.ACL {
			checkLine(label, line)
		}
		if p.Sacl != nil {
			for _, line := range *p.Sacl {
				checkLine(label, line)
			}
		}
	}
	check("default", &s.Default)
	for i := range s.Rules {
		check(fmt.Sprintf("rule[%d]", i), &s.Rules[i].RulePerms)
	}
	return out
}

// NamedPrincipals returns one ACE per distinct (who, group flag) named by any
// acl: or sacl: entry of an nfsv4 spec, in first-seen order. Only Who and
// FlagGroup are meaningful in the result. Specials (OWNER@, EVERYONE@) are
// left out, and so is any who that is already nobody (nfs4acl.IsUnmappedWho):
// the probe built from this list asks which principals the array renders as
// nobody, and those were written that way on purpose.
func (s *Spec) NamedPrincipals() []nfs4acl.ACE {
	if s.Protocol != "nfsv4" {
		return nil
	}
	var out []nfs4acl.ACE
	seen := map[nfs4acl.ACE]bool{}
	addLine := func(line string) {
		a, err := nfs4acl.ParseACELine(line)
		if err != nil || strings.HasSuffix(a.Who, "@") || nfs4acl.IsUnmappedWho(a.Who) {
			return
		}
		p := nfs4acl.ACE{Flags: a.Flags & nfs4acl.FlagGroup, Who: a.Who}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	add := func(p *RulePerms) {
		for _, line := range p.ACL {
			addLine(line)
		}
		if p.Sacl != nil {
			for _, line := range *p.Sacl {
				addLine(line)
			}
		}
	}
	add(&s.Default)
	for i := range s.Rules {
		add(&s.Rules[i].RulePerms)
	}
	return out
}

// UsesSacl reports whether any nfsv4 rule (default included) carries at least
// one audit ACE, whether alongside acl: (spec-DACL) or on its own
// (DACL-keeping). internal/run consults this to decide whether a run needs
// the privilege preflight to prove the audit-ACE write actually sticks, and
// whether to print the audit-policy NOTE -- both unconditional whenever sacl:
// is in play, so this is the one place that answers "is it".
func (s *Spec) UsesSacl() bool {
	if s.Protocol != "nfsv4" {
		return false
	}
	if len(s.Default.SaclACEs()) > 0 {
		return true
	}
	for i := range s.Rules {
		if len(s.Rules[i].SaclACEs()) > 0 {
			return true
		}
	}
	return false
}

// SaclRules returns the label of every nfsv4 rule that names a sacl: key at
// all, sacl: [] included, using the same labels as MissingSACL. internal/run
// refuses a spec with a non-empty SaclRules() unless the operator passes
// --sacl: writing audit ACEs needs the audit bypass on FlashArray and FlashBlade, so
// it is opt-in rather than something a spec turns on by itself.
func (s *Spec) SaclRules() []string {
	if s.Protocol != "nfsv4" {
		return nil
	}
	var out []string
	if s.Default.Sacl != nil {
		out = append(out, "default")
	}
	for i := range s.Rules {
		if s.Rules[i].Sacl != nil {
			out = append(out, fmt.Sprintf("rule[%d]", i))
		}
	}
	return out
}

// KeepDACLRules returns the label of every nfsv4 rule that is DACL-keeping
// (KeepDACL), using the same labels as MissingSACL.
func (s *Spec) KeepDACLRules() []string {
	if s.Protocol != "nfsv4" {
		return nil
	}
	var out []string
	if s.Default.KeepDACL() {
		out = append(out, "default")
	}
	for i := range s.Rules {
		if s.Rules[i].KeepDACL() {
			out = append(out, fmt.Sprintf("rule[%d]", i))
		}
	}
	return out
}

// OversizedACLRule names one spec rule whose ACL to write carries more ACEs
// than nfs4acl.FlashArrayDefaultMaxACEs, and how many it carries.
type OversizedACLRule struct {
	Label string
	Count int

	// KeepDACL marks a sacl:-only rule. For one, Count is the rule's own ACEs
	// only: the DACL region of what gets written comes from each object, so
	// the total the array sees is at least Count, and cannot be known here.
	KeepDACL bool
}

// OversizedACLRules returns, using the same labels as MissingSACL, every
// nfsv4 rule (default included) whose ACL to write carries more ACEs than
// nfs4acl.FlashArrayDefaultMaxACEs. It is the data behind internal/run's
// dry-run/validate warning; nothing here refuses a spec, because FlashBlade
// accepts such ACLs and the tool cannot tell the array types apart.
//
// The count is the number of ACEs known at spec time -- the encoded
// ACL++SACL a normal rule writes. For a DACL-keeping rule the object's own
// DACL is written too and is unknown here, so the count is the rule's own
// SACL ACEs: those alone exceeding the limit is already enough to warn.
func (s *Spec) OversizedACLRules() []OversizedACLRule {
	if s.Protocol != "nfsv4" {
		return nil
	}
	var out []OversizedACLRule
	check := func(label string, p *RulePerms) {
		var rule OversizedACLRule
		if p.KeepDACL() {
			rule = OversizedACLRule{Label: label, Count: len(p.SaclACEs()), KeepDACL: true}
		} else {
			rule = OversizedACLRule{Label: label, Count: nfs4acl.ACECount(p.EncodedACL())}
		}
		if rule.Count > nfs4acl.FlashArrayDefaultMaxACEs {
			out = append(out, rule)
		}
	}
	check("default", &s.Default)
	for i := range s.Rules {
		check(fmt.Sprintf("rule[%d]", i), &s.Rules[i].RulePerms)
	}
	return out
}

// UsesDACLFlags reports whether any nfsv4 rule (default included) names a
// dacl_flags: key at all, empty list included. internal/run consults it to
// refuse such a spec in the default attribute mode: the flags word exists
// only in the NFSv4.1 dacl attribute, so a spec that sets it is a dacl-mode
// spec, whatever else it carries.
func (s *Spec) UsesDACLFlags() bool {
	if s.Default.DaclFlags != nil {
		return true
	}
	for i := range s.Rules {
		if s.Rules[i].DaclFlags != nil {
			return true
		}
	}
	return false
}

// HasPathRules reports whether any rule uses match.path. Callers that would
// match rules without knowing the run's target root refuse such a spec (the
// path of an object relative to that root is what match.path globs over).
func (s *Spec) HasPathRules() bool {
	for i := range s.Rules {
		if s.Rules[i].Match.Path != "" {
			return true
		}
	}
	return false
}

// checkPathShadowing refuses the classic first-match ordering mistake: a rule
// an earlier rule provably shadows, where "provably" is kept deliberately
// narrow so that only the literal-prefix case is caught and every other
// overlap stays legal (first match decides). An earlier rule shadows a later
// one when the earlier rule has no pattern, a type that is empty or equal to
// the later one's, and a path of the form L/** (L literal, possibly empty --
// the pattern "**"), while the later rule's path starts with L's segments.
func (s *Spec) checkPathShadowing() error {
	for i := range s.Rules {
		e := &s.Rules[i]
		if e.Match.Path == "" || e.Match.Pattern != "" || e.Match.parsedPath == nil {
			continue
		}
		prefix, ok := literalStarPrefix(e.Match.parsedPath)
		if !ok {
			continue
		}
		for j := i + 1; j < len(s.Rules); j++ {
			l := &s.Rules[j]
			if e.Match.Type != "" && e.Match.Type != l.Match.Type {
				continue
			}
			if !pathUnderPrefix(l.Match.Path, prefix) {
				continue
			}
			return fmt.Errorf("rule[%d] is shadowed by rule[%d]: rule[%d] (path %q) matches every object rule[%d] (path %q) can match; move the more specific rule first",
				j, i, i, e.Match.Path, j, l.Match.Path)
		}
	}
	return nil
}

// pathUnderPrefix reports whether the rule path p provably matches only paths
// under the literal segment prefix (an L/** shadow target): p's own literal
// leading segments start with the prefix. Globs in p keep it out of the
// check -- first match simply decides, as the design limits the refusal to
// the literal case.
func pathUnderPrefix(p string, prefix []string) bool {
	if p == "" {
		// A rule with no path matches anywhere, so an earlier "**" covers it.
		return len(prefix) == 0
	}
	segs := strings.Split(p, "/")
	if len(segs) < len(prefix) {
		return false
	}
	for i, want := range prefix {
		if segs[i] != want {
			return false
		}
	}
	// The segments past the prefix must be literal or whole "**" segments:
	// "Finance/Payroll/**" is provably covered by "Finance/**", while a
	// segment glob like "Finance/*/Payroll" is an ordinary overlap that first
	// match resolves.
	for _, seg := range segs[len(prefix):] {
		if seg == "**" {
			continue
		}
		if strings.ContainsAny(seg, "*?[") {
			return false
		}
	}
	return true
}

// MatchRule returns the first rule matching the object, or nil. path is the
// object path as the walk enumerated it: Type and the base-name Pattern match
// on it exactly as they always have. rel is the same object relative to the
// run's target root with '/' separators ("" for the root itself); rel is what
// a rule's match.path globs over, case-insensitively for protocol smb. A
// caller that cannot name the root passes rel "" -- safe for a spec without
// path rules, and HasPathRules exists so such a caller can refuse a spec that
// has them rather than mis-match.
func (s *Spec) MatchRule(path, rel string, isDir bool) *Rule {
	base := filepath.Base(path)
	ci := s.Protocol == "smb"
	for i := range s.Rules {
		r := &s.Rules[i]
		if r.Match.Type == "directory" && !isDir {
			continue
		}
		if r.Match.Type == "file" && isDir {
			continue
		}
		if r.Match.Pattern != "" {
			matched, _ := filepath.Match(r.Match.Pattern, base)
			if !matched {
				continue
			}
		}
		if r.Match.Path != "" {
			pp := r.Match.parsedPath
			if pp == nil {
				var err error
				pp, err = parsePathPattern(r.Match.Path)
				if err != nil {
					continue
				}
			}
			if !pp.match(rel, ci) {
				continue
			}
		}
		return r
	}
	return nil
}

// EffectivePerms returns the first matching rule, or the default if none match.
// A matching rule REPLACES the default entirely — fields the rule omits are
// zero-valued, not inherited from the default. path and rel are MatchRule's.
func (s *Spec) EffectivePerms(path, rel string, isDir bool) *RulePerms {
	if r := s.MatchRule(path, rel, isDir); r != nil {
		return &r.RulePerms
	}
	return &s.Default
}

// RelToRoot expresses path (an object the walk enumerated under root) relative
// to root, with '/' separators, "" for the root itself -- the rel form
// MatchRule's match.path matching consumes. It is the exclude matcher's
// root-relative rule (exclude.go): a path outside the root is not a run
// object and gets an error rather than a bogus rel.
func RelToRoot(root, path string) (string, error) {
	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(path))
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q is not under the run root %q", path, root)
	}
	if rel == "." {
		return "", nil
	}
	return filepath.ToSlash(rel), nil
}
