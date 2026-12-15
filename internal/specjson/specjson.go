// Package specjson is the versioned JSON form of a permissionreset spec: the
// contract the permissionreset-smb GUI uses to open and edit a spec without
// parsing YAML (docs/build-spec-spec-json.md, section 1).
//
// The JSON carries the same data as internal/spec's YAML. Go owns what a spec
// means, so ToSpec and YAML validate through internal/spec before anything is
// returned: a document that would not load as YAML is refused here too.
package specjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"gopkg.in/yaml.v3"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/spec"
)

// Schema is the spec-JSON version this build writes and reads. Bump it on any
// change a consumer would have to know about.
const Schema = 1

// Doc is a spec in JSON form. Every field is always emitted, in this order, so
// a golden file diffs cleanly; on read every field but Schema may be absent.
type Doc struct {
	Schema   int      `json:"schema"`
	Protocol string   `json:"protocol"`
	Exclude  []string `json:"exclude"`
	Default  Perms    `json:"default"`
	Rules    []Rule   `json:"rules"`
	SMB      *SMB     `json:"smb,omitempty"`
}

// Rule is one first-match-wins rule.
type Rule struct {
	Match Match `json:"match"`
	Perms
}

// Match is a rule's match criteria; an empty field matches anything.
type Match struct {
	Type    string `json:"type"`
	Pattern string `json:"pattern"`
	// Path is the rule's match.path, a glob over the object's path relative to
	// the run root (internal/spec/pathglob.go). omitempty keeps the JSON of a
	// path-less spec byte-identical.
	Path string `json:"path,omitempty"`
}

// Perms is what a rule (or the default) sets. Sacl and DaclFlags are
// three-valued, as in YAML: nil (JSON null or absent) is no key, a pointer to
// an empty slice is the explicit empty list (sacl: [] / dacl_flags: []), and
// a list sets the audit ACEs / the dacl attribute's flags word. ACL and DACL
// do not distinguish an empty list from an absent one.
type Perms struct {
	Mode      string    `json:"mode"`
	ACL       []string  `json:"acl"`
	DACL      []string  `json:"dacl"`
	Owner     string    `json:"owner"`
	Group     string    `json:"group"`
	Sacl      *[]string `json:"sacl"`
	DaclFlags *[]string `json:"dacl_flags,omitempty"`
}

// SMB is the spec's smb: block, which the loader parses and does not yet run.
type SMB struct {
	Server      string `json:"server"`
	Share       string `json:"share"`
	Credentials string `json:"credentials"`
}

// FromSpec makes the JSON form of a loaded spec.
func FromSpec(s *spec.Spec) Doc {
	d := Doc{
		Schema:   Schema,
		Protocol: s.Protocol,
		Exclude:  nonNil(s.Exclude),
		Default:  fromPerms(&s.Default),
		Rules:    []Rule{},
	}
	for i := range s.Rules {
		r := &s.Rules[i]
		d.Rules = append(d.Rules, Rule{
			Match: Match{Type: r.Match.Type, Pattern: r.Match.Pattern, Path: r.Match.Path},
			Perms: fromPerms(&r.RulePerms),
		})
	}
	if s.SMB != (spec.SMBConfig{}) {
		d.SMB = &SMB{Server: s.SMB.Server, Share: s.SMB.Share, Credentials: s.SMB.Credentials}
	}
	return d
}

func fromPerms(p *spec.RulePerms) Perms {
	out := Perms{
		Mode:  p.Mode,
		ACL:   nonNil(p.ACL),
		DACL:  nonNil(p.DACL),
		Owner: p.Owner,
		Group: p.Group,
	}
	if p.Sacl != nil {
		l := nonNil(*p.Sacl)
		out.Sacl = &l
	}
	if p.DaclFlags != nil {
		l := nonNil(*p.DaclFlags)
		out.DaclFlags = &l
	}
	return out
}

func nonNil(l []string) []string {
	if l == nil {
		return []string{}
	}
	return append([]string{}, l...)
}

// Marshal renders the document as indented JSON with a trailing newline.
func (d Doc) Marshal() ([]byte, error) {
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Parse reads spec-JSON. The schema must be present and equal to Schema,
// unknown fields are refused, and trailing data after the document is refused.
func Parse(data []byte) (Doc, error) {
	var head struct {
		Schema *int `json:"schema"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return Doc{}, fmt.Errorf("spec-JSON: %w", err)
	}
	if head.Schema == nil {
		return Doc{}, errors.New("spec-JSON: missing required key \"schema\"")
	}
	if *head.Schema != Schema {
		return Doc{}, fmt.Errorf("spec-JSON schema %d is not supported; this build reads schema %d", *head.Schema, Schema)
	}
	var d Doc
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return Doc{}, fmt.Errorf("spec-JSON: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Doc{}, errors.New("spec-JSON: unexpected data after the document")
	}
	return d, nil
}

// YAML builds the canonical YAML for a document and validates it with
// spec.Parse, so the YAML returned always loads. source names the input in
// error messages.
//
// The YAML is canonical, not a copy of any original: fixed key order, empty
// fields left out, ACE lines and patterns double-quoted, no comments.
func YAML(d Doc, source string) ([]byte, *spec.Spec, error) {
	root := &yaml.Node{Kind: yaml.MappingNode}
	add(root, "protocol", plain(d.Protocol))
	if len(d.Exclude) > 0 {
		add(root, "exclude", seq(d.Exclude))
	}
	if n := permsNode(&d.Default, nil); len(n.Content) > 0 {
		add(root, "default", n)
	}
	if len(d.Rules) > 0 {
		rules := &yaml.Node{Kind: yaml.SequenceNode}
		for i := range d.Rules {
			r := &d.Rules[i]
			m := &yaml.Node{Kind: yaml.MappingNode, Style: yaml.FlowStyle}
			if r.Match.Type != "" {
				add(m, "type", plain(r.Match.Type))
			}
			if r.Match.Pattern != "" {
				add(m, "pattern", quoted(r.Match.Pattern))
			}
			if r.Match.Path != "" {
				add(m, "path", quoted(r.Match.Path))
			}
			rules.Content = append(rules.Content, permsNode(&r.Perms, m))
		}
		add(root, "rules", rules)
	}
	if d.SMB != nil {
		m := &yaml.Node{Kind: yaml.MappingNode}
		if d.SMB.Server != "" {
			add(m, "server", quoted(d.SMB.Server))
		}
		if d.SMB.Share != "" {
			add(m, "share", quoted(d.SMB.Share))
		}
		if d.SMB.Credentials != "" {
			add(m, "credentials", quoted(d.SMB.Credentials))
		}
		add(root, "smb", m)
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(root); err != nil {
		return nil, nil, fmt.Errorf("encode YAML: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, nil, fmt.Errorf("encode YAML: %w", err)
	}
	s, err := spec.Parse(buf.Bytes(), source)
	if err != nil {
		return nil, nil, err
	}
	return buf.Bytes(), s, nil
}

// permsNode is a rule's (or the default's) mapping. match, when non-nil, is the
// rule's flow-style match mapping and goes first.
func permsNode(p *Perms, match *yaml.Node) *yaml.Node {
	n := &yaml.Node{Kind: yaml.MappingNode}
	if match != nil {
		add(n, "match", match)
	}
	if p.Mode != "" {
		add(n, "mode", quoted(p.Mode))
	}
	if len(p.ACL) > 0 {
		add(n, "acl", seq(p.ACL))
	}
	if len(p.DACL) > 0 {
		add(n, "dacl", seq(p.DACL))
	}
	if p.Owner != "" {
		add(n, "owner", quoted(p.Owner))
	}
	if p.Group != "" {
		add(n, "group", quoted(p.Group))
	}
	if p.Sacl != nil {
		if len(*p.Sacl) == 0 {
			add(n, "sacl", &yaml.Node{Kind: yaml.SequenceNode, Style: yaml.FlowStyle})
		} else {
			add(n, "sacl", seq(*p.Sacl))
		}
	}
	if p.DaclFlags != nil {
		if len(*p.DaclFlags) == 0 {
			add(n, "dacl_flags", &yaml.Node{Kind: yaml.SequenceNode, Style: yaml.FlowStyle})
		} else {
			add(n, "dacl_flags", seq(*p.DaclFlags))
		}
	}
	return n
}

func add(m *yaml.Node, key string, v *yaml.Node) {
	m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: key}, v)
}

func plain(s string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Value: s} }

func quoted(s string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s, Style: yaml.DoubleQuotedStyle}
}

func seq(l []string) *yaml.Node {
	n := &yaml.Node{Kind: yaml.SequenceNode}
	for _, s := range l {
		n.Content = append(n.Content, quoted(s))
	}
	return n
}

// ToSpec converts a document to a loaded, validated spec by way of its YAML.
func ToSpec(d Doc, source string) (*spec.Spec, error) {
	_, s, err := YAML(d, source)
	return s, err
}
