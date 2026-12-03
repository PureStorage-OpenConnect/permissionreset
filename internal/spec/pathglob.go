package spec

import (
	"fmt"
	"path/filepath"
	"strings"
	"unicode"
)

// pathglob.go is the matcher for a rule's match.path: a glob over the path of
// an object relative to the run's target root, with '/' separators and the
// empty string naming the root itself. smb/src/PermissionReset.Smb.Core/PathGlob.cs
// is the same matcher in C#, and both are tested against the same vectors
// (testdata/pathglob_vectors.json) so the two cannot drift.
//
// Syntax:
//
//   - Each segment is matched with filepath.Match syntax ('*', '?', '[...]').
//     '*' never crosses a '/'. '\' is refused outright, so the filepath.Match
//     escape character is unavailable -- by design, so a pattern means the
//     same thing on every OS.
//   - '**' as a whole segment matches zero or more segments, so "Finance/**"
//     matches "Finance" itself and everything under it. '**' inside a segment
//     ("a**", "**b") is refused.
//   - The root itself has relative path ""; only a pattern that can match zero
//     segments ("**", "**/x" matching nothing else at depth zero) matches it.
//   - A backslash, a leading '/', an empty segment ("a//b", trailing '/') and
//     '.' or '..' segments are refused at spec load by ValidatePathPattern.
//
// Case: case-sensitive by default; the smb protocol folds each character with
// unicode.ToLower on both sides (char.ToLowerInvariant in the .NET port).

// pathPattern is a parsed match.path glob: the validated segments, and each of
// them invariant-lowered for the smb (case-insensitive) mode. Parsing happens
// once at spec load, the way encodedACL is encoded once there.
type pathPattern struct {
	src      string
	segments []string
	folded   []string
}

// ValidatePathPattern refuses a match.path glob this matcher cannot honor, at
// spec load time -- the same failure-before-traversal rule as
// ValidateExcludePattern. It returns nil for a valid pattern.
func ValidatePathPattern(p string) error {
	if _, err := parsePathPattern(p); err != nil {
		return err
	}
	return nil
}

func parsePathPattern(p string) (*pathPattern, error) {
	if p == "" {
		return nil, fmt.Errorf("empty path pattern (omit the path key to match at any path)")
	}
	if strings.Contains(p, `\`) {
		return nil, fmt.Errorf("path pattern %q contains a backslash: paths are relative to the run root with '/' separators, and no escaping exists", p)
	}
	if strings.HasPrefix(p, "/") {
		return nil, fmt.Errorf("path pattern %q starts with '/': paths are relative to the run root", p)
	}
	segs := strings.Split(p, "/")
	for _, seg := range segs {
		switch {
		case seg == "":
			return nil, fmt.Errorf("path pattern %q has an empty segment (a '//' or a trailing '/')", p)
		case seg == "." || seg == "..":
			return nil, fmt.Errorf("path pattern %q has a %q segment: paths are relative to the run root and never leave it", p, seg)
		case strings.Contains(seg, "**") && seg != "**":
			return nil, fmt.Errorf("path pattern %q: '**' is only allowed as a whole segment, not inside %q", p, seg)
		}
		if seg != "**" {
			if _, err := filepath.Match(seg, "probe"); err != nil {
				return nil, fmt.Errorf("path pattern %q: invalid glob in segment %q: %w", p, seg, err)
			}
		}
	}
	folded := make([]string, len(segs))
	for i, seg := range segs {
		folded[i] = foldPath(seg)
	}
	return &pathPattern{src: p, segments: segs, folded: folded}, nil
}

// foldPath is the smb mode's case fold: unicode.ToLower per rune, matching
// char.ToLowerInvariant in the .NET port for every cased BMP letter.
func foldPath(s string) string {
	return strings.Map(unicode.ToLower, s)
}

// matchPathSegments reports whether the pattern segments match rel, the
// object's path relative to the run root with '/' separators ("" for the root
// itself). '**' consumes zero or more segments; every other segment is one
// filepath.Match against one path segment. ci lowers both sides invariantly
// first. A malformed pattern (only possible from a struct-literal spec that
// skipped validate) matches nothing, as filepath.Match's error does.
func matchPathSegments(pattern, rel string, ci bool) bool {
	pp, err := parsePathPattern(pattern)
	if err != nil {
		return false
	}
	return pp.match(rel, ci)
}

func (pp *pathPattern) match(rel string, ci bool) bool {
	var path []string
	if rel != "" {
		path = strings.Split(rel, "/")
	}
	segs := pp.segments
	if ci {
		segs = pp.folded
		for i, s := range path {
			path[i] = foldPath(s)
		}
	}
	return matchSegs(segs, path)
}

func matchSegs(pat, path []string) bool {
	if len(pat) == 0 {
		return len(path) == 0
	}
	if pat[0] == "**" {
		// '**' consumes zero or more segments; the first consumption count
		// that lets the rest match wins.
		for i := 0; i <= len(path); i++ {
			if matchSegs(pat[1:], path[i:]) {
				return true
			}
		}
		return false
	}
	if len(path) == 0 {
		return false
	}
	matched, err := filepath.Match(pat[0], path[0])
	if err != nil || !matched {
		return false
	}
	return matchSegs(pat[1:], path[1:])
}

// literalStarPrefix reports whether a validated pattern has the shadow-check
// form L/**: every segment literal (no wildcards) but a final '**'. L may be
// empty (the pattern "**"), and the returned prefix is L's segments.
func literalStarPrefix(pp *pathPattern) ([]string, bool) {
	segs := pp.segments
	if len(segs) == 0 || segs[len(segs)-1] != "**" {
		return nil, false
	}
	l := segs[:len(segs)-1]
	for _, s := range l {
		if strings.ContainsAny(s, "*?[") {
			return nil, false
		}
	}
	return l, true
}
