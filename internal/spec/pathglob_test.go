package spec

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// pathglobVectors is testdata/pathglob_vectors.json, shared with the .NET
// PathGlobTests so the Go and C# matchers cannot drift.
type pathglobVectors struct {
	Vectors []struct {
		Pattern         string `json:"pattern"`
		Path            string `json:"path"`
		CaseInsensitive bool   `json:"case_insensitive"`
		Match           bool   `json:"match"`
	} `json:"vectors"`
	Invalid []string `json:"invalid"`
}

func loadPathglobVectors(t *testing.T) pathglobVectors {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "pathglob_vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v pathglobVectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatalf("parse pathglob_vectors.json: %v", err)
	}
	if len(v.Vectors) < 40 {
		t.Fatalf("pathglob_vectors.json carries %d vectors, want at least 40", len(v.Vectors))
	}
	if len(v.Invalid) == 0 {
		t.Fatal("pathglob_vectors.json carries no invalid patterns")
	}
	return v
}

func TestMatchPathSegmentsSharedVectors(t *testing.T) {
	v := loadPathglobVectors(t)
	for _, tv := range v.Vectors {
		got := matchPathSegments(tv.Pattern, tv.Path, tv.CaseInsensitive)
		if got != tv.Match {
			t.Errorf("matchPathSegments(%q, %q, ci=%v) = %v, want %v",
				tv.Pattern, tv.Path, tv.CaseInsensitive, got, tv.Match)
		}
	}
}

func TestValidatePathPatternSharedInvalidVectors(t *testing.T) {
	v := loadPathglobVectors(t)
	for _, p := range v.Invalid {
		if err := ValidatePathPattern(p); err == nil {
			t.Errorf("ValidatePathPattern(%q) = nil, want a refusal", p)
		}
	}
}

// Each refusal kind the design names gets its own explicit case, so the error
// text stays honest about which rule fired.
func TestValidatePathPatternRefuses(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		want    string
	}{
		{`Finance\x`, "backslash"},
		{`/Finance`, "starts with '/'"},
		{"a//b", "empty segment"},
		{"a/", "empty segment"},
		{"a/./b", `"." segment`},
		{"a/../b", `".." segment`},
		{"a**", "whole segment"},
		{"**b", "whole segment"},
		{"a[b", "invalid glob"},
		{"", "empty path pattern"},
	} {
		err := ValidatePathPattern(tc.pattern)
		if err == nil {
			t.Errorf("ValidatePathPattern(%q) = nil, want a refusal mentioning %q", tc.pattern, tc.want)
			continue
		}
		if got := err.Error(); !strings.Contains(got, tc.want) {
			t.Errorf("ValidatePathPattern(%q) = %q, want it to mention %q", tc.pattern, got, tc.want)
		}
	}
}

func TestValidatePathPatternAccepts(t *testing.T) {
	for _, p := range []string{"**", "Finance", "Finance/**", "**/Payroll", "Finance/*/Payroll", "a/**/b", "?.txt", "[a-c]/x", "本/金"} {
		if err := ValidatePathPattern(p); err != nil {
			t.Errorf("ValidatePathPattern(%q) = %v, want nil", p, err)
		}
	}
}
