package restore

import "testing"

// TestJoinRel keeps the restore engine's object names as clean slash paths.
// The root "/" is the case a generic prefix breaks: "/" + "/" + rel is
// "//rel", which no clean slash path and no server lookup matches.
func TestJoinRel(t *testing.T) {
	tests := []struct {
		root, rel, want string
	}{
		{"/ref", "", "/ref"},
		{"/ref", "a", "/ref/a"},
		{"/ref", "a/b/c", "/ref/a/b/c"},
		{"/", "", "/"},
		{"/", "a", "/a"},
		{"/", "a/b", "/a/b"},
	}
	for _, tc := range tests {
		if got := joinRel(tc.root, tc.rel); got != tc.want {
			t.Errorf("joinRel(%q, %q) = %q, want %q", tc.root, tc.rel, got, tc.want)
		}
	}
}
