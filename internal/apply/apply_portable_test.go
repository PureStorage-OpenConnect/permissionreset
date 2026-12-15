//go:build !unix

package apply

import (
	"strings"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/spec"
)

// TestValidateOwnershipRefusedWithoutOwnerGroup pins the !unix seam: a spec
// without owner/group validates exactly as the Unix build does (no mismatch),
// and one naming them is refused with the build's message rather than a
// silent pass.
func TestValidateOwnershipRefusedWithoutOwnerGroup(t *testing.T) {
	if got := validateOwnership("/any", &spec.RulePerms{}); got != "" {
		t.Errorf("validateOwnership without owner/group = %q, want \"\"", got)
	}
	got := validateOwnership("/any", &spec.RulePerms{Owner: "jdoe"})
	if got == "" || !strings.Contains(got, "owner/group validation needs the local filesystem") {
		t.Errorf("validateOwnership with owner = %q, want the build refusal", got)
	}
}
