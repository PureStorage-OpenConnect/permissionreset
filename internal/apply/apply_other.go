//go:build !unix

package apply

import "github.com/PureStorage-OpenConnect/permissionreset/internal/spec"

// validateOwnership is the !unix twin of the syscall.Lstat check in
// apply_unix.go. Owner and group are effective rule names resolved against the
// local filesystem's uid/gid state, which this build cannot read, so naming
// either in the spec is refused. A spec without them validates identically to
// the Unix build: the check is vacuous there too.
//
// The refusal is a validation mismatch, not a Go error, so the run continues
// and reports every affected object the way any other mismatch would.
func validateOwnership(path string, perms *spec.RulePerms) string {
	if perms.Owner == "" && perms.Group == "" {
		return ""
	}
	return "owner/group validation needs the local filesystem and is refused in this build; remove owner/group from the spec or run on Linux or macOS"
}
