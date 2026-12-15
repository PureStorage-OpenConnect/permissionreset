//go:build unix

package apply

import (
	"fmt"
	"strings"
	"syscall"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/spec"
)

// validateOwnership reports how the object's owner and group differ from the
// spec, or "" when they match.
//
// Uses syscall.Lstat on the path, which reads the client's local view. The
// transport.Attr does not carry UID/GID, so this is the only route available.
// Under --transport=userspace the path still resolves through the kernel mount,
// which is correct for ownership: the kernel NFS client is the authority on
// uid/gid mapping, and the userspace transport has no GETATTR for owner.
// describeACLMismatch names the first ACE that differs. A byte-count alone --
// which is all this reported for its first year -- makes an identity-form
// difference look like a structural one and costs an operator a manual
// nfs4_getfacl to tell them apart.
func validateOwnership(path string, perms *spec.RulePerms) string {
	if perms.Owner == "" && perms.Group == "" {
		return ""
	}
	wantUID, wantGID, err := resolveOwnerGroup(perms.Owner, perms.Group)
	if err != nil {
		return fmt.Sprintf("owner/group resolve: %v", err)
	}
	var st syscall.Stat_t
	if err := syscall.Lstat(path, &st); err != nil {
		return fmt.Sprintf("lstat: %v", err)
	}
	var parts []string
	if perms.Owner != "" && int(st.Uid) != wantUID {
		parts = append(parts, fmt.Sprintf("uid=%d want=%d", st.Uid, wantUID))
	}
	if perms.Group != "" && int(st.Gid) != wantGID {
		parts = append(parts, fmt.Sprintf("gid=%d want=%d", st.Gid, wantGID))
	}
	return strings.Join(parts, ", ")
}
