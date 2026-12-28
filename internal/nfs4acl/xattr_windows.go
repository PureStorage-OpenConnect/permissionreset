//go:build windows

package nfs4acl

import "fmt"

// SetACL is the windows twin of the setxattr wrapper in xattr_unix.go:
// Windows has no system.nfs4_acl extended attribute, so every write is
// refused. The Go repair engine's userspace path never calls it here; the
// stub exists so packages that are built on every platform (the tree
// generator behind cmd/sweep) compile.
func SetACL(path string, aclData []byte) error {
	return fmt.Errorf("nfs4acl: system.nfs4_acl is not available on this platform; refused %s", path)
}

// GetACL is the windows twin of the getxattr wrapper in xattr_unix.go: there
// is no system.nfs4_acl to read, so every read is refused.
func GetACL(path string) ([]byte, error) {
	return nil, fmt.Errorf("nfs4acl: system.nfs4_acl is not available on this platform; refused %s", path)
}
