//go:build !unix

package partition

import "os"

// fileID is the !unix twin of the syscall.Stat_t extraction in
// identity_unix.go: this build has no local device/inode for a path, so no
// identity is ever produced and CheckIdentity refuses each root with
// identity.go's "no device/inode" error.
func fileID(fi os.FileInfo) (dev, ino uint64, ok bool) { return 0, 0, false }
