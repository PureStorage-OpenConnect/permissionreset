//go:build !unix && !windows

package partition

import "os"

// fileID is the twin of the stat extraction in identity_unix.go and the
// handle query in identity_windows.go: this build has no local device/inode
// for a path, so no identity is ever produced and CheckIdentity refuses each
// root with identity.go's "no device/inode" error.
func fileID(name string, fi os.FileInfo) (dev, ino uint64, ok bool) { return 0, 0, false }
