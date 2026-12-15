//go:build unix

package partition

import (
	"os"
	"syscall"
)

// fileID extracts the raw device and inode from an lstat result. The syscall
// types behind fi.Sys() are Unix-only; identity.go's callers refuse a
// partition root on a platform that cannot produce them (see
// identity_windows.go / identity_other.go). The name argument is unused here:
// the FileInfo already carries the identity on Unix.
func fileID(name string, fi os.FileInfo) (dev, ino uint64, ok bool) {
	st, isStat := fi.Sys().(*syscall.Stat_t)
	if !isStat {
		return 0, 0, false
	}
	return uint64(st.Dev), uint64(st.Ino), true
}
