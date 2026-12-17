//go:build windows

package fsync

import (
	"path/filepath"
	"syscall"
)

// syncDir fsyncs a directory. os.Open on a directory gives a read-only
// handle there, and FlushFileBuffers needs write access, so it would fail
// with an access error. Open the directory with write access instead:
// FILE_FLAG_BACKUP_SEMANTICS is what allows opening a directory at all.
//
// The name handed to CreateFile goes through filepath.Abs and longPath
// first: CreateFile takes the raw string and applies no long-path handling
// of its own, so a deep evidence or state directory would fail
// ERROR_PATH_NOT_FOUND once its path passes MAX_PATH. Abs makes the
// extended-length form well-defined (it requires an absolute path), and
// longPath adds the `\\?\` (or `\\?\UNC\`) prefix. The Abs/longPath logic
// is pure and lives untagged in longpath.go so its table runs on Linux.
func syncDir(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	path, err := syscall.UTF16PtrFromString(longPath(abs))
	if err != nil {
		return err
	}
	handle, err := syscall.CreateFile(path,
		syscall.GENERIC_WRITE,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil,
		syscall.OPEN_EXISTING,
		syscall.FILE_FLAG_BACKUP_SEMANTICS,
		0)
	if err != nil {
		return err
	}
	err = syscall.FlushFileBuffers(handle)
	if cerr := syscall.CloseHandle(handle); err == nil {
		err = cerr
	}
	return err
}
