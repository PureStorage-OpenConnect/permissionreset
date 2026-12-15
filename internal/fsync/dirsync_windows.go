//go:build windows

package fsync

import "syscall"

// syncDir fsyncs a directory. os.Open on a directory gives a read-only
// handle there, and FlushFileBuffers needs write access, so it would fail
// with an access error. Open the directory with write access instead:
// FILE_FLAG_BACKUP_SEMANTICS is what allows opening a directory at all.
func syncDir(dir string) error {
	path, err := syscall.UTF16PtrFromString(dir)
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
