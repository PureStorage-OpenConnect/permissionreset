//go:build windows

package partition

import (
	"os"

	"golang.org/x/sys/windows"
)

// fileID extracts the identity a Windows handle can report: the volume serial
// number and the file index, the NTFS counterparts of device and inode. They
// answer the same question as the Unix stat fields (identity.go): is this name
// still the same directory it was. A FileInfo on Windows carries neither (its
// Sys() is a Win32FileAttributeData), so the path is opened and
// GetFileInformationByHandle is asked directly. CheckIdentity has already
// refused a symlinked root by the time this runs, so the open cannot follow an
// alias in.
func fileID(name string, fi os.FileInfo) (dev, ino uint64, ok bool) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, 0, false
	}
	h, err := windows.CreateFile(p,
		windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return 0, 0, false
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return 0, 0, false
	}
	return uint64(info.VolumeSerialNumber),
		(uint64(info.FileIndexHigh) << 32) | uint64(info.FileIndexLow),
		true
}
