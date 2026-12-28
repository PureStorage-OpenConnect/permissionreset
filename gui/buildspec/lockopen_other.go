//go:build !unix || illumos

package main

import (
	"errors"
	"io/fs"
	"os"
)

// openApplyLock is the Windows (and illumos, whose syscall has no O_NOFOLLOW)
// shape of the rule: O_NOFOLLOW does not exist here and CreateFile resolves
// reparse points on open, so the no-follow guarantee is carried as far as the
// platform allows -- O_EXCL on create (an existing path is never clobbered),
// no O_CREAT and no mode change on the existing open, and the caller's
// regular-file verification done via Stat ON THE OPENED HANDLE, whose
// metadata comes from what actually opened rather than from a path re-check
// that could name something else by then. Windows ignores POSIX mode bits, so
// there is no chmod step to mirror. Any refusal propagates; the caller fails
// closed.
func openApplyLock(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o666)
	if err == nil {
		return f, nil
	}
	if !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	return os.OpenFile(path, os.O_RDWR, 0)
}
