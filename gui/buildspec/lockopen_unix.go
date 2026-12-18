//go:build unix && !illumos

package main

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
)

// openApplyLock opens (or creates) the machine-wide apply lock WITHOUT ever
// following a symlink at its path. O_NOFOLLOW makes an existing symlink fail
// the open with ELOOP rather than handing back the link's target; creation
// goes through O_CREAT|O_EXCL so the file is only ever created by the process
// that then owns the right to set its mode. The 0666 chmod belongs ONLY to a
// file this process just created -- the file's whole purpose is that every
// user on the machine can open and contend on it, and the creation mode is
// umask-filtered, so the chmod is explicit. An existing file keeps whatever
// mode it has: this process has no right to re-mode another user's file, and
// it opens O_RDWR without O_CREAT and without any chmod. A permission refusal
// propagates and the caller fails closed -- an unopenable lock is not a
// licence to write without one.
func openApplyLock(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o666)
	if err == nil {
		if cerr := f.Chmod(0o666); cerr != nil {
			_ = f.Close()
			return nil, cerr
		}
		return f, nil
	}
	if !errors.Is(err, fs.ErrExist) {
		return nil, err // ELOOP from a planted symlink, EACCES from a protected path, ...
	}
	// O_NONBLOCK as well as O_NOFOLLOW: without it, a FIFO planted at the lock
	// path would park this open forever waiting for a writer, and the
	// regular-file check that rejects it would never run.
	return os.OpenFile(path, os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}
