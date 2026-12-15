//go:build !windows

package fsync

import "os"

// syncDir fsyncs a directory. On Unix, os.Open on a directory gives a
// read-only descriptor and fsync accepts it.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
