//go:build !windows

package main

import (
	"errors"

	"golang.org/x/sys/unix"
)

// isReadOnlyFS reports whether err is a read-only-filesystem refusal
// (EROFS), which referenceWritable's probe turns into "read-only" rather
// than "could not tell".
func isReadOnlyFS(err error) bool { return errors.Is(err, unix.EROFS) }
