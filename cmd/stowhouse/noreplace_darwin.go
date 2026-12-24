//go:build darwin

package main

import (
	"errors"
	"syscall"

	"golang.org/x/sys/unix"
)

// renameNoReplace is replaced by tests. It renames oldpath to newpath only
// if newpath does not exist, as one atomic step.
var renameNoReplace = func(oldpath, newpath string) error {
	err := unix.RenamexNp(oldpath, newpath, unix.RENAME_EXCL)
	if errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.EINVAL) {
		return errNoReplaceUnsupported
	}
	return err
}
