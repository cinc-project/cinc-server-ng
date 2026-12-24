//go:build unix

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"syscall"
)

// openKeyFile opens a private key that was there before setup, if only one of
// owners can have put it there: another user who can write to the directory
// could leave a key of their own, to have it become an admin's. The checks are
// made on the open file, and the key is read from it, so exchanging the file
// meanwhile gains nothing.
func openKeyFile(path string, owners []int) (io.ReadCloser, error) {
	// O_NONBLOCK, so that a named pipe does not hang it.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		// What a link is refused with differs between systems.
		if fi, lerr := os.Lstat(path); lerr == nil && !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("%s is not a regular file", path)
		}
		return nil, err
	}
	if err := checkKeyFile(f, owners); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func checkKeyFile(f *os.File, owners []int) error {
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", f.Name())
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot tell who owns " + f.Name())
	}
	if !slices.Contains(owners, int(st.Uid)) {
		return fmt.Errorf("%s belongs to another user (ID %d), who may hold the key", f.Name(), st.Uid)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s is open to others (mode %04o), who may hold the key", f.Name(), fi.Mode().Perm())
	}
	return nil
}
