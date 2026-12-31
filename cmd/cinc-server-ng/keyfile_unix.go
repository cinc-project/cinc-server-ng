//go:build unix

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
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

// openKeyOut opens the file a private key is to be written to, creating it if
// missing, without touching what it holds. The command may run as root and the
// directory be another user's (the service's own, or /tmp), so that user must
// not get to choose a file for it to overwrite, nor keep the file it writes to.
func openKeyOut(path string) (*os.File, error) { return openKeyOutAs(path, keyOwners()) }

func openKeyOutAs(path string, owners []int) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		// What a link is refused with differs between systems.
		link, lerr := os.Lstat(path)
		if lerr != nil || link.Mode()&os.ModeSymlink == 0 {
			return nil, err
		}
		return openKeyOutLink(path, link, owners)
	}
	if err := checkKeyOutFile(f, path, owners); err != nil {
		_ = f.Close() // nothing was written
		return nil, err
	}
	return f, nil
}

// openKeyOutLink follows a link that one of owners made, as /dev/stdout is.
// Anyone else's may lead to a device or a pipe, but not to a file.
func openKeyOutLink(path string, link os.FileInfo, owners []int) (*os.File, error) {
	st, ok := link.Sys().(*syscall.Stat_t)
	trusted := ok && slices.Contains(owners, int(st.Uid))
	flags := os.O_WRONLY
	if trusted {
		flags |= os.O_CREATE
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil && !trusted && fi.Mode().IsRegular() {
		err = fmt.Errorf("%s is a link that another user made; name the file itself", path)
	}
	// What standard output was redirected to has no path to look up.
	if target, terr := filepath.EvalSymlinks(path); err == nil && terr == nil {
		err = checkKeyOutFile(f, target, owners)
	}
	if err != nil {
		_ = f.Close() // nothing was written
		return nil, err
	}
	return f, nil
}

// checkKeyOutFile applies checkKeyOut to f, opened at path.
func checkKeyOutFile(f *os.File, path string, owners []int) error {
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return err
	}
	dir, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return err
	}
	fst, ok := fi.Sys().(*syscall.Stat_t)
	dst, dok := dir.Sys().(*syscall.Stat_t)
	if !ok || !dok {
		return errors.New("cannot tell who owns " + path)
	}
	if err := checkKeyOut(int(fst.Uid), int(fst.Nlink), int(dst.Uid), dir.Mode().Perm(), owners); err != nil {
		return fmt.Errorf("%s %w; move it away or name another file", path, err)
	}
	return nil
}

// checkKeyOut refuses a file that another user may have put where a key is to be
// written: one of theirs, which they could read afterwards, or a second name for
// one of root's. A file of theirs is let through in their own directory, where
// the service's key belongs, and in one that only root can write to, where root
// must have put it (a file mounted into a container).
func checkKeyOut(owner, links, dirOwner int, dirMode os.FileMode, owners []int) error {
	shared := dirMode&0o022 != 0
	if !slices.Contains(owners, owner) && shared && owner != dirOwner {
		return fmt.Errorf("belongs to another user (ID %d), who could read the key", owner)
	}
	if links > 1 && (shared || !slices.Contains(owners, dirOwner)) {
		return errors.New("has other names (hard links), so it may be another file than it seems")
	}
	return nil
}
