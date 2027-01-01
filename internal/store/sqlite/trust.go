//go:build unix

package sqlite

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// A maintenance command may be run as root on the database of the service's
// user, in a directory of that user's. Opening the database changes the mode of
// its file and creates others beside it, so whoever owns the directory could
// have root do that to a file of the system's, by putting a link in the
// database's place. These rules apply to root only: any other user can harm no
// more than it could without the server.

// errUseOwner ends the refusals.
var errUseOwner = errors.New("run this as the user the server runs as, such as with sudo -u cinc-server-ng")

// trustedLink says whether root may follow a symbolic link of linkUID's in a
// directory of dirUID's.
func trustedLink(linkUID, dirUID int) bool { return linkUID == 0 && dirUID == 0 }

// trustedFile says whether root may use a file as the database, or as one of
// the files beside it. A file with a second name may be one of the system's,
// if others can write to the directory. change is set if its mode is to be
// changed: in another user's directory, that is for a file of that user's only.
func trustedFile(fileUID, dirUID int, dirMode fs.FileMode, links uint64, change bool) bool {
	others := dirUID != 0 || dirMode.Perm()&0o022 != 0
	if others && links > 1 {
		return false
	}
	return !change || dirUID == 0 || fileUID == dirUID
}

// lockFileOwner returns whom the lock file that euid creates is to belong to: a
// server that runs as the database's user must be able to open it. SQLite does
// this for its own files.
func lockFileOwner(euid, dbUID, dbGID int) (uid, gid int, change bool) {
	return dbUID, dbGID, euid == 0 && dbUID != 0
}

func ownerOf(fi os.FileInfo) (*syscall.Stat_t, error) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, errors.New("cannot tell who owns " + fi.Name())
	}
	return st, nil
}

// pathUID returns the owner of what is at path, a link itself and not what it
// leads to.
func pathUID(path string) (int, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return 0, err
	}
	st, err := ownerOf(fi)
	if err != nil {
		return 0, err
	}
	return int(st.Uid), nil
}

// maxLinks is how many links a path may lead through, as in Linux.
const maxLinks = 40

// resolveTrusted returns the file that name leads to, whether or not it exists,
// refusing a path through a link that root may not follow. It looks up each
// part of the path as the system does, so that a link to a directory counts as
// much as one to the file.
func resolveTrusted(name string, uid func(path string) (int, error)) (string, error) {
	if !filepath.IsAbs(name) {
		wd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		name = wd + "/" + name // not filepath.Join, which would drop a "link/.."
	}
	at, rest, links := "/", strings.Split(name, "/"), 0
	for len(rest) > 0 {
		part := rest[0]
		rest = rest[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			at = filepath.Dir(at)
			continue
		}
		next := filepath.Join(at, part)
		fi, err := os.Lstat(next)
		if errors.Is(err, fs.ErrNotExist) {
			return filepath.Join(append([]string{next}, rest...)...), nil
		}
		if err != nil {
			return "", err
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			at = next
			continue
		}
		linkUID, err := uid(next)
		if err != nil {
			return "", err
		}
		dirUID, err := uid(at)
		if err != nil {
			return "", err
		}
		if !trustedLink(linkUID, dirUID) {
			return "", fmt.Errorf("%s is a link that a user other than root controls, and root does not follow it: name the file itself, or %w", next, errUseOwner)
		}
		if links++; links > maxLinks {
			return "", fmt.Errorf("%s: %w", name, syscall.ELOOP)
		}
		target, err := os.Readlink(next)
		if err != nil {
			return "", err
		}
		if filepath.IsAbs(target) {
			at = "/"
		}
		rest = append(strings.Split(target, "/"), rest...)
	}
	return at, nil
}

// checkLinks refuses a path to a database that root may not follow.
func checkLinks(name string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	_, err := resolveTrusted(name, pathUID)
	return err
}

// openDatabase opens the database's file to secure it.
func openDatabase(name string, flags int) (*os.File, error) {
	if os.Geteuid() != 0 {
		return os.OpenFile(name, flags, dbFileMode)
	}
	real, err := resolveTrusted(name, pathUID)
	if err != nil {
		return nil, err
	}
	// Not through a link put there since, nor waiting for a pipe's other end.
	f, err := os.OpenFile(real, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, dbFileMode)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = errors.New("not a regular file")
	}
	if err == nil {
		err = checkFile(f, fi, false)
	}
	if err != nil {
		_ = f.Close() // nothing was written
		return nil, err
	}
	return f, nil
}

// mayRestrict refuses a change to the mode of f that root is not to make.
func mayRestrict(f *os.File, fi os.FileInfo) error {
	if os.Geteuid() != 0 {
		return nil // the system refuses it
	}
	return checkFile(f, fi, true)
}

func checkFile(f *os.File, fi os.FileInfo, change bool) error {
	st, err := ownerOf(fi)
	if err != nil {
		return err
	}
	dir, err := os.Stat(filepath.Dir(f.Name()))
	if err != nil {
		return err
	}
	dst, err := ownerOf(dir)
	if err != nil {
		return err
	}
	if !trustedFile(int(st.Uid), int(dst.Uid), dir.Mode(), uint64(st.Nlink), change) { //nolint:unconvert // its type differs between systems
		return fmt.Errorf("%s may be another file than it seems, since user %d controls its directory: check whose it is and its permissions (mode %04o), or %w",
			f.Name(), dst.Uid, fi.Mode().Perm(), errUseOwner)
	}
	return nil
}

// createLockFile opens the lock file of the database db, creating it if missing.
// Only one that it created is given to the database's owner: one that was there
// could be a second name for another file.
func createLockFile(name, db string) (*os.File, error) {
	f, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, dbFileMode)
	if errors.Is(err, fs.ErrExist) {
		return openLockFile(name)
	}
	if err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(db); err == nil {
		if st, err := ownerOf(fi); err == nil {
			if uid, gid, change := lockFileOwner(os.Geteuid(), int(st.Uid), int(st.Gid)); change {
				// A container's root may lack the right to. The lock still holds.
				_ = f.Chown(uid, gid)
			}
		}
	}
	return f, nil
}
