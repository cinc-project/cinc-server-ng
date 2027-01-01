//go:build !unix

package sqlite

import (
	"errors"
	"os"
)

var errLocked = errors.New("locked by another process")

func openLockFile(name string) (*os.File, error) {
	return os.OpenFile(name, os.O_RDWR|os.O_CREATE, dbFileMode)
}

func createLockFile(name, _ string) (*os.File, error) { return openLockFile(name) }

// Files have no owners here that tell one user's from another's.
func openDatabase(name string, flags int) (*os.File, error) {
	return os.OpenFile(name, flags, dbFileMode)
}

func checkLinks(string) error { return nil }

func mayRestrict(*os.File, os.FileInfo) error { return nil }

// openSidecar opens a file beside the database to change its mode, for which
// Windows wants write access.
func openSidecar(name string) (*os.File, error) { return os.OpenFile(name, os.O_RDWR, 0) }

func tryLock(*os.File) error { return errors.ErrUnsupported }
