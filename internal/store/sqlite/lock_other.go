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

// openSidecar opens a file beside the database to change its mode, for which
// Windows wants write access.
func openSidecar(name string) (*os.File, error) { return os.OpenFile(name, os.O_RDWR, 0) }

func tryLock(*os.File) error { return errors.ErrUnsupported }
