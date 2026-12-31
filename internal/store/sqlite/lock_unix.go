//go:build unix

package sqlite

import (
	"errors"
	"os"
	"syscall"
)

var errLocked = errors.New("locked by another process")

// openLockFile opens the lock file, creating it if missing. It does not follow
// a link, which could point the lock at a file of someone else's choosing.
func openLockFile(name string) (*os.File, error) {
	return os.OpenFile(name, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, dbFileMode)
}

// openSidecar opens a file beside the database to change its mode. It does not
// follow a link, nor wait for a pipe's other end.
func openSidecar(name string) (*os.File, error) {
	return os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

func tryLock(f *os.File) error {
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		switch {
		case errors.Is(err, syscall.EINTR):
		case errors.Is(err, syscall.EWOULDBLOCK):
			return errLocked
		case errors.Is(err, syscall.ENOLCK): // some network filesystems
			return errors.ErrUnsupported
		default:
			return err // ENOSYS and ENOTSUP are errors.ErrUnsupported
		}
	}
}
