package main

import "os"

// writeKeyFile writes a private key to path, readable by its owner only.
func writeKeyFile(path string, key []byte) error {
	f, err := openKeyOut(path)
	if err != nil {
		return err
	}
	return writeKeyTo(f, key)
}

// writeKeyTo replaces what f, from openKeyOut, holds by a private key, and
// closes it. The file is written in place rather than replaced, since it may be
// mounted on its own into a container. A file that others may read is restricted
// before the key goes in. What is not a regular file (/dev/stdout, a pipe) keeps
// its mode.
func writeKeyTo(f *os.File, key []byte) error {
	err := func() error {
		fi, err := f.Stat()
		if err != nil {
			return err
		}
		if fi.Mode().IsRegular() {
			if fi.Mode().Perm()&0o077 != 0 {
				if err := f.Chmod(0o600); err != nil {
					return err
				}
			}
			if err := f.Truncate(0); err != nil {
				return err
			}
			// Where opening /dev/stdout duplicates it, it is not at the start.
			if _, err := f.Seek(0, 0); err != nil {
				return err
			}
		}
		_, err = f.Write(key)
		return err
	}()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
