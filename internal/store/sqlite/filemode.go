package sqlite

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// dbFileMode is the mode a new database file is created with. The database
// holds user passwords, actor keys and data bags, so it is owner-only.
const dbFileMode = 0o600

// sidecarSuffixes are the files SQLite keeps next to the database. It creates
// them with the database file's permissions, so a private database gives
// private sidecars; existing ones are tightened in case an older version left
// them readable.
var sidecarSuffixes = []string{"-wal", "-shm", "-journal"}

// securePath makes the database at path owner-only before SQLite opens it.
// A missing database is created empty with dbFileMode, because SQLite's own
// default is 0644 (less the umask). An existing database and its sidecars
// have their group and other permission bits removed. Permissions are only
// ever removed, never added. In-memory databases are left to SQLite.
//
// Root may be opening a database in a directory of the service's user, who must
// not get to choose which file that is: see trust.go.
func securePath(path string) error {
	if isMemory(path) {
		return nil
	}
	name, create := fileName(path)
	flags := os.O_RDWR
	if create {
		flags |= os.O_CREATE
	}
	f, err := openDatabase(name, flags)
	if err != nil {
		return fmt.Errorf("open database %s: %w", name, err)
	}
	err = stripGroupOther(f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("secure database %s: %w", name, err)
	}
	// SQLite keeps the sidecars beside the file a link leads to.
	real, err := databaseFile(path)
	if err != nil {
		return err
	}
	for _, suffix := range sidecarSuffixes {
		if err := secureSidecar(real + suffix); err != nil {
			return err
		}
	}
	return nil
}

// fileName returns the name of the file that path, which is not in memory, has
// SQLite open, and whether SQLite creates it if missing. Connection parameters
// after a "?" are not part of the name. A "file:" URI is read as SQLite reads
// it (https://www.sqlite.org/uri.html).
func fileName(path string) (name string, create bool) {
	uri, isURI := strings.CutPrefix(path, "file:")
	if !isURI {
		name, _, _ = strings.Cut(path, "?")
		return name, true
	}
	uri, _, _ = strings.Cut(uri, "#")
	uri, query, _ := strings.Cut(uri, "?")
	if rest, ok := strings.CutPrefix(uri, "//"); ok { // an authority: empty or localhost
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			uri = rest[i:]
		}
	}
	name = unescapeURI(uri)
	if len(name) > 0 && name[0] == '/' && filepath.VolumeName(name[1:]) != "" {
		name = name[1:] // file:///C:/x.db
	}
	create = true
	for param := range strings.SplitSeq(query, "&") {
		if k, v, _ := strings.Cut(param, "="); k == "mode" {
			create = v == "rwc"
		}
	}
	return name, create
}

// unescapeURI decodes the %XX escapes in s. Unlike net/url, and like SQLite, it
// takes a "%" that begins none as it is.
func unescapeURI(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if b, err := hex.DecodeString(s[i+1 : i+3]); err == nil {
				out = append(out, b[0])
				i += 2
				continue
			}
		}
		out = append(out, s[i])
	}
	return string(out)
}

// secureSidecar removes the group and other permission bits of the sidecar at p,
// if there is one. Whoever can write to the directory could put a link in its
// place, so it is changed through an open file and never through its name.
func secureSidecar(p string) error {
	fi, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("secure %s: %w", p, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("secure %s: not a regular file", p)
	}
	if fi.Mode().Perm()&0o077 == 0 {
		return nil
	}
	f, err := openSidecar(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("secure %s: %w", p, err)
	}
	defer func() { _ = f.Close() }() // nothing was written
	if fi, err = f.Stat(); err == nil && !fi.Mode().IsRegular() {
		err = errors.New("not a regular file")
	}
	if err == nil {
		err = stripGroupOther(f)
	}
	if err != nil {
		return fmt.Errorf("secure %s: %w", p, err)
	}
	return nil
}

// stripGroupOther removes the group and other permission bits from f, if it has
// any.
func stripGroupOther(f *os.File) error {
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	mode := fi.Mode().Perm()
	if mode&0o077 == 0 {
		return nil
	}
	if err := mayRestrict(f, fi); err != nil {
		return err
	}
	if err := f.Chmod(mode &^ 0o077); err != nil {
		return fmt.Errorf("restrict permissions to the owner: %w", err)
	}
	return nil
}
