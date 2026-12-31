//go:build unix

package sqlite_test

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
	"github.com/cinc-project/cinc-server-ng/internal/store/sqlite"
)

// withUmask runs the test body under a permissive umask, so a file mode that
// only looks private because of the caller's umask is caught.
func withUmask(t *testing.T, mask int) {
	t.Helper()
	old := syscall.Umask(mask)
	t.Cleanup(func() { syscall.Umask(old) })
}

func assertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if got := fi.Mode().Perm(); got != want {
		t.Errorf("%s: mode %04o, want %04o", filepath.Base(path), got, want)
	}
}

// The database holds user passwords, keys and data bags, so a fresh database
// and its WAL and shared-memory files are owner-only whatever the umask.
func TestOpenCreatesOwnerOnlyFiles(t *testing.T) {
	withUmask(t, 0)
	db := filepath.Join(t.TempDir(), "cinc.db")
	b, err := sqlite.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	if err := b.CreateOrg(context.Background(), "acme"); err != nil {
		t.Fatal(err)
	}
	if err := b.Put(context.Background(), "acme", "nodes", "web", []byte(`{"n":1}`), store.Stamp{}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{db, db + "-wal", db + "-shm"} {
		assertMode(t, p, 0o600)
	}
}

// A database created by an earlier version (world-readable under umask 022)
// is tightened on open: group and other permissions are removed from the
// database and any WAL or shared-memory file next to it.
func TestOpenTightensExistingFiles(t *testing.T) {
	withUmask(t, 0)
	dir := t.TempDir()
	db := filepath.Join(dir, "cinc.db")
	b, err := sqlite.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.CreateOrg(context.Background(), "acme"); err != nil {
		t.Fatal(err)
	}
	if err := b.Put(context.Background(), "acme", "nodes", "web", []byte(`{"n":1}`), store.Stamp{}); err != nil {
		t.Fatal(err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	// Leave a stale WAL behind, as a crash would, and loosen everything.
	if err := os.WriteFile(db+"-wal", nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{db, db + "-wal"} {
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	b2, err := sqlite.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b2.Close() })
	if err := b2.Put(context.Background(), "acme", "nodes", "db", []byte(`{"n":2}`), store.Stamp{}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{db, db + "-wal", db + "-shm"} {
		assertMode(t, p, 0o600)
	}
}

// Group permissions are removed too, not only world-readable bits.
func TestOpenStripsGroupPermissions(t *testing.T) {
	withUmask(t, 0)
	db := filepath.Join(t.TempDir(), "cinc.db")
	b, err := sqlite.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(db, 0o640); err != nil {
		t.Fatal(err)
	}
	b2, err := sqlite.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b2.Close() })
	assertMode(t, db, 0o600)
}

// The path may carry connection parameters after a "?", which are not part of
// the file's name: the database file itself is secured, and no file named
// with the parameters is left behind.
func TestOpenSecuresFileOfPathWithQuery(t *testing.T) {
	withUmask(t, 0)
	dir := t.TempDir()
	db := filepath.Join(dir, "cinc.db")
	b, err := sqlite.Open(db + "?_pragma=cache_size(-2000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	if err := b.CreateOrg(context.Background(), "acme"); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{db, db + "-wal", db + "-shm"} {
		assertMode(t, p, 0o600)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 4 {
		t.Errorf("files next to the database: %v, want it, its two sidecars and its lock", entries)
	}
}

// A "file:" URI names a file like any other path does.
func TestOpenSecuresFileOfURI(t *testing.T) {
	withUmask(t, 0)
	dir := t.TempDir()
	for name, uri := range map[string]string{
		"plain.db":     "file:" + filepath.Join(dir, "plain.db"),
		"authority.db": "file://" + filepath.Join(dir, "authority.db"),
		"host.db":      "file://localhost" + filepath.Join(dir, "host.db"),
		"params.db":    "file:" + filepath.Join(dir, "params.db") + "?cache=private#fragment",
		"a b.db":       "file:" + filepath.Join(dir, "a%20b.db"),
		"100%.db":      "file:" + filepath.Join(dir, "100%.db"),
	} {
		b, err := sqlite.Open(uri)
		if err != nil {
			t.Fatalf("%s: %v", uri, err)
		}
		t.Cleanup(func() { b.Close() })
		if err := b.CreateOrg(context.Background(), "acme"); err != nil {
			t.Fatal(err)
		}
		db := filepath.Join(dir, name)
		for _, p := range []string{db, db + "-wal", db + "-shm", db + ".lock"} {
			assertMode(t, p, 0o600)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 6*4 {
		t.Errorf("files: %v, want only the databases, their sidecars and locks", entries)
	}
	if _, err := sqlite.Open("file:" + filepath.Join(dir, "new.db") + "?mode=rw"); err == nil {
		t.Error("mode=rw created a database")
	}
}

// SQLite keeps the sidecars beside the file a link leads to, not beside the link.
func TestOpenTightensSidecarsBehindALink(t *testing.T) {
	withUmask(t, 0)
	dir := t.TempDir()
	first, db, link := filepath.Join(dir, "first.db"), filepath.Join(dir, "real.db"), filepath.Join(dir, "link.db")
	b, err := sqlite.Open(first)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.CreateOrg(context.Background(), "acme"); err != nil {
		t.Fatal(err)
	}
	// What a crash of an older server leaves: a WAL with writes in it.
	for _, suffix := range []string{"", "-wal"} {
		raw, err := os.ReadFile(first + suffix)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(db+suffix, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(db, link); err != nil {
		t.Fatal(err)
	}
	b, err = sqlite.Open(link)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	if ok, err := b.HasOrg(context.Background(), "acme"); err != nil || !ok {
		t.Errorf("the WAL was not used: %v, %v", ok, err)
	}
	for _, p := range []string{db, db + "-wal", db + "-shm"} {
		assertMode(t, p, 0o600)
	}
}

// Whoever can write to the database's directory could otherwise have an
// administrator's command change the mode of any file.
func TestOpenDoesNotFollowASidecarLink(t *testing.T) {
	withUmask(t, 0)
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		dir := t.TempDir()
		db, victim := filepath.Join(dir, "cinc.db"), filepath.Join(dir, "victim")
		if err := os.WriteFile(victim, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(victim, db+suffix); err != nil {
			t.Fatal(err)
		}
		if b, err := sqlite.Open(db); err == nil {
			b.Close()
			t.Errorf("%s: a link was accepted", suffix)
		}
		assertMode(t, victim, 0o644)
	}
}
