package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
	"github.com/cinc-project/cinc-server-ng/internal/store/backendtest"
	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
)

func TestOwnership(t *testing.T) {
	for name, opts := range map[string][]Option{"plain": nil, "group commit": {WithGroupCommit()}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			backendtest.RunShared(t, func(t *testing.T) backendtest.Shared {
				path := filepath.Join(t.TempDir(), "x.db")
				return backendtest.Shared{
					Open: func() (store.Backend, error) {
						b, err := Open(path, opts...)
						if err != nil {
							return nil, err
						}
						return b, nil
					},
					// As a second server does where file locks do not work.
					Seize: func(t *testing.T) {
						db, err := sql.Open("sqlite", dsnWithPragmas(path))
						if err != nil {
							t.Fatal(err)
						}
						defer db.Close()
						if _, err := db.Exec(sqlTakeOwner, "another", "someone else", 0); err != nil {
							t.Fatal(err)
						}
					},
				}
			})
		})
	}
}

// One database reached by another name is still one database.
func TestLockFollowsTheDatabaseNotItsName(t *testing.T) {
	dir := t.TempDir()
	path, link := filepath.Join(dir, "x.db"), filepath.Join(dir, "link.db")
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	var owned *connector.OwnedError
	for _, p := range []string{link, path + "?_pragma=synchronous(normal)"} {
		if second, err := Open(p); !errors.As(err, &owned) {
			if err == nil {
				_ = second.Close()
			}
			t.Errorf("Open(%s) = %v, want an OwnedError", p, err)
		}
	}
	if owned != nil && !strings.Contains(owned.Holder, "process ") {
		t.Errorf("holder = %q, want the process", owned.Holder)
	}
}

// The lock file is not followed if it is a link, is owner-only, and outlives
// the server, or a third process could lock a new one beside the second's.
func TestLockFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "x.db")
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, path+".lock"); err != nil {
		t.Fatal(err)
	}
	if b, err := Open(path); err == nil {
		_ = b.Close()
		t.Fatal("the lock file was opened through a link")
	}
	if err := os.Remove(path + ".lock"); err != nil {
		t.Fatal(err)
	}
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path + ".lock")
	if err != nil {
		t.Fatalf("the lock file is gone after Close: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("lock file mode = %v", fi.Mode())
	}
}

// A write that began before a takeover must not commit after it.
func TestTakeoverDuringTransaction(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.db")
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	ctx := context.Background()
	err = b.Tx(ctx, func(tx store.Tx) error {
		db, err := sql.Open("sqlite", dsnWithPragmas(path))
		if err != nil {
			return err
		}
		defer db.Close()
		if _, err := db.Exec(sqlTakeOwner, "another", "someone else", 0); err != nil {
			return err
		}
		return tx.Put(ctx, "", "users", "alice", []byte("1"), store.Stamp{})
	})
	if err == nil {
		t.Error("the transaction committed")
	}
	if _, ok, _ := b.Get(ctx, "", "users", "alice"); ok {
		t.Error("the former owner's write was stored")
	}
}

// A database upgraded by a newer server can go back to this one if the newer
// one's migrations say so, and only then.
func TestRollbackAfterCompatibleMigration(t *testing.T) {
	nop := func(querier) error { return nil }
	known := latest()
	for name, c := range map[string]struct {
		newer []migration
		ok    bool
	}{
		"compatible":   {[]migration{{version: known + 1, up: nop, usableBy: known}}, true},
		"incompatible": {[]migration{{version: known + 1, up: nop}}, false},
		"incompatible, then compatible": {[]migration{
			{version: known + 1, up: nop}, {version: known + 2, up: nop, usableBy: known}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			db := rawDB(t)
			if err := applyMigrations(db, append(append([]migration(nil), migrations...), c.newer...)); err != nil {
				t.Fatal(err)
			}
			if err := applyMigrations(db, migrations); (err == nil) != c.ok {
				t.Errorf("going back = %v, want ok: %v", err, c.ok)
			}
		})
	}
}

// Where file locks do not work the second server takes over. The first must not
// take the database back, or the two would do so in turn forever, until the
// second has let go of it.
func TestWithoutLocksTheLoserWaits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.db")
	noLock := func(c *config) { c.noLock = true }
	first, err := Open(path, noLock)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Open(path, noLock)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := first.Put(ctx, "", "users", "alice", []byte("1"), store.Stamp{}); !errors.Is(err, connector.ErrNotOwner) {
		t.Fatalf("the first server's write = %v, want ErrNotOwner", err)
	}
	_ = first.Close()
	var owned *connector.OwnedError
	if again, err := Open(path, noLock); !errors.As(err, &owned) {
		if err == nil {
			_ = again.Close()
		}
		t.Fatalf("taking it back = %v, want an OwnedError", err)
	}
	if err := second.Put(ctx, "", "users", "alice", []byte("2"), store.Stamp{}); err != nil {
		t.Errorf("the second server's write: %v", err)
	}
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	third, err := Open(path, noLock)
	if err != nil {
		t.Fatalf("after the second let go: %v", err)
	}
	_ = third.Close()
}
