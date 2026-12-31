package sqlite

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
)

var _ connector.Eraser = (*Backend)(nil)

// holds counts secret in the database's files.
func holds(t *testing.T, db, secret string) int {
	t.Helper()
	n := 0
	for _, suffix := range []string{"", "-wal"} {
		raw, err := os.ReadFile(db + suffix)
		if err != nil {
			t.Fatal(err)
		}
		n += bytes.Count(raw, []byte(secret))
	}
	return n
}

func TestErase(t *testing.T) {
	ctx, secret := context.Background(), "PRIVATE KEY "+strings.Repeat("s", 50)
	for name, open := range map[string][]Option{"plain": nil, "group commit": {WithGroupCommit()}} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			db := filepath.Join(dir, "x.db")
			b, err := Open(db, open...)
			if err != nil {
				t.Fatal(err)
			}
			defer b.Close()
			put := func(o connector.Objects, key, val string) {
				t.Helper()
				if err := o.Put(ctx, "", "c", key, []byte(val), connector.Stamp{}); err != nil {
					t.Fatal(err)
				}
			}
			// Enough beside them that VACUUM needs a temporary file.
			put(b, "large", strings.Repeat("x", 8<<20))
			for _, k := range []string{"a", "b"} {
				put(b, k, strings.Repeat(secret, 500))
			}
			if _, _, err := b.Delete(ctx, "", "c", "a"); err != nil {
				t.Fatal(err)
			}
			if err := b.TxErasing(ctx, func(tx connector.Tx) error {
				var on int
				if err := tx.(*Backend).q.QueryRow("PRAGMA secure_delete").Scan(&on); err != nil || on != 1 {
					t.Errorf("secure_delete = %d in the transaction (%v), want 1", on, err)
				}
				put(tx, "b", "sealed")
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if holds(t, db, secret) == 0 {
				t.Fatal("nothing remained to erase; the test proves nothing")
			}
			if err := b.Erase(ctx); err != nil {
				t.Fatal(err)
			}
			if n := holds(t, db, secret); n != 0 {
				t.Errorf("%d copies remain", n)
			}
			if v, ok, err := b.Get(ctx, "", "c", "b"); err != nil || !ok || string(v) != "sealed" {
				t.Errorf("after Erase: %q, %v, %v", v, ok, err)
			}
			put(b, "after", "written")
			var on int
			if err := b.db.QueryRow("PRAGMA secure_delete").Scan(&on); err != nil || on != 0 {
				t.Errorf("secure_delete = %d (%v): every later write pays for it", on, err)
			}
			if entries, _ := os.ReadDir(dir); len(entries) != 4 {
				t.Errorf("files left: %v", entries)
			}
		})
	}
}

// Another owner's database is not to be rewritten.
func TestEraseNeedsOwnership(t *testing.T) {
	db := filepath.Join(t.TempDir(), "x.db")
	b, err := Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if _, err := b.db.Exec(sqlTakeOwner, "another", "someone", 1); err != nil {
		t.Fatal(err)
	}
	if err := b.Erase(context.Background()); !errors.Is(err, connector.ErrNotOwner) {
		t.Errorf("Erase = %v, want ErrNotOwner", err)
	}
}

func TestEraseInMemory(t *testing.T) {
	b, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := b.Erase(context.Background()); err != nil {
		t.Error(err)
	}
}
