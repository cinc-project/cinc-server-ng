package server

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Giving a store its first storage key leaves no private key in its files.
func TestFirstStorageKeyErasesTheOldValues(t *testing.T) {
	var log bytes.Buffer
	o := sqliteOptions(filepath.Join(t.TempDir(), "x.db"))
	o.Logger = slog.New(slog.NewTextHandler(&log, nil))
	inTheClear := func() (n int) {
		for _, suffix := range []string{"", "-wal"} {
			raw, err := os.ReadFile(o.StorageOpts["path"] + suffix)
			if err != nil && suffix == "" {
				t.Fatal(err)
			}
			n += bytes.Count(raw, []byte("PRIVATE KEY"))
		}
		return n
	}
	start := func() string {
		t.Helper()
		s, err := New(o)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Stop(context.Background()); err != nil {
			t.Fatal(err)
		}
		return string(s.AdminKey())
	}
	key := start()
	if inTheClear() == 0 {
		t.Fatal("no key in the clear to begin with; the test proves nothing")
	}
	o.StorageKeyFile = writeStorageKey(t, 'k')
	if start() != key {
		t.Error("sealing changed the superuser's key")
	}
	if n := inTheClear(); n != 0 {
		t.Errorf("%d private keys remain in the clear", n)
	}
	if !strings.Contains(log.String(), "backups") || !strings.Contains(log.String(), "rotate") {
		t.Errorf("the log does not say that backups still hold the keys: %s", log.String())
	}
}

// The library refuses as the command does, before it makes the target.
func TestCopyStoreRefusesToUnseal(t *testing.T) {
	dir := t.TempDir()
	from, to := sqliteOptions(filepath.Join(dir, "a.db")), sqliteOptions(filepath.Join(dir, "b.db"))
	from.StorageKeyFile = writeStorageKey(t, 'k')
	s, err := New(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := CopyStore(from, to); err != ErrCopyUnseals {
		t.Errorf("CopyStore = %v, want ErrCopyUnseals", err)
	}
	if _, err := os.Stat(to.StorageOpts["path"]); err == nil {
		t.Error("the refused copy created its target")
	}
	if _, err := CopyStore(from, to, CopyUnsealed()); err != nil {
		t.Error(err)
	}
}
