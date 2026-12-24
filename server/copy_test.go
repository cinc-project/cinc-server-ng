package server

import (
	"context"
	"encoding/base64"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
	"github.com/cinc-project/cinc-server-ng/internal/store/sqlite"
)

func sqliteOptions(path string) Options {
	return Options{Storage: "sqlite", StorageOpts: map[string]string{"path": path}, Logger: slog.New(slog.DiscardHandler)}
}

func writeStorageKey(t *testing.T, fill byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "storage.key")
	line := base64.StdEncoding.EncodeToString([]byte(strings.Repeat(string(rune(fill)), 32)))
	if err := os.WriteFile(path, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The copy is the server: same key, same data, same history, with credentials
// sealed as the target requires.
func TestCopyStore(t *testing.T) {
	dir := t.TempDir()
	from, to := sqliteOptions(filepath.Join(dir, "a.db")), sqliteOptions(filepath.Join(dir, "b.db"))
	to.StorageKeyFile = writeStorageKey(t, 'k')
	opts := from
	opts.Orgs = []string{"acme"}
	srv, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	org, _, err := srv.Store().Org("acme")
	if err != nil {
		t.Fatal(err)
	}
	when := time.Date(2020, 2, 3, 4, 5, 6, 7, time.UTC)
	for _, err := range []error{
		org.PutBlob("abc", []byte("recipe")),
		org.PutBlob("unused", []byte("swept anyway")),
		org.Put("cookbooks", "web\x001.0.0", []byte(`{"all_files":[{"checksum":"abc"},{"checksum":"gone"}]}`)),
		org.Put("nodes", "web01", []byte(`{"name":"web01"}`)),
		org.SetMeta("nodes", "web01", connector.Meta{CreatedAt: when, UpdatedAt: when, UpdatedBy: "users/alice"}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	for i := range 250 { // more than one batch
		if err := org.Put("roles", string(rune('a'+i%26))+strings.Repeat("x", i), []byte(`{}`)); err != nil {
			t.Fatal(err)
		}
	}
	adminKey, validator := srv.AdminKey(), srv.ValidatorKey("acme")
	if err := srv.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}

	res, err := CopyStore(from, to)
	if err != nil {
		t.Fatal(err)
	}
	if res.Orgs != 1 || res.Files != 1 || len(res.MissingFiles) != 1 || res.Objects < 250 {
		t.Errorf("result = %+v", res)
	}
	raw, err := sqlite.Open(filepath.Join(dir, "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	if v, ok, err := raw.Get(context.Background(), "", "server_keys", "admin"); err != nil || !ok || strings.Contains(string(v), "PRIVATE KEY") {
		t.Errorf("the superuser's key in the target: ok=%v err=%v, or in the clear", ok, err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	to.Orgs = []string{"acme"}
	copied, err := New(to)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = copied.Stop(context.Background()) }()
	if string(copied.AdminKey()) != string(adminKey) || string(copied.ValidatorKey("acme")) != string(validator) {
		t.Error("the copy has other keys")
	}
	corg, ok, err := copied.Store().Org("acme")
	if err != nil || !ok {
		t.Fatal("no acme in the copy", err)
	}
	if m, _, _ := corg.Meta("nodes", "web01"); !m.CreatedAt.Equal(when) || m.UpdatedBy != "users/alice" {
		t.Errorf("metadata = %+v", m)
	}
	if b, ok, _ := corg.Blob("abc"); !ok || string(b) != "recipe" {
		t.Errorf("file = %q", b)
	}
}

func TestCopyStoreRefuses(t *testing.T) {
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	for _, name := range []string{"a.db", "used.db"} {
		if s, err := New(sqliteOptions(path(name))); err != nil {
			t.Fatal(err)
		} else if err := s.Stop(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	for name, c := range map[string][2]Options{
		"a target in use":           {sqliteOptions(path("a.db")), sqliteOptions(path("used.db"))},
		"the source itself":         {sqliteOptions(path("a.db")), sqliteOptions(path("a.db"))},
		"no source":                 {sqliteOptions(path("missing.db")), sqliteOptions(path("new1.db"))},
		"a target that is not kept": {sqliteOptions(path("a.db")), {Storage: "memory"}},
	} {
		if _, err := CopyStore(c[0], c[1]); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := os.Stat(path("missing.db")); err == nil {
		t.Error("a missing source was created")
	}
}

// A target whose copy did not finish is not a store to serve from.
func TestUnfinishedCopyIsRefused(t *testing.T) {
	o := sqliteOptions(filepath.Join(t.TempDir(), "x.db"))
	b, err := sqlite.Open(o.StorageOpts["path"])
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Put(context.Background(), "", "storage", copyingKey, []byte("x"), connector.Stamp{}); err != nil {
		t.Fatal(err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := New(o); err == nil || !strings.Contains(err.Error(), "did not finish") {
		t.Errorf("New = %v, want a refusal", err)
	}
}

// A server with a lost storage key says so, and reset-credentials with a new
// key makes it work again.
func TestLostStorageKey(t *testing.T) {
	o := sqliteOptions(filepath.Join(t.TempDir(), "x.db"))
	o.StorageKeyFile = writeStorageKey(t, 'a')
	s, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	o.StorageKeyFile = ""
	if _, err := New(o); err == nil || !strings.Contains(err.Error(), "--storage-key-file") {
		t.Errorf("without the key = %v", err)
	}
	o.StorageKeyFile = writeStorageKey(t, 'b')
	if _, err := New(o); err == nil || !strings.Contains(err.Error(), "not in the storage key file") {
		t.Errorf("with another key = %v", err)
	}
	key, err := ResetCredentials(o)
	if err != nil {
		t.Fatal(err)
	}
	s, err = New(o)
	if err != nil {
		t.Fatal(err)
	}
	if string(s.AdminKey()) != string(key) {
		t.Error("the server has another key than the one handed out")
	}
	_ = s.Stop(context.Background())
}
