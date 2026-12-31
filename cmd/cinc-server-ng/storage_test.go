package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store/sqlite"
)

func TestStorageResetCredentials(t *testing.T) {
	dir := t.TempDir()
	db, key := filepath.Join(dir, "x.db"), filepath.Join(dir, "admin.pem")
	args := []string{"--storage", "sqlite", "--db", db, "--key-out", key}
	if err := run(append([]string{"--init"}, args...), io.Discard); err != nil {
		t.Fatal(err)
	}
	old, _ := os.ReadFile(key)
	b, err := sqlite.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.Delete(context.Background(), "", "server_keys", "admin"); err != nil {
		t.Fatal(err)
	}
	_ = b.Close()

	if err := run(append([]string{"--init"}, args...), io.Discard); err == nil || !strings.Contains(err.Error(), "reset-credentials") {
		t.Fatalf("start without the key = %v, want a refusal naming reset-credentials", err)
	}
	if got, _ := os.ReadFile(key); !bytes.Equal(got, old) {
		t.Fatal("a refused start replaced the operator's copy of the key")
	}
	if err := run(append([]string{"storage", "reset-credentials"}, args...), io.Discard); err != nil {
		t.Fatal(err)
	}
	reset, _ := os.ReadFile(key)
	if len(reset) == 0 || bytes.Equal(reset, old) {
		t.Fatal("no new key was written")
	}
	if err := run(append([]string{"--init"}, args...), io.Discard); err != nil {
		t.Fatalf("start after the reset: %v", err)
	}
	if got, _ := os.ReadFile(key); !bytes.Equal(got, reset) {
		t.Fatal("the new key did not survive a restart")
	}
}

// The new key is shown once, so it must have somewhere to go before the old
// one stops working.
func TestStorageResetCredentialsNeedsSomewhereForTheKey(t *testing.T) {
	db := filepath.Join(t.TempDir(), "x.db")
	for _, args := range [][]string{
		{"--storage", "sqlite", "--db", db},
		{"--key-out", db + ".pem"}, // the memory store
	} {
		if err := run(append([]string{"storage", "reset-credentials"}, args...), io.Discard); err == nil {
			t.Errorf("%v succeeded", args)
		}
	}
	if _, err := os.Stat(db); err == nil {
		t.Error("a refused reset created the database")
	}
}

func TestStorageStatusMigrateAndCopy(t *testing.T) {
	dir := t.TempDir()
	db, copied := filepath.Join(dir, "x.db"), filepath.Join(dir, "copy.db")
	command := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := run(append([]string{"storage"}, args...), &out)
		return out.String(), err
	}
	for _, c := range []string{"status", "migrate"} {
		if out, err := command(c, "--storage", "sqlite", "--db", db); err == nil {
			t.Errorf("%s of a missing database: %s", c, out)
		}
	}
	if _, err := os.Stat(db); err == nil {
		t.Fatal("asking about a database created it")
	}
	if err := run([]string{"--init", "--storage", "sqlite", "--db", db}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if out, err := command("status", "--storage", "sqlite", "--db", db); err != nil || !strings.Contains(out, "in use:  no") || !strings.Contains(out, "(current)") {
		t.Errorf("status = %s (%v)", out, err)
	}
	if out, err := command("migrate", "--storage", "sqlite", "--db", db); err != nil || !strings.Contains(out, "nothing to do") {
		t.Errorf("migrate = %s (%v)", out, err)
	}
	if out, err := command("copy", "--from", "sqlite", "--from-opt", "path="+db, "--to", "sqlite", "--to-opt", "path="+copied); err != nil || !strings.Contains(out, "copied and compared 1 organizations") {
		t.Errorf("copy = %s (%v)", out, err)
	}
	if err := run([]string{"--init", "--storage", "sqlite", "--db", copied}, io.Discard); err != nil {
		t.Errorf("the copy does not start: %v", err)
	}

	b, err := sqlite.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if out, err := command("status", "--storage", "sqlite", "--db", db); err != nil || !strings.Contains(out, "in use:  yes, by process ") {
		t.Errorf("status while in use = %s (%v)", out, err)
	}
	if out, err := command("migrate", "--storage", "sqlite", "--db", db); err == nil {
		t.Errorf("migrate while in use = %s", out)
	}
	if !b.Held() {
		t.Error("asking cost the owner its store")
	}
}

// A copy without encryption is a key to every node, so it takes a flag, and
// leaves nothing behind when refused.
func TestStorageCopyRefusesToUnseal(t *testing.T) {
	dir := t.TempDir()
	key, db, copied := filepath.Join(dir, "storage.key"), filepath.Join(dir, "x.db"), filepath.Join(dir, "copy.db")
	if err := os.WriteFile(key, []byte(strings.Repeat("A", 43)+"=\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"--init", "--storage", "sqlite", "--db", db, "--storage-key-file", key}, io.Discard); err != nil {
		t.Fatal(err)
	}
	args := []string{"storage", "copy", "--from", "sqlite", "--from-opt", "path=" + db, "--from-key-file", key, "--to", "sqlite", "--to-opt", "path=" + copied}
	if err := run(args, io.Discard); err == nil || !strings.Contains(err.Error(), "--to-unsealed") {
		t.Errorf("copy without a target key = %v, want a refusal naming --to-unsealed", err)
	}
	if _, err := os.Stat(copied); err == nil {
		t.Fatal("the refused copy created its target")
	}
	if err := run(append(args, "--to-unsealed", "--to-key-file", key), io.Discard); err == nil {
		t.Error("--to-unsealed was accepted together with --to-key-file")
	}
	if err := run(append(args, "--to-unsealed"), io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"--init", "--storage", "sqlite", "--db", copied}, io.Discard); err != nil {
		t.Errorf("the unsealed copy needs a key: %v", err)
	}
}
