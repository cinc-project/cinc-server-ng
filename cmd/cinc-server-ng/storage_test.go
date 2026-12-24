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
