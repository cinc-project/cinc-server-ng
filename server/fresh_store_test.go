package server

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/api"
	"github.com/cinc-project/cinc-server-ng/internal/store"
	"github.com/cinc-project/cinc-server-ng/internal/store/backendtest"
)

// A store that holds data but not the superuser's key (a backup made without
// the private keys) must not quietly be given a new superuser.
func TestStoreWithoutItsAdminKeyIsNotFresh(t *testing.T) {
	opts := Options{Orgs: []string{"acme"}, Storage: "sqlite", DB: filepath.Join(t.TempDir(), "x.db")}
	s, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	old := s.AdminKey()
	before, _, _ := s.store.Global().Get("users", "pivotal")
	if _, _, err := s.store.Global().Delete(api.ServerKeysCollection, serverKeyAdmin); err != nil {
		t.Fatal(err)
	}
	stopServer(t, s)

	if s, err := New(opts); err == nil {
		stopServer(t, s)
		t.Fatal("New succeeded on a store without its superuser key")
	} else if !errors.Is(err, ErrAdminKeyMissing) || !strings.Contains(err.Error(), "storage reset-credentials") {
		t.Fatalf("New = %v, want ErrAdminKeyMissing naming the way out", err)
	}

	key, err := ResetCredentials(opts)
	if err != nil {
		t.Fatalf("ResetCredentials: %v", err)
	}
	if bytes.Equal(key, old) {
		t.Fatal("ResetCredentials kept the old key")
	}
	s, err = New(opts)
	if err != nil {
		t.Fatalf("New after the reset: %v", err)
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer stopServer(t, s)
	if after, _, _ := s.store.Global().Get("users", "pivotal"); bytes.Equal(before, after) {
		t.Error("the superuser's record kept the old public key")
	}
	url := s.URL() + "/organizations/acme/nodes"
	if code := statusOf(t, signedAs(t, "pivotal", old, "GET", url, "")); code != http.StatusUnauthorized {
		t.Errorf("old key = %d, want 401", code)
	}
	if code := statusOf(t, signedAs(t, "pivotal", key, "GET", url, "")); code != http.StatusOK {
		t.Errorf("new key = %d, want 200", code)
	}
}

// keyWriteFails is a crash between a first install's writes.
type keyWriteFails struct {
	store.Backend
	on *bool
}

func (f keyWriteFails) Put(ctx context.Context, org, coll, key string, val []byte, st store.Stamp) error {
	if *f.on && coll == api.ServerKeysCollection {
		return errLost
	}
	return f.Backend.Put(ctx, org, coll, key, val, st)
}

func (f keyWriteFails) Tx(ctx context.Context, fn func(tx store.Tx) error) error {
	return f.Backend.Tx(ctx, func(tx store.Tx) error { return fn(keyWriteFails{backendtest.AsBackend(tx), f.on}) })
}

// A first install interrupted before the key is stored must start again, not
// be taken for a store that lost its key.
func TestInterruptedFirstInstallRecovers(t *testing.T) {
	fail := true
	b := keyWriteFails{store.NewMemoryBackend(), &fail}
	if _, err := New(Options{Backend: b}); err == nil {
		t.Fatal("New succeeded though the key was not stored")
	}
	fail = false
	if _, err := New(Options{Backend: b}); err != nil {
		t.Fatalf("New after an interrupted install: %v", err)
	}
}
