package server

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/api"
	"github.com/cinc-project/cinc-server-ng/internal/store"
	"github.com/cinc-project/cinc-server-ng/internal/store/backendtest"
	"github.com/cinc-project/cinc-server-ng/internal/store/sqlite"
)

// restarted starts a server, runs before against it, stops it, and returns
// one started again with again's options.
func restarted(t *testing.T, first, again Options, before func(s *Server)) *Server {
	t.Helper()
	s := startServer(t, first)
	before(s)
	stopServer(t, s)
	next, err := New(again)
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	if err := next.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopServer(t, next) })
	return next
}

// validatorWorks reports whether the server's validator key for org
// authenticates as the org's validator.
func validatorWorks(t *testing.T, s *Server, org string) bool {
	t.Helper()
	name := org + "-validator"
	return statusOf(t, signedAs(t, name, s.ValidatorKey(org), "GET", s.URL()+"/organizations/"+org+"/clients/"+name, "")) == http.StatusOK
}

// An org created over the API may be named in --orgs afterwards: the server
// adopts it as it is. It never held the validator's private key.
func TestRestartAdoptsAnOrgCreatedOverTheAPI(t *testing.T) {
	db := filepath.Join(t.TempDir(), "x.db")
	s := restarted(t,
		Options{Orgs: []string{"acme"}, Storage: "sqlite", DB: db},
		Options{Orgs: []string{"acme", "dev"}, Storage: "sqlite", DB: db, BootstrapUser: "alice", BootstrapPassword: "s3cret-pw"},
		func(s *Server) {
			if code := statusOf(t, signed(t, s, "POST", s.URL()+"/organizations", `{"name":"dev","full_name":"Development"}`)); code != http.StatusCreated {
				t.Fatalf("create org = %d", code)
			}
			if code := statusOf(t, signed(t, s, "POST", s.URL()+"/organizations/dev/nodes", `{"name":"web01"}`)); code != http.StatusCreated {
				t.Fatalf("create node = %d", code)
			}
		})
	if code := statusOf(t, signed(t, s, "GET", s.URL()+"/organizations/dev/nodes/web01", "")); code != http.StatusOK {
		t.Errorf("node of the adopted org = %d, want 200", code)
	}
	if code := statusOf(t, signed(t, s, "GET", s.URL()+"/organizations/dev/users/alice", "")); code != http.StatusOK {
		t.Errorf("bootstrap user in the adopted org = %d, want 200", code)
	}
	if key := s.ValidatorKey("dev"); key != nil {
		t.Errorf("ValidatorKey of an org the server did not bootstrap = %q, want none", key)
	}
	if !validatorWorks(t, s, "acme") {
		t.Error("acme's validator key does not authenticate")
	}
}

// --orgs names the orgs that should exist: one deleted over the API is
// created again, empty and with a new validator key, at the next start.
func TestRestartAfterDeletingABootstrappedOrg(t *testing.T) {
	db := filepath.Join(t.TempDir(), "x.db")
	opts := Options{Orgs: []string{"acme"}, Storage: "sqlite", DB: db, BootstrapUser: "alice", BootstrapPassword: "s3cret-pw"}
	var oldKey string
	s := restarted(t, opts, opts, func(s *Server) {
		oldKey = string(s.ValidatorKey("acme"))
		if code := statusOf(t, signed(t, s, "POST", s.URL()+"/organizations/acme/nodes", `{"name":"web01"}`)); code != http.StatusCreated {
			t.Fatalf("create node = %d", code)
		}
		if code := statusOf(t, signed(t, s, "DELETE", s.URL()+"/organizations/acme", "")); code != http.StatusOK {
			t.Fatalf("delete org = %d", code)
		}
		if _, ok, err := s.Store().Global().Get(api.ServerKeysCollection, api.ValidatorKeyName("acme")); ok || err != nil {
			t.Errorf("the deleted org's validator key is still stored (err %v)", err)
		}
	})
	if code := statusOf(t, signed(t, s, "GET", s.URL()+"/organizations/acme/nodes/web01", "")); code != http.StatusNotFound {
		t.Errorf("node of the deleted org = %d, want 404", code)
	}
	if string(s.ValidatorKey("acme")) == oldKey {
		t.Error("the new org has the deleted org's validator key")
	}
	if !validatorWorks(t, s, "acme") {
		t.Error("the new org's validator key does not authenticate")
	}
}

// An org deleted and created again over the API has a validator key only its
// creator was given. The server must not offer the old one, also when an
// earlier version left it stored.
func TestRestartAfterRecreatingABootstrappedOrg(t *testing.T) {
	db := filepath.Join(t.TempDir(), "x.db")
	opts := Options{Orgs: []string{"acme"}, Storage: "sqlite", DB: db}
	s := restarted(t, opts, opts, func(s *Server) {
		old := s.ValidatorKey("acme")
		if code := statusOf(t, signed(t, s, "DELETE", s.URL()+"/organizations/acme", "")); code != http.StatusOK {
			t.Fatalf("delete org = %d", code)
		}
		if code := statusOf(t, signed(t, s, "POST", s.URL()+"/organizations", `{"name":"acme","full_name":"acme"}`)); code != http.StatusCreated {
			t.Fatalf("re-create org = %d", code)
		}
		if err := s.Store().Global().Put(api.ServerKeysCollection, api.ValidatorKeyName("acme"), old); err != nil {
			t.Fatal(err)
		}
	})
	if key := s.ValidatorKey("acme"); key != nil {
		t.Errorf("ValidatorKey = a key the org's validator does not hold")
	}
}

// failingKeyStore fails to store a validator key, in and out of transactions.
type failingKeyStore struct{ store.Backend }

func (f failingKeyStore) Put(ctx context.Context, org, coll, key string, val []byte, st store.Stamp) error {
	if coll == api.ServerKeysCollection && key != serverKeyAdmin {
		return errors.New("disk full")
	}
	return f.Backend.Put(ctx, org, coll, key, val, st)
}

func (f failingKeyStore) Tx(ctx context.Context, fn func(tx store.Tx) error) error {
	return f.Backend.Tx(ctx, func(tx store.Tx) error { return fn(failingKeyStore{backendtest.AsBackend(tx)}) })
}

// A bootstrap that fails between creating an org and storing its validator
// key leaves neither, so the next start does both.
func TestBootstrapStoresOrgAndValidatorKeyTogether(t *testing.T) {
	db := filepath.Join(t.TempDir(), "x.db")
	b, err := sqlite.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(Options{Orgs: []string{"acme"}, Backend: failingKeyStore{b}}); err == nil {
		t.Fatal("New succeeded with a store that cannot keep the validator key")
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	s := startServer(t, Options{Orgs: []string{"acme"}, Storage: "sqlite", DB: db})
	if !validatorWorks(t, s, "acme") {
		t.Error("validator key does not authenticate after the retried bootstrap")
	}
}
