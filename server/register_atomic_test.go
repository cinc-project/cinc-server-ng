package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
	"github.com/cinc-project/cinc-server-ng/internal/store/backendtest"
	"github.com/cinc-project/cinc-server-ng/internal/store/sqlite"
)

// failingWrites fails every write to coll while it is set, in and out of
// transactions.
type failingWrites struct {
	store.Backend
	coll *string
	inTx bool
}

func (f failingWrites) Put(ctx context.Context, org, coll, key string, val []byte, st store.Stamp) error {
	if coll == *f.coll {
		return errors.New("disk full")
	}
	return f.Backend.Put(ctx, org, coll, key, val, st)
}

func (f failingWrites) CreateAll(ctx context.Context, org string, writes []store.Write, st store.Stamp) error {
	write := func(tx store.Tx) error {
		if err := tx.Create(ctx, org, writes[0].Collection, writes[0].Key, writes[0].Value, st); err != nil {
			return err
		}
		for _, w := range writes[1:] {
			if err := tx.Put(ctx, org, w.Collection, w.Key, w.Value, st); err != nil {
				return err
			}
		}
		return nil
	}
	if f.inTx {
		return write(f)
	}
	return f.Tx(ctx, write)
}

func (f failingWrites) Tx(ctx context.Context, fn func(tx store.Tx) error) error {
	return f.Backend.Tx(ctx, func(tx store.Tx) error { return fn(failingWrites{backendtest.AsBackend(tx), f.coll, true}) })
}

// Creating an actor stores its record, its ACL and, for a client, its place in
// the clients group. If one cannot be stored none is, so the registration can
// be retried: a client left half made would keep its name taken, with a
// private key nobody was given.
func TestActorCreationIsAtomic(t *testing.T) {
	for _, backend := range []string{"memory", "sqlite", "sqlite-group-commit"} {
		for _, tc := range []struct{ name, fail string }{
			{"client without its group row", "group_members"},
			{"client without its ACL", "acls"},
			{"user without its ACL", "acls"},
		} {
			t.Run(backend+"/"+tc.name, func(t *testing.T) {
				b := store.NewMemoryBackend()
				if backend != "memory" {
					var opts []sqlite.Option
					if backend == "sqlite-group-commit" {
						opts = append(opts, sqlite.WithGroupCommit())
					}
					sb, err := sqlite.Open(filepath.Join(t.TempDir(), "x.db"), opts...)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = sb.Close() })
					b = sb
				}
				var failing string
				s := startServer(t, Options{Orgs: []string{"acme"}, EnforceACL: true, Backend: failingWrites{Backend: b, coll: &failing}})
				var create func() *http.Request
				if tc.name == "user without its ACL" {
					create = func() *http.Request {
						return signed(t, s, "POST", s.URL()+"/users", withCreateKey(t, validUserBody(t, `{"name":"alice"}`)))
					}
				} else {
					create = func() *http.Request {
						return signedAs(t, "acme-validator", s.ValidatorKey("acme"), "POST", s.URL()+"/organizations/acme/clients", `{"name":"web01","create_key":true}`)
					}
				}

				failing = tc.fail
				if code := statusOf(t, create()); code != http.StatusInternalServerError {
					t.Fatalf("create with a failing store = %d, want 500", code)
				}
				failing = ""
				code, body := doBody(t, create())
				if code != http.StatusCreated {
					t.Fatalf("retry = %d, want 201: %s", code, body)
				}
				if tc.name == "user without its ACL" {
					return
				}
				// The client is in the clients group, which may create nodes.
				var created struct {
					Key struct {
						Private string `json:"private_key"`
					} `json:"chef_key"`
				}
				if err := json.Unmarshal([]byte(body), &created); err != nil {
					t.Fatal(err)
				}
				mustStatus(t, signedAs(t, "web01", []byte(created.Key.Private), "POST", s.URL()+"/organizations/acme/nodes", `{"name":"web01"}`), http.StatusCreated)
			})
		}
	}
}
