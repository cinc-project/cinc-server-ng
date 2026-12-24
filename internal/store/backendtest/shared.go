package backendtest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/store"
	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
)

// Shared is a store that more than one process can reach, as RunShared needs it.
type Shared struct {
	// Open opens the store: the same one every time.
	Open func() (store.Backend, error)
	// Seize makes another process the owner, behind the current owner's back.
	Seize func(t *testing.T)
}

// RunShared tests ownership, for a connector whose store more than one process
// can reach. newShared returns a new, empty store for each sub-test.
func RunShared(t *testing.T, newShared func(t *testing.T) Shared) {
	t.Helper()
	open := func(t *testing.T, s Shared) store.Backend {
		t.Helper()
		b, err := s.Open()
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		t.Cleanup(func() { _ = b.Close() })
		return b
	}
	t.Run("SecondOwnerRefused", func(t *testing.T) {
		s := newShared(t)
		b := open(t, s)
		mustPut(t, b, "", "users", "alice", "1")
		var owned *connector.OwnedError
		if second, err := s.Open(); !errors.As(err, &owned) {
			if second != nil {
				_ = second.Close()
			}
			t.Fatalf("a second Open = %v, want an OwnedError", err)
		} else if owned.Holder == "" {
			t.Error("the OwnedError does not say who the owner is")
		}
		mustPut(t, b, "", "users", "alice", "2")
		if !b.Held() {
			t.Error("the refused Open cost the owner its store")
		}
		if err := b.Close(); err != nil {
			t.Fatal(err)
		}
		if b.Held() {
			t.Error("a closed backend is still held")
		}
		next := open(t, s)
		if v, _, err := next.Get(context.Background(), "", "users", "alice"); err != nil || string(v) != "2" {
			t.Errorf("the next owner reads %q (%v), want what the last one wrote", v, err)
		}
	})
	t.Run("FormerOwnerCannotWrite", func(t *testing.T) { testFormerOwner(t, newShared) })
	t.Run("LossIsNoticedWithoutWriting", func(t *testing.T) {
		t.Parallel()
		s := newShared(t)
		b := open(t, s)
		s.Seize(t)
		select {
		case <-b.Lost():
		case <-time.After(30 * time.Second):
			t.Fatal("Lost is not closed")
		}
		if b.Held() {
			t.Error("a lost store is still held")
		}
	})
}

// testFormerOwner asserts every write by a former owner is refused with
// ErrNotOwner, whether or not there is anything for it to change: told that a
// member was not there to be removed, an administrator would believe it.
func testFormerOwner(t *testing.T, newShared func(t *testing.T) Shared) {
	ctx := context.Background()
	st := store.Stamp{}
	write := store.Write{Collection: "nodes", Key: "new", Value: []byte("2")}
	for name, fn := range map[string]func(b store.Backend) error{
		"Put":       func(b store.Backend) error { return b.Put(ctx, "acme", "nodes", "web", []byte("2"), st) },
		"Put, new":  func(b store.Backend) error { return b.Put(ctx, "acme", "nodes", "new", []byte("2"), st) },
		"Create":    func(b store.Backend) error { return b.Create(ctx, "acme", "nodes", "new", []byte("2"), st) },
		"CreateAll": func(b store.Backend) error { return b.CreateAll(ctx, "acme", []store.Write{write}, st) },
		"Create, existing": func(b store.Backend) error {
			return b.Create(ctx, "acme", "nodes", "web", []byte("2"), st)
		},
		"Create, no org":  func(b store.Backend) error { return b.Create(ctx, "none", "nodes", "web", []byte("2"), st) },
		"Update":          func(b store.Backend) error { return b.Update(ctx, "acme", "nodes", "web", []byte("2"), st) },
		"Update, missing": func(b store.Backend) error { return b.Update(ctx, "acme", "nodes", "none", []byte("2"), st) },
		"Delete":          func(b store.Backend) error { _, _, err := b.Delete(ctx, "acme", "nodes", "web"); return err },
		"Delete, missing": func(b store.Backend) error { _, _, err := b.Delete(ctx, "acme", "nodes", "none"); return err },
		"SetMeta":         func(b store.Backend) error { return b.SetMeta(ctx, "acme", "nodes", "web", store.Meta{UpdatedBy: "x"}) },
		"CreateOrg":       func(b store.Backend) error { return b.CreateOrg(ctx, "new") },
		"DeleteOrg":       func(b store.Backend) error { _, err := b.DeleteOrg(ctx, "acme"); return err },
		"DeleteOrg, missing": func(b store.Backend) error {
			_, err := b.DeleteOrg(ctx, "none")
			return err
		},
		"DeleteBlob": func(b store.Backend) error { return b.DeleteBlob(ctx, "acme", "c") },
		"Tx": func(b store.Backend) error {
			return b.Tx(ctx, func(tx store.Tx) error { return tx.Put(ctx, "acme", "nodes", "web", []byte("2"), st) })
		},
		"Tx, deleting nothing": func(b store.Backend) error {
			return b.Tx(ctx, func(tx store.Tx) error { _, _, err := tx.Delete(ctx, "acme", "nodes", "none"); return err })
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newShared(t)
			b, err := s.Open()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = b.Close() }()
			if err := b.CreateOrg(ctx, "acme"); err != nil {
				t.Fatal(err)
			}
			mustPut(t, b, "acme", "nodes", "web", "1")
			if err := b.PutBlob(ctx, "acme", "c", []byte("1")); err != nil {
				t.Fatal(err)
			}
			s.Seize(t)
			if err := fn(b); !errors.Is(err, store.ErrNotOwner) {
				t.Fatalf("= %v, want ErrNotOwner", err)
			}
			if b.Held() {
				t.Error("still held after a refused write")
			}
			select {
			case <-b.Lost():
			default:
				t.Error("Lost is not closed after a refused write")
			}
			// Reads still answer; it is the server that no longer passes them on.
			if v, _, err := b.Get(ctx, "acme", "nodes", "web"); err != nil || string(v) != "1" {
				t.Errorf("stored %q (%v), want 1", v, err)
			}
			if ok, _ := b.HasOrg(ctx, "new"); ok {
				t.Error("the refused write created an org")
			}
		})
	}
}
