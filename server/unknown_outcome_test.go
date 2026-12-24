package server

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
	"github.com/cinc-project/cinc-server-ng/internal/store/sqlite"
)

var errLost = errors.New("connection lost")

// lossyBackend makes a delete from collection coll and then fails it while lost
// is set, as when a commit's answer never arrives. Key listings fail while
// unreadable is set.
type lossyBackend struct {
	store.Backend
	coll             string
	lost, unreadable bool
}

func (l *lossyBackend) Delete(ctx context.Context, org, coll, key string) ([]byte, bool, error) {
	old, existed, err := l.Backend.Delete(ctx, org, coll, key)
	if err != nil || !l.lost || coll != l.coll {
		return old, existed, err
	}
	return nil, false, errLost
}

func (l *lossyBackend) Keys(ctx context.Context, org, coll string) ([]string, error) {
	if l.unreadable {
		return nil, errLost
	}
	return l.Backend.Keys(ctx, org, coll)
}

// A member whose removal from a group was stored but reported as failed must
// lose what the group grants.
func TestFailedRevocationIsNotForgotten(t *testing.T) {
	for _, tc := range []struct {
		name string
		open func(t *testing.T) store.Backend
	}{
		{"memory", func(*testing.T) store.Backend { return store.NewMemoryBackend() }},
		{"sqlite", func(t *testing.T) store.Backend {
			b, err := sqlite.Open(filepath.Join(t.TempDir(), "x.db"))
			if err != nil {
				t.Fatal(err)
			}
			return b
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &lossyBackend{Backend: tc.open(t), coll: "group_members"}
			srv := startServer(t, Options{Orgs: []string{"acme"}, EnforceACL: true, Backend: b})
			key := []byte(createUser(t, srv, `{"name":"mallory"}`))
			if code := statusOf(t, signed(t, srv, "POST", srv.URL()+"/organizations/acme/users", `{"username":"mallory"}`)); code != 201 {
				t.Fatalf("associate = %d", code)
			}
			access := func() int {
				return statusOf(t, signedAs(t, "mallory", key, "GET", srv.URL()+"/organizations/acme/groups/admins/_acl", ""))
			}
			if code := access(); code != 403 {
				t.Fatalf("baseline = %d, want 403", code)
			}
			org, _, err := srv.Store().Org("acme")
			if err != nil {
				t.Fatal(err)
			}
			const row = "admins\x00users\x00mallory"
			if err := org.Put("group_members", row, []byte(`{}`)); err != nil {
				t.Fatal(err)
			}
			if code := access(); code != 200 {
				t.Fatalf("as an admin = %d, want 200", code)
			}
			b.lost = true
			if _, _, err := org.Delete("group_members", row); !errors.Is(err, errLost) {
				t.Fatalf("Delete = %v, want the backend's error", err)
			}
			b.lost = false
			if code := access(); code != 403 {
				t.Errorf("after the removal = %d, want 403", code)
			}
		})
	}
}

// After a reset the set may lack a user, so it must not say any name is not
// one until it has listed them again.
func TestUserNamesReset(t *testing.T) {
	b := &lossyBackend{Backend: store.NewMemoryBackend()}
	st := store.NewWithBackend(b)
	if err := st.Global().Put("users", "alice", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	u, err := newUserNames(st)
	if err != nil {
		t.Fatal(err)
	}
	// Stored behind the set's back.
	if err := b.Put(context.Background(), "", "users", "bob", []byte(`{}`), store.Stamp{}); err != nil {
		t.Fatal(err)
	}
	if u.has("bob") {
		t.Fatal("bob is in the set before the reset; the test proves nothing")
	}
	u.observe(store.Event{Org: "acme", Reset: true})
	if u.has("bob") {
		t.Error("another org's reset made the set stale")
	}

	b.unreadable = true
	u.observe(store.Event{Reset: true})
	for range 2 {
		if !u.has("bob") || !u.has("nobody") {
			t.Error("a stale set ruled a name out")
		}
	}
	b.unreadable = false
	u.has("nobody") // lists the names again
	if !u.has("alice") || !u.has("bob") {
		t.Error("a user is missing after the names were listed again")
	}
	if u.has("nobody") {
		t.Error("the set is still stale after the names were listed again")
	}
}
