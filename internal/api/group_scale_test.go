package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// txCounter is a backend that counts writes committed on their own and
// transactions.
type txCounter struct {
	store.Backend
	deletes, txs int
}

func (b *txCounter) Delete(ctx context.Context, org, coll, key string) ([]byte, bool, error) {
	if coll == groupMembersColl {
		b.deletes++
	}
	return b.Backend.Delete(ctx, org, coll, key)
}

func (b *txCounter) Tx(ctx context.Context, fn func(store.Tx) error) error {
	b.txs++
	return b.Backend.Tx(ctx, fn)
}

// Dropping a group's or an actor's membership rows is one commit, however
// many there are.
func TestMemberRowsDroppedInOneTx(t *testing.T) {
	for name, drop := range map[string]func(a *API, org *store.Org) error{
		"group": func(a *API, org *store.Org) error { return a.clearMembers(org, "clients") },
		"actor": func(a *API, org *store.Org) error {
			return a.removeActorFromAllGroups(org, memberClients, "web0")
		},
	} {
		t.Run(name, func(t *testing.T) {
			be := &txCounter{Backend: store.NewMemoryBackend()}
			st := store.NewWithBackend(be)
			org, _ := foldFixture(t, st)
			for i := range 20 {
				if err := addMember(org, fmt.Sprintf("g%d", i), memberClients, "web0"); err != nil {
					t.Fatal(err)
				}
			}
			be.deletes, be.txs = 0, 0
			if err := drop(New(st), org); err != nil {
				t.Fatal(err)
			}
			if be.deletes != 0 || be.txs != 1 {
				t.Errorf("%d separate deletes and %d transactions, want 0 and 1", be.deletes, be.txs)
			}
			_, clients, _, err := groupMembership(org, "clients")
			if err != nil {
				t.Fatal(err)
			}
			if slices.Contains(clients, "web0") {
				t.Errorf("web0 is still a member: %v", clients)
			}
		})
	}
}

// A member in both the document and a row is listed once, and a name is told
// apart by kind.
func TestGroupMembershipMergesHalves(t *testing.T) {
	st := store.New()
	org, err := st.CreateOrg("acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := org.Put("groups", "devs", groupJSON("devs", "", []string{"web"}, []string{"app"}, []string{"ops"})); err != nil {
		t.Fatal(err)
	}
	for _, m := range [][2]string{{memberUsers, "web"}, {memberClients, "web"}, {memberClients, "app"}, {memberGroups, "ops"}, {memberGroups, "web"}} {
		if err := addMember(org, "devs", m[0], m[1]); err != nil {
			t.Fatal(err)
		}
	}
	users, clients, groups, err := groupMembership(org, "devs")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(users, []string{"web"}) || !slices.Equal(clients, []string{"app", "web"}) || !slices.Equal(groups, []string{"ops", "web"}) {
		t.Errorf("members = %v %v %v, want [web] [app web] [ops web]", users, clients, groups)
	}
}

// Clearing a group's rows reports one deletion per row after they have all
// gone. Checks running meanwhile rebuild the index once, not once per row,
// or updating a large group takes seconds while clients are checking in.
func TestGroupIndexRebuiltOnceWhenRowsClear(t *testing.T) {
	st := store.New()
	seen := map[*groupIndex]bool{}
	org, _ := foldFixture(t, st)
	a := New(st)
	// Registered after the index's own observer: a check after every event.
	st.Watch(func(ev store.Event) {
		if ev.Collection != groupMembersColl {
			return
		}
		idx, err := a.groups.get(org)
		if err != nil {
			t.Error(err)
			return
		}
		seen[idx] = true
	})
	if _, err := a.groups.get(org); err != nil {
		t.Fatal(err)
	}
	if err := a.clearMembers(org, "clients"); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 1 {
		t.Errorf("index rebuilt %d times for one clear, want 1", len(seen))
	}
	// A row added after the rebuild and then removed is noticed.
	web0 := Actor{Name: "web0", IsClient: true}
	for _, want := range []bool{true, false} {
		var err error
		if want {
			err = addClientToOrgGroup(org, "clients", "web0")
		} else {
			err = a.clearMembers(org, "clients")
		}
		if err != nil {
			t.Fatal(err)
		}
		in, err := a.actorGroups(org, web0)
		if err != nil {
			t.Fatal(err)
		}
		if in["clients"] != want {
			t.Errorf("web0 in clients = %v, want %v", in["clients"], want)
		}
	}
}

// BenchmarkGetLargeGroup reads a group whose members are all rows, as a
// fleet's clients group is.
func BenchmarkGetLargeGroup(b *testing.B) {
	for _, n := range []int{5000, 20000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			st := store.New()
			org, err := st.CreateOrg("acme")
			if err != nil {
				b.Fatal(err)
			}
			if err := SeedOrg(org); err != nil {
				b.Fatal(err)
			}
			for i := range n {
				if err := addClientToOrgGroup(org, "clients", fmt.Sprintf("node-%d", i)); err != nil {
					b.Fatal(err)
				}
			}
			h := New(st).Handler()
			b.ResetTimer()
			for range b.N {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, httptest.NewRequest("GET", "/organizations/acme/groups/clients", nil))
				if rec.Code != http.StatusOK {
					b.Fatal(rec.Code)
				}
			}
		})
	}
}
