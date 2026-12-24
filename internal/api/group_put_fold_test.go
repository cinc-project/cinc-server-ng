package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
	"github.com/cinc-project/cinc-server-ng/internal/store/backendtest"
)

// foldFixture is an org whose clients group holds web0, web1 and web2 in
// membership rows only, as registration leaves them, on the given store.
func foldFixture(t *testing.T, st *store.Store) (*store.Org, http.Handler) {
	t.Helper()
	org, err := st.CreateOrg("acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := SeedOrg(org); err != nil {
		t.Fatal(err)
	}
	for _, c := range foldClients {
		if err := org.Put("clients", c, []byte(`{"name":"`+c+`"}`)); err != nil {
			t.Fatal(err)
		}
		if err := addClientToOrgGroup(org, "clients", c); err != nil {
			t.Fatal(err)
		}
	}
	return org, New(st).Handler()
}

var foldClients = []string{"web0", "web1", "web2"}

func putClientsGroup(h http.Handler) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("PUT", "/organizations/acme/groups/clients", strings.NewReader(`{"groupname":"clients"}`)))
	return rec
}

// A group PUT folds the membership rows into the group document. A member the
// update keeps is a member throughout: at no committed state may its row be
// gone and the document not name it yet, or its requests are refused meanwhile.
func TestGroupPutNeverDropsKeptMembers(t *testing.T) {
	refBackends(t, func(t *testing.T, st *store.Store) {
		org, h := foldFixture(t, st)
		cleared := 0
		st.Watch(func(ev store.Event) {
			if ev.Collection != groupMembersColl || !ev.Deleted {
				return
			}
			cleared++
			_, clients, _, err := groupMembership(org, "clients")
			if err != nil {
				t.Error(err)
				return
			}
			for _, c := range foldClients {
				if !slices.Contains(clients, c) {
					t.Errorf("after %d rows cleared, %s is not a member: %v", cleared, c, clients)
				}
			}
		})
		if rec := putClientsGroup(h); rec.Code != http.StatusOK {
			t.Fatalf("PUT = %d: %s", rec.Code, rec.Body)
		}
		if cleared != len(foldClients) {
			t.Errorf("rows cleared = %d, want %d", cleared, len(foldClients))
		}
	})
}

// groupWriteFails is a backend that refuses to write a group document.
type groupWriteFails struct {
	store.Backend
	on *bool
}

func (b groupWriteFails) Put(ctx context.Context, org, coll, key string, val []byte, st store.Stamp) error {
	if *b.on && coll == "groups" {
		return errors.New("disk full")
	}
	return b.Backend.Put(ctx, org, coll, key, val, st)
}

func (b groupWriteFails) Tx(ctx context.Context, fn func(store.Tx) error) error {
	return b.Backend.Tx(ctx, func(tx store.Tx) error { return fn(groupWriteFails{backendtest.AsBackend(tx), b.on}) })
}

// A group PUT that fails leaves the group's members as they were.
func TestGroupPutFailureKeepsMembers(t *testing.T) {
	var fail bool
	org, h := foldFixture(t, store.NewWithBackend(groupWriteFails{store.NewMemoryBackend(), &fail}))
	fail = true
	if rec := putClientsGroup(h); rec.Code != http.StatusInternalServerError {
		t.Fatalf("PUT = %d, want 500: %s", rec.Code, rec.Body)
	}
	_, clients, _, err := groupMembership(org, "clients")
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(clients)
	if !slices.Equal(clients, foldClients) {
		t.Errorf("clients after a failed PUT = %v, want %v", clients, foldClients)
	}
}

// foldMidScan runs fold once, between a reader's scan of one half of the
// membership and its read of the other.
type foldMidScan struct {
	store.Backend
	fold *func()
}

func (b foldMidScan) runFold(coll string) {
	if f := *b.fold; f != nil && (coll == "groups" || coll == groupMembersColl) {
		*b.fold = nil
		f()
	}
}

func (b foldMidScan) Get(ctx context.Context, org, coll, key string) ([]byte, bool, error) {
	raw, ok, err := b.Backend.Get(ctx, org, coll, key)
	b.runFold(coll)
	return raw, ok, err
}

func (b foldMidScan) Range(ctx context.Context, org, coll string, fn func(string, []byte) bool) error {
	err := b.Backend.Range(ctx, org, coll, fn)
	b.runFold(coll)
	return err
}

// Reading the two halves of membership is two reads, and a group PUT moves
// members from the rows to the document in between. Whichever half is read
// first, a kept member must be seen in one of them.
func TestMembershipReadDuringFold(t *testing.T) {
	for name, read := range map[string]func(org *store.Org) []string{
		"index": func(org *store.Org) []string {
			idx, err := buildGroupIndex(org)
			if err != nil {
				t.Fatal(err)
			}
			var in []string
			for _, c := range foldClients {
				if idx.membership(Actor{Name: c, IsClient: true})["clients"] {
					in = append(in, c)
				}
			}
			return in
		},
		"group": func(org *store.Org) []string {
			_, clients, _, err := groupMembership(org, "clients")
			if err != nil {
				t.Fatal(err)
			}
			slices.Sort(clients)
			return clients
		},
	} {
		t.Run(name, func(t *testing.T) {
			var fold func()
			org, h := foldFixture(t, store.NewWithBackend(foldMidScan{store.NewMemoryBackend(), &fold}))
			ran := false
			fold = func() {
				ran = true
				if rec := putClientsGroup(h); rec.Code != http.StatusOK {
					t.Errorf("PUT = %d: %s", rec.Code, rec.Body)
				}
			}
			if got := read(org); !slices.Equal(got, foldClients) {
				t.Errorf("members read during a group PUT = %v, want %v", got, foldClients)
			}
			if !ran {
				t.Fatal("the group PUT did not run")
			}
		})
	}
}
