package api

import (
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/store"
	"github.com/cinc-project/cinc-server-ng/internal/store/sqlite"
)

// scanRefs is the definition refIndex must cover: by scanning everything, the
// ACLs, group documents and membership rows a rename of kind/name rewrites.
func scanRefs(t *testing.T, org *store.Org, kind, name string) refCandidates {
	t.Helper()
	var c refCandidates
	if err := org.Range("acls", func(key string, raw []byte) bool {
		if _, ok := renamedACL(raw, kind, name, name+"-renamed"); ok {
			c.acls = append(c.acls, key)
		}
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if err := org.Range("groups", func(g string, raw []byte) bool {
		if _, ok := renamedGroupDoc(g, raw, kind, name, name+"-renamed"); ok {
			c.docs = append(c.docs, g)
		}
		return true
	}); err != nil {
		t.Fatal(err)
	}
	suffix := "\x00" + kind + "\x00" + name
	if err := org.Range(groupMembersColl, func(key string, _ []byte) bool {
		if strings.HasSuffix(key, suffix) {
			c.rows = append(c.rows, strings.TrimSuffix(key, suffix))
		}
		return true
	}); err != nil {
		t.Fatal(err)
	}
	return c
}

func covers(got, want []string) bool {
	for _, w := range want {
		if !slices.Contains(got, w) {
			return false
		}
	}
	return true
}

// refFixture writes ACLs and groups naming actors in every shape a stored
// document can take, including ones a rename leaves alone.
func refFixture(t *testing.T, org *store.Org) {
	t.Helper()
	docs := map[string]map[string]string{
		"acls": {
			"nodes/n1":    `{"read":{"users":["alice"],"clients":["web01"],"groups":["ops"]},"update":{"users":[],"clients":["web01","web02"],"groups":[]}}`,
			"nodes/n2":    `{"grant":{"users":["bob"],"clients":[],"groups":["admins"]}}`,
			"clients/c":   `{"delete":{"users":["web01"],"clients":["alice"],"groups":[]}}`,
			"roles/esc":   `{"read":{"users":["carol"],"clients":[],"groups":[]}}`,
			"roles/actor": `{"read":{"actors":["dave"],"groups":[]}}`,
			"roles/bad":   `{"read":`,
			"roles/odd":   `{"read":{"users":"alice","clients":[1,"web03"]},"other":{"users":["erin"]}}`,
			"roles/case":  `{"read":{"Users":["gina"],"users":["hank"],"clients":null},"update":null}`,
			"roles/mixed": `{"read":{"users":["ivan"]},"note":"not an ACE"}`,
		},
		"groups": {
			"ops":    string(groupJSON("ops", "", []string{"alice"}, []string{"web01"}, []string{"admins"})),
			"nested": `{"actors":{"users":["frank"],"clients":["web04"],"groups":["ops"]}}`,
			"bad":    `{"users":`,
		},
	}
	for coll, m := range docs {
		for k, v := range m {
			if err := org.Put(coll, k, []byte(v)); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, row := range [][3]string{{"clients", memberClients, "web01"}, {"clients", memberClients, "web05"}, {"ops", memberUsers, "bob"}, {"admins", memberGroups, "ops"}} {
		if err := addMember(org, row[0], row[1], row[2]); err != nil {
			t.Fatal(err)
		}
	}
}

var refFixtureNames = []refKey{
	{memberUsers, "alice"}, {memberUsers, "bob"}, {memberUsers, "carol"}, {memberUsers, "dave"},
	{memberUsers, "erin"}, {memberUsers, "frank"}, {memberUsers, "web01"},
	{memberUsers, "gina"}, {memberUsers, "hank"}, {memberUsers, "ivan"},
	{memberClients, "web01"}, {memberClients, "web02"}, {memberClients, "web03"}, {memberClients, "web04"},
	{memberClients, "web05"}, {memberClients, "alice"},
	{memberGroups, "ops"}, {memberGroups, "admins"},
}

func refBackends(t *testing.T, fn func(t *testing.T, st *store.Store)) {
	t.Run("memory", func(t *testing.T) { fn(t, store.New()) })
	t.Run("sqlite", func(t *testing.T) {
		be, err := sqlite.Open(filepath.Join(t.TempDir(), "x.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = be.Close() })
		fn(t, store.NewWithBackend(be))
	})
}

// Whether the documents were there when the index was built or written
// after (and so reached it through the write stream), every document the
// scan would rewrite is a candidate.
func TestRefIndexCoversScan(t *testing.T) {
	for _, when := range []string{"built after writes", "observed"} {
		t.Run(when, func(t *testing.T) {
			refBackends(t, func(t *testing.T, st *store.Store) {
				org, err := st.CreateOrg("acme")
				if err != nil {
					t.Fatal(err)
				}
				c := newRefIndexCache()
				st.Watch(c.observe)
				if when == "observed" {
					if _, err := c.candidates(org, memberUsers, "nobody"); err != nil {
						t.Fatal(err)
					}
				}
				refFixture(t, org)
				for _, k := range refFixtureNames {
					want := scanRefs(t, org, k.kind, k.name)
					got, err := c.candidates(org, k.kind, k.name)
					if err != nil {
						t.Fatal(err)
					}
					if !covers(got.acls, want.acls) || !covers(got.docs, want.docs) || !covers(got.rows, want.rows) {
						t.Errorf("%s/%s: candidates %+v do not cover %+v", k.kind, k.name, got, want)
					}
				}
				// Baseline: the fixture names things in each collection.
				if w := scanRefs(t, org, memberClients, "web01"); len(w.acls) == 0 || len(w.docs) == 0 || len(w.rows) == 0 {
					t.Fatalf("fixture does not name web01 everywhere: %+v", w)
				}
			})
		})
	}
}

// The index only grows: overwriting or deleting a document leaves its old
// names as (stale) candidates, whatever order observers run in.
func TestRefIndexKeepsStaleCandidates(t *testing.T) {
	st := store.New()
	org, _ := st.CreateOrg("acme")
	c := newRefIndexCache()
	st.Watch(c.observe)
	if err := org.Put("acls", "nodes/n", benchACL([]string{"web01"}, nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.candidates(org, memberClients, "web01"); err != nil {
		t.Fatal(err)
	}
	if err := org.Put("acls", "nodes/n", benchACL([]string{"web02"}, nil)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := org.Delete("acls", "nodes/n"); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"web01", "web02"} {
		got, _ := c.candidates(org, memberClients, n)
		if !slices.Equal(got.acls, []string{"nodes/n"}) {
			t.Errorf("%s candidates = %v, want [nodes/n]", n, got.acls)
		}
	}
}

// Past its slack, an index is dropped and the next lookup rebuilds it from
// the store, shedding stale candidates; dropping an org drops its index.
func TestRefIndexRebuilds(t *testing.T) {
	st := store.New()
	org, _ := st.CreateOrg("acme")
	c := newRefIndexCache()
	st.Watch(c.observe)
	if err := org.Put("acls", "nodes/n", benchACL([]string{"web01"}, nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.candidates(org, memberClients, "web01"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := org.Delete("acls", "nodes/n"); err != nil {
		t.Fatal(err)
	}
	for i := range refIndexSlack + 2 {
		if err := org.Put("acls", fmt.Sprintf("nodes/x%d", i), benchACL([]string{"other"}, nil)); err != nil {
			t.Fatal(err)
		}
	}
	got, _ := c.candidates(org, memberClients, "web01")
	if len(got.acls) != 0 {
		t.Errorf("after rebuild web01 candidates = %v, want none", got.acls)
	}
	if got, _ := c.candidates(org, memberClients, "other"); len(got.acls) != refIndexSlack+2 {
		t.Errorf("after rebuild other candidates = %d, want %d", len(got.acls), refIndexSlack+2)
	}

	if _, err := st.DeleteOrg("acme"); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	_, ok := c.m["acme"]
	c.mu.Unlock()
	if ok {
		t.Error("index kept for a dropped org")
	}
}

// Observers patch an index while renames read it.
func TestRefIndexConcurrent(t *testing.T) {
	st := store.New()
	org, _ := st.CreateOrg("acme")
	c := newRefIndexCache()
	st.Watch(c.observe)
	var wg sync.WaitGroup
	for w := range 4 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := range 200 {
				name := fmt.Sprintf("c%d-%d", w, i)
				_ = org.Put("acls", "nodes/"+name, benchACL([]string{name}, nil))
				_ = addMember(org, "clients", memberClients, name)
			}
		}()
		go func() {
			defer wg.Done()
			for i := range 200 {
				_, _ = c.candidates(org, memberClients, fmt.Sprintf("c%d-%d", w, i))
			}
		}()
	}
	wg.Wait()
	for w := range 4 {
		for i := range 200 {
			name := fmt.Sprintf("c%d-%d", w, i)
			got, _ := c.candidates(org, memberClients, name)
			if !slices.Equal(got.acls, []string{"nodes/" + name}) || !slices.Equal(got.rows, []string{"clients"}) {
				t.Fatalf("%s candidates = %+v", name, got)
			}
		}
	}
}

// A rename finds references written after the index was built: the second
// rename here reads an index the first one built.
func TestRenameFindsReferencesWrittenSinceIndexBuilt(t *testing.T) {
	refBackends(t, func(t *testing.T, st *store.Store) {
		org, err := st.CreateOrg("acme")
		if err != nil {
			t.Fatal(err)
		}
		a := New(st)
		r := httptest.NewRequest("PUT", "http://127.0.0.1/organizations/acme/clients/web01", nil)
		rec := func(n string) []byte { return mustEncode(map[string]any{"name": n, "clientname": n}) }
		if err := org.Put("clients", "web01", rec("web01")); err != nil {
			t.Fatal(err)
		}
		if err := org.Put("acls", aclKey("clients", "web01"), benchACL([]string{"web01"}, nil)); err != nil {
			t.Fatal(err)
		}
		if err := a.renameClient(r, org, "web01", "web02", rec("web02")); err != nil {
			t.Fatal(err)
		}
		// Written after the index exists.
		if err := org.Put("acls", aclKey("nodes", "n"), benchACL([]string{"web02"}, nil)); err != nil {
			t.Fatal(err)
		}
		if err := org.Put("groups", "ops", groupJSON("ops", "", nil, []string{"web02"}, nil)); err != nil {
			t.Fatal(err)
		}
		if err := addMember(org, "clients", memberClients, "web02"); err != nil {
			t.Fatal(err)
		}
		if err := a.renameClient(r, org, "web02", "web03", rec("web03")); err != nil {
			t.Fatal(err)
		}
		raw, _, _ := org.Get("acls", aclKey("nodes", "n"))
		if !strings.Contains(string(raw), `"web03"`) || strings.Contains(string(raw), `"web02"`) {
			t.Errorf("node ACL = %s, want web03 in place of web02", raw)
		}
		raw, _, _ = org.Get("acls", aclKey("clients", "web03"))
		if !strings.Contains(string(raw), `"web03"`) || strings.Contains(string(raw), `"web02"`) {
			t.Errorf("client's own ACL = %s, want web03 in place of web02", raw)
		}
		raw, _, _ = org.Get("groups", "ops")
		if !strings.Contains(string(raw), `"web03"`) || strings.Contains(string(raw), `"web02"`) {
			t.Errorf("ops = %s, want web03 in place of web02", raw)
		}
		keys, _ := org.Keys(groupMembersColl)
		sort.Strings(keys)
		if !slices.Equal(keys, []string{memberKey("clients", memberClients, "web03")}) {
			t.Errorf("membership rows = %q, want only web03's", keys)
		}
	})
}

// A write whose commit has landed but whose observers have not yet run is not
// in the reference index. A rename must not run in that window: it would miss
// the write, leaving the old name in an ACL for whatever is created under it
// next. The rename has to wait for the write's observers, then rewrite it.
func TestRenameWaitsForUnobservedWrite(t *testing.T) {
	for _, via := range []string{"put", "tx"} {
		t.Run(via, func(t *testing.T) {
			refBackends(t, func(t *testing.T, st *store.Store) {
				org, err := st.CreateOrg("acme")
				if err != nil {
					t.Fatal(err)
				}
				// Registered ahead of the API's observers, so it holds the
				// write between its commit and the reference index.
				// Only the first write blocks; the rename rewrites it later.
				landed, release := make(chan struct{}), make(chan struct{})
				var once sync.Once
				st.Watch(func(ev store.Event) {
					if ev.Collection == "acls" && ev.Key == aclKey("nodes", "n") {
						once.Do(func() {
							close(landed)
							<-release
						})
					}
				})
				a := New(st)
				rec := func(n string) []byte { return mustEncode(map[string]any{"name": n, "clientname": n}) }
				if err := org.Put("clients", "web01", rec("web01")); err != nil {
					t.Fatal(err)
				}
				// Build the index, so the rename relies on it.
				if _, err := a.refs.candidates(org, memberClients, "web01"); err != nil {
					t.Fatal(err)
				}

				acl := benchACL([]string{"web01"}, nil)
				written := make(chan error, 1)
				go func() {
					if via == "tx" {
						written <- st.Tx(func(tx *store.Store) error {
							o, _, err := tx.Org("acme")
							if err != nil {
								return err
							}
							return o.Put("acls", aclKey("nodes", "n"), acl)
						})
						return
					}
					written <- org.Put("acls", aclKey("nodes", "n"), acl)
				}()
				<-landed
				// Baseline: the write has committed.
				if raw, ok, _ := org.Get("acls", aclKey("nodes", "n")); !ok || !strings.Contains(string(raw), `"web01"`) {
					t.Fatalf("baseline: node ACL = %s, want it committed naming web01", raw)
				}

				r := httptest.NewRequest("PUT", "http://127.0.0.1/organizations/acme/clients/web01", nil)
				renamed := make(chan error, 1)
				go func() { renamed <- a.renameClient(r, org, "web01", "web02", rec("web02")) }()
				select {
				case err := <-renamed:
					close(release)
					<-written
					if err != nil {
						t.Fatal(err)
					}
					raw, _, _ := org.Get("acls", aclKey("nodes", "n"))
					t.Fatalf("rename finished while a committed write was unobserved; node ACL = %s", raw)
				case <-time.After(200 * time.Millisecond):
				}
				close(release)
				if err := <-written; err != nil {
					t.Fatal(err)
				}
				if err := <-renamed; err != nil {
					t.Fatal(err)
				}
				raw, _, _ := org.Get("acls", aclKey("nodes", "n"))
				if strings.Contains(string(raw), `"web01"`) || !strings.Contains(string(raw), `"web02"`) {
					t.Errorf("node ACL = %s, want web02 in place of web01", raw)
				}
			})
		})
	}
}
