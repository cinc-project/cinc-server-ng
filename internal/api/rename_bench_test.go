package api

import (
	"fmt"
	"net/http/httptest"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// benchACL is a stored ACL granting every permission to the named clients
// and users, and to the admins group, as writeCreatorACL leaves one.
func benchACL(clients, users []string) []byte {
	ace := map[string]any{"users": users, "clients": clients, "groups": []string{"admins"}}
	acl := map[string]any{}
	for _, p := range aclPerms {
		acl[p] = ace
	}
	return mustEncode(acl)
}

// seedRenameOrg fills org as a fleet of n registered nodes leaves it: each
// client with its record, its own ACL (naming itself), a node it created
// (whose ACL names it) and a row in the clients group; and the user "admin"
// associated, in the admins group, and creator of one role per hundred nodes.
func seedRenameOrg(b *testing.B, org *store.Org, n int) {
	b.Helper()
	must := func(err error) {
		if err != nil {
			b.Fatal(err)
		}
	}
	must(org.Put("groups", "clients", groupJSON("clients", "", nil, nil, nil)))
	must(org.Put("groups", "admins", groupJSON("admins", "", []string{"admin"}, nil, nil)))
	must(org.Put(assocColl, "admin", mustEncode(map[string]any{"username": "admin"})))
	for i := range n {
		c := fmt.Sprintf("node%d", i)
		must(org.Put("clients", c, mustEncode(map[string]any{"name": c, "clientname": c})))
		must(org.Put("acls", aclKey("clients", c), benchACL([]string{c}, nil)))
		must(org.Put("nodes", c, benchNodeBody(c)))
		must(org.Put("acls", aclKey("nodes", c), benchACL([]string{c}, nil)))
		must(addMember(org, "clients", memberClients, c))
		if i%100 == 0 {
			r := fmt.Sprintf("role%d", i)
			must(org.Put("acls", aclKey("roles", r), benchACL(nil, []string{"admin"})))
		}
	}
}

// benchRenameClient renames one client of an n-node org back and forth.
func benchRenameClient(b *testing.B, n int, mk func(b *testing.B) *store.Store) {
	st := mk(b)
	org, err := st.CreateOrg("acme")
	if err != nil {
		b.Fatal(err)
	}
	seedRenameOrg(b, org, n)
	a := New(st)
	r := httptest.NewRequest("PUT", "http://127.0.0.1/organizations/acme/clients/node1", nil)
	names := [2]string{"node1", "node1x"}
	b.ResetTimer()
	for i := range b.N {
		from, to := names[i%2], names[(i+1)%2]
		if err := a.renameClient(r, org, from, to, mustEncode(map[string]any{"name": to, "clientname": to})); err != nil {
			b.Fatal(err)
		}
	}
}

// benchRenameUser renames a user associated with orgs organizations of n
// nodes each back and forth.
func benchRenameUser(b *testing.B, orgs, n int, mk func(b *testing.B) *store.Store) {
	st := mk(b)
	for i := range orgs {
		org, err := st.CreateOrg(fmt.Sprintf("org%d", i))
		if err != nil {
			b.Fatal(err)
		}
		seedRenameOrg(b, org, n)
	}
	global := st.Global()
	if err := global.Put("users", "admin", mustEncode(map[string]any{"username": "admin"})); err != nil {
		b.Fatal(err)
	}
	a := New(st)
	r := httptest.NewRequest("PUT", "http://127.0.0.1/users/admin", nil)
	names := [2]string{"admin", "admin2"}
	b.ResetTimer()
	for i := range b.N {
		from, to := names[i%2], names[(i+1)%2]
		obj := map[string]any{"username": to}
		if err := a.renameUser(r, from, to, mustEncode(obj), obj); err != nil {
			b.Fatal(err)
		}
	}
}

// A client's rename should cost the same in a small org as in a large one.
func BenchmarkRenameClientMemory(b *testing.B) {
	for _, n := range []int{2500, 10000} {
		b.Run(fmt.Sprintf("nodes=%d", n), func(b *testing.B) { benchRenameClient(b, n, memStore) })
	}
}

func BenchmarkRenameClientSQLite(b *testing.B) {
	for _, n := range []int{2500, 10000} {
		b.Run(fmt.Sprintf("nodes=%d", n), func(b *testing.B) { benchRenameClient(b, n, sqliteStore) })
	}
}

func BenchmarkRenameUserMemory(b *testing.B) { benchRenameUser(b, 10, 2000, memStore) }
func BenchmarkRenameUserSQLite(b *testing.B) { benchRenameUser(b, 10, 2000, sqliteStore) }
