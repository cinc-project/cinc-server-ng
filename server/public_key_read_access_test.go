package server

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

// erchef answers every org-scoped key read (a client's keys, and a user's
// under /organizations/<org>/users/<user>/keys) by one question: is the
// requestor in the org's public_key_read_access group? The target's own ACL
// is not consulted (oc_chef_wm_keys:auth_info/3). The group nests users and
// clients by default, so every member and client of the org may read.

const keyReadGroup = "public_key_read_access"

// setKeyReaders replaces public_key_read_access's members.
func setKeyReaders(t *testing.T, srv *Server, users, clients, groups string) {
	t.Helper()
	mustStatus(t, signed(t, srv, "PUT", srv.URL()+"/organizations/acme/groups/"+keyReadGroup,
		`{"groupname":"`+keyReadGroup+`","actors":{"users":[`+users+`],"clients":[`+clients+`],"groups":[`+groups+`]}}`), http.StatusOK)
}

func associateUser(t *testing.T, srv *Server, name string) []byte {
	t.Helper()
	key := createUserKey(t, srv, name)
	mustStatus(t, signed(t, srv, "POST", srv.URL()+"/organizations/acme/users", `{"username":"`+name+`"}`), http.StatusCreated)
	return key
}

func TestOrgKeyReadsFollowPublicKeyReadAccess(t *testing.T) {
	srv := startServer(t, Options{Orgs: []string{"acme"}, EnforceACL: true})
	acme := srv.URL() + "/organizations/acme"
	alice := associateUser(t, srv, "alice")
	bob := associateUser(t, srv, "bob")
	web01 := createClientAndKey(t, srv, acme, "web01")
	web02 := createClientAndKey(t, srv, acme, "web02")
	outsider := createUserKey(t, srv, "outsider")

	paths := []string{
		"/clients/web01/keys", "/clients/web01/keys/default",
		"/users/alice/keys", "/users/alice/keys/default",
	}
	check := func(what, actor string, key []byte, want int) {
		t.Helper()
		for _, p := range paths {
			for _, method := range []string{"GET", "HEAD"} {
				if got := statusOf(t, signedAs(t, actor, key, method, acme+p, "")); got != want {
					t.Errorf("%s: %s %s %s = %d, want %d", what, actor, method, p, got, want)
				}
			}
		}
	}

	// By default every member and client of the org reads them.
	check("default", "bob", bob, http.StatusOK)
	check("default", "web02", web02, http.StatusOK)
	check("default", "outsider", outsider, http.StatusForbidden)

	// The clients group taken off: no client reads any, its own included, and
	// the users still do.
	setKeyReaders(t, srv, "", "", `"users"`)
	check("no clients", "bob", bob, http.StatusOK)
	check("no clients", "web02", web02, http.StatusForbidden)
	check("no clients", "web01", web01, http.StatusForbidden)

	// Emptied: read on the client (which the users group holds) is not enough.
	setKeyReaders(t, srv, "", "", "")
	check("empty", "alice", alice, http.StatusForbidden)
	check("empty", "web01", web01, http.StatusForbidden)
	mustStatus(t, signedAs(t, "bob", bob, "GET", acme+"/clients/web01", ""), http.StatusOK)
	code, body := signedBody(t, signedAs(t, "bob", bob, "GET", acme+"/clients/web01/keys", ""))
	const want = `{"error":["Requestor not found to be a member of group public_key_read_access which is necessary for read access for this request."]}`
	if code != http.StatusForbidden || strings.TrimSpace(string(body)) != want {
		t.Errorf("denied key read = %d %s, want 403 %s", code, body, want)
	}
	// Existence comes first, and a user's keys at /users stay its own.
	mustStatus(t, signedAs(t, "bob", bob, "GET", acme+"/clients/ghost/keys", ""), http.StatusNotFound)
	mustStatus(t, signedAs(t, "bob", bob, "GET", acme+"/users/ghost/keys", ""), http.StatusNotFound)
	mustStatus(t, signedAs(t, "alice", alice, "GET", srv.URL()+"/users/alice/keys", ""), http.StatusOK)
	mustStatus(t, signedAs(t, "bob", bob, "GET", srv.URL()+"/users/alice/keys", ""), http.StatusForbidden)
	// The superuser needs no group.
	mustStatus(t, signed(t, srv, "GET", acme+"/clients/web01/keys", ""), http.StatusOK)

	// One user named directly: a client of the same name is not that user.
	bobClient := createClientAndKey(t, srv, acme, "bob")
	setKeyReaders(t, srv, `"bob"`, "", "")
	check("bob only", "bob", bob, http.StatusOK)
	check("bob only", "alice", alice, http.StatusForbidden)
	check("bob the client", "bob", bobClient, http.StatusForbidden)
}

// Changing keys is not the group's to allow: it takes update on the client,
// and the org has no route to change a user's.
func TestPublicKeyReadAccessGrantsNoKeyWrites(t *testing.T) {
	srv := startServer(t, Options{Orgs: []string{"acme"}, EnforceACL: true})
	acme := srv.URL() + "/organizations/acme"
	bob := associateUser(t, srv, "bob")
	associateUser(t, srv, "alice")
	createClientAndKey(t, srv, acme, "web01")
	const newKey = `{"name":"extra","create_key":true,"expiration_date":"infinity"}`

	mustStatus(t, signedAs(t, "bob", bob, "GET", acme+"/clients/web01/keys", ""), http.StatusOK)
	mustStatus(t, signedAs(t, "bob", bob, "POST", acme+"/clients/web01/keys", newKey), http.StatusForbidden)
	for _, c := range []struct{ method, path string }{
		{"POST", "/users/alice/keys"}, {"PUT", "/users/alice/keys/default"}, {"DELETE", "/users/alice/keys/default"},
	} {
		mustStatus(t, signedAs(t, "bob", bob, c.method, acme+c.path, newKey), http.StatusMethodNotAllowed)
		mustStatus(t, signed(t, srv, c.method, acme+c.path, newKey), http.StatusMethodNotAllowed)
	}
}

// The org's view of a user's keys is the user's keys, at the org's URLs.
func TestOrgUserKeysBody(t *testing.T) {
	srv := startServer(t, Options{Orgs: []string{"acme"}, EnforceACL: true})
	acme := srv.URL() + "/organizations/acme"
	bob := associateUser(t, srv, "bob")
	associateUser(t, srv, "alice")
	addKey(t, srv, srv.URL()+"/users/alice/keys", `{"name":"laptop","create_key":true,"expiration_date":"2020-01-01T00:00:00Z"}`)

	code, raw := signedBody(t, signedAs(t, "bob", bob, "GET", acme+"/users/alice/keys", ""))
	var list []struct {
		Name, URI string
		Expired   bool
	}
	if err := json.Unmarshal(raw, &list); code != http.StatusOK || err != nil || len(list) != 2 {
		t.Fatalf("list = %d %s (%v), want two keys", code, raw, err)
	}
	for i, want := range []string{"default", "laptop"} {
		if list[i].Name != want || list[i].URI != acme+"/users/alice/keys/"+want || list[i].Expired != (want == "laptop") {
			t.Errorf("key %d = %+v, want %s at the org's URL", i, list[i], want)
		}
		_, viaOrg := signedBody(t, signedAs(t, "bob", bob, "GET", list[i].URI, ""))
		_, direct := adminDo(t, srv, "GET", srv.URL()+"/users/alice/keys/"+want, "")
		if string(viaOrg) != string(direct) || !strings.Contains(string(direct), "PUBLIC KEY") {
			t.Errorf("key %s via the org = %s, want %s", want, viaOrg, direct)
		}
	}
	mustStatus(t, signedAs(t, "bob", bob, "GET", acme+"/users/alice/keys/ghost", ""), http.StatusNotFound)
	mustStatus(t, signed(t, srv, "GET", srv.URL()+"/organizations/nope/users/alice/keys", ""), http.StatusNotFound)
}

// An org made before 0.16.0 has no public_key_read_access group. It is given
// one, once, when the server starts, so its members and nodes keep reading
// keys; one the superuser deletes afterwards stays deleted.
func TestPublicKeyReadAccessGroupAddedToOldStores(t *testing.T) {
	opts := Options{Orgs: []string{"acme"}, Storage: "sqlite", DB: filepath.Join(t.TempDir(), "old.db"), EnforceACL: true}
	start := func() *Server {
		t.Helper()
		srv, err := New(opts)
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.Start(); err != nil {
			t.Fatal(err)
		}
		return srv
	}
	srv := start()
	bob := associateUser(t, srv, "bob")
	createClientAndKey(t, srv, srv.URL()+"/organizations/acme", "web01")
	// Make it the store the older version left: no group, and no record that
	// this version has seen the org.
	org, _, err := srv.Store().Org("acme")
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range [][2]string{{"groups", keyReadGroup}, {"upgrades", keyReadGroup}} {
		if _, ok, err := org.Delete(row[0], row[1]); err != nil || !ok {
			t.Fatalf("delete %v = %v, %v; want it there", row, ok, err)
		}
	}
	keys := func(srv *Server) string { return srv.URL() + "/organizations/acme/clients/web01/keys" }
	// Baseline: without the group nobody but the superuser reads keys.
	mustStatus(t, signedAs(t, "bob", bob, "GET", keys(srv), ""), http.StatusForbidden)
	stopServer(t, srv)

	srv = start()
	mustStatus(t, signedAs(t, "bob", bob, "GET", keys(srv), ""), http.StatusOK)
	mustStatus(t, signed(t, srv, "DELETE", srv.URL()+"/organizations/acme/groups/"+keyReadGroup, ""), http.StatusOK)
	mustStatus(t, signedAs(t, "bob", bob, "GET", keys(srv), ""), http.StatusForbidden)
	stopServer(t, srv)

	srv = start()
	defer stopServer(t, srv)
	mustStatus(t, signedAs(t, "bob", bob, "GET", keys(srv), ""), http.StatusForbidden)
}
