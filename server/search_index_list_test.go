package server

import (
	"net/http"
	"strings"
	"testing"
)

// GET /search lists the org's data bags among its indexes. Those are the
// names GET /data lists, which needs read on the data container, so an actor
// an admin has denied that read is not shown them here either; the built-in
// indexes stay listed for everyone.
func TestSearchIndexListHidesDataBagsWithoutDataContainerRead(t *testing.T) {
	srv := startServer(t, Options{Orgs: []string{"acme"}, EnforceACL: true})
	acme := srv.URL() + "/organizations/acme"
	aliceKey := []byte(createUser(t, srv, `{"name":"alice"}`))
	mustStatus(t, signed(t, srv, "POST", acme+"/users", `{"username":"alice"}`), http.StatusCreated)
	nodeKey := createClientAndKey(t, srv, acme, "web01")
	mustStatus(t, signed(t, srv, "POST", acme+"/data", `{"name":"prod_db_credentials"}`), http.StatusCreated)

	actors := map[string][]byte{"alice": aliceKey, "web01": nodeKey}
	indexes := func(name string) string {
		t.Helper()
		code, body := doBody(t, signedAs(t, name, actors[name], "GET", acme+"/search", ""))
		if code != http.StatusOK {
			t.Fatalf("%s GET /search = %d: %s", name, code, body)
		}
		for _, idx := range []string{"node", "role", "client", "environment"} {
			if !strings.Contains(body, `"`+idx+`"`) {
				t.Errorf("%s GET /search = %s, want the %s index", name, body, idx)
			}
		}
		return body
	}

	// Baseline: with the default data container ACL both see the bag, here and
	// through GET /data.
	for name := range actors {
		mustStatus(t, signedAs(t, name, actors[name], "GET", acme+"/data", ""), http.StatusOK)
		if body := indexes(name); !strings.Contains(body, "prod_db_credentials") {
			t.Fatalf("baseline: %s GET /search = %s, want the data bag listed", name, body)
		}
	}

	// An admin narrows read on the data container to the admins group.
	mustStatus(t, signed(t, srv, "PUT", acme+"/containers/data/_acl/read",
		`{"read":{"actors":[],"groups":["admins"]}}`), http.StatusOK)
	for name := range actors {
		mustStatus(t, signedAs(t, name, actors[name], "GET", acme+"/data", ""), http.StatusForbidden)
		if body := indexes(name); strings.Contains(body, "prod_db_credentials") {
			t.Errorf("%s GET /search = %s, want no data bag without read on the data container", name, body)
		}
	}

	// The superuser still sees it.
	if code, body := doBody(t, signed(t, srv, "GET", acme+"/search", "")); code != http.StatusOK ||
		!strings.Contains(body, "prod_db_credentials") {
		t.Errorf("superuser GET /search = %d %s, want the data bag listed", code, body)
	}
}
