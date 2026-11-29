package server

import (
	"net/http"
	"strings"
	"testing"
)

// Listing every organization on the server is for the superuser, as on Chef
// Infra Server (the global organizations container grants read to the
// superuser alone), and for server-admins, who may create organizations here.
// Any other user learns the orgs it belongs to from
// /users/{name}/organizations.
func TestOrganizationListIsForSuperuserAndServerAdmins(t *testing.T) {
	srv := startServer(t, Options{Orgs: []string{"acme", "globex"}, EnforceACL: true})
	u := srv.URL()
	alice := []byte(createUser(t, srv, `{"name":"alice"}`))
	if code, body := doBody(t, signed(t, srv, "POST", u+"/organizations/acme/users", `{"username":"alice"}`)); code != http.StatusCreated {
		t.Fatalf("add alice to acme = %d: %s", code, body)
	}
	as := func(method, path string) (int, string) {
		return doBody(t, signedAs(t, "alice", alice, method, u+path, ""))
	}

	// Baseline: alice authenticates and sees her own membership.
	if code, body := as("GET", "/users/alice/organizations"); code != http.StatusOK || !strings.Contains(body, `"acme"`) {
		t.Fatalf("GET /users/alice/organizations = %d %s, want 200 listing acme", code, body)
	}

	// A plain user, a member of acme, may not list every org.
	if code, body := as("GET", "/organizations"); code != http.StatusForbidden || strings.Contains(body, "globex") {
		t.Fatalf("plain user GET /organizations = %d %s, want 403 without globex", code, body)
	}

	// The superuser may.
	if code, body := doBody(t, signed(t, srv, "GET", u+"/organizations", "")); code != http.StatusOK ||
		!strings.Contains(body, `"acme"`) || !strings.Contains(body, `"globex"`) {
		t.Fatalf("superuser GET /organizations = %d %s, want 200 listing both orgs", code, body)
	}

	// So may a server-admin.
	if code, body := doBody(t, signed(t, srv, "PUT", u+"/_cinc/server_admins/alice", "")); code != http.StatusCreated {
		t.Fatalf("add alice to server-admins = %d: %s", code, body)
	}
	if code, body := as("GET", "/organizations"); code != http.StatusOK || !strings.Contains(body, `"globex"`) {
		t.Fatalf("server-admin GET /organizations = %d %s, want 200 listing globex", code, body)
	}
}
