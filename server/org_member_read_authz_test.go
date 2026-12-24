package server

import (
	"net/http"
	"testing"
)

// Who belongs to an org, and who is invited to it, is read with read on the
// organization (oc_chef_wm_org_associations, oc_chef_wm_org_invites). The org
// policy gives that to admins and users, so members read by default and
// clients do not, and an org that narrows its ACL narrows these with it.
func TestOrgMemberReadsFollowOrgACL(t *testing.T) {
	srv := startServer(t, Options{Orgs: []string{"acme"}, EnforceACL: true})
	acme := srv.URL() + "/organizations/acme"
	boss := associateUser(t, srv, "boss")
	bob := associateUser(t, srv, "bob")
	createUserKey(t, srv, "frank")
	web01 := createClientAndKey(t, srv, acme, "web01")
	mustStatus(t, signed(t, srv, "PUT", acme+"/groups/admins",
		`{"groupname":"admins","actors":{"users":["pivotal","boss"],"clients":[],"groups":[]}}`), http.StatusOK)
	mustStatus(t, signed(t, srv, "POST", acme+"/association_requests", `{"user":"frank"}`), http.StatusCreated)

	check := func(what, actor string, key []byte, want int) {
		t.Helper()
		// The org itself is the reference: it has always been held to its ACL.
		for _, p := range []string{"", "/users", "/users/bob", "/association_requests"} {
			for _, method := range []string{"GET", "HEAD"} {
				if got := statusOf(t, signedAs(t, actor, key, method, acme+p, "")); got != want {
					t.Errorf("%s: %s %s %q = %d, want %d", what, actor, method, p, got, want)
				}
			}
		}
	}
	setRead := func(users, clients, groups string) {
		t.Helper()
		mustStatus(t, signed(t, srv, "PUT", acme+"/organizations/_acl/read",
			`{"read":{"actors":[],"users":[`+users+`],"clients":[`+clients+`],"groups":[`+groups+`]}}`), http.StatusOK)
	}

	check("default", "bob", bob, http.StatusOK)
	check("default", "web01", web01, http.StatusForbidden)

	setRead("", "", `"admins"`)
	check("admins only", "boss", boss, http.StatusOK)
	check("admins only", "bob", bob, http.StatusForbidden)
	// Someone who is not a member is a 404 before the ACL is asked.
	mustStatus(t, signedAs(t, "bob", bob, "GET", acme+"/users/frank", ""), http.StatusNotFound)
	// Leaving takes no permission.
	mustStatus(t, signedAs(t, "bob", bob, "DELETE", acme+"/users/bob", ""), http.StatusOK)
	mustStatus(t, signed(t, srv, "POST", acme+"/users", `{"username":"bob"}`), http.StatusCreated)

	// A client granted read, such as a reporting job, gets it.
	setRead("", `"web01"`, `"admins"`)
	check("web01 granted", "web01", web01, http.StatusOK)
	check("web01 granted", "bob", bob, http.StatusForbidden)
}
