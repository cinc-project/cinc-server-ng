package server

import (
	"net/http"
	"testing"
)

// bifrost puts every new actor in its own ACL with all five permissions
// (create_and_add_permissions), so a user holds grant on itself, which is what
// reading and editing an ACL takes (oc_chef_wm_acl:check_acl_auth).
func TestUserManagesItsOwnACL(t *testing.T) {
	srv := startServer(t, Options{Orgs: []string{"acme"}, EnforceACL: true})
	acme := srv.URL() + "/organizations/acme"
	users := srv.URL() + "/users"
	alice := createUserKey(t, srv, "alice")
	bob := createUserKey(t, srv, "bob")
	aliceClient := createClientAndKey(t, srv, acme, "alice")
	const body = `{"read":{"actors":["alice"],"groups":[]}}`

	// Baseline: another user's ACL is closed, to a same-named client too.
	for _, req := range []*http.Request{
		signedAs(t, "bob", bob, "GET", users+"/alice/_acl", ""),
		signedAs(t, "bob", bob, "PUT", users+"/alice/_acl/read", body),
	} {
		mustStatus(t, req, http.StatusForbidden)
	}
	if got := statusOf(t, signedAs(t, "alice", aliceClient, "GET", users+"/alice/_acl", "")); got != http.StatusUnauthorized && got != http.StatusForbidden {
		t.Errorf("client alice reads user alice's ACL = %d, want it refused", got)
	}

	mustStatus(t, signedAs(t, "alice", alice, "GET", users+"/alice/_acl", ""), http.StatusOK)
	mustStatus(t, signedAs(t, "alice", alice, "GET", users+"/alice/_acl?detail=granular", ""), http.StatusOK)
	mustStatus(t, signedAs(t, "alice", alice, "PUT", users+"/alice/_acl/read", body), http.StatusOK)
	// What it stores there opens the ACL to whom it names, and nothing else.
	mustStatus(t, signedAs(t, "alice", alice, "PUT", users+"/alice/_acl/grant", `{"grant":{"actors":["alice","bob"],"groups":[]}}`), http.StatusOK)
	mustStatus(t, signedAs(t, "bob", bob, "GET", users+"/alice/_acl", ""), http.StatusOK)
	mustStatus(t, signedAs(t, "bob", bob, "GET", users+"/alice", ""), http.StatusForbidden)
	mustStatus(t, signedAs(t, "bob", bob, "GET", users+"/alice/keys", ""), http.StatusForbidden)
}
