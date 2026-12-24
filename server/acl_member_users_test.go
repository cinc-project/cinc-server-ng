package server

import (
	"net/http"
	"slices"
	"strings"
	"testing"
)

// In the merged form of an ACL write, a name under "actors" is a client of the
// org or a user who belongs to it (find_org_actors_by_name joins the users
// with the org's associations, plus pivotal). Someone outside the org is
// refused, rather than stored as a grant that comes into force the day they
// are invited.
func TestACLPutActorsMustBelongToOrg(t *testing.T) {
	srv := startServer(t, Options{Orgs: []string{"acme"}, EnforceACL: true})
	acme := srv.URL() + "/organizations/acme"
	associateUser(t, srv, "bob")
	createUserKey(t, srv, "outsider")
	createClientAndKey(t, srv, acme, "web01")
	mustStatus(t, signed(t, srv, "POST", acme+"/nodes", `{"name":"n1"}`), http.StatusCreated)

	for _, url := range []string{acme + "/nodes/n1/_acl", acme + "/organizations/_acl"} {
		// Baseline: a member, a client and the superuser are accepted.
		mustStatus(t, signed(t, srv, "PUT", url+"/read", `{"read":{"actors":["pivotal","bob","web01"],"groups":["admins"]}}`), http.StatusOK)

		code, body := adminDo(t, srv, "PUT", url+"/read", `{"read":{"actors":["pivotal","bob","outsider"],"groups":["admins"]}}`)
		const want = `{"error":["The actor(s) outsider do not exist in this organization as clients or users."]}`
		if code != http.StatusBadRequest || strings.TrimSpace(string(body)) != want {
			t.Errorf("PUT %s naming an outsider = %d %s, want 400 %s", url, code, body, want)
		}
		read := granularACL(t, srv, url)["read"]
		if !slices.Equal(read["users"], []string{"bob", "pivotal"}) || !slices.Equal(read["clients"], []string{"web01"}) {
			t.Errorf("after the refused PUT, %s read = %v, want it unchanged", url, read)
		}

		// The split form resolves users on the whole server
		// (find_user_authz_id_in_names); the membership gate keeps such a
		// grant from meaning anything until the user joins.
		mustStatus(t, signed(t, srv, "PUT", url+"/read", `{"read":{"actors":[],"users":["pivotal","outsider"],"clients":[],"groups":["admins"]}}`), http.StatusOK)
	}

	// A user's own ACL is not an org's: any user may be named in it.
	mustStatus(t, signed(t, srv, "PUT", srv.URL()+"/users/bob/_acl/read", `{"read":{"actors":["pivotal","outsider"],"groups":[]}}`), http.StatusOK)
}
