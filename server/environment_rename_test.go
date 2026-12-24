package server

import (
	"net/http"
	"testing"
)

// TestEnvironmentRenameAuthorization: renaming an environment takes update on
// it and nothing else, as on erchef. The ACL goes with the environment, and a
// rename that is refused changes neither environment nor ACL.
func TestEnvironmentRenameAuthorization(t *testing.T) {
	srv := startServer(t, Options{Orgs: []string{"acme"}, EnforceACL: true})
	base := srv.URL() + "/organizations/acme"
	key := createActor(t, srv, base+"/clients", `{"name":"node1"}`)
	mustStatus(t, signed(t, srv, "POST", base+"/environments", `{"name":"dev","description":"dev's"}`), http.StatusCreated)
	mustStatus(t, signed(t, srv, "POST", base+"/environments", `{"name":"taken","description":"taken's"}`), http.StatusCreated)
	// Makes dev's ACL its own, so that it cannot be mistaken for a fresh one.
	mustStatus(t, signed(t, srv, "PUT", base+"/environments/dev/_acl/read",
		`{"read":{"actors":[],"groups":["admins"]}}`), http.StatusOK)

	org, _, err := srv.Store().Org("acme")
	if err != nil {
		t.Fatal(err)
	}
	// snapshot is every environment and environment ACL concerned; a missing
	// one reads as "".
	snapshot := func() map[string]string {
		t.Helper()
		out := map[string]string{}
		for _, name := range []string{"dev", "taken", "prod"} {
			env, _, err := org.Get("environments", name)
			if err != nil {
				t.Fatal(err)
			}
			acl, _, err := org.Get("acls", "environments/"+name)
			if err != nil {
				t.Fatal(err)
			}
			out[name], out[name+" acl"] = string(env), string(acl)
		}
		return out
	}
	unchanged := func(what string, before map[string]string) {
		t.Helper()
		for k, v := range snapshot() {
			if v != before[k] {
				t.Errorf("%s changed %s from %q to %q", what, k, before[k], v)
			}
		}
	}
	rename := func(to string) *http.Request {
		return signedAs(t, "node1", key, "PUT", base+"/environments/dev", `{"name":"`+to+`"}`)
	}

	before := snapshot()
	if before["dev"] == "" || before["dev acl"] == "" || before["taken acl"] == "" || before["prod"] != "" {
		t.Fatalf("unexpected setup: %v", before)
	}
	mustStatus(t, rename("prod"), http.StatusForbidden)
	mustStatus(t, rename("taken"), http.StatusForbidden)
	unchanged("a forbidden rename", before)

	mustStatus(t, signed(t, srv, "PUT", base+"/environments/dev/_acl/update",
		`{"update":{"actors":["node1"],"groups":["admins"]}}`), http.StatusOK)
	// Update is all node1 holds: it can neither create nor delete one.
	mustStatus(t, signedAs(t, "node1", key, "POST", base+"/environments", `{"name":"prod"}`), http.StatusForbidden)
	mustStatus(t, signedAs(t, "node1", key, "DELETE", base+"/environments/dev", ""), http.StatusForbidden)

	before = snapshot()
	mustStatus(t, rename("taken"), http.StatusConflict)
	unchanged("a rename onto a taken name", before)

	mustStatus(t, rename("prod"), http.StatusCreated)
	after := snapshot()
	if after["prod acl"] != before["dev acl"] {
		t.Errorf("ACL after the rename = %s, want %s", after["prod acl"], before["dev acl"])
	}
	if after["prod"] == "" || after["dev"] != "" || after["dev acl"] != "" {
		t.Errorf("after the rename: %v", after)
	}
	if after["taken"] != before["taken"] || after["taken acl"] != before["taken acl"] {
		t.Errorf("the rename touched another environment: %v", after)
	}
}
