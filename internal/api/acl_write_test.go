package api

import (
	"net/http"
	"strings"
	"sync"
	"testing"
)

// A body that is not {"<perm>": {"actors": [...], "groups": [...]}} is refused
// (oc_chef_authz_acl:acl_spec) and leaves the ACL alone, rather than being read
// as an empty ACE that revokes the permission from everyone.
func TestACLPutRejectsMalformedACE(t *testing.T) {
	srv, _ := newTestAPI(t)
	base := srv.URL + "/organizations/acme"
	if resp, body := do(t, "POST", base+"/nodes", `{"name":"web01"}`); resp.StatusCode != 201 {
		t.Fatalf("create node: %d %s", resp.StatusCode, body)
	}
	url := base + "/nodes/web01/_acl/read"
	_, before := do(t, "GET", url, "")
	for _, body := range []string{
		`{}`,
		`null`,
		`{"update":{"actors":[],"groups":["admins"]}}`,
		`{"read":null}`,
		`{"read":[]}`,
		`{"read":{}}`,
		`{"read":{"actors":[]}}`,
		`{"read":{"groups":[]}}`,
		`{"read":{"actors":"pivotal","groups":[]}}`,
		`{"read":{"actors":[],"groups":"admins"}}`,
		`{"read":{"actors":[],"groups":[1]}}`,
		`{"read":{"actors":[],"groups":[],"users":"a","clients":[]}}`,
		`{"actors":[],"groups":[]}`,
		`{"read":{"actors":[],"groups":[]},"bogus":1}`,
	} {
		if resp, got := do(t, "PUT", url, body); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("PUT %s = %d %s, want 400", body, resp.StatusCode, got)
		}
		if _, after := do(t, "GET", url, ""); string(after) != string(before) {
			t.Fatalf("PUT %s changed the ACL: %s, was %s", body, after, before)
		}
	}
}

// Two permissions of one ACL written at once are both kept: they share a
// document, so an unguarded read-modify-write would drop one.
func TestConcurrentACLPutsKeepBothPermissions(t *testing.T) {
	srv, _ := newTestAPI(t)
	base := srv.URL + "/organizations/acme"
	if resp, body := do(t, "POST", base+"/nodes", `{"name":"web01"}`); resp.StatusCode != 201 {
		t.Fatalf("create node: %d %s", resp.StatusCode, body)
	}
	if resp, body := do(t, "POST", base+"/clients", `{"name":"alice"}`); resp.StatusCode != 201 {
		t.Fatalf("create client: %d %s", resp.StatusCode, body)
	}
	url := base + "/nodes/web01/_acl/"
	perms := []string{"create", "read", "update", "delete"}
	for round := range 60 {
		for _, ace := range []string{`{"actors":["alice"],"groups":[]}`, `{"actors":[],"groups":[]}`} {
			var wg sync.WaitGroup
			for _, p := range perms {
				wg.Go(func() {
					if resp, body := do(t, "PUT", url+p, `{"`+p+`":`+ace+`}`); resp.StatusCode != 200 {
						t.Errorf("PUT %s = %d %s", p, resp.StatusCode, body)
					}
				})
			}
			wg.Wait()
			for _, p := range perms {
				_, body := do(t, "GET", url+p, "")
				if got := strings.Contains(string(body), "alice"); got != strings.Contains(ace, "alice") {
					t.Fatalf("round %d: %s was acknowledged as %s but reads %s", round, p, ace, body)
				}
			}
		}
	}
}
