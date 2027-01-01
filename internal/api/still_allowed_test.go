package api

import (
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/auth"
	"github.com/cinc-project/cinc-server-ng/internal/store"
)

const (
	malloryAdmin  = `{"actors":{"users":["mallory"],"clients":[],"groups":[]}}`
	nobodyAdmin   = `{"actors":{"users":[],"clients":[],"groups":[]}}`
	adminsGroup   = "/organizations/acme/groups/admins"
	serverAdminOf = "/_cinc/server_admins/mallory"
)

// malloryOrg is an org with mallory, a member holding nothing.
func malloryOrg(t *testing.T) (*API, *store.Store, *store.Org) {
	t.Helper()
	a, st, org := hardeningOrg(t)
	for _, name := range []string{"mallory", "victim"} {
		mustPut(t, st.Global(), "users", name, `{"username":"`+name+`"}`)
	}
	associate(t, org, "mallory")
	return a, st, org
}

// asRoot sends a request as the superuser and fails the test unless it succeeds.
func asRoot(t *testing.T, h http.Handler, method, path, body string) {
	t.Helper()
	if code, resp := authzReq(t, h, root, method, path, body); code >= 300 {
		t.Errorf("%s %s = %d %s", method, path, code, resp)
	}
}

// once makes a run f once, after the next request is authorized.
func once(a *API, f func()) {
	a.afterAuthorize = func(*http.Request) {
		a.afterAuthorize = nil
		f()
	}
}

// What an admin had queued when it was demoted does not go ahead afterwards: a
// request's sender decides how long it waits for a key to be generated, by how
// many it queues.
func TestQueuedCredentialWritesAfterDemotion(t *testing.T) {
	key, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	type step struct{ method, path, body string }
	promote, demote := step{"PUT", adminsGroup, malloryAdmin}, step{"PUT", adminsGroup, nobodyAdmin}
	grant, revoke := step{"PUT", serverAdminOf, ""}, step{"DELETE", serverAdminOf, ""}
	for _, tc := range []struct {
		name          string
		before, after step
		req           step
	}{
		{"server-admin adds a key", grant, revoke, step{"POST", "/users/victim/keys", `{"name":"k","create_key":true,"expiration_date":"infinity"}`}},
		{"server-admin creates an org", grant, revoke, step{"POST", "/organizations", `{"name":"beta","full_name":"Beta"}`}},
		{"admin creates a validator", promote, demote, step{"POST", "/organizations/acme/clients", `{"name":"c","create_key":true,"validator":true}`}},
		{"admin replaces a key", promote, demote, step{"PUT", "/organizations/acme/clients/acme-validator/keys/default", `{"name":"default","create_key":true}`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, demoted := range []bool{false, true} {
				a, _, _ := malloryOrg(t)
				h := a.Handler()
				mallory := Actor{Name: "mallory"}
				if code, _ := authzReq(t, h, mallory, tc.req.method, tc.req.path, tc.req.body); code != 403 {
					t.Fatalf("before the promotion = %d, want 403", code)
				}
				asRoot(t, h, tc.before.method, tc.before.path, tc.before.body)
				a.generateKey = func() (*rsa.PrivateKey, error) {
					if demoted {
						asRoot(t, h, tc.after.method, tc.after.path, tc.after.body)
					}
					return key, nil
				}
				code, body := authzReq(t, h, mallory, tc.req.method, tc.req.path, tc.req.body)
				if !demoted && code >= 300 {
					t.Fatalf("by an admin = %d %s", code, body)
				}
				if demoted && (code != 403 || strings.Contains(body, "PRIVATE KEY")) {
					t.Errorf("demoted while the key was made: %d %s, want 403", code, body)
				}
			}
		})
	}
}

// An admin must not be able to undo its own demotion with a request that was
// waiting behind it for the lock.
func TestWritesBehindADemotion(t *testing.T) {
	for _, tc := range []struct{ method, path, body string }{
		{"PUT", adminsGroup, malloryAdmin},
		{"POST", "/organizations/acme/groups", `{"groupname":"mine"}`},
		{"DELETE", "/organizations/acme/groups/spare", ""},
		{"PUT", "/organizations/acme/organizations/_acl/update", `{"update":{"actors":["mallory"],"groups":["admins"]}}`},
		{"DELETE", "/organizations/acme/users/victim", ""},
		{"DELETE", "/organizations/acme/clients/acme-validator", ""},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			a, _, org := malloryOrg(t)
			associate(t, org, "victim")
			mustPut(t, org, "groups", "spare", `{"groupname":"spare"}`)
			h := a.Handler()
			if code, _ := authzReq(t, h, Actor{Name: "mallory"}, tc.method, tc.path, tc.body); code != 403 {
				t.Fatalf("before the promotion = %d, want 403", code)
			}
			asRoot(t, h, "PUT", adminsGroup, malloryAdmin)
			once(a, func() { asRoot(t, h, "PUT", adminsGroup, nobodyAdmin) })
			if code, body := authzReq(t, h, Actor{Name: "mallory"}, tc.method, tc.path, tc.body); code != 403 {
				t.Errorf("behind the demotion = %d %s, want 403", code, body)
			}
		})
	}
}

// The org a request was judged against may be deleted while it waits, and
// another created under the name.
func TestQueuedWriteDoesNotReachARecreatedOrg(t *testing.T) {
	key, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, recreated := range []bool{false, true} {
		a, st, _ := malloryOrg(t)
		h := a.Handler()
		asRoot(t, h, "PUT", adminsGroup, malloryAdmin)
		a.generateKey = func() (*rsa.PrivateKey, error) {
			asRoot(t, h, "DELETE", "/organizations/acme", "")
			if recreated {
				if _, err := CreateOrganizationWithKey(st, "acme", "Acme", key); err != nil {
					t.Error(err)
				}
			}
			return key, nil
		}
		want := 404
		if recreated {
			want = 403
		}
		code, body := authzReq(t, h, Actor{Name: "mallory"}, "POST", "/organizations/acme/clients", `{"name":"c","create_key":true}`)
		if code != want {
			t.Errorf("recreated %v: create = %d %s, want %d", recreated, code, body, want)
		}
		if org, ok, _ := st.Org("acme"); ok {
			if _, found, _ := org.Get("clients", "c"); found {
				t.Error("the old org's admin created a client in the new org")
			}
		}
	}
}

// Every new identifier of an artifact takes create on the container.
func TestArtifactDeletedMeanwhileNeedsCreate(t *testing.T) {
	a, _, org := malloryOrg(t)
	mustPut(t, org, "acls", "containers/cookbook_artifacts", `{"create":{"users":[],"clients":[],"groups":[]},"update":{"users":["mallory"],"clients":[],"groups":[]}}`)
	h := a.Handler()
	const path = "/organizations/acme/cookbook_artifacts/x/aaa"
	const doc = `{"name":"x","identifier":"aaa","version":"1.0.0","metadata":{"name":"x","version":"1.0.0"}}`
	asRoot(t, h, "PUT", path, doc)
	if code, body := authzReq(t, h, Actor{Name: "mallory"}, "PUT", path, doc); code != 409 {
		t.Fatalf("repeat of an upload = %d %s, want 409", code, body)
	}
	once(a, func() { asRoot(t, h, "DELETE", path, "") })
	if code, body := authzReq(t, h, Actor{Name: "mallory"}, "PUT", path, doc); code != 403 {
		t.Errorf("upload of an artifact deleted meanwhile = %d %s, want 403", code, body)
	}
}

// An object created by a user deleted meanwhile must not name it in its ACL,
// for the next user of the name to own.
func TestObjectOfADeletedCreatorIsNotGrantedToTheName(t *testing.T) {
	for _, tc := range []struct{ method, path, body, acl string }{
		{"POST", "/organizations/acme/roles", `{"name":"r"}`, "roles/r"},
		{"POST", "/organizations/acme/data", `{"name":"b"}`, "data/b"},
		{"POST", "/organizations/acme/containers", `{"containername":"k"}`, "containers/k"},
	} {
		t.Run(tc.acl, func(t *testing.T) {
			for _, deleted := range []bool{false, true} {
				a, _, org := malloryOrg(t)
				h := a.Handler()
				asRoot(t, h, "PUT", adminsGroup, malloryAdmin)
				if deleted {
					once(a, func() {
						asRoot(t, h, "PUT", adminsGroup, nobodyAdmin)
						asRoot(t, h, "DELETE", "/users/mallory", "")
					})
				}
				r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
				ctx := WithSignerCheck(WithActor(r.Context(), Actor{Name: "mallory"}), func() (bool, error) { return true, nil })
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, r.WithContext(ctx))
				if rec.Code != 201 {
					t.Fatalf("create = %d %s", rec.Code, rec.Body)
				}
				raw, _, err := org.Get("acls", tc.acl)
				if err != nil {
					t.Fatal(err)
				}
				if named := strings.Contains(string(raw), "mallory"); named == deleted {
					t.Errorf("creator deleted %v: ACL names it %v: %s", deleted, named, raw)
				}
			}
		})
	}
}
