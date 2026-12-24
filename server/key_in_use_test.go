package server

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

func keyInUse(name string) string {
	return `{"error":"The key '` + name + `' was used to authenticate this request and cannot be modified or deleted."}`
}

func wantKeyInUse(t *testing.T, what, key string, req *http.Request) {
	t.Helper()
	code, body := statusBody(t, req)
	if code != http.StatusForbidden || strings.TrimSpace(body) != keyInUse(key) {
		t.Errorf("%s = %d %s, want 403 %s", what, code, strings.TrimSpace(body), keyInUse(key))
	}
}

// An actor may not change or delete the key that signed the request, so it
// cannot lock itself out; its other keys, and that key signed for with another,
// it may (oc_chef_wm_named_key:auth_info). The superuser is no exception, and
// it holds whether or not ACLs are enforced.
func TestKeyThatSignedTheRequestCannotBeChanged(t *testing.T) {
	const forever = `"expiration_date":"infinity"`
	run := func(t *testing.T, opts Options) {
		srv := startServer(t, opts)
		acme := srv.URL() + "/organizations/acme"
		for _, actor := range []struct {
			name, url string
			key       []byte
		}{
			{"mallory", srv.URL() + "/users/mallory", []byte(createUser(t, srv, `{"name":"mallory"}`))},
			{"web01", acme + "/clients/web01", createClientAndKey(t, srv, acme, "web01")},
			{srv.AdminName(), srv.URL() + "/users/" + srv.AdminName(), srv.AdminKey()},
		} {
			as := func(key []byte, method, path, body string) *http.Request {
				return signedAs(t, actor.name, key, method, actor.url+path, body)
			}
			second := addKey(t, srv, actor.url+"/keys", `{"name":"second","create_key":true,`+forever+`}`)

			wantKeyInUse(t, actor.name+" deletes its signing key", "default", as(actor.key, "DELETE", "/keys/default", ""))
			wantKeyInUse(t, actor.name+" updates its signing key", "default", as(actor.key, "PUT", "/keys/default", `{"expiration_date":"2020-01-01T00:00:00Z"}`))
			wantKeyInUse(t, actor.name+" renames its signing key", "second", as(second, "PUT", "/keys/second", `{"name":"third"}`))
			wantKeyInUse(t, actor.name+" deletes its second key", "second", as(second, "DELETE", "/keys/second", ""))
			// A malformed body is reported first, as in erchef.
			mustStatus(t, as(actor.key, "PUT", "/keys/default", `{}`), http.StatusBadRequest)
			// Nothing changed: both still sign, and reading is allowed.
			mustStatus(t, as(actor.key, "GET", "/keys/default", ""), http.StatusOK)
			mustStatus(t, as(second, "GET", "/keys/second", ""), http.StatusOK)

			// Signed with the other key, each may be changed.
			mustStatus(t, as(actor.key, "PUT", "/keys/second", `{`+forever+`}`), http.StatusOK)
			mustStatus(t, as(second, "DELETE", "/keys/default", ""), http.StatusOK)
			mustStatus(t, as(actor.key, "GET", "", ""), http.StatusUnauthorized)
		}
	}
	t.Run("memory", func(t *testing.T) { run(t, Options{Orgs: []string{"acme"}, EnforceACL: true}) })
	t.Run("sqlite", func(t *testing.T) {
		run(t, Options{Orgs: []string{"acme"}, EnforceACL: true, Storage: "sqlite", DB: filepath.Join(t.TempDir(), "x.db")})
	})
	t.Run("without enforcement", func(t *testing.T) { run(t, Options{Orgs: []string{"acme"}}) })
}

// The refusal is for the actor that signed, by its own key: a key of the same
// name held by anyone else is another key, a same-named client included.
func TestKeyInUseIsPerActor(t *testing.T) {
	srv := startServer(t, Options{Orgs: []string{"acme"}, EnforceACL: true})
	acme := srv.URL() + "/organizations/acme"
	createUser(t, srv, `{"name":"bob"}`)
	mustStatus(t, signed(t, srv, "POST", acme+"/clients", `{"name":"`+srv.AdminName()+`","create_key":true}`), http.StatusCreated)

	mustStatus(t, signed(t, srv, "DELETE", srv.URL()+"/users/bob/keys/default", ""), http.StatusOK)
	mustStatus(t, signed(t, srv, "DELETE", acme+"/clients/"+srv.AdminName()+"/keys/default", ""), http.StatusOK)
}

// A web-UI request is signed with the webui key, so none of the user's own
// keys is in use, except when the default webui key, the admin's, signs for
// the admin itself.
func TestKeyInUseOnWebUIRequests(t *testing.T) {
	srv := startServer(t, Options{Orgs: []string{"acme"}, EnforceACL: true})
	createUser(t, srv, `{"name":"bob"}`)
	mustStatus(t, webuiSignedAs(t, srv, "bob", "DELETE", srv.URL()+"/users/bob/keys/default", ""), http.StatusOK)
	wantKeyInUse(t, "web UI as the admin", "default",
		webuiSignedAs(t, srv, srv.AdminName(), "DELETE", srv.URL()+"/users/"+srv.AdminName()+"/keys/default", ""))

	webuiPriv, webuiPub := newKeyPair(t)
	srv = startServer(t, Options{Orgs: []string{"acme"}, EnforceACL: true, WebUIKey: []byte(webuiPub)})
	mustStatus(t, webuiSignedWith(t, webuiPriv, srv.AdminName(), "DELETE", srv.URL()+"/users/"+srv.AdminName()+"/keys/default", ""), http.StatusOK)
}

// A key held under two names is in use under one of them, the first in name
// order on every backend; removing the other takes nothing from the actor.
func TestKeyInUseUnderTwoNames(t *testing.T) {
	srv := startServer(t, Options{Orgs: []string{"acme"}, EnforceACL: true})
	me := srv.URL() + "/users/mallory"
	key := []byte(createUser(t, srv, `{"name":"mallory"}`))
	mustStatus(t, signedAs(t, "mallory", key, "POST", me+"/keys", keyBody(t, "again", publicKeyOf(t, srv, me))), http.StatusCreated)

	wantKeyInUse(t, "delete under the first name", "again", signedAs(t, "mallory", key, "DELETE", me+"/keys/again", ""))
	mustStatus(t, signedAs(t, "mallory", key, "DELETE", me+"/keys/default", ""), http.StatusOK)
	wantKeyInUse(t, "delete the last name", "again", signedAs(t, "mallory", key, "DELETE", me+"/keys/again", ""))
}
