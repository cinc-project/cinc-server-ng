package server

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

// How a user authenticates is not the user's to change: erchef lets only the
// superuser send external_authentication_uid or
// recovery_authentication_enabled in an update (oc_chef_wm_named_user:auth_type).
func TestOnlySuperuserChangesExternalAuthentication(t *testing.T) {
	srv := startServer(t, Options{Orgs: []string{"acme"}, EnforceACL: true})
	u := srv.URL() + "/users"
	mallory := []byte(createUser(t, srv, `{"name":"mallory"}`))
	carol := []byte(createUser(t, srv, `{"name":"carol"}`))
	mustStatus(t, signed(t, srv, "PUT", srv.URL()+"/_cinc/server_admins/carol", ""), http.StatusCreated)

	// Baseline: both may update mallory.
	plain := validUserBody(t, `{"name":"mallory"}`)
	mustStatus(t, signedAs(t, "mallory", mallory, "PUT", u+"/mallory", plain), http.StatusOK)
	mustStatus(t, signedAs(t, "carol", carol, "PUT", u+"/mallory", plain), http.StatusOK)

	for _, field := range []string{
		`"external_authentication_uid":"alice-ldap"`,
		`"recovery_authentication_enabled":true`,
		`"recovery_authentication_enabled":false`,
	} {
		body := validUserBody(t, `{"name":"mallory",`+field+`}`)
		for who, req := range map[string]*http.Request{
			"the user":                  signedAs(t, "mallory", mallory, "PUT", u+"/mallory", body),
			"a server-admin":            signedAs(t, "carol", carol, "PUT", u+"/mallory", body),
			"the web UI, as the user":   webuiSignedAs(t, srv, "mallory", "PUT", u+"/mallory", body),
			"the user, renaming itself": signedAs(t, "mallory", mallory, "PUT", u+"/mallory", strings.Replace(body, `"name":"mallory"`, `"name":"mal2"`, 1)),
		} {
			code, got := statusBody(t, req)
			if code != http.StatusForbidden || strings.TrimSpace(got) != `{"error":["missing update permission"]}` {
				t.Errorf("%s sends %s = %d %s, want 403 missing update permission", who, field, code, got)
			}
		}
	}

	// The superuser may, and the user can still send back the record it reads.
	mustStatus(t, signed(t, srv, "PUT", u+"/mallory",
		validUserBody(t, `{"name":"mallory","external_authentication_uid":"mal-ldap"}`)), http.StatusOK)
	code, record := statusBody(t, signedAs(t, "mallory", mallory, "GET", u+"/mallory", ""))
	if code != http.StatusOK || !strings.Contains(record, "mal-ldap") {
		t.Fatalf("GET mallory = %d %s", code, record)
	}
	mustStatus(t, signedAs(t, "mallory", mallory, "PUT", u+"/mallory", record), http.StatusOK)
	mustStatus(t, signedAs(t, "mallory", mallory, "PUT", u+"/mallory",
		strings.Replace(record, "mal-ldap", "alice-ldap", 1)), http.StatusForbidden)
	mustStatus(t, signedAs(t, "mallory", mallory, "PUT", u+"/mallory",
		strings.Replace(record, `"mal-ldap"`, "null", 1)), http.StatusForbidden)
}

// Taking another user's address is refused at the server layer too, for a user
// updating itself, and a store that already holds an address twice still
// starts and authenticates both users.
func TestUserCannotTakeAnotherUsersEmail(t *testing.T) {
	srv := startServer(t, Options{Orgs: []string{"acme"}, EnforceACL: true})
	u := srv.URL() + "/users"
	mallory := []byte(createUser(t, srv, `{"name":"mallory"}`))
	createUser(t, srv, `{"name":"bob"}`)

	mustStatus(t, signedAs(t, "mallory", mallory, "PUT", u+"/mallory", validUserBody(t, `{"name":"mallory"}`)), http.StatusOK)
	code, body := statusBody(t, signedAs(t, "mallory", mallory, "PUT", u+"/mallory",
		validUserBody(t, `{"name":"mallory","email":"BOB@example.test"}`)))
	if code != http.StatusConflict || strings.TrimSpace(body) != `{"error":["User 'mallory' already exists"]}` {
		t.Errorf("take bob's email = %d %s, want erchef's 409", code, body)
	}
}

func TestServerStartsWithDuplicateEmails(t *testing.T) {
	opts := Options{Orgs: []string{"acme"}, EnforceACL: true, Storage: "sqlite", DB: filepath.Join(t.TempDir(), "x.db")}
	srv := startServer(t, opts)
	keys := map[string][]byte{}
	for _, n := range []string{"alice", "bob"} {
		keys[n] = []byte(createUser(t, srv, `{"name":"`+n+`"}`))
		raw, _, err := srv.store.Global().Get("users", n)
		if err != nil {
			t.Fatal(err)
		}
		doc := strings.Replace(string(raw), n+"@example.test", "shared@example.test", 1)
		if err := srv.store.Global().Put("users", n, []byte(doc)); err != nil {
			t.Fatal(err)
		}
	}
	stopServer(t, srv)

	srv = startServer(t, opts)
	for n, key := range keys {
		mustStatus(t, signedAs(t, n, key, "PUT", srv.URL()+"/users/"+n,
			validUserBody(t, `{"name":"`+n+`","email":"shared@example.test"}`)), http.StatusOK)
	}
}
