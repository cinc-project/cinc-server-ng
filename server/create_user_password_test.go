package server

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/api"
)

// A POST /users naming a user that already exists is refused with 409 and
// changes nothing: in particular not the existing user's password, or a
// server-admin could set the superuser's password (or anyone's) through a
// create it is refused, then log in as that user through authenticate_user.
func TestCreateExistingUserKeepsPassword(t *testing.T) {
	for _, backend := range []string{"memory", "sqlite"} {
		t.Run(backend, func(t *testing.T) {
			opts := Options{Orgs: []string{"acme"}, EnforceACL: true}
			if backend == "sqlite" {
				opts.Storage, opts.DB = "sqlite", filepath.Join(t.TempDir(), "x.db")
			}
			srv := startServer(t, opts)
			u := srv.URL()
			alice := []byte(createUser(t, srv, `{"name":"alice"}`))
			createUser(t, srv, `{"name":"bob","password":"bob-old-pw"}`)
			if code, body := doBody(t, signed(t, srv, "PUT", u+"/_cinc/server_admins/alice", "")); code != http.StatusCreated {
				t.Fatalf("add alice to server-admins = %d: %s", code, body)
			}
			login := func(name, pw string) int {
				return statusOf(t, signed(t, srv, "POST", u+"/authenticate_user",
					`{"username":"`+name+`","password":"`+pw+`"}`))
			}

			// Nobody may log in as the superuser, so its password is looked
			// for where it would be stored.
			superuserHasPassword := func() bool {
				_, ok, err := srv.store.Global().Get(api.PasswordsCollection, "pivotal")
				if err != nil {
					t.Fatal(err)
				}
				return ok
			}

			// Baseline: bob logs in with his own password only, and the
			// superuser has no password.
			if got := login("bob", "bob-old-pw"); got != http.StatusOK {
				t.Fatalf("baseline: bob with his password = %d, want 200", got)
			}
			if got := login("bob", "taken-pw"); got != http.StatusUnauthorized {
				t.Fatalf("baseline: bob with another password = %d, want 401", got)
			}
			if superuserHasPassword() {
				t.Fatal("baseline: the superuser has a password")
			}

			for _, name := range []string{"bob", "pivotal"} {
				code, body := doBody(t, signedAs(t, "alice", alice, "POST", u+"/users",
					validUserBody(t, `{"name":"`+name+`","password":"taken-pw"}`)))
				if code != http.StatusConflict {
					t.Fatalf("server-admin POST /users %s = %d: %s, want 409", name, code, body)
				}
				if want := `{"error":["Username or email address already in use."]}`; strings.TrimSpace(body) != want {
					t.Errorf("POST /users %s 409 body = %s, want %s", name, body, want)
				}
			}
			if got := login("bob", "taken-pw"); got != http.StatusUnauthorized {
				t.Errorf("bob with the password from a refused create = %d, want 401", got)
			}
			if superuserHasPassword() {
				t.Error("a refused create gave the superuser a password")
			}
			if got := login("bob", "bob-old-pw"); got != http.StatusOK {
				t.Errorf("bob with his own password after the refused create = %d, want 200", got)
			}
		})
	}
}
