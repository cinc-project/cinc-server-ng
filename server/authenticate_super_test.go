package server

import (
	"encoding/json"
	"io"
	"net/http"
	"testing"
)

// TestAuthenticateUserSuperuserOnly verifies that POST /authenticate_user is
// restricted to the superuser. The bootstrap admin can validate a user's
// password, but a request signed by an ordinary (non-admin) user is forbidden.
func TestAuthenticateUserSuperuserOnly(t *testing.T) {
	srv := startServer(t, Options{})

	// As the admin, create a global user with a password and capture the
	// generated private key so we can sign requests as that user.
	resp, err := http.DefaultClient.Do(signed(t, srv, "POST", srv.URL()+"/users",
		withCreateKey(t, validUserBody(t, `{"name":"bob","password":"b0b-pw"}`))))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create user = %d: %s", resp.StatusCode, raw)
	}
	var created struct {
		ChefKey struct {
			PrivateKey string `json:"private_key"`
		} `json:"chef_key"`
	}
	json.Unmarshal(raw, &created)
	if created.ChefKey.PrivateKey == "" {
		t.Fatalf("create user returned no private key: %s", raw)
	}

	// The superuser authenticates the user with the correct password.
	resp, err = http.DefaultClient.Do(signed(t, srv, "POST", srv.URL()+"/authenticate_user",
		`{"username":"bob","password":"b0b-pw"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin authenticate = %d, want 200", resp.StatusCode)
	}

	// A non-admin caller (bob signing for himself) is forbidden.
	resp, err = http.DefaultClient.Do(signedAs(t, "bob", []byte(created.ChefKey.PrivateKey),
		"POST", srv.URL()+"/authenticate_user", `{"username":"bob","password":"b0b-pw"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("non-admin authenticate = %d, want 403", resp.StatusCode)
	}
}

// The bootstrap superuser cannot be logged in as, whoever asks and whatever the
// password (oc_chef_wm_authenticate_user:auth_info), and a caller that may not
// use the endpoint gets the same answer for every name.
func TestAuthenticateUserRefusesSuperuser(t *testing.T) {
	srv := startServer(t, Options{Orgs: []string{"acme"}, EnforceACL: true})
	u := srv.URL() + "/authenticate_user"
	bob := []byte(createUser(t, srv, `{"name":"bob"}`))
	mustStatus(t, signed(t, srv, "PUT", srv.URL()+"/users/pivotal",
		validUserBody(t, `{"name":"pivotal","password":"pw-123456","admin":true}`)), http.StatusOK)
	login := func(name string) string { return `{"username":"` + name + `","password":"pw-123456"}` }

	mustStatus(t, signed(t, srv, "POST", u, login("bob")), http.StatusOK)
	for what, req := range map[string]*http.Request{
		"superuser logs in pivotal": signed(t, srv, "POST", u, login("pivotal")),
		"web UI logs in pivotal":    webuiSignedAs(t, srv, "bob", "POST", u, login("pivotal")),
		"bob logs in pivotal":       signedAs(t, "bob", bob, "POST", u, login("pivotal")),
		"bob logs in himself":       signedAs(t, "bob", bob, "POST", u, login("bob")),
		"bob logs in nobody":        signedAs(t, "bob", bob, "POST", u, login("ghost")),
	} {
		code, body := statusBody(t, req)
		if code != http.StatusForbidden || body != `{"error":["missing create permission"]}`+"\n" {
			t.Errorf("%s = %d %s, want 403 missing create permission", what, code, body)
		}
	}

	// A user granted the superuser flag, which erchef has no counterpart
	// for, still logs in.
	mustStatus(t, signed(t, srv, "PUT", srv.URL()+"/users/bob", validUserBody(t, `{"name":"bob","admin":true}`)), http.StatusOK)
	mustStatus(t, signed(t, srv, "POST", u, login("bob")), http.StatusOK)
}
