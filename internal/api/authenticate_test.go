package api

import (
	"strings"
	"testing"
)

func TestAuthenticateUser(t *testing.T) {
	srv, _ := newTestAPI(t)

	// Create a global user with a password.
	resp, body := do(t, "POST", srv.URL+"/users", userBody(`{"name":"alice","password":"s3cret"}`))
	if resp.StatusCode != 201 {
		t.Fatalf("create user = %d: %s", resp.StatusCode, body)
	}

	// The password is never echoed back when the user is read.
	_, body = do(t, "GET", srv.URL+"/users/alice", "")
	if strings.Contains(body, "password") || strings.Contains(body, "s3cret") {
		t.Fatalf("user record leaked password: %s", body)
	}

	// Correct password authenticates.
	resp, body = do(t, "POST", srv.URL+"/authenticate_user", `{"name":"alice","password":"s3cret"}`)
	if resp.StatusCode != 200 {
		t.Fatalf("authenticate (correct) = %d: %s", resp.StatusCode, body)
	}

	// Wrong password is rejected.
	resp, _ = do(t, "POST", srv.URL+"/authenticate_user", `{"name":"alice","password":"nope"}`)
	if resp.StatusCode != 401 {
		t.Fatalf("authenticate (wrong) = %d, want 401", resp.StatusCode)
	}

	// Unknown user is rejected.
	resp, _ = do(t, "POST", srv.URL+"/authenticate_user", `{"name":"ghost","password":"x"}`)
	if resp.StatusCode != 401 {
		t.Fatalf("authenticate (unknown) = %d, want 401", resp.StatusCode)
	}
}

// TestAuthenticateUserByUsername covers the real chef-client/knife request
// shape, which sends the identity under "username" (not "name"). Valid
// credentials must authenticate; a wrong password is still rejected.
func TestAuthenticateUserByUsername(t *testing.T) {
	srv, _ := newTestAPI(t)

	do(t, "POST", srv.URL+"/users", userBody(`{"name":"carol","password":"p@ss-w0rd"}`))

	resp, body := do(t, "POST", srv.URL+"/authenticate_user", `{"username":"carol","password":"p@ss-w0rd"}`)
	if resp.StatusCode != 200 {
		t.Fatalf("authenticate by username (correct) = %d: %s", resp.StatusCode, body)
	}

	resp, _ = do(t, "POST", srv.URL+"/authenticate_user", `{"username":"carol","password":"wrong"}`)
	if resp.StatusCode != 401 {
		t.Fatalf("authenticate by username (wrong) = %d, want 401", resp.StatusCode)
	}
}

// Every failed login derives one PBKDF2 key at the current cost, whether the
// user exists with a password, exists without one, or does not exist, so the
// response time does not say which usernames are real.
func TestAuthenticateUserHashesForEveryName(t *testing.T) {
	srv, st := newTestAPI(t)
	do(t, "POST", srv.URL+"/users", userBody(`{"name":"alice","password":"s3cret"}`))
	if err := st.Global().Put("users", "nopass", []byte(`{"username":"nopass"}`)); err != nil {
		t.Fatal(err)
	}

	var iters []int
	prev := derivePasswordKey
	derivePasswordKey = func(password string, salt []byte, iter, keyLen int) ([]byte, error) {
		iters = append(iters, iter)
		return prev(password, salt, iter, keyLen)
	}
	t.Cleanup(func() { derivePasswordKey = prev })

	for _, name := range []string{"alice", "nopass", "ghost"} {
		iters = nil
		resp, body := do(t, "POST", srv.URL+"/authenticate_user", `{"username":"`+name+`","password":"wrong"}`)
		if resp.StatusCode != 401 {
			t.Fatalf("%s: authenticate = %d, want 401: %s", name, resp.StatusCode, body)
		}
		if !strings.Contains(body, "Failed to authenticate: Username and password incorrect") {
			t.Fatalf("%s: body = %s", name, body)
		}
		if len(iters) != 1 || iters[0] != passwordIterations() {
			t.Fatalf("%s: derived keys at %v iterations, want one at %d", name, iters, passwordIterations())
		}
	}
}

// authenticate_user answers with the fields erchef does, and nothing else of
// the stored record (oc_chef_wm_authenticate_user:user_json,
// chef_user:assemble_user_ejson).
func TestAuthenticateUserResponseFields(t *testing.T) {
	srv, st := newTestAPI(t)
	do(t, "POST", srv.URL+"/users", userBody(`{"name":"alice","password":"s3cret","first_name":"Alice","city":"Seattle",
		"external_authentication_uid":"alice-ldap","admin":true,"note":"private"}`))
	do(t, "POST", srv.URL+"/users", `{"username":"ext","display_name":"Ext","password":"s3cret","external_authentication_uid":"ext"}`)
	if raw, _, _ := st.Global().Get("users", "alice"); !strings.Contains(string(raw), "public_key") || !strings.Contains(string(raw), "private") {
		t.Fatalf("stored alice = %s, want a public_key and the extra field", raw)
	}
	for name, want := range map[string]string{
		"alice": `{"status":"linked","user":{"city":"Seattle","display_name":"User alice","email":"alice@example.test","first_name":"Alice","username":"alice"}}`,
		"ext":   `{"status":"linked","user":{"display_name":"Ext","email":"","username":"ext"}}`,
	} {
		for _, version := range []string{"0", "1"} {
			resp, body := doAt(t, version, "POST", srv.URL+"/authenticate_user", `{"username":"`+name+`","password":"s3cret"}`)
			if resp.StatusCode != 200 || strings.TrimSpace(body) != want {
				t.Errorf("authenticate %s at v%s = %d %s, want %s", name, version, resp.StatusCode, body, want)
			}
		}
	}
}

// A request without both a name and a password is malformed, not a failed
// login.
func TestAuthenticateUserMalformed(t *testing.T) {
	srv, _ := newTestAPI(t)
	do(t, "POST", srv.URL+"/users", userBody(`{"name":"alice","password":"s3cret"}`))
	for _, body := range []string{
		``, `{}`, `null`, `[]`, `{"username":"alice"}`, `{"username":"alice","password":""}`, `{"username":"alice","password":null}`,
		`{"username":"alice","password":7}`, `{"password":"s3cret"}`, `{"username":"","password":"s3cret"}`,
	} {
		resp, got := do(t, "POST", srv.URL+"/authenticate_user", body)
		if resp.StatusCode != 400 || strings.TrimSpace(got) != `{"error":["invalid user authentication request"]}` {
			t.Errorf("body %q = %d %s, want 400 invalid user authentication request", body, resp.StatusCode, got)
		}
	}
	if resp, _ := do(t, "POST", srv.URL+"/authenticate_user", `{"username":`); resp.StatusCode != 400 {
		t.Errorf("truncated JSON = %d, want 400", resp.StatusCode)
	}
}
