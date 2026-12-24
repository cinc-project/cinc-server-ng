package api

import (
	"net/http"
	"strings"
	"testing"
)

// erchef's client_spec and user_spec fix the types of the fields they know, so
// a "validator": "true" is refused rather than stored as a client that is not
// a validator.
func TestActorFieldTypes(t *testing.T) {
	srv, _ := newTestAPI(t)
	clients := srv.URL + "/organizations/acme/clients"
	users := srv.URL + "/users"
	const user = `"username":"u1","display_name":"U","email":"u1@example.test","password":"secret1"`
	mustStatus(t, "POST", clients, `{"name":"web"}`, http.StatusCreated)
	mustStatus(t, "POST", users, `{`+user+`}`, http.StatusCreated)

	for _, tc := range []struct{ version, method, url, body, want string }{
		{"1", "POST", clients, `{"name":"c","validator":"true"}`, "Field 'validator' invalid"},
		{"1", "POST", clients, `{"name":"c","validator":null}`, "Field 'validator' invalid"},
		{"1", "POST", clients, `{"name":"c","public_key":7}`, "Field 'public_key' invalid"},
		{"0", "POST", clients, `{"name":"c","private_key":"x"}`, "Field 'private_key' invalid"},
		{"1", "POST", clients, `{"name":"a","clientname":"b"}`, "name and clientname must match"},
		{"1", "POST", clients, `{"validator":false}`, "Field 'name' missing"},
		{"1", "POST", clients, `{"username":"c"}`, "Field 'name' missing"},
		{"1", "PUT", clients + "/web", `{"name":"web","validator":1}`, "Field 'validator' invalid"},
		{"1", "PUT", clients + "/none", `{"name":"none","validator":1}`, "Field 'validator' invalid"},
		{"0", "PUT", clients + "/web", `{"name":"web","private_key":"x"}`, "Field 'private_key' invalid"},
		{"1", "POST", users, `{` + user + `,"first_name":7}`, "Field 'first_name' invalid"},
		{"1", "POST", users, `{` + user + `,"external_authentication_uid":{}}`, "Field 'external_authentication_uid' invalid"},
		{"1", "PUT", users + "/u1", `{` + user + `,"country":[]}`, "Field 'country' invalid"},
		{"1", "PUT", users + "/u1", `{` + user + `,"recovery_authentication_enabled":"yes"}`, "Field 'recovery_authentication_enabled' invalid"},
	} {
		resp, body := doAt(t, tc.version, tc.method, tc.url, tc.body)
		if want := `{"error":["` + tc.want + `"]}`; resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != want {
			t.Errorf("v%s %s %s = %d %s, want 400 %s", tc.version, tc.method, tc.body, resp.StatusCode, body, want)
		}
	}

	// What clients do send still works: a v0 body with a null key, and a client
	// that names itself only as clientname.
	for _, tc := range []struct{ version, body string }{
		{"0", `{"name":"old","public_key":null,"validator":false,"admin":false}`},
		{"1", `{"clientname":"alias","create_key":true}`},
	} {
		if resp, body := doAt(t, tc.version, "POST", clients, tc.body); resp.StatusCode != http.StatusCreated {
			t.Errorf("v%s POST %s = %d %s", tc.version, tc.body, resp.StatusCode, body)
		}
	}
	mustStatus(t, "GET", clients+"/alias", "", http.StatusOK)
}
