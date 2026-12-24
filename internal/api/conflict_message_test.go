package api

import (
	"net/http"
	"strings"
	"testing"
)

// Each resource words its 409 its own way (conflict_message/1), and a key's and
// an organization's error is a string rather than a list.
func TestConflictMessages(t *testing.T) {
	srv, _ := newTestAPI(t)
	const org = "/organizations/acme"
	do(t, "POST", srv.URL+org+"/data", `{"name":"bag"}`)
	do(t, "POST", srv.URL+org+"/clients", `{"name":"keyed"}`)
	for _, tc := range []struct{ path, body, want string }{
		{org + "/nodes", `{"name":"x"}`, `["Node already exists"]`},
		{org + "/roles", `{"name":"x"}`, `["Role already exists"]`},
		{org + "/environments", `{"name":"x"}`, `["Environment already exists"]`},
		{org + "/clients", `{"name":"x"}`, `["Client already exists"]`},
		{org + "/groups", `{"groupname":"x"}`, `["Group already exists"]`},
		{org + "/data", `{"name":"x"}`, `["Data bag already exists"]`},
		{org + "/data/bag", `{"id":"x"}`, `["Data Bag Item 'x' already exists in Data Bag 'bag'."]`},
		{org + "/clients/keyed/keys", `{"name":"x","create_key":true,"expiration_date":"infinity"}`,
			`"a key with the name 'x' already exists for this actor."`},
		{"/organizations", `{"name":"x","full_name":"X"}`, `"Organization already exists"`},
	} {
		if resp, body := do(t, "POST", srv.URL+tc.path, tc.body); resp.StatusCode != http.StatusCreated {
			t.Fatalf("POST %s = %d %s", tc.path, resp.StatusCode, body)
		}
		resp, body := do(t, "POST", srv.URL+tc.path, tc.body)
		if want := `{"error":` + tc.want + `}`; resp.StatusCode != http.StatusConflict || strings.TrimSpace(body) != want {
			t.Errorf("second POST %s = %d %s, want 409 %s", tc.path, resp.StatusCode, body, want)
		}
	}
}
