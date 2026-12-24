package api

import (
	"encoding/json"
	"testing"
)

// At API v0 a create answers with the generated private key at the top level,
// where chef-client's registration (which pins v0) reads it, and a client's
// with its public key too, generated or not (chef_wm_clients and
// oc_chef_wm_users finalize_create_body). From v1 on they are under chef_key
// only.
func TestActorCreateKeyFieldsAtV0(t *testing.T) {
	srv, _ := newTestAPI(t)
	clients, users := srv.URL+"/organizations/acme/clients", srv.URL+"/users"
	own, ownJSON := testPublicKeyJSON(t)

	for _, tc := range []struct {
		name, version, url, body string
		private, public          bool
	}{
		{"client, no version", "", clients, `{"name":"c1"}`, true, true},
		{"client, v0", "0", clients, `{"name":"c2"}`, true, true},
		{"client, v0, own key", "0", clients, `{"name":"c3","public_key":` + ownJSON + `}`, false, true},
		{"client, v1", "1", clients, `{"name":"c4","create_key":true}`, false, false},
		{"user, v0", "0", users, userBody(`{"name":"u1"}`), true, false},
		{"user, v0, own key", "0", users, userBody(`{"name":"u2","public_key":` + ownJSON + `}`), false, false},
		{"user, v1", "1", users, userBody(`{"name":"u3","create_key":true}`), false, false},
	} {
		resp, body := doAt(t, tc.version, "POST", tc.url, tc.body)
		if resp.StatusCode != 201 {
			t.Errorf("%s: create = %d %s", tc.name, resp.StatusCode, body)
			continue
		}
		var out struct {
			Private string `json:"private_key"`
			Public  string `json:"public_key"`
			ChefKey struct {
				Private string `json:"private_key"`
				Public  string `json:"public_key"`
			} `json:"chef_key"`
		}
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatal(err)
		}
		if (out.Private != "") != tc.private || (out.Public != "") != tc.public {
			t.Errorf("%s: private_key %v, public_key %v; want %v, %v", tc.name, out.Private != "", out.Public != "", tc.private, tc.public)
		}
		if tc.private && out.Private != out.ChefKey.Private {
			t.Errorf("%s: private_key is not the generated key", tc.name)
		}
		if want := out.ChefKey.Public; tc.public && want == "" && out.Public != own || tc.public && want != "" && out.Public != want {
			t.Errorf("%s: public_key = %q", tc.name, out.Public)
		}
	}
}
