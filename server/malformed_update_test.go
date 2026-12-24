package server

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

// erchef parses a PUT's body before it looks the object up, so a malformed one
// is a 400 whether or not the object is there. A well-formed one to a missing
// object is still the 404.
func TestMalformedUpdateOfMissingObject(t *testing.T) {
	for _, enforce := range []bool{false, true} {
		srv := startServer(t, Options{Orgs: []string{"acme"}, EnforceACL: enforce})
		org := srv.URL() + "/organizations/acme"
		// An ordinary client: the superuser bypasses the authorization layer,
		// which is what finds the object missing under enforcement.
		key := createClientAndKey(t, srv, org, "web")
		mustStatus(t, signed(t, srv, "POST", org+"/data", `{"name":"bag"}`), http.StatusCreated)
		for _, tc := range []struct {
			path, body string
			status     int
			want       string
		}{
			{"/nodes/none", `{"name":"none","run_list":7}`, 400, "Field 'run_list' is not a valid run list"},
			{"/nodes/none", `{"name":"other"}`, 400, "Node name mismatch."},
			{"/nodes/none", `{"name":"none"}`, 404, "node 'none' not found"},
			{"/roles/none", `{`, 400, "invalid JSON body"},
			{"/roles/none", `{"name":"none"}`, 404, "Cannot load role none"},
			{"/environments/none", `{"name":"none","cookbook_versions":[]}`, 400, "Field 'cookbook_versions' is not a hash"},
			{"/environments/none", `{"name":"none"}`, 404, "Cannot load environment none"},
			{"/clients/none", `{"name":"a","clientname":"b"}`, 400, "name and clientname must match"},
			{"/clients/none", `{"name":"none"}`, 404, "Cannot load client none"},
			{"/data/bag/none", `{"id":"other"}`, 400, "DataBagItem name mismatch."},
			{"/data/bag/none", `{"id":"none"}`, 404, "Cannot load data bag item none for data bag bag"},
		} {
			if enforce && strings.HasPrefix(tc.path, "/data/") {
				continue // items share the bag's ACL, which gives a client no update
			}
			resp, err := http.DefaultClient.Do(signedAs(t, "web", key, "PUT", org+tc.path, tc.body))
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if want := `{"error":["` + tc.want + `"]}`; resp.StatusCode != tc.status || strings.TrimSpace(string(b)) != want {
				t.Errorf("enforce=%v PUT %s %s = %d %s, want %d %s", enforce, tc.path, tc.body, resp.StatusCode, b, tc.status, want)
			}
		}
	}
}
