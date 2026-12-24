package api

import (
	"net/http"
	"strings"
	"testing"
)

// When an environment excludes every version of every cookbook, erchef lists
// each cookbook with no versions; while any survives, the others are left out.
// A cookbook asked for by name is listed with none rather than missing.
func TestEnvironmentExcludingEveryVersion(t *testing.T) {
	srv, _ := newTestAPI(t)
	org := srv.URL + "/organizations/acme"
	for _, name := range []string{"one", "two"} {
		mustStatus(t, "PUT", org+"/cookbooks/"+name+"/1.0.0", cookbookChecksumManifest(name, "1.0.0"), http.StatusCreated)
	}
	mustStatus(t, "POST", org+"/environments", `{"name":"none","cookbook_versions":{"one":"= 9.0.0","two":"= 9.0.0"}}`, http.StatusCreated)
	mustStatus(t, "POST", org+"/environments", `{"name":"some","cookbook_versions":{"one":"= 9.0.0"}}`, http.StatusCreated)
	empty := func(name string) string {
		return `"` + name + `":{"url":"` + org + `/cookbooks/` + name + `","versions":[]}`
	}
	for _, tc := range []struct{ path, want string }{
		{"/environments/none/cookbooks", `{` + empty("one") + `,` + empty("two") + `}`},
		{"/environments/some/cookbooks", `{"two":{"url":"` + org + `/cookbooks/two","versions":[{"url":"` + org + `/cookbooks/two/1.0.0","version":"1.0.0"}]}}`},
		{"/environments/some/cookbooks/one", `{` + empty("one") + `}`},
	} {
		resp, body := do(t, "GET", org+tc.path, "")
		if resp.StatusCode != http.StatusOK || strings.TrimSpace(body) != tc.want {
			t.Errorf("GET %s = %d %s, want %s", tc.path, resp.StatusCode, body, tc.want)
		}
	}
	mustStatus(t, "GET", org+"/environments/some/cookbooks/three", "", http.StatusNotFound)
	mustStatus(t, "GET", org+"/environments/none/recipes", "", http.StatusOK)
}

// The depsolver's run list is held to the rules of a node's, before the
// environment is looked up.
func TestDepsolverRunListValidation(t *testing.T) {
	srv, _ := newTestAPI(t)
	org := srv.URL + "/organizations/acme"
	const invalid = `{"error":["Field 'run_list' is not a valid run list"]}`
	for _, tc := range []struct {
		env, body string
		status    int
		want      string
	}{
		{"_default", `{"run_list":"cb"}`, 400, invalid},
		{"_default", `{"run_list":[12]}`, 400, invalid},
		{"_default", `{"run_list":null}`, 400, invalid},
		{"_default", `{"run_list":["cb@one"]}`, 400, invalid},
		{"_default", `{"run_list":["recipe[cb"]}`, 400, invalid},
		{"absent", `{"run_list":[12]}`, 400, invalid},
		{"absent", `{"run_list":[]}`, 404, `{"error":["Cannot find environment absent"]}`},
		{"_default", `{"run_list":`, 400, `{"error":["invalid JSON body"]}`},
		{"_default", `{"run_list":[]}`, 200, `{}`},
		{"_default", `{}`, 200, `{}`},
	} {
		resp, body := do(t, "POST", org+"/environments/"+tc.env+"/cookbook_versions", tc.body)
		if resp.StatusCode != tc.status || strings.TrimSpace(body) != tc.want {
			t.Errorf("%s %s = %d %s, want %d %s", tc.env, tc.body, resp.StatusCode, body, tc.status, tc.want)
		}
	}
}
