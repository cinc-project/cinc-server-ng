package api

import (
	"net/http"
	"strings"
	"testing"
)

// TestRoleRunListForEnvironment holds both routes to a role's run list in an
// environment to chef_wm_environment_roles: the role and then the environment
// must exist, _default always does and reads run_list, and an environment the
// role has no env_run_lists entry for answers null, not the base run list.
func TestRoleRunListForEnvironment(t *testing.T) {
	srv, _ := newTestAPI(t)
	base := srv.URL + "/organizations/acme"
	for _, env := range []string{"prod", "empty", "other"} {
		mustDo(t, "POST", base+"/environments", `{"name":"`+env+`"}`, http.StatusCreated)
	}
	mustDo(t, "POST", base+"/roles",
		`{"name":"web","run_list":["base"],"env_run_lists":{"prod":["a"],"empty":[],"gone":["b"]}}`, http.StatusCreated)

	for _, c := range []struct {
		role, env string
		status    int
		want      string
	}{
		{"web", "prod", 200, `{"run_list":["recipe[a]"]}`},
		{"web", "empty", 200, `{"run_list":[]}`},
		{"web", "other", 200, `{"run_list":null}`},
		{"web", "_default", 200, `{"run_list":["recipe[base]"]}`},
		{"web", "nope", 404, `{"error":["Cannot load environment nope"]}`},
		{"web", "gone", 404, `{"error":["Cannot load environment gone"]}`},
		{"nope", "prod", 404, `{"error":["Cannot load role nope"]}`},
		{"nope", "gone", 404, `{"error":["Cannot load role nope"]}`},
	} {
		for _, path := range []string{
			"/roles/" + c.role + "/environments/" + c.env,
			"/environments/" + c.env + "/roles/" + c.role,
		} {
			resp, body := do(t, "GET", base+path, "")
			if resp.StatusCode != c.status || strings.TrimSpace(body) != c.want {
				t.Errorf("GET %s = %d %s, want %d %s", path, resp.StatusCode, strings.TrimSpace(body), c.status, c.want)
			}
		}
	}
}
