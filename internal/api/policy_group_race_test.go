package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
)

// Policies pushed to one group at the same time, as parallel CI jobs do, are
// all deployed: erchef stores a row per group and policy, where this server
// keeps them in one group document.
func TestConcurrentPolicyGroupPushesAreAllKept(t *testing.T) {
	srv, _ := newTestAPI(t)
	base := srv.URL + "/organizations/acme"
	const pushes = 6
	for round := range 40 {
		group := fmt.Sprintf("%s/policy_groups/g%d", base, round)
		each := func(method string) {
			var wg sync.WaitGroup
			for p := range pushes {
				wg.Go(func() {
					name, body := fmt.Sprintf("app%d", p), ""
					if method == "PUT" {
						body = fmt.Sprintf(`{"revision_id":"%s","name":"%s","run_list":["recipe[a::b]"],"cookbook_locks":{}}`, strings.Repeat("a", 40), name)
					}
					if resp, got := do(t, method, group+"/policies/"+name, body); resp.StatusCode/100 != 2 {
						t.Errorf("%s %s = %d %s", method, name, resp.StatusCode, got)
					}
				})
			}
			wg.Wait()
		}
		deployed := func() int {
			_, body := do(t, "GET", group, "")
			var g struct {
				Policies map[string]any `json:"policies"`
			}
			if err := json.Unmarshal([]byte(body), &g); err != nil {
				t.Fatal(err)
			}
			return len(g.Policies)
		}
		each("PUT")
		if n := deployed(); n != pushes {
			t.Fatalf("round %d: %d of %d acknowledged pushes are deployed", round, n, pushes)
		}
		each("DELETE")
		if n := deployed(); n != 0 {
			t.Fatalf("round %d: %d policies still deployed after every removal was acknowledged", round, n)
		}
	}
}
