package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

func seedCookbookDeps(t *testing.T, base, name, version, deps string) {
	t.Helper()
	body := fmt.Sprintf(`{"name":"%[1]s-%[2]s","cookbook_name":"%[1]s","version":"%[2]s","json_class":"Chef::CookbookVersion","chef_type":"cookbook_version","frozen?":false,"all_files":[],`+
		`"metadata":{"name":"%[1]s","version":"%[2]s","dependencies":%[3]s,"attributes":{"a":{}},"long_description":"long"}}`, name, version, deps)
	if resp, got := doAt(t, "2", "PUT", base+"/cookbooks/"+name+"/"+version, body); resp.StatusCode != http.StatusCreated {
		t.Fatalf("seed %s %s = %d: %s", name, version, resp.StatusCode, got)
	}
}

// A solution honors the version constraints cookbooks put on each other, not
// only the environment's, and falls back to an older version when the newest
// cannot be used.
func TestDepsolverHonorsDependencyConstraints(t *testing.T) {
	srv, _ := newTestAPI(t)
	base := srv.URL + "/organizations/acme"
	for _, c := range [][3]string{
		{"lib", "1.5.0", `{}`},
		{"lib", "2.0.0", `{}`},
		{"app", "1.0.0", `{"lib":"~> 1.0"}`},
		{"new", "1.0.0", `{"lib":">= 2.0.0"}`},
		{"flex", "1.0.0", `{"lib":">= 1.0.0"}`},
		{"flex", "2.0.0", `{"lib":"> 9.0.0"}`},
		{"strict", "1.0.0", `{"lib":"> 9.0.0"}`},
		{"orphan", "1.0.0", `{"nope":">= 0.0.0"}`},
		{"loop1", "1.0.0", `{"loop2":"= 1.0.0"}`},
		{"loop2", "1.0.0", `{"loop1":">= 1.0.0"}`},
	} {
		seedCookbookDeps(t, base, c[0], c[1], c[2])
	}
	solve := base + "/environments/_default/cookbook_versions"

	for runList, want := range map[string]map[string]string{
		`["app"]`:           {"app": "1.0.0", "lib": "1.5.0"},
		`["lib","app"]`:     {"app": "1.0.0", "lib": "1.5.0"},
		`["new"]`:           {"new": "1.0.0", "lib": "2.0.0"},
		`["flex"]`:          {"flex": "1.0.0", "lib": "2.0.0"},
		`["flex","app"]`:    {"flex": "1.0.0", "app": "1.0.0", "lib": "1.5.0"},
		`["loop1"]`:         {"loop1": "1.0.0", "loop2": "1.0.0"},
		`["lib@1.5","app"]`: {"app": "1.0.0", "lib": "1.5.0"},
	} {
		resp, body := doAt(t, "2", "POST", solve, `{"run_list":`+runList+`}`)
		var solved map[string]struct {
			Version  string         `json:"version"`
			Metadata map[string]any `json:"metadata"`
		}
		if err := json.Unmarshal([]byte(body), &solved); err != nil || resp.StatusCode != 200 {
			t.Errorf("%s = %d: %s", runList, resp.StatusCode, body)
			continue
		}
		got := map[string]string{}
		for name, cb := range solved {
			got[name] = cb.Version
			// minimal_cookbook_ejson leaves these two out.
			for _, field := range []string{"attributes", "long_description"} {
				if _, ok := cb.Metadata[field]; ok {
					t.Errorf("%s: %s carries metadata.%s", runList, name, field)
				}
			}
			if _, ok := cb.Metadata["dependencies"]; !ok {
				t.Errorf("%s: %s lost metadata.dependencies", runList, name)
			}
		}
		if !maps.Equal(got, want) {
			t.Errorf("%s solved to %v, want %v", runList, got, want)
		}
	}

	// The bodies oc-chef-pedant's depsolver_spec asserts.
	for runList, want := range map[string]string{
		`["strict"]`: `{"error":[{"message":"Unable to satisfy constraints on package lib due to solution constraint (strict >= 0.0.0). ` +
			`Solution constraints that may result in a constraint on lib: [(strict = 1.0.0) -> (lib > 9.0.0)]",` +
			`"unsatisfiable_run_list_item":"(strict >= 0.0.0)","non_existent_cookbooks":[],"most_constrained_cookbooks":["lib = 2.0.0 -> []"]}]}`,
		`["lib","orphan"]`: `{"error":[{"message":"Unable to satisfy constraints on package nope, which does not exist, due to solution constraint (orphan >= 0.0.0). ` +
			`Solution constraints that may result in a constraint on nope: [(orphan = 1.0.0) -> (nope >= 0.0.0)]",` +
			`"unsatisfiable_run_list_item":"(orphan >= 0.0.0)","non_existent_cookbooks":["nope"],"most_constrained_cookbooks":[]}]}`,
	} {
		resp, body := doAt(t, "2", "POST", solve, `{"run_list":`+runList+`}`)
		if resp.StatusCode != http.StatusPreconditionFailed {
			t.Errorf("%s = %d, want 412: %s", runList, resp.StatusCode, body)
		}
		// The encoder escapes ">", which JSON readers undo.
		if got := strings.ReplaceAll(strings.TrimSpace(body), `\u003e`, ">"); got != want {
			t.Errorf("%s body =\n  %s\nwant\n  %s", runList, got, want)
		}
	}
	for _, runList := range []string{`["app","new"]`, `["lib@1.5.0","lib@2.0.0"]`} {
		if resp, body := doAt(t, "2", "POST", solve, `{"run_list":`+runList+`}`); resp.StatusCode != http.StatusPreconditionFailed {
			t.Errorf("%s = %d, want 412: %s", runList, resp.StatusCode, body)
		}
	}
}

type depGraph map[string]map[string][]cookbookDep

func (g depGraph) solver() *depSolver {
	versions := map[string][]string{}
	for name, vs := range g {
		versions[name] = slices.SortedFunc(maps.Keys(vs), func(a, b string) int { return compareVersions(b, a) })
	}
	return &depSolver{
		ctx: context.Background(), deadline: time.Now().Add(time.Minute), versions: versions,
		deps: func(name, version string) ([]cookbookDep, error) { return g[name][version], nil },
	}
}

// valid reports whether chosen meets items and every constraint in it.
func (g depGraph) valid(items []depsolverItem, chosen map[string]string) bool {
	for _, it := range items {
		if v, ok := chosen[it.cookbook]; !ok || (it.version != "" && v != it.version) {
			return false
		}
	}
	for name, version := range chosen {
		for _, dep := range g[name][version] {
			if v, ok := chosen[dep.name]; !ok || !dep.constraint.allows(parseVersion(v)) {
				return false
			}
		}
	}
	return true
}

// solvable tries every assignment of a version, or none, to every cookbook.
func (g depGraph) solvable(items []depsolverItem) bool {
	names := slices.Sorted(maps.Keys(g))
	chosen := map[string]string{}
	var try func(i int) bool
	try = func(i int) bool {
		if i == len(names) {
			return g.valid(items, chosen)
		}
		if try(i + 1) {
			return true
		}
		for v := range g[names[i]] {
			chosen[names[i]] = v
			if try(i + 1) {
				return true
			}
			delete(chosen, names[i])
		}
		return false
	}
	return try(0)
}

// The solver skips choices it judges irrelevant to a failure, so check it
// against exhaustive search: a solution it returns is valid, and it finds one
// exactly when there is one.
func TestDepsolverAgreesWithExhaustiveSearch(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	solvable := 0
	const rounds = 4000
	for round := range rounds {
		g := depGraph{}
		for c := range 5 {
			vs := map[string][]cookbookDep{}
			for v := range 1 + rng.Intn(3) {
				var deps []cookbookDep
				for d := range 5 {
					if d != c && rng.Intn(3) == 0 {
						op := []string{"=", ">=", "<=", "<", ">", "~>"}[rng.Intn(6)]
						deps = append(deps, cookbookDep{fmt.Sprintf("c%d", d), parseConstraint(fmt.Sprintf("%s %d.0", op, 1+rng.Intn(3)))})
					}
				}
				vs[fmt.Sprintf("%d.0.0", v+1)] = deps
			}
			g[fmt.Sprintf("c%d", c)] = vs
		}
		items := []depsolverItem{{cookbook: "c0"}, {cookbook: "c1"}}
		chosen, ok, err := g.solver().solve(items)
		if err != nil {
			t.Fatal(err)
		}
		if want := g.solvable(items); ok != want {
			t.Fatalf("round %d: solver found a solution: %v, exhaustive search: %v\n%v", round, ok, want, g)
		}
		if ok {
			solvable++
			if !g.valid(items, chosen) {
				t.Fatalf("round %d: invalid solution %v\n%v", round, chosen, g)
			}
		}
	}
	if solvable < rounds/10 || solvable > rounds*9/10 {
		t.Fatalf("%d of %d rounds solvable: too lopsided to test both outcomes", solvable, rounds)
	}
}

// An unsatisfiable cookbook behind many unrelated ones, each with many
// versions, is found without trying every combination of them.
func TestDepsolverSkipsIrrelevantChoices(t *testing.T) {
	g := depGraph{"bad": {"1.0.0": {{"missing", parseConstraint(">= 0.0.0")}}}}
	var items []depsolverItem
	for i := range 40 {
		name := fmt.Sprintf("c%02d", i)
		g[name] = map[string][]cookbookDep{}
		for v := range 20 {
			g[name][fmt.Sprintf("1.%d.0", v)] = nil
		}
		items = append(items, depsolverItem{cookbook: name})
	}
	s := g.solver()
	s.deadline = time.Now().Add(5 * time.Second)
	if _, ok, err := s.solve(append(items, depsolverItem{cookbook: "bad"})); ok || err != nil {
		t.Fatalf("solve = %v, %v, want no solution", ok, err)
	}
}

func TestDepsolverTimesOut(t *testing.T) {
	g := depGraph{"a": {"1.0.0": nil}}
	s := g.solver()
	s.deadline = time.Now().Add(-time.Second)
	if _, _, err := s.solve([]depsolverItem{{cookbook: "a"}}); !errors.Is(err, errDepsolverTimeout) {
		t.Fatalf("solve past its deadline = %v, want %v", err, errDepsolverTimeout)
	}
}
