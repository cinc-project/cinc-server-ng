package api

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// The listing needs one member of each node, so it must not decode the rest.
func TestEnvNodesReadsOnlyTheEnvironment(t *testing.T) {
	st := store.New()
	org, err := st.CreateOrg("acme")
	if err != nil {
		t.Fatal(err)
	}
	attrs := map[string]any{}
	for i := range 500 {
		attrs[fmt.Sprintf("attr%04d", i)] = map[string]any{"version": fmt.Sprintf("%d.0", i)}
	}
	auto, err := json.Marshal(attrs)
	if err != nil {
		t.Fatal(err)
	}
	const nodes = 50
	for i := range nodes {
		name := fmt.Sprintf("node%04d", i)
		doc := fmt.Sprintf(`{"name":%q,"chef_environment":"prod","automatic":%s}`, name, auto)
		if err := org.Put("nodes", name, []byte(doc)); err != nil {
			t.Fatal(err)
		}
	}
	if err := org.Put("environments", "prod", []byte(`{"name":"prod"}`)); err != nil {
		t.Fatal(err)
	}
	h := New(st).Handler()
	perNode := testing.AllocsPerRun(5, func() {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "/organizations/acme/environments/prod/nodes", nil))
		if rec.Code != 200 || strings.Count(rec.Body.String(), "/nodes/node") != nodes {
			t.Fatalf("listing = %d %s", rec.Code, rec.Body)
		}
	}) / nodes
	if perNode > 50 {
		t.Fatalf("listing an environment's nodes makes %.0f allocations a node", perNode)
	}
}

// Which environment a node is in does not depend on how it is written.
func TestEnvNodesReadsEveryForm(t *testing.T) {
	srv, st := newTestAPI(t)
	org, _, err := st.Org("acme")
	if err != nil {
		t.Fatal(err)
	}
	for name, doc := range map[string]string{
		"first":   `{"chef_environment":"prod","name":"first"}`,
		"last":    `{"name":"last","automatic":{"chef_environment":"dev"},"chef_environment":"prod"}`,
		"escaped": `{"name":"escaped","chef_environment":"pr\u006fd"}`,
		"twice":   `{"name":"twice","chef_environment":"prod","chef_environment":"dev"}`,
		"other":   `{"name":"other","chef_environment":"dev"}`,
		"none":    `{"name":"none"}`,
		"null":    `{"name":"null","chef_environment":null}`,
		"empty":   `{"name":"empty","chef_environment":""}`,
		"number":  `{"name":"number","chef_environment":5}`,
	} {
		if err := org.Put("nodes", name, []byte(doc)); err != nil {
			t.Fatal(err)
		}
	}
	if err := org.Put("environments", "prod", []byte(`{"name":"prod"}`)); err != nil {
		t.Fatal(err)
	}
	for env, want := range map[string][]string{
		"prod":     {"escaped", "first", "last", "twice"},
		"_default": {"empty", "none", "null"},
	} {
		_, body := do(t, "GET", srv.URL+"/organizations/acme/environments/"+env+"/nodes", "")
		var out map[string]string
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatalf("%s: %v: %s", env, err, body)
		}
		if got := slices.Sorted(maps.Keys(out)); !slices.Equal(got, want) {
			t.Errorf("%s holds %v, want %v", env, got, want)
		}
	}
}

// BenchmarkEnvNodes lists one environment's nodes in a fleet whose nodes carry
// about as much as Ohai reports.
func BenchmarkEnvNodes(b *testing.B) {
	st := store.New()
	org, err := st.CreateOrg("acme")
	if err != nil {
		b.Fatal(err)
	}
	attrs := map[string]any{}
	for i := range 1500 {
		attrs[fmt.Sprintf("attr%04d", i)] = map[string]any{"version": fmt.Sprintf("%d.0", i), "on": true}
	}
	auto, err := json.Marshal(attrs)
	if err != nil {
		b.Fatal(err)
	}
	const nodes = 1000
	for i := range nodes {
		name := fmt.Sprintf("node%04d", i)
		doc := fmt.Sprintf(`{"name":%q,"chef_environment":"env%d","automatic":%s}`, name, i%4, auto)
		if err := org.Put("nodes", name, []byte(doc)); err != nil {
			b.Fatal(err)
		}
	}
	if err := org.Put("environments", "env1", []byte(`{"name":"env1"}`)); err != nil {
		b.Fatal(err)
	}
	h := New(st).Handler()
	b.ReportAllocs()
	for b.Loop() {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "/organizations/acme/environments/env1/nodes", nil))
		var out map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || len(out) != nodes/4 {
			b.Fatalf("listed %d nodes (%v), want %d", len(out), err, nodes/4)
		}
	}
}
