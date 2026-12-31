package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// wideOrg returns an API over an org whose nodes hold many distinct values, so
// a bare wildcard has a lot to walk.
func wideOrg(t *testing.T) (*API, *store.Org) {
	t.Helper()
	st := store.New()
	org, err := st.CreateOrg("acme")
	if err != nil {
		t.Fatal(err)
	}
	for i := range 200 {
		attrs := map[string]any{}
		for j := range 100 {
			attrs[fmt.Sprintf("attr%d", j)] = fmt.Sprintf("value-%d-%d", j, i)
		}
		name := fmt.Sprintf("node%03d", i)
		raw, err := json.Marshal(map[string]any{"name": name, "automatic": attrs})
		if err != nil {
			t.Fatal(err)
		}
		if err := org.Put("nodes", name, raw); err != nil {
			t.Fatal(err)
		}
	}
	return New(st), org
}

// expensiveQuery is as many bare wildcards as one query may hold, each of
// which walks every value in the index.
func expensiveQuery() string {
	terms := make([]string, 4000)
	for i := range terms {
		terms[i] = fmt.Sprintf("*q%d?z*", i)
	}
	return strings.Join(terms, "+OR+")
}

// A client that has gone away is not worth evaluating a query for.
func TestSearchStopsWhenClientLeaves(t *testing.T) {
	a, _ := wideOrg(t)
	h := a.Handler()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	req := httptest.NewRequestWithContext(ctx, "GET", "/organizations/acme/search/node?q="+expensiveQuery(), nil)
	start := time.Now()
	h.ServeHTTP(httptest.NewRecorder(), req)
	// Run to the end, the query takes seconds, and many more under -race.
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("search went on for %v after its client left", d)
	}
}

// A client that stays connected cannot keep a search running for good either.
func TestSearchTimesOut(t *testing.T) {
	a, _ := wideOrg(t)
	a.searchTimeout = 50 * time.Millisecond
	h := a.Handler()
	rec := httptest.NewRecorder()
	start := time.Now()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/organizations/acme/search/node?q="+expensiveQuery(), nil))
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("search ran for %v with a 50ms limit", d)
	}
	var e struct{ Error []string }
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil || len(e.Error) != 1 {
		t.Fatalf("body = %s, want a JSON error", rec.Body)
	}
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d %s, want 503", rec.Code, rec.Body)
	}

	// The same API still answers an ordinary query.
	a.searchTimeout = time.Minute
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/organizations/acme/search/node?q=name:node001", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"total":1`) {
		t.Fatalf("ordinary query = %d %s", rec.Code, rec.Body)
	}
}

// A bare term with no wildcard is looked up in each field, not compared with
// every value of every field.
func TestBareTermFindsEveryField(t *testing.T) {
	st := store.New()
	org, err := st.CreateOrg("acme")
	if err != nil {
		t.Fatal(err)
	}
	a := New(st)
	for name, attrs := range map[string]string{"a": `{"x":"hit"}`, "b": `{"y":["miss","hit"]}`, "c": `{"x":"miss"}`} {
		if err := org.Put("nodes", name, []byte(`{"name":"`+name+`","automatic":`+attrs+`}`)); err != nil {
			t.Fatal(err)
		}
	}
	ci, err := a.searchIdx.get(org, "nodes", true)
	if err != nil {
		t.Fatal(err)
	}
	q, err := parseForTest("hit")
	if err != nil {
		t.Fatal(err)
	}
	got, ok := planForTest(q, postingsView{ctx: context.Background(), c: ci})
	if !ok || len(got) != 2 {
		t.Fatalf("bare term matched %v, want a and b", got)
	}
}
