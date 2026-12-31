package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/store"
	"github.com/cinc-project/cinc-server-ng/internal/store/sqlite"
)

// serve answers one request straight from the handler.
func serve(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
	return rec
}

// Comparing values takes as long as a client makes them and its pattern, and
// every write to the collection needs the index's lock, so no comparison may
// run while it is held.
func TestSearchComparesValuesWithoutTheIndexLock(t *testing.T) {
	ci := newCollIndex("nodes", false)
	for i := range 10 {
		ci.putRaw(fmt.Sprint(i), fmt.Appendf(nil, `{"f":"v%d","own%d":"v"}`, i, i))
	}
	p := postingsView{ctx: t.Context(), c: ci}
	compared := 0
	pred := func(v string) bool {
		compared++
		if !ci.mu.TryLock() {
			t.Fatal("a value was compared with the index locked")
		}
		ci.mu.Unlock()
		return strings.HasPrefix(v, "v")
	}
	if got := p.Match("f", pred); len(got) != 10 || compared != 10 {
		t.Errorf("Match found %d documents in %d comparisons, want 10 in 10", len(got), compared)
	}
	compared = 0
	if got := p.MatchAny(pred); len(got) != 10 || compared != 20 {
		t.Errorf("MatchAny found %d documents in %d comparisons, want 10 in 20", len(got), compared)
	}
}

// A value listed for comparing may be gone, or held by other documents, once it
// has matched. The answer is who holds it then.
func TestSearchMatchSeesWritesMadeMeanwhile(t *testing.T) {
	ci := newCollIndex("nodes", false)
	ci.putRaw("a", []byte(`{"f":"x"}`))
	ci.putRaw("b", []byte(`{"f":"y"}`))
	p := postingsView{ctx: t.Context(), c: ci}
	written := false
	got := p.Match("f", func(string) bool {
		if !written {
			written = true
			if !ci.mu.TryLock() {
				t.Fatal("a value was compared with the index locked")
			}
			ci.remove("a")
			ci.putRaw("c", []byte(`{"f":"y"}`))
			ci.mu.Unlock()
		}
		return true
	})
	_, b := got["b"]
	_, c := got["c"]
	if len(got) != 2 || !b || !c {
		t.Errorf("matched %v, want b and c", got)
	}
}

// Indexing a document, and indexing it again, must not cost the length of a key
// times the number of values under it: this one, an ordinary request's size,
// took half a minute to save with the index locked.
func TestSearchIndexesLongKeyOverLongArray(t *testing.T) {
	key := strings.Repeat("k", 950_000)
	doc := []byte(`{"name":"n","normal":{"x":{"` + key + `":[` + strings.Repeat("0,1,", 118_000) + `2]}}}`)
	ci := newCollIndex("nodes", true)
	start := time.Now()
	ci.putRaw("n", doc)
	ci.putRaw("n", doc)
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("indexing a %d byte node twice took %v", len(doc), d)
	}
	p := postingsView{ctx: t.Context(), c: ci}
	if got := p.Exact("x_"+key, "2"); len(got) != 1 {
		t.Errorf("the node is not found by its long key")
	}
}

// Only the documents of the window are read, whatever matched. SQLite hands out
// a copy of each, so reading them all for a request that wants none let a few
// clients exhaust memory.
func TestSearchReadsOnlyTheWindow(t *testing.T) {
	backends := map[string]func(t *testing.T) *store.Store{
		"memory": func(*testing.T) *store.Store { return store.New() },
		"sqlite": func(t *testing.T) *store.Store {
			b, err := sqlite.Open(t.TempDir() + "/x.db")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { b.Close() })
			return store.NewWithBackend(b)
		},
	}
	const nodes = 100
	for name, open := range backends {
		t.Run(name, func(t *testing.T) {
			st := open(t)
			org, err := st.CreateOrg("acme")
			if err != nil {
				t.Fatal(err)
			}
			for i := range nodes {
				id := fmt.Sprintf("node%03d", i)
				if err := org.Put("nodes", id, []byte(`{"name":"`+id+`","chef_environment":"prod"}`)); err != nil {
					t.Fatal(err)
				}
			}
			h := New(st).Handler()
			get := func(method, query, body string) searchResult {
				t.Helper()
				rec := serve(h, method, "/organizations/acme/search/node?"+query, body)
				var res searchResult
				if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil || rec.Code != 200 {
					t.Fatalf("%s = %d %s", query, rec.Code, rec.Body)
				}
				return res
			}
			get("GET", "q=chef_environment:prod", "") // builds the index
			counts := st.Counts()
			for _, q := range []string{"q=*:*", "q=chef_environment:prod", "q=name:node*"} {
				for _, c := range []struct {
					window       string
					start        int
					rows         int64
					reads, scans int64
				}{
					{"&rows=0", 0, 0, 0, 0},
					{"&rows=1&start=7", 7, 1, 1, 0},
					{"&start=1000", 1000, 0, 0, 0},
					{"&rows=5&start=97", 97, 3, 3, 0},
					// A window that is much of the collection costs one scan,
					// not a read for each row.
					{"&rows=60&start=20", 20, 60, 0, 1},
					{"", 0, nodes, 0, 1},
				} {
					for _, m := range []struct{ method, body string }{{"GET", ""}, {"POST", `{"n":["name"]}`}} {
						reads, scans := counts.Reads.Load(), counts.Scans.Load()
						res := get(m.method, q+c.window, m.body)
						reads, scans = counts.Reads.Load()-reads, counts.Scans.Load()-scans
						if res.Total != nodes || int64(len(res.Rows)) != c.rows {
							t.Errorf("%s %s: %d rows of %d, want %d of %d", m.method, q+c.window, len(res.Rows), res.Total, c.rows, nodes)
						}
						if reads != c.reads || scans != c.scans {
							t.Errorf("%s %s: %d reads and %d scans, want %d and %d", m.method, q+c.window, reads, scans, c.reads, c.scans)
						}
						for i, row := range res.Rows {
							if want := fmt.Sprintf("node%03d", c.start+i); !strings.Contains(string(row), want) {
								t.Fatalf("%s %s: row %d is %s, want %s", m.method, q+c.window, i, row, want)
							}
						}
					}
				}
			}
		})
	}
}

// A document deleted between matching and being read has no row, and total does
// not promise it: a client pages until it has as many rows as total says.
func TestSearchDropsDocumentDeletedMeanwhile(t *testing.T) {
	st := store.New()
	org, err := st.CreateOrg("acme")
	if err != nil {
		t.Fatal(err)
	}
	for i := range 20 {
		if err := org.Put("nodes", fmt.Sprintf("n%02d", i), []byte(`{"name":"n","chef_environment":"prod"}`)); err != nil {
			t.Fatal(err)
		}
	}
	a := New(st)
	ci, err := a.searchIdx.get(org, "nodes", true)
	if err != nil {
		t.Fatal(err)
	}
	// Still in the index, as for a search that matched just before the delete.
	ci.put("n05x", map[string][]string{"chef_environment": {"prod"}})
	h := a.Handler()
	for query, want := range map[string]struct{ rows, total int }{
		"":                {20, 20}, // read by a scan
		"&start=5&rows=3": {2, 20},  // read one by one
	} {
		var res searchResult
		rec := serve(h, "GET", "/organizations/acme/search/node?q=chef_environment:prod"+query, "")
		if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
			t.Fatalf("%q: %v: %s", query, err, rec.Body)
		}
		if len(res.Rows) != want.rows || res.Total != want.total {
			t.Errorf("%q: %d rows of %d, want %d of %d", query, len(res.Rows), res.Total, want.rows, want.total)
		}
	}
}
