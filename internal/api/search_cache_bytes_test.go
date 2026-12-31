package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// cachedBytes adds up the entries the flatten cache holds.
func cachedBytes(c *searchCache) (bytes int64) {
	c.m.Range(func(_, v any) bool {
		bytes += v.(*searchEntry).size
		return true
	})
	return bytes
}

// The flatten cache is bounded by what its entries take, not by their number
// alone, and what it has counted stays what it holds, whatever the order
// entries are added, replaced and dropped in.
func TestSearchCacheBoundsMemory(t *testing.T) {
	c := newSearchCache()
	c.maxBytes = 1 << 20
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 500 {
				doc := map[string]any{"v": strings.Repeat("x", (i*37+g)%4096)}
				c.store(fmt.Sprintf("k%d", i%300), searchEntry{merged: doc})
			}
		})
	}
	wg.Wait()
	// One more: an eviction skips what other goroutines add during it.
	c.store("last", searchEntry{merged: map[string]any{"v": "x"}})
	held := cachedBytes(c)
	if held > c.maxBytes || held < c.maxBytes/4 {
		t.Errorf("cache holds %d bytes, want it full but within %d", held, c.maxBytes)
	}
	if got := c.bytes.Load(); got != held {
		t.Errorf("cache counts %d bytes but holds %d", got, held)
	}
	if got, n := c.n.Load(), cacheLen(c); got != int64(n) {
		t.Errorf("cache counts %d entries but holds %d", got, n)
	}
}

// An array of small numbers takes far more memory decoded than as JSON, and the
// cache must count what it takes.
func TestSearchCacheCountsDecodedSize(t *testing.T) {
	st := store.New()
	a := New(st)
	raw := []byte(`{"name":"n","normal":{"x":[` + strings.Repeat("0,", 9999) + `0]}}`)
	if _, ok := a.searchView("nodes", "n", raw, true); !ok {
		t.Fatal("not decoded")
	}
	// 10,000 numbers, each an interface, a string header and its digit.
	if got := a.search.bytes.Load(); got < 330_000 {
		t.Errorf("a %d byte node is counted as %d bytes", len(raw), got)
	}
}

// A projection keeps no field map, but a scan that needs one still gets it.
func TestSearchViewKeepsNoFields(t *testing.T) {
	a := New(store.New())
	raw := []byte(`{"name":"n","normal":{"foo":"bar"}}`)
	view, ok := a.searchView("nodes", "n", raw, true)
	if !ok || view["foo"] != "bar" {
		t.Fatalf("view = %v, %v", view, ok)
	}
	if _, hit := a.searchDocCached("nodes", "n", raw); hit {
		t.Error("the field map was built for a projection")
	}
	if _, fields, ok := a.searchDoc("nodes", "n", raw, true); !ok || len(fields["foo"]) != 1 {
		t.Errorf("fields = %v, %v", fields, ok)
	}
	if _, hit := a.searchDocCached("nodes", "n", raw); !hit {
		t.Error("the field map was not kept for a scan")
	}
}

// Documents too large to cache, or more than it holds, are still projected.
func TestPartialSearchOverCacheBound(t *testing.T) {
	st := store.New()
	org, err := st.CreateOrg("acme")
	if err != nil {
		t.Fatal(err)
	}
	a := New(st)
	a.search.maxBytes = 64 << 10
	const nodes = 40
	for i := range nodes {
		size := 2 << 10
		if i == 7 {
			size = 32 << 10 // past its share of the cache
		}
		id := fmt.Sprintf("n%02d", i)
		if err := org.Put("nodes", id, []byte(`{"name":"`+id+`","normal":{"big":"`+strings.Repeat("x", size)+`","small":"`+id+`"}}`)); err != nil {
			t.Fatal(err)
		}
	}
	rec := serve(a.Handler(), "POST", "/organizations/acme/search/node?q=name:n*", `{"s":["small"]}`)
	var res struct {
		Total int
		Rows  []struct{ Data struct{ S string } }
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil || len(res.Rows) != nodes || res.Total != nodes {
		t.Fatalf("search = %d %.200s", rec.Code, rec.Body)
	}
	for i, row := range res.Rows {
		if want := fmt.Sprintf("n%02d", i); row.Data.S != want {
			t.Errorf("row %d is %q, want %q", i, row.Data.S, want)
		}
	}
	if held := cachedBytes(a.search); held > a.search.maxBytes {
		t.Errorf("cache holds %d bytes, bound is %d", held, a.search.maxBytes)
	}
	if _, hit := a.search.m.Load("nodes\x00n07"); hit {
		t.Error("a document larger than its share was cached")
	}
}
