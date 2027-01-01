package api

import (
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// manyValues is an index of n documents, each holding one value of field f that
// no other does and one field that no other has.
func manyValues(n int) *collIndex {
	ci := newCollIndex("nodes", false)
	for i := range n {
		ci.putRaw(strconv.Itoa(i), fmt.Appendf(nil, `{"f":"v%d","own%d":"w"}`, i, i))
	}
	return ci
}

// Any client can store hundreds of thousands of values, and send as many
// queries at once as it likes, so what a query holds while it compares them
// must not grow with how many there are.
func TestSearchWalkHoldsFewValuesAtOnce(t *testing.T) {
	const n = 50 * matchBatch
	ci := manyValues(n)
	p := postingsView{ctx: t.Context(), c: ci}
	for name, walk := range map[string]func(pred func(string) bool){
		"Match":    func(pred func(string) bool) { p.Match("f", pred) },
		"MatchAny": func(pred func(string) bool) { p.MatchAny(pred) },
	} {
		compared := 0
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		walk(func(string) bool { compared++; return false })
		runtime.ReadMemStats(&after)
		if compared < n {
			t.Errorf("%s compared %d values of %d", name, compared, n)
		}
		// All that was allocated, held at once or not. A list of the values
		// takes at least 16 bytes for each.
		if got := after.TotalAlloc - before.TotalAlloc; got > 4*n {
			t.Errorf("%s allocated %d kB to compare %d values", name, got>>10, n)
		}
	}
}

// Writes land while a walk is between two batches. Every document that held a
// matching value all along must be found, one that was saved again included:
// each chef-client run saves its node, mostly unchanged.
func TestSearchWalkFindsWhatIsRewrittenMeanwhile(t *testing.T) {
	const n = 5 * matchBatch
	doc := func(i int) []byte { return fmt.Appendf(nil, `{"f":"v%d","own%d":"w"}`, i, i) }
	for name, walk := range map[string]func(p postingsView, pred func(string) bool) int{
		"Match":    func(p postingsView, pred func(string) bool) int { return len(p.Match("f", pred)) },
		"MatchAny": func(p postingsView, pred func(string) bool) int { return len(p.MatchAny(pred)) },
	} {
		t.Run(name, func(t *testing.T) {
			ci := manyValues(n)
			compared := map[string]int{}
			calls := 0
			pred := func(v string) bool {
				if calls++; calls%(matchBatch/2) == 0 {
					ci.mu.Lock()
					for i := range n {
						ci.putRaw(strconv.Itoa(i), doc(i))
					}
					// The map the values are in grows under the walk too.
					for i := range 2000 {
						ci.putRaw(fmt.Sprintf("late%d.%d", calls, i), fmt.Appendf(nil, `{"f":"late%d.%d"}`, calls, i))
					}
					ci.mu.Unlock()
				}
				compared[v]++
				return strings.HasPrefix(v, "v")
			}
			if got := walk(postingsView{ctx: t.Context(), c: ci}, pred); got != n {
				t.Errorf("found %d documents, want %d", got, n)
			}
			for v, times := range compared {
				if times > 1 && v != "w" {
					t.Fatalf("%q was compared %d times", v, times)
				}
			}
		})
	}
}

// A field that is down to one value and back to many while it is walked.
func TestSearchWalkOutlivesItsField(t *testing.T) {
	const n = 2 * matchBatch
	ci := manyValues(n)
	calls := 0
	got := postingsView{ctx: t.Context(), c: ci}.Match("f", func(string) bool {
		if calls++; calls == 1 {
			ci.mu.Lock()
			defer ci.mu.Unlock()
			for i := range n - 1 {
				ci.remove(strconv.Itoa(i))
			}
			ci.putRaw("new", []byte(`{"f":"new"}`))
		}
		return true
	})
	if _, ok := got[strconv.Itoa(n-1)]; !ok {
		t.Errorf("matched %v, want the document that was there throughout", got)
	}
	if ci.remove("new"); len(ci.fields["f"].values) != 0 {
		t.Errorf("the field keeps a map for one value: %v", ci.fields["f"])
	}
	if ci.remove(strconv.Itoa(n - 1)); len(ci.fields) != 0 || len(ci.all) != 0 {
		t.Errorf("an empty index holds %d fields of %d documents", len(ci.fields), len(ci.all))
	}
}

func BenchmarkSearchWildcard(b *testing.B) {
	for _, n := range []int{100, 5000, 200_000} {
		ci := manyValues(n)
		p := postingsView{ctx: b.Context(), c: ci}
		none := func(v string) bool { return strings.HasSuffix(v, "x") }
		b.Run(fmt.Sprintf("field/%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				p.Match("f", none)
			}
		})
		b.Run(fmt.Sprintf("any/%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				p.MatchAny(none)
			}
		})
	}
}

// BenchmarkSearchIndexSave is what a node saved again costs its index.
func BenchmarkSearchIndexSave(b *testing.B) {
	ci := newCollIndex("nodes", false)
	fields := map[string][]string{}
	for i := range 2000 {
		fields["k"+strconv.Itoa(i)] = []string{"v" + strconv.Itoa(i), "w"}
	}
	for i := range 50 {
		ci.put(strconv.Itoa(i), fields)
	}
	b.ReportAllocs()
	for b.Loop() {
		ci.put("0", fields)
	}
}
