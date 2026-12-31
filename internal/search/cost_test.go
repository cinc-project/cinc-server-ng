package search

import (
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// A value repeated under a key is indexed once, and the list kept for it has no
// spare room, since the index holds on to it: an array of a million zeros is
// two bytes an element as JSON, and must not cost a string header for each.
func TestFlattenKeepsRepeatedValuesOnce(t *testing.T) {
	zeros := make([]any, 100000)
	objects := make([]any, 100000)
	for i := range zeros {
		zeros[i] = "0"
		objects[i] = map[string]any{"k": "0"}
	}
	fields := Flatten(map[string]any{"a": map[string]any{"zeros": zeros, "objects": objects}})
	for _, key := range []string{"zeros", "a_zeros", "k", "a_objects_k"} {
		if got := fields[key]; len(got) != 1 || got[0] != "0" || cap(got) > 8 {
			t.Errorf("fields[%q] has %d values (cap %d), want just \"0\"", key, len(got), cap(got))
		}
	}
	if got := fields["objects"]; len(got) != 1 || got[0] != "k" {
		t.Errorf("fields[objects] has %d values, want just \"k\"", len(got))
	}
}

// A key's own field and its path's start out as the same values. The own key
// goes on to collect those of every other place it appears in, the path does not.
func TestFlattenKeepsPathsApart(t *testing.T) {
	fields := Flatten(mustDoc(t, `{
		"a": {"x": ["3", "1", "3"]},
		"b": {"x": ["2", "1"]},
		"x": "9"
	}`))
	for key, want := range map[string][]string{
		"a_x": {"1", "3"},
		"b_x": {"1", "2"},
		"x":   {"1", "2", "3", "9"},
	} {
		if got := slices.Sorted(slices.Values(fields[key])); !slices.Equal(got, want) {
			t.Errorf("fields[%q] = %v, want %v", key, got, want)
		}
	}
}

// orderedPostings records the order fields are asked for in.
type orderedPostings struct {
	memPostings
	asked *[]string
}

func (o orderedPostings) Exists(field string) DocIDs {
	*o.asked = append(*o.asked, field)
	return o.memPostings.Exists(field)
}

// A query nested to the right must not hold a set per level while the levels
// below it are resolved: the innermost clause is resolved first.
func TestPlanResolvesDeepSideFirst(t *testing.T) {
	const depth = 200
	fields := map[string][]string{}
	var q strings.Builder
	for i := range depth {
		name := "f" + strconv.Itoa(i)
		fields[name] = []string{"v"}
		op := " AND ("
		if i%2 == 1 {
			op = " OR ("
		}
		q.WriteString(name + ":*" + op)
	}
	fields["last"] = []string{"v"}
	q.WriteString("last:*" + strings.Repeat(")", depth))
	query, err := Parse(q.String())
	if err != nil {
		t.Fatal(err)
	}
	var asked []string
	got, ok := Plan(query, orderedPostings{memPostings{map[string]map[string][]string{"doc": fields}}, &asked})
	if !ok || len(got) != 1 {
		t.Fatalf("planned %v, %v; want the one document", got, ok)
	}
	// The two innermost clauses need one set each, so they keep their order.
	if len(asked) != depth+1 || asked[1] != "last" || asked[depth] != "f0" {
		t.Fatalf("resolved %d clauses, starting %v and ending %v; want the innermost first",
			len(asked), asked[:min(3, len(asked))], asked[len(asked)-1])
	}
}

// Whichever side of an operator is resolved first, the plan answers as Matches
// does.
func TestPlanAgreesOnNestedQueries(t *testing.T) {
	corpus := memPostings{docs: map[string]map[string][]string{}}
	rng := rand.New(rand.NewPCG(1, 2))
	for i := range 40 {
		fields := map[string][]string{}
		for _, f := range []string{"a", "b", "c", "d"} {
			if rng.IntN(3) > 0 {
				fields[f] = []string{strconv.Itoa(rng.IntN(4))}
			}
		}
		corpus.docs[strconv.Itoa(i)] = fields
	}
	var build func(depth int) string
	build = func(depth int) string {
		if depth == 0 || rng.IntN(4) == 0 {
			return string("abcd"[rng.IntN(4)]) + ":" + []string{"0", "1", "2", "*", "[1 TO 3]"}[rng.IntN(5)]
		}
		if rng.IntN(5) == 0 {
			return "NOT (" + build(depth-1) + ")"
		}
		return "(" + build(depth-1) + []string{" AND ", " OR ", " "}[rng.IntN(3)] + build(depth-1) + ")"
	}
	for range 500 {
		text := build(6)
		q, err := Parse(text)
		if err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		got, ok := Plan(q, corpus)
		if !ok {
			t.Fatalf("%s: not planned", text)
		}
		for id, fields := range corpus.docs {
			if _, in := got[id]; in != q.Matches(fields) {
				t.Fatalf("%s: plan has %s = %v, Matches says %v", text, id, in, !in)
			}
		}
	}
}

// Both ways of placing a segment that holds a '?' find the same place.
func TestGlobSegmentPlacementAgrees(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	for range 5000 {
		runes := make([]rune, 1+rng.IntN(80))
		for i := range runes {
			runes[i] = []rune{'a', 'b', 'é', anyRune}[rng.IntN(4)]
		}
		runes[rng.IntN(len(runes))] = anyRune
		var v strings.Builder
		for range rng.IntN(200) {
			v.WriteRune([]rune{'a', 'b', 'é'}[rng.IntN(3)])
		}
		tried := globSeg{runes: runes}
		end, ok := tried.find(v.String(), 0)
		gotEnd, gotOK := newBitGlob(runes).find(v.String())
		if ok != gotOK || (ok && end != gotEnd) {
			t.Fatalf("%q in %q: tried %d %v, in one pass %d %v", string(runes), v.String(), end, ok, gotEnd, gotOK)
		}
	}
}

// Both fields may also go on to collect more, and must not do so in the same
// spare room. Slices of some lengths are allocated with room left over, so
// several are tried, and often enough for each order the object is walked in.
func TestFlattenSharedValuesDoNotOverlap(t *testing.T) {
	for n := range 40 {
		list := []any{"dup", "dup"}
		want := []string{"dup"}
		for i := range n {
			v := "v" + strconv.Itoa(100+i)
			list = append(list, v)
			want = append(want, v)
		}
		for range 20 {
			fields := Flatten(map[string]any{
				"a":   map[string]any{"x": list},
				"x":   "own",
				"a_x": "path",
			})
			for key, extra := range map[string]string{"x": "own", "a_x": "path"} {
				got := slices.Sorted(slices.Values(fields[key]))
				if w := slices.Sorted(slices.Values(append(slices.Clone(want), extra))); !slices.Equal(got, w) {
					t.Fatalf("fields[%q] = %v, want %v", key, got, w)
				}
			}
		}
	}
}
