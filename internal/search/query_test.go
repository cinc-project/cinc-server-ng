package search

import "testing"

func TestQueryMatch(t *testing.T) {
	doc := mustDoc(t, `{
		"name": "web01",
		"chef_environment": "production",
		"tags": ["frontend", "ssl"],
		"cpu": {"total": 8},
		"role": "WebServer"
	}`)
	fields := Flatten(doc)

	cases := []struct {
		query string
		want  bool
	}{
		{`*:*`, true},
		{`name:web01`, true},
		{`name:web02`, false},
		{`name:WEB01`, true},     // case-insensitive
		{`role:webserver`, true}, // value lowercased
		{`name:web*`, true},      // wildcard
		{`name:w?b01`, true},     // single-char wildcard
		{`name:nope*`, false},
		{`tags:ssl`, true},    // array membership
		{`total:8`, true},     // nested suffix key
		{`cpu_total:8`, true}, // full nested path
		{`chef_environment:production AND tags:ssl`, true},
		{`chef_environment:staging AND tags:ssl`, false},
		{`chef_environment:staging OR tags:ssl`, true},
		{`tags:ssl AND NOT name:web02`, true},
		{`tags:ssl AND NOT name:web01`, false},
		{`NOT name:web02`, true},
		{`-name:web02`, true},               // leading-dash negation
		{`name:web01 tags:frontend`, true},  // implicit AND
		{`name:web02 tags:frontend`, false}, // implicit AND, one fails
		{`(name:web01 OR name:web99) AND tags:ssl`, true},
		{`cpu_total:[1 TO 10]`, true}, // inclusive numeric range
		{`cpu_total:[10 TO 20]`, false},
		{`cpu_total:{8 TO 20}`, false}, // exclusive lower bound
		{`cpu_total:[* TO 10]`, true},  // open-ended range
		{`name:*`, true},               // field existence
		{`missing:*`, false},
		{`web01`, true}, // bare term, any field
		{`nonexistent`, false},
	}
	for _, c := range cases {
		q, err := Parse(c.query)
		if err != nil {
			t.Errorf("Parse(%q) error: %v", c.query, err)
			continue
		}
		if got := q.Matches(fields); got != c.want {
			t.Errorf("Matches(%q) = %v, want %v", c.query, got, c.want)
		}
	}
}

// TestIsMatchAll lets callers recognize the *:* query so they can return stored
// documents without flattening them. Only *:* (and the equivalent *) is match-all;
// any field constraint, existence check, or bare term is not.
func TestIsMatchAll(t *testing.T) {
	cases := []struct {
		query string
		want  bool
	}{
		{`*:*`, true},
		{`*`, true},
		{`name:web01`, false},
		{`name:*`, false}, // field existence, not match-all
		{`web01`, false},  // bare term
		{`NOT name:x`, false},
		{`*:* AND name:web01`, false},
	}
	for _, c := range cases {
		q, err := Parse(c.query)
		if err != nil {
			t.Errorf("Parse(%q) error: %v", c.query, err)
			continue
		}
		if got := IsMatchAll(q); got != c.want {
			t.Errorf("IsMatchAll(%q) = %v, want %v", c.query, got, c.want)
		}
	}
}

// TestQueryBackslashEscapes: queries are Lucene, where a backslash makes the
// next character literal. `run_list:recipe\[base\]` is the term
// `recipe[base]`, the form knife's documentation uses, and an escaped
// wildcard, colon, dash or keyword loses its special meaning.
func TestQueryBackslashEscapes(t *testing.T) {
	doc := mustDoc(t, `{
		"name": "web01",
		"run_list": ["recipe[base]", "role[web]"],
		"fqdn": "host:8080",
		"note": "a*b",
		"flag": "-x",
		"word": "AND",
		"path": "c:\\temp",
		"spaced": "two words"
	}`)
	fields := Flatten(doc)

	cases := []struct {
		query string
		want  bool
	}{
		{`run_list:recipe\[base\]`, true},
		{`run_list:role\[web\]`, true},
		{`run_list:recipe\[other\]`, false},
		{`name:web01 AND run_list:recipe\[base\]`, true},
		{`run_list:recipe\[base\] AND name:web01`, true},
		{`run_list:recipe\[ba*`, true}, // an escape and a live wildcard
		{`fqdn:host\:8080`, true},
		{`note:a\*b`, true}, // escaped wildcard is literal
		{`note:a\*c`, false},
		{`name:web\*`, false}, // literal '*', not a wildcard
		{`name:w\?b01`, false},
		{`flag:\-x`, true},
		{`\-x`, true}, // a bare term, not a negation
		{`word:\AND`, true},
		{`path:c\:\\temp`, true},
		{`spaced:two\ words`, true},
		{`recipe\[base\]`, true}, // bare escaped term, any field
		{`(run_list:recipe\[base\])`, true},
	}
	for _, c := range cases {
		q, err := Parse(c.query)
		if err != nil {
			t.Errorf("Parse(%q) error: %v", c.query, err)
			continue
		}
		if got := q.Matches(fields); got != c.want {
			t.Errorf("Matches(%q) = %v, want %v", c.query, got, c.want)
		}
	}
}

func TestParseErrors(t *testing.T) {
	for _, q := range []string{"", "(unclosed", "name:", `name:web\`} {
		if _, err := Parse(q); err == nil {
			t.Errorf("Parse(%q) expected error, got nil", q)
		}
	}
}

// &&, || and ! are the operators AND, OR and NOT, as erchef's grammar
// (chef_lucene.peg bool_op and not_op) and Lucene have them.
func TestSymbolicOperators(t *testing.T) {
	fields := Flatten(mustDoc(t, `{"name":"web01","os":"linux","note":"a!b","amp":"r&d","pipe":"x|y"}`))
	cases := []struct {
		query string
		want  bool
	}{
		{`name:web01 && os:linux`, true},
		{`name:web01 && os:windows`, false},
		{`name:web01&&os:windows`, false}, // no spaces needed
		{`name:web02 || os:linux`, true},
		{`name:web02||os:linux`, true},
		{`name:web02 || os:windows`, false},
		{`!name:web02`, true},
		{`!name:web01`, false},
		{`! name:web01`, false},
		{`os:linux !name:web01`, false},
		{`os:linux && !name:web02`, true},
		{`os:linux AND !(name:web01 || name:web02)`, false},
		{`(name:web01 && os:linux) || name:nope`, true},
		{`!"web01"`, false},
		// Escaped, or a single & or |, they are ordinary characters.
		{`note:a\!b`, true},
		{`amp:r&d`, true},
		{`pipe:x|y`, true},
	}
	for _, c := range cases {
		q, err := Parse(c.query)
		if err != nil {
			t.Errorf("Parse(%q) error: %v", c.query, err)
			continue
		}
		if got := q.Matches(fields); got != c.want {
			t.Errorf("Matches(%q) = %v, want %v", c.query, got, c.want)
		}
	}
	// Each still needs its operands, as the words do.
	for _, q := range []string{"!", "name:a &&", "|| name:a", "name:!a", "name:a!"} {
		if _, err := Parse(q); err == nil {
			t.Errorf("Parse(%q) expected error, got nil", q)
		}
	}
}

// A backslash in a phrase escapes the next character, a quote included. The
// "words" cases are erchef's own (chef_index/test/search_queries.txt).
func TestPhraseEscapes(t *testing.T) {
	fields := Flatten(mustDoc(t, `{
		"words": ["one \"two\" three", "\"one two\" three", "one two \"three\""],
		"run_list": ["recipe[base]"],
		"path": "c:\\temp dir",
		"star": "*"
	}`))
	cases := []struct {
		query string
		want  bool
	}{
		{`words:"one \"two\" three"`, true},
		{`words:"\"one two\" three"`, true},
		{`words:"one two \"three\""`, true},
		{`words:"one two three"`, false},
		{`words:"one two \"three\"" OR words:"nope" AND words:"one \"two\" three"`, true},
		{`run_list:"recipe\[base\]"`, true},
		{`run_list:"recipe[base]"`, true},
		{`path:"c:\\temp dir"`, true},
		{`"one \"two\" three"`, true}, // any field
		{`star:"\*"`, true},
		{`path:"\*"`, false}, // a literal star, not "has a path"
	}
	for _, c := range cases {
		q, err := Parse(c.query)
		if err != nil {
			t.Errorf("Parse(%q) error: %v", c.query, err)
			continue
		}
		if got := q.Matches(fields); got != c.want {
			t.Errorf("Matches(%q) = %v, want %v", c.query, got, c.want)
		}
	}
	for _, q := range []string{`words:"one \"`, `words:"one \`} {
		if _, err := Parse(q); err == nil {
			t.Errorf("Parse(%q) expected error, got nil", q)
		}
	}
}

// "nan" and "inf" are text, not numbers: compared as numbers, NaN is within
// every range, and an infinity within every open one.
func TestRangeTreatsOnlyFiniteNumbersAsNumbers(t *testing.T) {
	cases := []struct {
		query, value string
		want         bool
	}{
		{"v:[1 TO 5]", "nan", false},
		{"v:[5 TO *]", "nan", true}, // as text, "nan" is after "5"
		{"v:[* TO 5]", "inf", false},
		{"v:[* TO 5]", "-inf", true}, // as text, "-" is before "5"
		{"v:[nan TO nan]", "3", false},
		{"v:[a TO nan]", "3", false},
		{"v:[a TO inf]", "b", true},
		{"v:[inf TO *]", "infinity", true},
		{"v:[2 TO 10]", "3", true}, // numbers still compare as numbers
		{"v:{2 TO 10}", "10", false},
		{"v:[2 TO 1e999]", "3", false}, // out of range, so text
	}
	for _, c := range cases {
		q, err := Parse(c.query)
		if err != nil {
			t.Errorf("Parse(%q): %v", c.query, err)
			continue
		}
		if got := q.Matches(map[string][]string{"v": {c.value}}); got != c.want {
			t.Errorf("%s against %q = %v, want %v", c.query, c.value, got, c.want)
		}
	}
}
