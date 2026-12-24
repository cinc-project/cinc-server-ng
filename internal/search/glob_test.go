package search

import (
	"math/rand"
	"regexp"
	"strings"
	"testing"
	"time"
)

// referenceGlobRegexp is the regexp translation the glob matcher replaced,
// kept as the oracle its semantics are held to: '*' is any run and '?' any one
// rune, neither crossing a newline (regexp '.' without the s flag); a
// backslash makes the next rune literal; a trailing backslash is dropped; and
// invalid UTF-8 compares as U+FFFD.
func referenceGlobRegexp(pattern string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("^")
	escaped := false
	for _, r := range pattern {
		if escaped {
			b.WriteString(regexp.QuoteMeta(string(r)))
			escaped = false
			continue
		}
		switch r {
		case '\\':
			escaped = true
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	b.WriteString("$")
	return regexp.MustCompile(b.String())
}

func TestGlobMatchesReferenceRegexp(t *testing.T) {
	patterns := []string{
		"web*", "*01", "w*b*1", "web?1", "*", "**", "?", "??", "*?", "?*",
		"a*b*c", "*a*", "a**b", `a\*b`, `a\?b`, `a\\b`, `a\\*`, `\*`, `a\`,
		"a.c", "a+c", "a(b)", "é*", "*é", "?é?", "a\nb", "a*\n*b", "*\n*",
		"\xff*", "*\xff", "?\xffa", "a\xe2\x82*", "�*",
		"*a*a*a*a*b", "*ab*ab*", "ab*ba", "aa*aa", "a*a", "*aa?", "?*?*?",
	}
	values := []string{
		"", "a", "b", "ab", "abc", "a.c", "abc", "web01", "web001", "db01",
		"a*b", "a?b", `a\b`, "axb", "aab", "aaaa", "aaab", "abab", "abba",
		"é", "éé", "aé", "\n", "a\nb", "a\n\nb", "ax\nyb", "\xff", "\xffa",
		"a\xe2\x82", "a\xe2\x82x", "�", "�a", "a(b)", "a+c", "aaaaab",
	}
	check := func(p, v string) {
		t.Helper()
		want := referenceGlobRegexp(p).MatchString(v)
		if got := compileGlob(p).match(v); got != want {
			t.Errorf("glob %q against %q = %v, regexp says %v", p, v, got, want)
		}
	}
	for _, p := range patterns {
		for _, v := range values {
			check(p, v)
		}
	}

	// Random patterns and values over a small alphabet, so overlaps, repeats
	// and the newline and escape edges come up often.
	rng := rand.New(rand.NewSource(1))
	patAlpha := []string{"a", "b", "*", "*", "?", `\*`, `\?`, `\\`, "\n", "é", "\xff", ".", `\`}
	valAlpha := []string{"a", "b", "a", "*", "?", `\`, "\n", "é", "\xff", "\xe2\x82", "."}
	gen := func(alpha []string, n int) string {
		var b strings.Builder
		for range rng.Intn(n) {
			b.WriteString(alpha[rng.Intn(len(alpha))])
		}
		return b.String()
	}
	for range 20000 {
		check(gen(patAlpha, 8), gen(valAlpha, 10))
	}
}

// A '?' keeps a piece of pattern from being found by a substring search, and
// placing it by trying every offset costs the value's length times the
// piece's. Values that match all but the end of the piece at every offset are
// what a caller would send to make that expensive.
//
// The two are timed against each other rather than against a limit, which would
// depend on the machine and on how -race and -cover slow the build.
func TestGlobSegmentCostIsBounded(t *testing.T) {
	v := strings.Repeat("a", 8<<10)
	seg := newGlobSeg(append([]rune(strings.Repeat("a", 1250)), anyRune, 'b'))
	if seg.bits == nil {
		t.Fatal("a long piece with a '?' is tried at every offset")
	}
	tried := seg
	tried.bits = nil
	timeFind := func(s globSeg) time.Duration {
		start := time.Now()
		if _, ok := s.find(v, 0); ok {
			t.Fatal("matched a value with no b")
		}
		return time.Since(start)
	}
	// About 40 times fewer steps, so a factor of 4 leaves room for noise.
	if got, slow := timeFind(seg), timeFind(tried); got > slow/4 {
		t.Errorf("one search took %v, trying every offset %v", got, slow)
	}
	if !compileGlob("*" + strings.Repeat("a", 1250) + "?b*").match(v + "bb") {
		t.Fatal("did not match a value holding the piece")
	}
}

// Pieces longer than one machine word, which the short random patterns above
// never build, agree with the reference too.
func TestGlobLongSegmentsMatchReference(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	for range 3000 {
		var p, v strings.Builder
		p.WriteString("*")
		v.WriteString(strings.Repeat("a", rng.Intn(4)))
		for range 60 + rng.Intn(80) {
			r := []string{"a", "a", "a", "é", "b"}[rng.Intn(5)]
			v.WriteString(r)
			switch rng.Intn(20) {
			case 0:
				p.WriteString("?")
			case 1:
				if rng.Intn(8) == 0 {
					p.WriteString("b") // usually no longer a match
					continue
				}
				p.WriteString(r)
			default:
				p.WriteString(r)
			}
		}
		p.WriteString("*")
		v.WriteString(strings.Repeat("b", rng.Intn(3)))
		want := referenceGlobRegexp(p.String()).MatchString(v.String())
		if got := compileGlob(p.String()).match(v.String()); got != want {
			t.Fatalf("glob %q against %q = %v, regexp says %v", p.String(), v.String(), got, want)
		}
	}
}
