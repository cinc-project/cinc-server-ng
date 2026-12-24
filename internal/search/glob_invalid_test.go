package search

import (
	"strings"
	"testing"
)

// A value that is not valid UTF-8 is matched byte by byte where it is broken,
// however long the pattern is.
func TestLongWildcardOnInvalidUTF8(t *testing.T) {
	for _, n := range []int{10, 70, 200} {
		value := strings.Repeat("a", n-1) + "\xff"
		for _, tc := range []struct {
			pattern string
			want    bool
		}{
			{"*" + strings.Repeat("?", n) + "*", true},
			{"*" + strings.Repeat("?", n+1) + "*", false},
			{"*" + strings.Repeat("?", n) + "*b", false},
			{"*" + strings.Repeat("?", n) + "*b*", false},
			{"*" + strings.Repeat("?", n) + "*?*", false},
		} {
			if got := compileGlob(tc.pattern).match(value); got != tc.want {
				t.Errorf("%d bytes, pattern of %d: match = %v, want %v", n, len(tc.pattern), got, tc.want)
			}
		}
	}
}
