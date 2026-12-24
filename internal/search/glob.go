package search

import (
	"strings"
	"unicode/utf8"
)

// A globMatcher is a compiled wildcard pattern: '*' matches any run of runes and '?'
// exactly one, and a backslash makes the next rune literal. Neither wildcard
// matches a newline, and invalid UTF-8 (in pattern or value) compares as
// U+FFFD; both are what the regexp translation this replaced did, so results
// are unchanged.
//
// The point of not using a regexp is cost. Translating each '*' to '.*' made a
// match cost the value's length times the number of stars, and a wildcard
// term runs against every distinct value in the index. Here a pattern is split
// at its stars into fixed-length segments, and each is placed at its leftmost
// occurrence after the previous one: a segment of fixed length placed earlier
// leaves strictly more of the value for the rest, so the first placement found
// is the one to keep, and nothing is ever retried. A segment with no '?' is a
// substring search; a short one with a '?' is tried at each offset, and a long
// one goes through a bitGlob, so a match costs about the value's length however
// the pattern is written.
type globMatcher struct {
	// lines is the pattern split at literal newlines. Since a wildcard cannot
	// match a newline, every newline in the value must line up with one of
	// these, so a value matches when it has the same number of lines and each
	// matches its own.
	lines []globLine
}

// globLine is one newline-free stretch of pattern. segs are the pieces between
// stars (consecutive stars leave no piece between them); with no star at all,
// segs holds the single piece the whole line must equal.
type globLine struct {
	segs  []globSeg
	stars bool
}

// anyRune marks a '?' in a segment.
const anyRune rune = -1

// globSeg is a fixed-length piece of pattern: runes, with anyRune for '?'.
// lit is its UTF-8 form when it holds no '?', for a substring search. bits is
// set for a segment that has one and is too long to try at every offset.
type globSeg struct {
	runes []rune
	lit   string
	isLit bool
	bits  *bitGlob
}

// maxTriedSegment is the longest segment holding a '?' that find places by
// trying it at each offset.
const maxTriedSegment = 64

// bitGlob finds a segment in one pass over a value (the Shift-And algorithm).
// Bit i of the running state says that the segment's first i+1 runes end at the
// rune just read; masks holds, for each rune in the segment, the positions
// accepting it, and wild the positions of its '?'s, which accept any.
type bitGlob struct {
	n     int
	wild  []uint64
	masks map[rune][]uint64
}

func newBitGlob(runes []rune) *bitGlob {
	words := (len(runes) + 63) / 64
	b := &bitGlob{n: len(runes), wild: make([]uint64, words), masks: map[rune][]uint64{}}
	for i, r := range runes {
		if r == anyRune {
			b.wild[i/64] |= 1 << (i % 64)
		}
	}
	for i, r := range runes {
		if r == anyRune {
			continue
		}
		m, ok := b.masks[r]
		if !ok {
			m = append([]uint64(nil), b.wild...)
			b.masks[r] = m
		}
		m[i/64] |= 1 << (i % 64)
	}
	return b
}

// find reports where the segment's leftmost occurrence in v ends.
func (b *bitGlob) find(v string) (int, bool) {
	state := make([]uint64, len(b.wild))
	last, done := (b.n-1)/64, uint64(1)<<((b.n-1)%64)
	for i, r := range v {
		mask, ok := b.masks[r]
		if !ok {
			mask = b.wild
		}
		carry := uint64(1) // the segment may start at any rune
		for w := range state {
			next := state[w] >> 63
			state[w] = (state[w]<<1 | carry) & mask[w]
			carry = next
		}
		if state[last]&done != 0 {
			return i + utf8.RuneLen(r), true
		}
	}
	return 0, false
}

func compileGlob(pattern string) *globMatcher {
	g := &globMatcher{}
	line := globLine{}
	var seg []rune
	flushSeg := func() {
		if len(seg) > 0 || !line.stars {
			line.segs = append(line.segs, newGlobSeg(seg))
		}
		seg = nil
	}
	flushLine := func() {
		// The last piece is kept even when empty, since with a star before
		// it, an empty last piece is what lets the line end anywhere.
		line.segs = append(line.segs, newGlobSeg(seg))
		seg = nil
		g.lines = append(g.lines, line)
		line = globLine{}
	}
	escaped := false
	for _, r := range pattern {
		switch {
		case escaped:
			escaped = false
			if r == '\n' {
				flushLine()
				continue
			}
			seg = append(seg, r)
		case r == '\\':
			escaped = true
		case r == '*':
			flushSeg()
			line.stars = true
		case r == '?':
			seg = append(seg, anyRune)
		case r == '\n':
			flushLine()
		default:
			seg = append(seg, r)
		}
	}
	flushLine()
	return g
}

func newGlobSeg(runes []rune) globSeg {
	s := globSeg{runes: runes, isLit: true}
	for _, r := range runes {
		if r == anyRune {
			s.isLit = false
			break
		}
	}
	if s.isLit {
		s.lit = string(runes)
	} else if len(runes) > maxTriedSegment {
		s.bits = newBitGlob(runes)
	}
	return s
}

func (g *globMatcher) match(v string) bool {
	// Normalizing invalid UTF-8 to U+FFFD up front (as a regexp decodes it)
	// lets the rest compare bytes of valid strings. Values are almost always
	// valid, so this costs one scan.
	if !utf8.ValidString(v) {
		v = string([]rune(v)) // one U+FFFD per invalid byte
	}
	if len(g.lines) == 1 {
		if strings.IndexByte(v, '\n') >= 0 {
			return false
		}
		return g.lines[0].match(v)
	}
	if strings.Count(v, "\n")+1 != len(g.lines) {
		return false
	}
	for _, l := range g.lines {
		end := strings.IndexByte(v, '\n')
		if end < 0 {
			end = len(v)
		}
		if !l.match(v[:end]) {
			return false
		}
		if end < len(v) {
			v = v[end+1:]
		} else {
			v = ""
		}
	}
	return true
}

// match reports whether one newline-free line of value matches.
func (l globLine) match(v string) bool {
	if !l.stars {
		end, ok := l.segs[0].at(v, 0)
		return ok && end == len(v)
	}
	first, last := l.segs[0], l.segs[len(l.segs)-1]
	lo, ok := first.at(v, 0)
	if !ok {
		return false
	}
	hi, ok := last.suffixStart(v)
	if !ok || hi < lo {
		return false
	}
	// Each middle piece goes at its leftmost place within what the first and
	// last pieces leave over.
	for _, s := range l.segs[1 : len(l.segs)-1] {
		end, ok := s.find(v[:hi], lo)
		if !ok {
			return false
		}
		lo = end
	}
	return true
}

// at matches the segment at byte offset i of v, returning where it ends.
func (s globSeg) at(v string, i int) (int, bool) {
	if s.isLit {
		if strings.HasPrefix(v[i:], s.lit) {
			return i + len(s.lit), true
		}
		return 0, false
	}
	for _, want := range s.runes {
		if i >= len(v) {
			return 0, false
		}
		r, n := utf8.DecodeRuneInString(v[i:])
		if want != anyRune && want != r {
			return 0, false
		}
		i += n
	}
	return i, true
}

// suffixStart reports where the segment would have to start for it to end v.
func (s globSeg) suffixStart(v string) (int, bool) {
	i := len(v)
	for range s.runes {
		if i == 0 {
			return 0, false
		}
		_, n := utf8.DecodeLastRuneInString(v[:i])
		i -= n
	}
	end, ok := s.at(v, i)
	return i, ok && end == len(v)
}

// find places the segment at its leftmost occurrence in v at or after byte
// offset from, returning where that occurrence ends.
func (s globSeg) find(v string, from int) (int, bool) {
	if s.isLit {
		j := strings.Index(v[from:], s.lit)
		if j < 0 {
			return 0, false
		}
		return from + j + len(s.lit), true
	}
	if s.bits != nil {
		end, ok := s.bits.find(v[from:])
		return from + end, ok
	}
	for i := from; i < len(v); {
		if end, ok := s.at(v, i); ok {
			return end, true
		}
		_, n := utf8.DecodeRuneInString(v[i:])
		i += n
	}
	return 0, false
}
