package api

import (
	"slices"
	"strconv"
	"strings"
)

// version is a cookbook version read for comparing. Reading costs its length,
// which for a constraint is up to its author: erchef accepts any number of
// leading zeros. So each is read once, however many it is compared with, and
// what is kept of a number does not include them.
type version []versionSegment

type versionSegment struct {
	// text is the segment as written, or a number in its shortest form.
	text    string
	n       int
	numeric bool
}

var zeroSegment = versionSegment{text: "0", numeric: true}

func parseVersion(s string) version {
	v := make(version, 0, 3)
	for text := range strings.SplitSeq(s, ".") {
		n, err := strconv.Atoi(text)
		if err == nil {
			text = strconv.Itoa(n)
		}
		v = append(v, versionSegment{text, n, err == nil})
	}
	return v
}

func (v version) String() string {
	parts := make([]string, len(v))
	for i, s := range v {
		parts[i] = s.text
	}
	return strings.Join(parts, ".")
}

// compare orders dotted numeric versions (e.g. "1.2.0" vs "1.10.0"),
// returning -1, 0, or 1. Missing trailing segments are treated as zero.
//
// A segment that is not an integer is compared lexically instead. Chef rejects
// such a version, but this server stores whatever it is handed, and the previous
// behaviour — strconv.Atoi with 0 on failure — made "1.0.0-alpha" and "1.0.0"
// compare *equal*. That leaves the ordering non-total, and the version sorts
// built on it are not stable: which of two such versions "_latest" resolved to
// depended on the order the store happened to return them in. Lexical fallback
// is not semver prerelease ordering (nothing here claims to be), but it is
// deterministic, which is the property the callers need.
func (v version) compare(w version) int {
	for i := range max(len(v), len(w)) {
		a, b := zeroSegment, zeroSegment
		if i < len(v) {
			a = v[i]
		}
		if i < len(w) {
			b = w[i]
		}
		switch {
		case !a.numeric || !b.numeric:
			if c := strings.Compare(a.text, b.text); c != 0 {
				return c
			}
		case a.n < b.n:
			return -1
		case a.n > b.n:
			return 1
		}
	}
	return 0
}

// sortNewestFirst sorts cookbook versions, newest first.
func sortNewestFirst(versions []string) {
	if len(versions) < 2 {
		return
	}
	type parsed struct {
		text string
		v    version
	}
	all := make([]parsed, len(versions))
	for i, text := range versions {
		all[i] = parsed{text, parseVersion(text)}
	}
	slices.SortFunc(all, func(a, b parsed) int { return b.v.compare(a.v) })
	for i := range all {
		versions[i] = all[i].text
	}
}

// constraint is a Chef version constraint such as "= 1.0.0", ">= 2.1" or
// "~> 1.4". The zero value allows anything.
type constraint struct {
	op    string // "" for a bare version, which is treated as "= version"
	ver   version
	upper version // the exclusive upper bound of "~>"
}

func parseConstraint(s string) constraint {
	s = strings.TrimSpace(s)
	if s == "" {
		return constraint{}
	}
	op, ver := splitConstraint(s)
	c := constraint{op: op, ver: parseVersion(ver)}
	if op == "~>" {
		c.upper = c.ver.pessimisticUpper()
	}
	return c
}

// String is the constraint as dep_selector prints one that is not empty.
func (c constraint) String() string {
	op := c.op
	if op == "" {
		op = "="
	}
	return op + " " + c.ver.String()
}

// allows reports whether a cookbook version satisfies the constraint.
func (c constraint) allows(v version) bool {
	if c.ver == nil {
		return true
	}
	cmp := v.compare(c.ver)
	switch c.op {
	case "!=":
		return cmp != 0
	case ">":
		return cmp > 0
	case "<":
		return cmp < 0
	case ">=":
		return cmp >= 0
	case "<=":
		return cmp <= 0
	case "~>":
		return cmp >= 0 && v.compare(c.upper) < 0
	default: // "=", "==" and a bare version
		return cmp == 0
	}
}

// splitConstraint separates an operator prefix from the version, tolerating an
// optional space between them ("~> 1.2" or "~>1.2").
func splitConstraint(c string) (op, ver string) {
	for _, candidate := range []string{"~>", ">=", "<=", "==", "!=", "=", ">", "<"} {
		if strings.HasPrefix(c, candidate) {
			return candidate, strings.TrimSpace(c[len(candidate):])
		}
	}
	return "", c
}

// pessimisticUpper returns the exclusive upper bound for a "~>" constraint on
// v: the last specified component is the one allowed to move, so the ceiling is
// the constraint with that component dropped and the new last incremented.
// "~> 1.2" yields "2", "~> 1.2.3" yields "1.3", and "~> 1" yields "2".
//
// A one-component constraint used to return a sentinel ceiling of 1<<30, which
// made "~> 1" unbounded above and let an environment pinned to it hand a node a
// 2.x cookbook — the major-version jump the operator exists to prevent. There is
// nothing special about that case: dropping no component and incrementing the
// only one gives the right answer, which is what Rubygems does.
func (v version) pessimisticUpper() version {
	up := slices.Clone(v[:max(1, len(v)-1)])
	last := &up[len(up)-1]
	last.n++
	last.text, last.numeric = strconv.Itoa(last.n), true
	return up
}
