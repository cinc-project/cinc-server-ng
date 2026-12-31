// Package search implements Chef's in-process search: it flattens objects into
// the field map Chef's indexer produces and evaluates Solr-style queries
// against that map, matching how chef-zero serves search without an external
// search engine.
package search

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
)

// maxFlattenBytes bounds the path keys Flatten builds for one document, counted
// as each key's length plus a slice entry. They cost keys x depth bytes, which
// the request body cap does not bound: a body nested thousands of levels deep
// would cost gigabytes. An ordinary node, even a large one, stays far below it.
const maxFlattenBytes = 8 << 20

// flattenEntryCost is what one indexed value costs beyond its key: a string
// header in the field's value slice.
const flattenEntryCost = 16

// Flatten produces Chef's searchable field map for a document, as erchef's
// chef_index_expand does. Every leaf value is indexed under its
// underscore-joined key path and under its own key, so a nested attribute
// foo.bar.baz is matched as "foo_bar_baz" or "baz". Every key of a nested
// object is also a value of the object's own path, so "foo:*" finds a document
// with anything under foo, and "foo:bar" one with a foo.bar. Array elements are
// indexed under the array's key. Keys and values are lowercased, so queries are
// case-insensitive.
//
// A document whose path keys would exceed maxFlattenBytes is indexed instead
// under each value's own key only ("baz"), which costs no more than the document
// itself. The whole document falls back, not the values past the budget, so
// what it can be found by does not depend on map iteration order. Top-level
// fields (name, chef_environment, run_list, ...) are their own path, so they
// stay searchable either way.
func Flatten(doc map[string]any) map[string][]string {
	if fields, ok := flatten(doc, true); ok {
		return fields
	}
	fields, _ := flatten(doc, false)
	return fields
}

// flatten indexes doc under full paths and own keys (paths) or under own keys
// alone. With paths it gives up, reporting false, once the path keys it built
// pass maxFlattenBytes.
//
// The values under one key are collected first and filed together, and a value
// is kept once however often it repeats. Filing them one at a time would hash
// the key for each, so a client could make a node with one very long key over
// one very long array cost the product of the two.
func flatten(doc map[string]any, paths bool) (map[string][]string, bool) {
	fields := map[string][]string{}
	budget := maxFlattenBytes
	// again holds the names filed more than once, whose values may repeat
	// between one place and another.
	var again map[string]struct{}
	file := func(name string, vals []string) {
		if have := fields[name]; have != nil {
			vals = append(have, vals...)
			if again == nil {
				again = map[string]struct{}{}
			}
			again[name] = struct{}{}
		}
		fields[name] = vals
	}
	// walk indexes the members of m, found at path (lowercased); the document
	// itself is at the top, where a member's path is its key.
	var walk func(path string, top bool, m map[string]any) bool
	// collect adds to vals what v contributes to the key it is found under,
	// indexing any objects within it as it goes.
	var collect func(vals []string, path string, v any) ([]string, bool)
	walk = func(path string, top bool, m map[string]any) bool {
		for k, v := range m {
			k = strings.ToLower(k)
			childPath := k
			if !top && paths {
				// Charge the key before building it, so an
				// over-budget key is never allocated.
				budget -= len(path) + 1 + len(k) + flattenEntryCost
				if budget < 0 {
					return false
				}
				childPath = path + "_" + k
			}
			vals, ok := collect(nil, childPath, v)
			if !ok {
				return false
			}
			if len(vals) == 0 {
				continue
			}
			vals = distinct(vals)
			file(k, vals)
			if childPath != k {
				file(childPath, vals)
			}
		}
		return true
	}
	collect = func(vals []string, path string, v any) ([]string, bool) {
		switch t := v.(type) {
		case map[string]any:
			for k := range t {
				vals = append(vals, strings.ToLower(k))
			}
			return vals, walk(path, false, t)
		case []any:
			for _, vv := range t {
				var ok bool
				if vals, ok = collect(vals, path, vv); !ok {
					return nil, false
				}
			}
			return vals, true
		default:
			// A null is indexed as "", which scalarString gives it.
			return append(vals, strings.ToLower(scalarString(t))), true
		}
	}
	if !walk("", true, doc) {
		return fields, false
	}
	for name := range again {
		fields[name] = distinct(fields[name])
	}
	return fields, true
}

// distinct returns vals without repeats, in a slice with no room to spare: an
// index keeps it for as long as the document exists, and callers may append to
// it without disturbing another key that shares it. vals itself is left as it
// is, for the same reason.
func distinct(vals []string) []string {
	if len(vals) < 2 || slices.IsSortedFunc(vals, ascending) {
		if cap(vals) > len(vals) {
			return slices.Clip(slices.Clone(vals))
		}
		return vals
	}
	sorted := slices.Clone(vals)
	slices.Sort(sorted)
	if n := len(slices.Compact(sorted)); n < len(sorted) {
		sorted = slices.Clone(sorted[:n]) // rather than keep room for the repeats
	}
	// A clone may still have some, by how memory is allocated.
	return slices.Clip(sorted)
}

// ascending orders strings strictly: a repeat counts as out of order.
func ascending(a, b string) int {
	if a == b {
		return -1
	}
	return strings.Compare(a, b)
}

// scalarString renders a JSON scalar as its searchable string form. A number
// decoded as its literal (json.Number, as cinc-server-ng's stored documents
// are) is indexed exactly as stored, matching Chef; one decoded as float64 is
// rendered without a trailing ".0".
func scalarString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return string(t)
	case bool:
		return strconv.FormatBool(t)
	case float64:
		return strconv.FormatFloat(t, 'g', -1, 64)
	default:
		return ""
	}
}
