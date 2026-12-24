// Package search implements Chef's in-process search: it flattens objects into
// the field map Chef's indexer produces and evaluates Solr-style queries
// against that map, matching how chef-zero serves search without an external
// search engine.
package search

import (
	"encoding/json"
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
func flatten(doc map[string]any, paths bool) (map[string][]string, bool) {
	fields := map[string][]string{}
	budget := maxFlattenBytes
	add := func(path, key, val string) {
		val = strings.ToLower(val)
		fields[key] = append(fields[key], val)
		if path != key {
			fields[path] = append(fields[path], val)
		}
	}
	// walk indexes v, found under key at path; both are already lowercased. The
	// document itself is at depth 0, where there is no key to index under.
	var walk func(path, key string, depth int, v any) bool
	walk = func(path, key string, depth int, v any) bool {
		switch t := v.(type) {
		case map[string]any:
			for k, vv := range t {
				k = strings.ToLower(k)
				childPath := k
				if depth > 0 {
					add(path, key, k)
					if paths {
						// Charge the key before building it, so an
						// over-budget key is never allocated.
						budget -= len(path) + 1 + len(k) + flattenEntryCost
						if budget < 0 {
							return false
						}
						childPath = path + "_" + k
					}
				}
				if !walk(childPath, k, depth+1, vv) {
					return false
				}
			}
		case []any:
			for _, vv := range t {
				if !walk(path, key, depth, vv) {
					return false
				}
			}
		default:
			if depth > 0 {
				// A null is indexed as "", which scalarString gives it.
				add(path, key, scalarString(t))
			}
		}
		return true
	}
	ok := walk("", "", 0, doc)
	return fields, ok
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
