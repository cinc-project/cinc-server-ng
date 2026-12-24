package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/url"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/chefjson"
	"github.com/cinc-project/cinc-server-ng/internal/search"
	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// searchCache memoizes the flattened searchable view of stored documents.
//
// Flattening (and the node attribute-precedence merge) is the dominant per-query
// cost, and a collection is usually searched far more often than it is written.
// Each entry is validated against the store's backing slice by identity: the
// store never mutates a value in place (Put writes a fresh slice), so an entry
// whose raw slice still aliases the stored one is known current. A write
// replaces the slice, so the stale entry simply fails the identity check and is
// recomputed — no explicit invalidation is needed. Entries for deleted objects
// linger but are bounded by the set of distinct keys ever searched; cinc-server-ng
// is a short-lived in-memory test server, so this is acceptable.
//
// A search scan reads one entry per stored document, so the hit path must not
// contend: the cache is a sync.Map, giving lock-free reads (the common case is a
// hit on unchanged content) while a first-flatten or post-write recompute does a
// single Store.
type searchCache struct {
	m sync.Map // key string -> searchEntry
	// n approximates the number of live entries. Entries are recomputable, so
	// when the cache outgrows maxSearchCacheEntries it is simply dropped whole
	// rather than evicted one at a time: an LRU would need bookkeeping on every
	// read, and reads here are the hot path (one per document on a scan).
	n atomic.Int64
}

// maxSearchCacheEntries bounds the flatten cache. Without a bound it grows with
// every distinct document ever searched, which was acceptable for a short-lived
// test server but is a leak for one holding a fleet. The inverted index, not
// this cache, is what makes repeat queries fast; this only spares re-deriving
// the merged view of the rows a projection returns.
const maxSearchCacheEntries = 16384

type searchEntry struct {
	raw    []byte // identity-checked against the current stored slice
	merged map[string]any
	fields map[string][]string
}

func newSearchCache() *searchCache {
	return &searchCache{}
}

// store adds an entry, discarding the whole cache if it has outgrown its bound.
func (c *searchCache) store(key string, e searchEntry) {
	if c.n.Load() >= maxSearchCacheEntries {
		c.m.Clear()
		c.n.Store(0)
	}
	if _, loaded := c.m.Swap(key, e); !loaded {
		c.n.Add(1)
	}
}

// searchDoc returns the searchable view of a stored document: its merged form
// (a node's attribute-precedence merge when mergeAttrs is set, otherwise the
// decoded object) and its flattened field map. Results are cached and reused
// while the underlying stored bytes are unchanged. ok is false when raw is not
// decodable JSON, in which case the caller skips the document.
func (a *API) searchDoc(coll, id string, raw []byte, mergeAttrs bool) (merged map[string]any, fields map[string][]string, ok bool) {
	key := coll + "\x00" + id

	if v, hit := a.search.m.Load(key); hit {
		if e := v.(searchEntry); sameBytes(e.raw, raw) {
			return e.merged, e.fields, true
		}
	}

	doc, err := chefjson.DecodeObject(raw)
	if err != nil {
		return nil, nil, false
	}
	searchable := doc
	if mergeAttrs {
		searchable = nodeSearchDoc(doc)
	}
	fields = searchFields(coll, searchable)

	a.search.store(key, searchEntry{raw: raw, merged: searchable, fields: fields})
	return searchable, fields, true
}

// searchFields flattens the searchable view of a document in coll. A data bag
// item is searchable by the data_bag and chef_type erchef gives it when
// indexing (chef_data_bag_item:ejson_for_indexing), which replace any of its
// own but are no part of the item a partial search projects from.
func searchFields(coll string, view map[string]any) map[string][]string {
	if bag, ok := strings.CutPrefix(coll, dataBagItemsColl("")); ok {
		view = maps.Clone(view)
		view["data_bag"] = bag
		view["chef_type"] = chefTypeDataBagItem
	}
	return search.Flatten(view)
}

// searchDocCached returns the cached searchable view for a document if one is
// present and still current (its stored slice unchanged), without computing on a
// miss. The scan uses this for the cheap hit path so the expensive flatten of
// missing entries can be batched and parallelized separately.
func (a *API) searchDocCached(coll, id string, raw []byte) (fields map[string][]string, ok bool) {
	if v, hit := a.search.m.Load(coll + "\x00" + id); hit {
		if e := v.(searchEntry); sameBytes(e.raw, raw) {
			return e.fields, true
		}
	}
	return nil, false
}

// sameBytes reports whether two slices hold the same bytes, which is what makes
// a cached flatten still current.
//
// This used to compare backing arrays, on the reasoning that the store never
// mutates a value in place — true, but only the memory backend hands back the
// stored slice at all. The SQLite backend scans a fresh slice per row on every
// read, so an identity check could never hold there: the cache missed on every
// row of every search while still paying a sync.Map store per document, and
// clearing itself wholesale every maxSearchCacheEntries.
//
// Comparing content is correct on both (equal bytes flatten identically) and a
// memcmp is orders of magnitude cheaper than the decode-and-flatten it saves.
func sameBytes(a, b []byte) bool {
	return bytes.Equal(a, b)
}

// match is one search hit: its id and the raw stored object (returned verbatim
// for whole-object results). A partial-search projection needs the merged view,
// but only for the rows in the result window, so it is re-fetched there from the
// flatten cache rather than carried on every match.
type match struct {
	id  string
	raw json.RawMessage
}

// collectAll returns every document in the index as a match, sorted by id,
// without decoding or flattening any of them. This is the match-all (*:*) fast
// path for whole-object results: the field map is never consulted, so the
// dominant flatten cost is skipped entirely.
func (a *API) collectAll(org *store.Org, idx searchIndex) ([]match, error) {
	var matches []match
	if err := org.Range(idx.collection, func(id string, raw []byte) bool {
		matches = append(matches, match{id: id, raw: raw})
		return true
	}); err != nil {
		return nil, err
	}
	sort.Slice(matches, func(i, j int) bool { return matches[i].id < matches[j].id })
	return matches, nil
}

// collectMatches scans an index's collection and returns the documents matching
// query, sorted by id. Cached documents are matched inline on the cheap hit path;
// the expensive part — decoding, merging, and flattening uncached documents — is
// the dominant cost of a cold scan, so it is batched and fanned out across
// workers. Documents are read copy-free and the flatten cache it populates makes
// later scans cheap. Splitting the work this way keeps warm scans free of any
// goroutine overhead while still parallelizing the cold flatten.
func (a *API) collectMatches(ctx context.Context, org *store.Org, idx searchIndex, query search.Query) ([]match, error) {
	type doc struct {
		id  string
		raw []byte
	}
	var matches []match
	var misses []doc
	if err := org.Range(idx.collection, func(id string, raw []byte) bool {
		if ctx.Err() != nil {
			return false
		}
		if fields, ok := a.searchDocCached(idx.collection, id, raw); ok {
			if query.Matches(fields) {
				matches = append(matches, match{id: id, raw: raw})
			}
		} else {
			// raw is the stored backing slice (read-only); safe to flatten outside
			// the lock and concurrently, since the store never mutates it in place.
			misses = append(misses, doc{id, raw})
		}
		return true
	}); err != nil {
		return nil, err
	}

	if len(misses) > 0 {
		// len(misses) is bounded by the documents already resident in the store
		// (one bool per uncached doc), not a per-request user-controlled size, so
		// this cannot be driven to an out-of-bounds allocation.
		// nosemgrep: go-uncontrolled-allocation
		hit := make([]bool, len(misses))
		parallelFor(len(misses), func(i int) {
			if ctx.Err() != nil {
				return
			}
			_, fields, ok := a.searchDoc(idx.collection, misses[i].id, misses[i].raw, idx.mergeAttrs)
			if ok && query.Matches(fields) {
				hit[i] = true
			}
		})
		for i, d := range misses {
			if hit[i] {
				matches = append(matches, match{id: d.id, raw: d.raw})
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err // the scan was abandoned part way
	}

	sort.Slice(matches, func(i, j int) bool { return matches[i].id < matches[j].id })
	return matches, nil
}

// parallelFor runs fn for each index 0..n-1. Small scans run serially to avoid
// goroutine overhead; larger ones are fanned out across GOMAXPROCS workers
// pulling indices off a shared counter. fn must be safe to call concurrently for
// distinct indices (each writes only its own slot).
func parallelFor(n int, fn func(i int)) {
	const serialThreshold = 64
	workers := runtime.GOMAXPROCS(0)
	if n < serialThreshold || workers <= 1 {
		for i := range n {
			fn(i)
		}
		return
	}
	if workers > n {
		workers = n
	}
	var next atomic.Int64
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= n {
					return
				}
				fn(i)
			}
		}()
	}
	wg.Wait()
}

// Search is served in-process: matching objects are flattened the way Chef's
// indexer would and filtered by a parsed Solr query. The built-in indexes are
// node, role, client, and environment; any other index name is treated as a
// data bag. The node index searches deep-merged attributes (default < normal <
// override < automatic) plus top-level fields, matching chef-client.

const defaultSearchRows = 1000

// maxSearchTime is how long one query may be evaluated before it is refused.
// The limits on a query's size (search.Parse) leave room for one that walks
// every value in a large index thousands of times. An ordinary query takes
// milliseconds, so this is reached only by one no fleet could want answered.
const maxSearchTime = 30 * time.Second

func (a *API) registerSearchRoutes(mux *recordingMux) {
	mux.HandleFunc("GET /organizations/{org}/search", a.listSearchIndexes)
	mux.HandleFunc("GET /organizations/{org}/search/{index}", a.runSearch)
	mux.HandleFunc("POST /organizations/{org}/search/{index}", a.runSearch)
}

func (a *API) listSearchIndexes(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	base := requestBaseURL(r) + "/organizations/" + org.Name() + "/search/"
	out := map[string]string{
		"node":        base + "node",
		"role":        base + "role",
		"client":      base + "client",
		"environment": base + "environment",
	}
	// The data bag indexes are the names GET /data lists, which needs read on
	// the data container, so an actor without that read is not shown them
	// here either. erchef lists them to anyone in the org; this is a
	// deliberate difference that only matters once an admin narrows the
	// container's ACL (by default clients and users hold that read).
	listBags, err := a.mayListDataBags(org, r)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !listBags {
		writeJSON(w, http.StatusOK, out)
		return
	}
	keys, err := org.Keys(dataBagsColl)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, bag := range keys {
		out[bag] = base + bag
	}
	writeJSON(w, http.StatusOK, out)
}

// mayListDataBags reports whether the request's actor holds read on the org's
// data container, as GET /data requires. It is always true when enforcement
// is off, for an unauthenticated (auth disabled) request, and for the
// superuser.
func (a *API) mayListDataBags(org *store.Org, r *http.Request) (bool, error) {
	if !a.enforceACL {
		return true, nil
	}
	actor, ok := actorFromContext(r.Context())
	if !ok || actor.IsGlobalAdmin {
		return true, nil
	}
	return a.actorAllowed(org, actor, "containers", "data", "read")
}

// searchIndex describes where an index's documents live, how to address one,
// and which ACL governs reading them. aclType/aclObject mirror what
// classifyRequest would require of the equivalent direct read route, so search
// results can be filtered to what the actor could have fetched directly.
// aclObject is empty for indexes whose documents are governed one ACL per
// document (nodes, roles, clients, environments) and names the owning object
// for data bags, whose items all share the bag's ACL.
type searchIndex struct {
	collection string
	mergeAttrs bool // node-style attribute precedence merge
	aclType    string
	aclObject  string
	urlFor     func(r *http.Request, org, id string) string
}

func (a *API) resolveIndex(r *http.Request, org *store.Org, name string) (searchIndex, bool, error) {
	switch name {
	case "node", "role", "client", "environment":
		coll := name + "s"
		return searchIndex{
			collection: coll,
			mergeAttrs: name == "node",
			aclType:    coll,
			urlFor:     func(r *http.Request, org, id string) string { return objectURL(r, org, coll, id) },
		}, true, nil
	default:
		_, ok, err := org.View(dataBagsColl, name)
		if err != nil {
			return searchIndex{}, false, err
		}
		if !ok {
			return searchIndex{}, false, nil
		}
		return searchIndex{
			collection: dataBagItemsColl(name),
			aclType:    "data",
			aclObject:  name,
			urlFor:     func(r *http.Request, org, id string) string { return dataBagURL(r, org, name) + "/" + id },
		}, true, nil
	}
}

// searchReadFilter returns a predicate reporting whether the request's actor
// may read a matched document, or nil when no filtering applies — enforcement
// off (the permissive default), no authenticated actor, or the superuser.
//
// A search scans a whole collection, so the filter must not cost a store read
// per row. Group membership and the org's stored ACLs are each resolved once
// up front and the per-row decision is then made from memory.
func (a *API) searchReadFilter(r *http.Request, org *store.Org, idx searchIndex) (func(id string) bool, error) {
	if !a.enforceACL {
		return nil, nil
	}
	actor, ok := actorFromContext(r.Context())
	if !ok || actor.IsGlobalAdmin {
		return nil, nil
	}
	// A data bag's items all share the bag's ACL, so one check decides the
	// whole index.
	if idx.aclObject != "" {
		allowed, err := a.actorAllowed(org, actor, idx.aclType, idx.aclObject, "read")
		if err != nil {
			return nil, err
		}
		return func(string) bool { return allowed }, nil
	}

	member, err := a.actorGroups(org, actor)
	if err != nil {
		return nil, err
	}
	stored := map[string]bool{}
	prefix := idx.aclType + "/"
	if err := org.Range("acls", func(key string, raw []byte) bool {
		name, ok := strings.CutPrefix(key, prefix)
		if !ok {
			return true
		}
		// The typed decode avoids building a map[string]any per ACL document,
		// which a collection-wide scan would otherwise pay for every row on
		// every request. An unexpected shape falls back to the tolerant decode.
		if ace, ok := decodeReadACE(raw); ok {
			stored[name] = ace.allows(actor, member)
			return true
		}
		var acl map[string]any
		if json.Unmarshal(raw, &acl) == nil {
			stored[name] = aceAllows(acl["read"], actor, member)
		}
		return true
	}); err != nil {
		return nil, err
	}
	// An object with no stored ACL falls back to what loadACL reports on the
	// direct read route (fallbackACL): its container's ACL as stored now, the
	// same for every row, plus, for a client, the client itself.
	fallback, err := creationACL(org, idx.aclType)
	if err != nil {
		return nil, err
	}
	byDefault := aceAllows(fallback["read"], actor, member)
	self := ""
	if idx.aclType == "clients" && actor.IsClient {
		self = actor.Name
	}
	return func(id string) bool {
		if allowed, ok := stored[id]; ok {
			return allowed
		}
		return byDefault || (self != "" && id == self)
	}, nil
}

func (a *API) runSearch(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	// The parameters are judged before the index is looked up, in this order,
	// as erchef's validate_request does.
	params := r.URL.Query()
	qStr := "*:*"
	if params.Has("q") {
		qStr = params.Get("q")
	}
	query, err := search.Parse(qStr)
	if errors.Is(err, search.ErrLimit) {
		// Not echoed, since it may be very long, and erchef has no such limits.
		writeError(w, http.StatusBadRequest, "invalid search query: "+err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid search query: '"+qStr+"'")
		return
	}
	start, ok := searchParam(w, params, "start", 0)
	if !ok {
		return
	}
	rows, ok := searchParam(w, params, "rows", defaultSearchRows)
	if !ok {
		return
	}

	indexName := r.PathValue("index")
	idx, ok, err := a.resolveIndex(r, org, indexName)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "I don't know how to search for "+indexName+" data objects.")
		return
	}

	// Partial search (POST body of result-key -> attribute path) is applied per
	// matching row; an empty or absent body yields whole-object results.
	var partial map[string][]string
	if r.Method == http.MethodPost {
		if err := json.NewDecoder(r.Body).Decode(&partial); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid partial search body")
			return
		}
		if msg := checkPartialSearchBody(partial); msg != "" {
			writeError(w, http.StatusRequestEntityTooLarge, msg)
			return
		}
	}

	// Match-all needs no index at all: every stored document qualifies, so read
	// them straight out. Anything else resolves through the inverted index.
	var matches []match
	if search.IsMatchAll(query) {
		matches, err = a.collectAll(org, idx)
	} else {
		matches, err = a.findMatches(r.Context(), org, idx, query)
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		writeError(w, http.StatusServiceUnavailable, "search took too long to evaluate; try a narrower query")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Drop documents the actor could not have read directly, before the window
	// is taken, so neither the rows nor "total" disclose them.
	matches, err = a.filterReadable(r, org, idx, matches)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	total := len(matches)
	// Clamp the window without ever computing start+rows directly: both are
	// caller-supplied and can be near math.MaxInt, so the sum can overflow to a
	// negative value and produce an invalid (low > high) slice. rows is
	// non-negative (searchParam rejects negatives), so comparing it against the
	// remaining row count is overflow-safe.
	lo := clamp(start, 0, total)
	hi := total
	if rows <= total-lo {
		hi = lo + rows
	}
	window := matches[lo:hi]

	if partial == nil {
		rows := make([]json.RawMessage, len(window))
		for i, m := range window {
			switch {
			case idx.aclObject != "":
				// A data bag item comes back through search in Chef's wrapped
				// form, unlike the flat document a direct read returns.
				rows[i] = wrapStoredDataBagItem(idx.aclObject, m.id, m.raw)
			case idx.collection == "clients":
				rows[i] = clientSearchRow(r, m.raw)
			default:
				rows[i] = m.raw
			}
		}
		writeSearchRows(w, total, start, rows)
		return
	}

	a.writePartialSearch(w, r, org, idx, partial, total, start, window)
}

// clientSearchRow is a stored client as search returns it: the document a
// direct read gives at the request's API version (both are erchef's
// chef_client:assemble_client_ejson).
func clientSearchRow(r *http.Request, raw []byte) []byte {
	return enveloped("clients", orgSegment(r), actorView(r, raw))
}

// nodeSearchDoc produces the searchable view of a node, as erchef's
// chef_node:ejson_for_indexing does: its attribute precedence levels
// deep-merged (default < normal < override < automatic), overlaid with the
// node's own fields, so an attribute named "name" or "chef_environment" cannot
// disguise the node. "recipe" and "role" are the names in its run list. The
// levels themselves are not part of it: only the winning value of an attribute
// is searchable.
func nodeSearchDoc(node map[string]any) map[string]any {
	merged := map[string]any{}
	for _, level := range []string{"default", "normal", "override", "automatic"} {
		if attrs, ok := node[level].(map[string]any); ok {
			deepMerge(merged, attrs)
		}
	}
	for _, field := range []string{"name", "chef_environment", "policy_name", "policy_group"} {
		if v := node[field]; v != nil {
			merged[field] = v
		}
	}
	runList, _ := node["run_list"].([]any)
	merged["chef_type"] = "node"
	merged["run_list"] = runList
	merged["recipe"] = runListNames(runList, "recipe[")
	merged["role"] = runListNames(runList, "role[")
	return merged
}

// runListNames returns the names of the run list items of one type, given as
// its "recipe[" or "role[" prefix.
func runListNames(runList []any, prefix string) []any {
	names := []any{}
	for _, item := range runList {
		if s, ok := item.(string); ok && strings.HasPrefix(s, prefix) {
			names = append(names, strings.TrimSuffix(s[len(prefix):], "]"))
		}
	}
	return names
}

// deepMerge recursively merges src into dst, with src winning on scalar keys.
func deepMerge(dst, src map[string]any) {
	for k, v := range src {
		if sub, ok := v.(map[string]any); ok {
			if existing, ok := dst[k].(map[string]any); ok {
				deepMerge(existing, sub)
				continue
			}
			cp := map[string]any{}
			deepMerge(cp, sub)
			dst[k] = cp
			continue
		}
		dst[k] = v
	}
}

// traversePath walks doc following path, returning nil if any segment is absent.
func traversePath(doc map[string]any, path []string) any {
	var cur any = doc
	for _, key := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur, ok = m[key]
		if !ok {
			return nil
		}
	}
	return cur
}

// searchParam reads start or rows, or answers 400 and returns false when it is
// not a non-negative integer (chef_index_query:decode). One too large for an int
// is read as the largest, which is past the end of any result just the same.
func searchParam(w http.ResponseWriter, params url.Values, key string, def int) (int, bool) {
	if !params.Has(key) {
		return def, true
	}
	v := params.Get(key)
	n, err := strconv.Atoi(v)
	if n < 0 || (err != nil && !errors.Is(err, strconv.ErrRange)) {
		writeError(w, http.StatusBadRequest, "invalid '"+key+"' value: '"+v+"'")
		return 0, false
	}
	return n, true
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// findMatches resolves a query through the collection's inverted index, so cost
// tracks the number of candidates rather than the size of the collection. A
// query the planner does not recognize falls back to scanning, which is always
// correct — the index is an optimization of the scan, never a redefinition. It
// stops once ctx is done or the query has run for searchTimeout, returning the
// context's error.
func (a *API) findMatches(ctx context.Context, org *store.Org, idx searchIndex, query search.Query) ([]match, error) {
	ci, err := a.searchIdx.get(org, idx.collection, idx.mergeAttrs)
	if err != nil {
		return nil, err
	}
	// Taking the lock waits for a build under way, which is not charged to the
	// query.
	ci.mu.RLock()
	indexed := ci.size()
	ci.mu.RUnlock()
	ctx, cancel := context.WithTimeout(ctx, a.searchTimeout)
	defer cancel()
	ids, planned := search.Plan(query, postingsView{ctx, ci})
	if err := ctx.Err(); err != nil {
		return nil, err // the plan was abandoned part way
	}
	if !planned {
		// Falling back to a scan costs what the index exists to avoid, so it is
		// counted rather than left to be inferred from latency.
		a.stats.searches.With(searchScanned).Inc()
		return a.collectMatches(ctx, org, idx, query)
	}
	a.stats.searches.With(searchPlanned).Inc()
	return fetchMatches(org, idx.collection, ids, indexed)
}

// fetchMatches reads the matched documents. A scan reads the whole collection
// once; individual reads cost a lookup each, so the scan only pays off when the
// result set is a large share of what is stored.
func fetchMatches(org *store.Org, coll string, ids search.DocIDs, indexed int) ([]match, error) {
	matches := make([]match, 0, len(ids))
	if indexed > 0 && len(ids)*4 >= indexed {
		if err := org.Range(coll, func(id string, raw []byte) bool {
			if _, ok := ids[id]; ok {
				matches = append(matches, match{id: id, raw: raw})
			}
			return true
		}); err != nil {
			return nil, err
		}
	} else {
		for id := range ids {
			raw, ok, err := org.View(coll, id)
			if err != nil {
				return nil, err
			}
			if ok {
				matches = append(matches, match{id: id, raw: raw})
			}
		}
	}
	sort.Slice(matches, func(i, j int) bool { return matches[i].id < matches[j].id })
	return matches, nil
}

// filterReadable drops the documents the actor could not have fetched directly.
//
// How that is cheapest to establish depends on how many matched. Resolving the
// org's stored ACLs in bulk is worth it for a broad result set, but for a
// handful of rows — which an indexed query now commonly returns — checking each
// one directly touches far less.
func (a *API) filterReadable(r *http.Request, org *store.Org, idx searchIndex, matches []match) ([]match, error) {
	if !a.enforceACL || len(matches) == 0 {
		return matches, nil
	}
	actor, ok := actorFromContext(r.Context())
	if !ok || actor.IsGlobalAdmin {
		return matches, nil
	}

	// A data bag's items all share the bag's ACL, so one check decides them all.
	if idx.aclObject != "" {
		allowed, err := a.actorAllowed(org, actor, idx.aclType, idx.aclObject, "read")
		if err != nil {
			return nil, err
		}
		if allowed {
			return matches, nil
		}
		return nil, nil
	}

	// Below this many rows, per-object checks read less than resolving every
	// stored ACL in the organization.
	const bulkThreshold = 64
	readable := matches[:0]
	if len(matches) <= bulkThreshold {
		for _, m := range matches {
			allowed, err := a.actorAllowed(org, actor, idx.aclType, m.id, "read")
			if err != nil {
				return nil, err
			}
			if allowed {
				readable = append(readable, m)
			}
		}
		return readable, nil
	}

	allow, err := a.searchReadFilter(r, org, idx)
	if err != nil {
		return nil, err
	}
	if allow == nil {
		return matches, nil
	}
	for _, m := range matches {
		if allow(m.id) {
			readable = append(readable, m)
		}
	}
	return readable, nil
}
