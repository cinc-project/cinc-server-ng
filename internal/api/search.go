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
	"slices"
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
// linger until the cache next outgrows its bound.
//
// A search scan reads one entry per stored document, so the hit path must not
// contend: the cache is a sync.Map, giving lock-free reads (the common case is a
// hit on unchanged content) while a first-flatten or post-write recompute does a
// single Store.
type searchCache struct {
	m sync.Map // key string -> *searchEntry
	// n and bytes are the number of entries and the sum of their sizes. Entries
	// are recomputable, so when the cache outgrows either bound some are simply
	// dropped, whichever come first: an LRU would need bookkeeping on every
	// read, and reads here are the hot path (one per document on a scan).
	n     atomic.Int64
	bytes atomic.Int64
	// maxBytes is maxSearchCacheBytes, but for tests.
	maxBytes int64
	// evicting is held by the one goroutine dropping entries.
	evicting sync.Mutex
}

// maxSearchCacheEntries bounds the flatten cache. Without a bound it grows with
// every distinct document ever searched, which was acceptable for a short-lived
// test server but is a leak for one holding a fleet. The inverted index, not
// this cache, is what makes repeat queries fast; this only spares re-deriving
// the merged view of the rows a projection returns.
const maxSearchCacheEntries = 16384

// maxSearchCacheBytes bounds the memory the cache's entries take, which their
// number does not: a decoded document can be tens of times the size of its JSON
// (an array of small numbers), and any client may store one as large as a
// request body and have it cached with a partial search.
const maxSearchCacheBytes = 256 << 20

// searchCacheEntryShare is the least number of entries the cache is to have room
// for: a document larger than that share of it is not cached at all, rather
// than drop many others for it.
const searchCacheEntryShare = 16

type searchEntry struct {
	raw    []byte // compared with the bytes stored now
	merged map[string]any
	// fields is the flattened view, or nil if only a projection has wanted the
	// document so far: an index query does not need it.
	fields map[string][]string
	size   int64 // what the entry takes, as counted in searchCache.bytes
}

func newSearchCache() *searchCache {
	return &searchCache{maxBytes: maxSearchCacheBytes}
}

// store adds an entry, dropping others if the cache has outgrown its bounds.
func (c *searchCache) store(key string, e searchEntry) {
	e.size = e.memory()
	if e.size > c.maxBytes/searchCacheEntryShare {
		c.drop(key) // what it holds for the key is of an older document
		return
	}
	c.n.Add(1)
	c.bytes.Add(e.size)
	if old, loaded := c.m.Swap(key, &e); loaded {
		c.n.Add(-1)
		c.bytes.Add(-old.(*searchEntry).size)
	}
	if c.n.Load() > maxSearchCacheEntries || c.bytes.Load() > c.maxBytes {
		c.evict()
	}
}

// evict drops entries until the cache is a quarter below its bounds, so that
// it is not needed again for each entry added. The rest stay, or a search over
// slightly more than the cache holds would never find anything in it.
func (c *searchCache) evict() {
	if !c.evicting.TryLock() {
		return // another goroutine is at it
	}
	defer c.evicting.Unlock()
	c.m.Range(func(key, _ any) bool {
		if c.n.Load() <= maxSearchCacheEntries*3/4 && c.bytes.Load() <= c.maxBytes*3/4 {
			return false
		}
		c.drop(key.(string))
		return true
	})
}

func (c *searchCache) drop(key string) {
	if old, loaded := c.m.LoadAndDelete(key); loaded {
		c.n.Add(-1)
		c.bytes.Add(-old.(*searchEntry).size)
	}
}

// load returns the entry for a document if there is one and it is still current.
func (c *searchCache) load(key string, raw []byte) (*searchEntry, bool) {
	if v, hit := c.m.Load(key); hit {
		if e := v.(*searchEntry); sameBytes(e.raw, raw) {
			return e, true
		}
	}
	return nil, false
}

// Roughly what the Go runtime spends on a decoded document, beyond the text of
// its strings.
const (
	mapMemory    = 48 // a map's header
	memberMemory = 48 // a member of an object: its key and value, and the slots a map keeps free
	valueMemory  = 16 // an interface, or the header of a string it holds
)

// memory estimates what the entry takes, its own copy of the document included.
func (e *searchEntry) memory() int64 {
	size := int64(len(e.raw)) + valueSize(e.merged)
	for field, values := range e.fields {
		size += memberMemory + int64(len(field))
		for _, v := range values {
			size += valueMemory + int64(len(v))
		}
	}
	return size
}

// valueSize estimates the memory a decoded JSON value takes beyond the
// interface that holds it.
func valueSize(v any) int64 {
	switch t := v.(type) {
	case map[string]any:
		if len(t) == 0 {
			return mapMemory
		}
		size := int64(mapMemory + memberMemory*max(len(t), 8)) // a map starts with room for 8
		for k, vv := range t {
			size += int64(len(k)) + valueSize(vv)
		}
		return size
	case []any:
		size := int64(valueMemory + valueMemory*len(t))
		for _, vv := range t {
			size += valueSize(vv)
		}
		return size
	case string:
		return valueMemory + int64(len(t))
	case json.Number:
		return valueMemory + int64(len(t))
	}
	return 0
}

// searchDoc returns the searchable view of a stored document: its merged form
// (a node's attribute-precedence merge when mergeAttrs is set, otherwise the
// decoded object) and its flattened field map. Results are cached and reused
// while the underlying stored bytes are unchanged. ok is false when raw is not
// decodable JSON, in which case the caller skips the document.
func (a *API) searchDoc(coll, id string, raw []byte, mergeAttrs bool) (merged map[string]any, fields map[string][]string, ok bool) {
	key := coll + "\x00" + id

	e, hit := a.search.load(key, raw)
	if hit && e.fields != nil {
		return e.merged, e.fields, true
	}
	if hit {
		merged = e.merged
	} else if merged, ok = decodeSearchable(raw, mergeAttrs); !ok {
		return nil, nil, false
	}
	fields = searchFields(coll, merged)

	a.search.store(key, searchEntry{raw: raw, merged: merged, fields: fields})
	return merged, fields, true
}

// searchView is searchDoc for a caller with no use for the field map, which is
// then neither built nor kept.
func (a *API) searchView(coll, id string, raw []byte, mergeAttrs bool) (merged map[string]any, ok bool) {
	key := coll + "\x00" + id
	if e, hit := a.search.load(key, raw); hit {
		return e.merged, true
	}
	if merged, ok = decodeSearchable(raw, mergeAttrs); !ok {
		return nil, false
	}
	a.search.store(key, searchEntry{raw: raw, merged: merged})
	return merged, true
}

// decodeSearchable decodes a stored document into the form it is searched and
// projected in (see searchDoc).
func decodeSearchable(raw []byte, mergeAttrs bool) (map[string]any, bool) {
	doc, err := chefjson.DecodeObject(raw)
	if err != nil {
		return nil, false
	}
	if mergeAttrs {
		doc = nodeSearchDoc(doc)
	}
	return doc, true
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
	e, hit := a.search.load(coll+"\x00"+id, raw)
	if !hit || e.fields == nil {
		return nil, false
	}
	return e.fields, true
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

// match is one row of a search's window: its id and the raw stored object
// (returned verbatim for whole-object results). A partial-search projection
// needs the merged view, which is fetched from the flatten cache as each row is
// written rather than carried here.
type match struct {
	id  string
	raw json.RawMessage
}

// collectMatches scans an index's collection and returns the ids of the documents
// matching query, sorted. Cached documents are matched inline on the cheap hit path;
// the expensive part — decoding, merging, and flattening uncached documents — is
// the dominant cost of a cold scan, so it is batched and fanned out across
// workers. Documents are read copy-free and the flatten cache it populates makes
// later scans cheap. Splitting the work this way keeps warm scans free of any
// goroutine overhead while still parallelizing the cold flatten.
func (a *API) collectMatches(ctx context.Context, org *store.Org, idx searchIndex, query search.Query) ([]string, error) {
	type doc struct {
		id  string
		raw []byte
	}
	var matches []string
	var misses []doc
	if err := org.Range(idx.collection, func(id string, raw []byte) bool {
		if ctx.Err() != nil {
			return false
		}
		if fields, ok := a.searchDocCached(idx.collection, id, raw); ok {
			if query.Matches(fields) {
				matches = append(matches, id)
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
				matches = append(matches, d.id)
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err // the scan was abandoned part way
	}

	sort.Strings(matches)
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

	// The matches are ids alone until the window is known. Reading the documents
	// first would have a request for one row, or none, hold the whole
	// collection in memory on a backend that copies what it reads (SQLite).
	//
	// Match-all needs no index at all: every stored document qualifies. Anything
	// else resolves through the inverted index.
	var ids []string
	var stored int // documents in the collection, for loadRows
	if search.IsMatchAll(query) {
		ids, err = org.Keys(idx.collection)
		stored = len(ids)
	} else {
		ids, stored, err = a.findMatches(r.Context(), org, idx, query)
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
	ids, err = a.filterReadable(r, org, idx, ids)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	total := len(ids)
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
	window, err := loadRows(org, idx.collection, ids[lo:hi], stored)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// A document deleted since it matched has no row, and is not counted
	// either: a client pages until it has as many rows as the total says.
	total -= hi - lo - len(window)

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
// context's error; waiting for a turn (searchTurn) counts towards that.
//
// It returns the ids of the matching documents, sorted, and how many documents
// the collection held.
func (a *API) findMatches(ctx context.Context, org *store.Org, idx searchIndex, query search.Query) (ids []string, stored int, err error) {
	ci, err := a.searchIdx.get(org, idx.collection, idx.mergeAttrs)
	if err != nil {
		return nil, 0, err
	}
	// Taking the lock waits for a build under way, which is not charged to the
	// query.
	ci.mu.RLock()
	stored = ci.size()
	ci.mu.RUnlock()
	ctx, cancel := context.WithTimeout(ctx, a.searchTimeout)
	defer cancel()
	// Given back on return, before the rows are read and the response written,
	// which take as long as the client likes.
	turn := a.searchIdx.long.start()
	defer turn.end()
	set, planned := search.Plan(query, postingsView{ctx: ctx, c: ci, turn: turn})
	if err := ctx.Err(); err != nil {
		return nil, 0, err // the plan was abandoned part way
	}
	if !planned {
		// Falling back to a scan costs what the index exists to avoid, so it is
		// counted rather than left to be inferred from latency.
		a.stats.searches.With(searchScanned).Inc()
		ids, err = a.collectMatches(ctx, org, idx, query)
		return ids, stored, err
	}
	a.stats.searches.With(searchPlanned).Inc()
	ids = make([]string, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids, stored, nil
}

// loadRows reads the documents of a window of ids, in the same order, leaving
// out any that is no longer stored. stored is about how many documents the
// collection holds.
//
// A scan reads the whole collection once; individual reads cost a lookup each,
// so the scan only pays off when the window is a large share of what is stored.
// Either way only the window's documents are kept.
func loadRows(org *store.Org, coll string, ids []string, stored int) ([]match, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	if len(ids)*4 < stored {
		rows := make([]match, 0, len(ids))
		for _, id := range ids {
			raw, ok, err := org.View(coll, id)
			if err != nil {
				return nil, err
			}
			if ok {
				rows = append(rows, match{id: id, raw: raw})
			}
		}
		return rows, nil
	}
	// A backend scans in any order, so each document is put in its id's place.
	place := make(map[string]int, len(ids))
	for i, id := range ids {
		place[id] = i
	}
	rows := make([]match, len(ids))
	found := 0
	if err := org.Range(coll, func(id string, raw []byte) bool {
		if i, ok := place[id]; ok {
			rows[i] = match{id: id, raw: raw}
			found++
		}
		return found < len(ids)
	}); err != nil {
		return nil, err
	}
	if found < len(ids) {
		rows = slices.DeleteFunc(rows, func(m match) bool { return m.raw == nil })
	}
	return rows, nil
}

// filterReadable drops the documents the actor could not have fetched directly.
//
// How that is cheapest to establish depends on how many matched. Resolving the
// org's stored ACLs in bulk is worth it for a broad result set, but for a
// handful of rows — which an indexed query now commonly returns — checking each
// one directly touches far less.
func (a *API) filterReadable(r *http.Request, org *store.Org, idx searchIndex, ids []string) ([]string, error) {
	if !a.enforceACL || len(ids) == 0 {
		return ids, nil
	}
	actor, ok := actorFromContext(r.Context())
	if !ok || actor.IsGlobalAdmin {
		return ids, nil
	}

	// A data bag's items all share the bag's ACL, so one check decides them all.
	if idx.aclObject != "" {
		allowed, err := a.actorAllowed(org, actor, idx.aclType, idx.aclObject, "read")
		if err != nil {
			return nil, err
		}
		if allowed {
			return ids, nil
		}
		return nil, nil
	}

	// Below this many rows, per-object checks read less than resolving every
	// stored ACL in the organization.
	const bulkThreshold = 64
	readable := ids[:0]
	if len(ids) <= bulkThreshold {
		for _, id := range ids {
			allowed, err := a.actorAllowed(org, actor, idx.aclType, id, "read")
			if err != nil {
				return nil, err
			}
			if allowed {
				readable = append(readable, id)
			}
		}
		return readable, nil
	}

	allow, err := a.searchReadFilter(r, org, idx)
	if err != nil {
		return nil, err
	}
	if allow == nil {
		return ids, nil
	}
	for _, id := range ids {
		if allow(id) {
			readable = append(readable, id)
		}
	}
	return readable, nil
}
