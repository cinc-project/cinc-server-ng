package api

import (
	"context"
	"iter"
	"sync"

	"github.com/cinc-project/cinc-server-ng/internal/chefjson"
	"github.com/cinc-project/cinc-server-ng/internal/search"
	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// The inverted search index.
//
// Search used to answer every query by scanning the collection and evaluating
// the query against each document, which costs the same whether the query
// matches one node or all of them — on a fleet of thousands that is the
// dominant cost of a chef-client run.
//
// Instead each collection that gets searched is indexed: field/value pairs map
// to the documents carrying them, so a query resolves to a candidate set
// without touching documents that cannot match. The index is built once, on
// first search of a collection, and then kept current from the store's write
// stream, so a write costs one document's worth of work rather than
// invalidating everything.

// docField is one field of an indexed document with the values it holds,
// retained per document so a rewrite can retract exactly what that document
// previously contributed. The values are grouped so that a rewrite looks the
// field up once: hashing a long field name per value would let one document
// hold the index's lock for the product of the two.
type docField struct {
	field  string
	values []string
}

// idSet is the set of documents holding one term. Most terms are held by a
// single document (every attribute only one node carries), so a set of one is
// kept inline and a map is made only once a second document joins.
type idSet struct {
	one  string
	has  bool
	many map[string]struct{}
}

func (s *idSet) add(id string) {
	switch {
	case s.many != nil:
		s.many[id] = struct{}{}
	case !s.has:
		s.one, s.has = id, true
	case s.one != id:
		s.many = map[string]struct{}{s.one: {}, id: {}}
		s.one, s.has = "", false
	}
}

// del removes id, returning the set to its inline form once one member is left
// so a term that was briefly shared does not keep a map for good.
func (s *idSet) del(id string) {
	if s.many == nil {
		if s.has && s.one == id {
			s.one, s.has = "", false
		}
		return
	}
	delete(s.many, id)
	if len(s.many) == 1 {
		for last := range s.many {
			s.one, s.has = last, true
		}
		s.many = nil
	}
}

func (s *idSet) empty() bool { return !s.has && len(s.many) == 0 }

// addTo adds the set's members to out.
func (s *idSet) addTo(out search.DocIDs) {
	if s.has {
		out[s.one] = struct{}{}
	}
	for id := range s.many {
		out[id] = struct{}{}
	}
}

// fieldIndex is one field's postings: each value the field holds, with the
// documents holding it. Most fields hold a single value across the collection
// (again, any attribute only one node carries), so that value is kept inline
// and the map is made only once the field holds a second.
type fieldIndex struct {
	value  string
	ids    idSet             // the documents holding value, while values is nil
	values map[string]*idSet // every value, once the field has held two
}

func (f *fieldIndex) add(value, id string) {
	if f.values == nil {
		if f.ids.empty() || f.value == value {
			f.value = value
			f.ids.add(id)
			return
		}
		first := f.ids
		f.values = map[string]*idSet{f.value: &first}
		f.value, f.ids = "", idSet{}
	}
	ids, ok := f.values[value]
	if !ok {
		ids = &idSet{}
		f.values[value] = ids
	}
	ids.add(id)
}

// del removes id from value's documents, and leaves the value in place even if
// that was the last: see prune.
func (f *fieldIndex) del(value, id string) {
	if ids := f.lookup(value); ids != nil {
		ids.del(id)
	}
}

// prune drops value if no document holds it, returning the field to its inline
// form once it holds a single value again.
func (f *fieldIndex) prune(value string) {
	if f.values == nil {
		if f.value == value && f.ids.empty() {
			f.value = ""
		}
		return
	}
	if ids, ok := f.values[value]; ok && ids.empty() {
		delete(f.values, value)
	}
	if len(f.values) == 1 {
		for v, last := range f.values {
			f.value, f.ids = v, *last
		}
		f.values = nil
	}
}

func (f *fieldIndex) empty() bool { return f.values == nil && f.ids.empty() }

// lookup returns the documents holding value, or nil.
func (f *fieldIndex) lookup(value string) *idSet {
	if f.values != nil {
		return f.values[value]
	}
	if f.value == value && !f.ids.empty() {
		return &f.ids
	}
	return nil
}

// each calls fn for every value the field holds until fn returns false, and
// reports whether it got through them all.
func (f *fieldIndex) each(fn func(value string, ids *idSet) bool) bool {
	if f.values == nil {
		return f.ids.empty() || fn(f.value, &f.ids)
	}
	for v, ids := range f.values {
		if !fn(v, ids) {
			return false
		}
	}
	return true
}

// collIndex is the inverted index for one collection of one organization. The
// postings view takes mu for each lookup it makes on the planner's behalf.
type collIndex struct {
	mu       sync.RWMutex
	coll     string
	merge    bool // node-style attribute precedence merge before flattening
	fields   map[string]*fieldIndex
	docTerms map[string][]docField
	all      map[string]struct{}

	// While the index is built, which holds mu throughout, observe leaves the
	// writes that land in pending, the last for each document, for the build
	// to apply. pending is nil once it has. Take pendMu after mu, or alone.
	pendMu  sync.Mutex
	pending map[string]store.Event

	// failed is why the build failed, for those who waited for it; guarded by mu.
	failed error
}

func newCollIndex(coll string, merge bool) *collIndex {
	return &collIndex{
		coll:     coll,
		merge:    merge,
		fields:   map[string]*fieldIndex{},
		docTerms: map[string][]docField{},
		all:      map[string]struct{}{},
	}
}

// putRaw indexes a document from its stored bytes. A document that is not
// decodable JSON is dropped from the index, matching what the scanning path
// does with it.
func (c *collIndex) putRaw(id string, raw []byte) {
	fields, ok := c.flatten(raw)
	if !ok {
		c.remove(id)
		return
	}
	c.put(id, fields)
}

// flatten returns the fields a stored document is indexed under, or false if
// it is not decodable JSON. It needs no lock.
func (c *collIndex) flatten(raw []byte) (map[string][]string, bool) {
	doc, err := chefjson.DecodeObject(raw)
	if err != nil {
		return nil, false
	}
	searchable := doc
	if c.merge {
		searchable = nodeSearchDoc(doc)
	}
	return searchFields(c.coll, searchable), true
}

// put replaces a document's entry with the given flattened fields.
//
// What the document held before is pruned only once the new fields are in. A
// value or field it keeps then never leaves its map, which is what has a walk
// under way (see walk) come to it: one removed and put back may be passed over.
func (c *collIndex) put(id string, fields map[string][]string) {
	old := c.docTerms[id]
	c.retract(id, old)
	terms := make([]docField, 0, len(fields))
	for field, values := range fields {
		f, ok := c.fields[field]
		if !ok {
			f = &fieldIndex{}
			c.fields[field] = f
		}
		for _, v := range values {
			f.add(v, id)
		}
		terms = append(terms, docField{field, values})
	}
	c.docTerms[id] = terms
	c.all[id] = struct{}{}
	c.prune(old)
}

// remove drops a document from the index entirely.
func (c *collIndex) remove(id string) {
	old := c.docTerms[id]
	c.retract(id, old)
	c.prune(old)
	delete(c.docTerms, id)
	delete(c.all, id)
}

// retract removes a document's contributions. The caller prunes what it leaves
// empty.
func (c *collIndex) retract(id string, terms []docField) {
	for _, t := range terms {
		if f, ok := c.fields[t.field]; ok {
			for _, v := range t.values {
				f.del(v, id)
			}
		}
	}
}

// prune drops the values and fields of terms that no document holds any more,
// so a long-lived index does not accumulate dead ones.
func (c *collIndex) prune(terms []docField) {
	for _, t := range terms {
		if f, ok := c.fields[t.field]; ok {
			for _, v := range t.values {
				f.prune(v)
			}
			if f.empty() {
				delete(c.fields, t.field)
			}
		}
	}
}

// fieldValue is a value some document holds for a field.
type fieldValue struct{ field, value string }

// walk returns the values of a field, or of every field if all is set, in
// batches of up to matchBatch. It is for iter.Pull: each batch must be asked
// for with c.mu held, and the lock can be let go until the next, since a map
// may be changed between two steps of ranging over it. An entry there
// throughout is then still met exactly once, and nothing need be copied up
// front to come back to. A batch is good until the next is asked for.
func (c *collIndex) walk(field string, all bool) iter.Seq[[]fieldValue] {
	return func(yield func([]fieldValue) bool) {
		var batch []fieldValue
		list := func(field string, f *fieldIndex) bool {
			return f.each(func(value string, _ *idSet) bool {
				batch = append(batch, fieldValue{field, value})
				if len(batch) < matchBatch {
					return true
				}
				more := yield(batch)
				batch = batch[:0]
				return more
			})
		}
		if all {
			for field, f := range c.fields {
				if !list(field, f) {
					return
				}
			}
		} else if f, ok := c.fields[field]; ok && !list(field, f) {
			return
		}
		if len(batch) > 0 {
			yield(batch)
		}
	}
}

// size reports how many documents are indexed. Callers hold at least a read
// lock.
func (c *collIndex) size() int { return len(c.all) }

// postingsView adapts a collIndex to the planner. Each method holds the index's
// read lock for its own lookup only, not for the whole plan: the index is
// maintained by observers running on the writing goroutine, so a plan of many
// terms held under one lock would stall every write to the collection for all
// of them. Each method returns a fresh set, as the planner requires, so nothing
// it returns is touched after the lock is released.
//
// Nor is a lookup that has to test values, for a wildcard or a range, held
// under one lock: comparing takes as long as the values are long, and a client
// chooses both them and the pattern. See match.
//
// A plan's lookups can therefore see the index at different moments, with
// writes landing between them. Each lookup is consistent on its own, and a
// search is no more a snapshot than Solr's eventually-committed index is.
//
// Once ctx is done every method gives up and answers with whatever it has,
// which ends the plan quickly rather than correctly: the caller must check ctx
// before using the result.
type postingsView struct {
	ctx context.Context
	c   *collIndex
	// turn, if set, makes a plan that has run for long wait for its turn. It
	// may block, so it is only consulted (in done) with no lock held.
	turn *turn
}

// done reports whether the plan is to be abandoned. The caller must not hold
// the index's lock, since a long plan may be made to wait here.
func (p postingsView) done() bool {
	if p.turn != nil {
		p.turn.wait(p.ctx)
	}
	return p.ctx.Err() != nil
}

func (p postingsView) All() search.DocIDs {
	if p.done() {
		return search.DocIDs{}
	}
	p.c.mu.RLock()
	defer p.c.mu.RUnlock()
	out := make(search.DocIDs, len(p.c.all))
	for id := range p.c.all {
		out[id] = struct{}{}
	}
	return out
}

func (p postingsView) Exact(field, value string) search.DocIDs {
	if p.done() {
		return search.DocIDs{}
	}
	p.c.mu.RLock()
	defer p.c.mu.RUnlock()
	f, ok := p.c.fields[field]
	if !ok {
		return search.DocIDs{}
	}
	ids := f.lookup(value)
	if ids == nil {
		return search.DocIDs{}
	}
	out := make(search.DocIDs, max(len(ids.many), 1))
	ids.addTo(out)
	return out
}

// ExactAny looks value up in each field, which costs the number of fields
// rather than the number of values they hold.
func (p postingsView) ExactAny(value string) search.DocIDs {
	out := search.DocIDs{}
	if p.done() {
		return out
	}
	p.c.mu.RLock()
	defer p.c.mu.RUnlock()
	for _, f := range p.c.fields {
		if ids := f.lookup(value); ids != nil {
			ids.addTo(out)
		}
	}
	return out
}

// Exists is the union of the field's values' documents: keeping a separate
// per-field document set would cost a set for every field of every document.
func (p postingsView) Exists(field string) search.DocIDs {
	out := search.DocIDs{}
	if p.done() {
		return out
	}
	p.c.mu.RLock()
	defer p.c.mu.RUnlock()
	if f, ok := p.c.fields[field]; ok {
		f.each(func(_ string, ids *idSet) bool {
			ids.addTo(out)
			return true
		})
	}
	return out
}

func (p postingsView) Match(field string, pred func(string) bool) search.DocIDs {
	return p.match(field, false, pred)
}

func (p postingsView) MatchAny(pred func(string) bool) search.DocIDs {
	return p.match("", true, pred)
}

const (
	// matchBatch is how many values match reads under one lock: enough that
	// taking the lock costs nothing against comparing them, few enough to copy
	// in well under a millisecond. It is also all a query holds of them, 128 kB
	// of string headers, however many there are and however long it waits for
	// its turn.
	matchBatch = 4096
	// matchCheckBytes is how much of the values match compares between checks
	// that the plan is still wanted. A count of values would not do, since one
	// may be as large as a request body.
	matchCheckBytes = 64 << 10
	// matchValueCost is what comparing even an empty value is taken to cost,
	// in bytes.
	matchValueCost = 64
)

// match returns the documents with a value satisfying pred in field, or in any
// field if all is set.
//
// pred runs with no lock held. The lock is taken to list a batch of values, and
// again to look up the documents of those that matched, so a write to the
// collection waits for neither pred nor the whole walk. A write landing between
// the two is seen by the second, which finds the documents that hold the value
// then.
func (p postingsView) match(field string, all bool, pred func(string) bool) search.DocIDs {
	out := search.DocIDs{}
	if p.done() {
		return out
	}
	next, stop := iter.Pull(p.c.walk(field, all))
	defer stop()
	unchecked := 0
	for {
		p.c.mu.RLock()
		batch, ok := next()
		p.c.mu.RUnlock()
		if !ok {
			return out
		}

		hits := batch[:0]
		for _, fv := range batch {
			if unchecked >= matchCheckBytes {
				unchecked = 0
				if p.done() {
					return out
				}
			}
			unchecked += matchValueCost + len(fv.value)
			if pred(fv.value) {
				hits = append(hits, fv)
			}
		}
		if len(hits) == 0 {
			continue
		}
		p.c.mu.RLock()
		for _, fv := range hits {
			if f, ok := p.c.fields[fv.field]; ok {
				if ids := f.lookup(fv.value); ids != nil {
					ids.addTo(out)
				}
			}
		}
		p.c.mu.RUnlock()
	}
}

// searchIndexes holds one index per (organization, collection), built on first
// use and thereafter maintained from the write stream.
type searchIndexes struct {
	mu sync.RWMutex
	m  map[string]*collIndex

	// long bounds how many long queries are evaluated at once; see turn.
	long longWork
}

func newSearchIndexes() *searchIndexes {
	return &searchIndexes{m: map[string]*collIndex{}, long: newLongWork()}
}

func indexKey(org, coll string) string { return org + "\x00" + coll }

// get returns the index for a collection, building it on first use.
//
// The build inserts the (write-locked) index into the registry before reading
// the collection, so a write landing mid-build is either read by it or left in
// pending and applied straight after, rather than being lost. Applying a write
// the build already saw is harmless: indexing a document is idempotent.
func (s *searchIndexes) get(org *store.Org, coll string, merge bool) (*collIndex, error) {
	key := indexKey(org.Name(), coll)

	s.mu.RLock()
	idx, ok := s.m[key]
	s.mu.RUnlock()
	if ok {
		return idx.ready()
	}

	s.mu.Lock()
	if idx, ok = s.m[key]; ok {
		s.mu.Unlock()
		return idx.ready()
	}
	idx = newCollIndex(coll, merge)
	idx.pending = map[string]store.Event{}
	idx.mu.Lock()
	s.m[key] = idx
	s.mu.Unlock()
	defer idx.mu.Unlock()

	err := idx.build(org.Detached()) // searches of other requests share it
	idx.applyPending()
	if err != nil {
		// Leave nothing half-built behind for the next caller to trust.
		s.mu.Lock()
		delete(s.m, key)
		s.mu.Unlock()
		idx.failed = err
		return nil, err
	}
	return idx, nil
}

// ready waits for the index's build, if it is still running, and returns the
// index, or why it could not be built.
func (c *collIndex) ready() (*collIndex, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.failed != nil {
		return nil, c.failed
	}
	return c, nil
}

// build indexes every document in the collection. The caller holds c.mu.
//
// It reads them one at a time rather than with Range, which on the memory
// backend holds the store's lock for as long as its callback runs: flattening a
// fleet there would stop every write in every org.
func (c *collIndex) build(org *store.Org) error {
	ids, err := org.Keys(c.coll)
	if err != nil {
		return err
	}
	for _, id := range ids {
		raw, ok, err := org.View(c.coll, id)
		if err != nil {
			return err
		}
		if ok { // or it was deleted since
			c.putRaw(id, raw)
		}
	}
	return nil
}

// applyPending applies the writes that landed during the build and ends it.
// The caller holds c.mu.
func (c *collIndex) applyPending() {
	// Writes go on landing while the first batch is applied, so only the few
	// that did are applied with the writers held back.
	c.pendMu.Lock()
	batch := c.pending
	c.pending = map[string]store.Event{}
	c.pendMu.Unlock()
	for _, ev := range batch {
		c.apply(ev)
	}
	c.pendMu.Lock()
	defer c.pendMu.Unlock()
	for _, ev := range c.pending {
		c.apply(ev)
	}
	c.pending = nil
}

// apply applies one write. The caller holds c.mu.
func (c *collIndex) apply(ev store.Event) {
	if ev.Deleted {
		c.remove(ev.Key)
		return
	}
	c.putRaw(ev.Key, ev.Value)
}

// deferToBuild leaves a write for the build under way, if there is one, to apply.
func (c *collIndex) deferToBuild(ev store.Event) bool {
	c.pendMu.Lock()
	defer c.pendMu.Unlock()
	if c.pending == nil {
		return false
	}
	c.pending[ev.Key] = ev
	return true
}

// observe applies one committed write to whichever index covers it. Writes to
// collections nobody has searched are ignored: the index for such a collection
// does not exist yet, and building it will read the current data.
func (s *searchIndexes) observe(ev store.Event) {
	if ev.Reset {
		s.dropOrg(ev.Org)
		return
	}
	s.mu.RLock()
	idx, ok := s.m[indexKey(ev.Org, ev.Collection)]
	s.mu.RUnlock()
	if !ok {
		return
	}
	if idx.deferToBuild(ev) {
		return
	}
	// Flattening a large document takes far longer than filing it, so it is
	// done before the lock that searches and other writes wait for. Two writes
	// of one key can't be filed out of order for it: the store reports them
	// one at a time (store.writeOrder), on every backend, and an index is built
	// only once, so nothing else files a document from here on.
	var fields map[string][]string
	ok = false
	if !ev.Deleted {
		fields, ok = idx.flatten(ev.Value)
	}
	idx.mu.Lock()
	defer idx.mu.Unlock()
	if !ok {
		idx.remove(ev.Key)
		return
	}
	idx.put(ev.Key, fields)
}

// dropOrg discards every index belonging to an organization, so a name that is
// deleted and recreated cannot inherit the old contents.
func (s *searchIndexes) dropOrg(org string) {
	prefix := org + "\x00"
	s.mu.Lock()
	defer s.mu.Unlock()
	for key := range s.m {
		if len(key) >= len(prefix) && key[:len(prefix)] == prefix {
			delete(s.m, key)
		}
	}
}
