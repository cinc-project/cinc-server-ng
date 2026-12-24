// Package store is the data store for cinc-server-ng. All Chef objects live here,
// namespaced by organization then by collection (e.g. "nodes", "roles") then by
// key. Values are stored as raw JSON in the form a real Chef Infra Server
// stores them (see internal/chefjson), so documents round-trip as they do
// through erchef.
//
// Store and Org are a thin facade over a pluggable Backend (see package connector): the
// facade owns the canonical-JSON/copy semantics and the org-handle ergonomics,
// while the Backend persists opaque bytes. New defaults to the in-memory backend
// (the ephemeral "zero" experience); a durable backend (e.g. SQLite) is supplied
// via NewWithBackend. Because the Backend can fail (a database read or write may
// error), the data-access methods return an error that callers must handle.
package store

import (
	"context"
	"errors"
	"math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
)

// ErrKeyTooLong is returned by a write that would create an object whose
// organization, collection and key total more than MaxKeyBytes.
var ErrKeyTooLong = connector.NotApplied(errors.New("store: name too long"))

// MaxKeyBytes bounds organization, collection and key together. Databases
// limit what an index entry can hold (PostgreSQL to about a third of an 8 KB
// page), and the answer must not depend on which one is in use.
const MaxKeyBytes = 2048

func keyTooLong(org, coll, key string) bool { return len(org)+len(coll)+len(key) > MaxKeyBytes }

// errBlobInTx reports a programming error: blobs are no part of a transaction,
// so that a store may keep them elsewhere.
var errBlobInTx = errors.New("store: blobs cannot be read or written in a transaction")

// Store holds every organization's data plus a global space for server-level
// objects (users and organization metadata) that live outside any org. It is a
// facade over a Backend.
type Store struct {
	// backend is nil on a transaction's view, which reaches the store only
	// through objs. Otherwise they are the same.
	backend Backend
	objs    connector.Tx
	// ctx is the context of the store's operations (see WithContext), and
	// limits bounds its writes.
	ctx    context.Context
	limits Limits
	// blobs shares reads of a backend that cannot lend its blobs.
	blobs *blobShares
	// groupsGens holds, per organization, a counter that advances whenever
	// that organization's "groups" collection is written. The authorization
	// layer caches a reverse index of group membership per organization and
	// uses its counter to know when to rebuild it. It lives here, at the single
	// point every write passes through, rather than being bumped by each caller
	// that happens to write a group — several packages do, and a missed call
	// site would mean silently stale authorization.
	//
	// It is per organization so that a group write in one org, which any of
	// its admins can make as often as they like, never invalidates another
	// org's index.
	groupsGens *genTable
	// txGroups is set on a transaction's view and records the organizations
	// whose groups the transaction writes; Tx advances their counters again
	// once it ends (see Tx).
	txGroups *orgSet
	// watch holds the registered write observers, and order the writes on
	// their way to them. pending is set on a transaction's view, whose writes
	// are reported once it commits.
	watch   *watchers
	order   *writeOrder
	pending *txWrites
	// counts tallies the store operations a request performs. Read
	// amplification is what sets throughput on a durable backend — the fleet
	// check-in path costs several reads per write — so it is worth being able
	// to see it in production rather than only in a benchmark.
	counts *Counts
	// now is the clock writes are stamped with (see Meta).
	now func() time.Time
	// gate orders writes against TxExclusive (see writeGate). It is nil on a
	// transaction's view, whose writes are covered by the transaction's hold.
	gate *writeGate
}

// Limits bounds how long a write may take. Zero means no limit.
type Limits struct{ Write, Tx time.Duration }

// The write gate.
//
// A write is committed to the backend first and reported to observers after,
// so for a moment a derived index lacks a write the store already holds. A
// reader that must not act on a stale index (a rename, which rewrites every
// reference to a name and finds them through one) needs that moment closed.
// Every write that reports events therefore holds the gate shared from before
// its backend write through its observers (a transaction, from before it
// begins through the release of its buffered events), and TxExclusive holds
// it exclusively: inside it, every committed write has been observed and no
// other write can commit. Observers run inside the shared hold, so they must
// not write to the store, which they never may anyway.
//
// TxExclusiveIn holds off only the writes that could reach one organization:
// the organization's own and every transaction, which might write to any. A
// slow one then does not stop the other organizations' nodes checking in.
type writeGate struct {
	// all is held exclusively by TxExclusive and shared by every other write.
	all sync.RWMutex
	// txs is held exclusively by TxExclusiveIn and shared by Tx.
	txs  sync.RWMutex
	orgs sync.Map // org name -> *sync.RWMutex, held exclusively by TxExclusiveIn
}

// The locks are always taken in the order all, txs, org.

func (g *writeGate) org(name string) *sync.RWMutex {
	if l, ok := g.orgs.Load(name); ok {
		return l.(*sync.RWMutex)
	}
	l, _ := g.orgs.LoadOrStore(name, new(sync.RWMutex))
	return l.(*sync.RWMutex)
}

// write admits one write into org, until the returned func is called. A nil
// gate, on a transaction's view, admits everything.
func (g *writeGate) write(l *sync.RWMutex) (done func()) {
	if g == nil {
		return func() {}
	}
	g.all.RLock()
	l.RLock()
	return func() { l.RUnlock(); g.all.RUnlock() }
}

// Counts tallies store operations since start.
type Counts struct {
	Reads   atomic.Int64
	Writes  atomic.Int64
	Deletes atomic.Int64
	Scans   atomic.Int64
}

// Counts returns the store's operation tallies.
func (s *Store) Counts() *Counts { return s.counts }

// New returns a Store backed by the default in-memory backend.
func New() *Store {
	return NewWithBackend(NewMemoryBackend())
}

// NewWithBackend returns a Store backed by b. Use this to run against a durable
// backend such as SQLite.
func NewWithBackend(b Backend) *Store {
	return &Store{
		backend: b, objs: b, ctx: context.Background(), blobs: newBlobShares(), groupsGens: &genTable{m: map[string]*atomic.Uint64{}},
		watch: &watchers{}, order: newWriteOrder(), counts: &Counts{}, now: time.Now,
		gate: new(writeGate),
	}
}

// SetLimits bounds the store's writes. It must be called before the store is
// shared.
func (s *Store) SetLimits(l Limits) { s.limits = l }

// WithContext returns a view of the store whose operations run under ctx (see
// Org.WithContext).
func (s *Store) WithContext(ctx context.Context) *Store {
	if s.backend == nil {
		return s
	}
	cp := *s
	cp.ctx = ctx
	return &cp
}

// SetClock sets the clock every write is stamped with (see Meta). The server
// passes its own clock, so tests can pin it. It must be called before the store
// is shared.
func (s *Store) SetClock(now func() time.Time) { s.now = now }

// org returns a handle on the named org (or the global space for "").
func (s *Store) org(name string) *Org {
	var orgGate *sync.RWMutex
	if s.gate != nil {
		orgGate = s.gate.org(name)
	}
	return &Org{backend: s.backend, objs: s.objs, ctx: s.ctx, limits: s.limits, blobs: s.blobs, orgGate: orgGate, name: name, groupsGen: s.groupsGens.get(name), txGroups: s.txGroups, watch: s.watch, order: s.order, pending: s.pending, counts: s.counts, now: s.now, gate: s.gate}
}

// Backend returns the underlying Backend, for callers (e.g. the server) that need
// to close it or pass it to a transaction.
func (s *Store) Backend() Backend { return s.backend }

// Ping checks the backend is reachable.
func (s *Store) Ping(ctx context.Context) error { return s.backend.Ping(ctx) }

// Held reports whether this process still owns the store, and Lost returns a
// channel closed once it no longer does (see connector.Backend).
func (s *Store) Held() bool            { return s.backend.Held() }
func (s *Store) Lost() <-chan struct{} { return s.backend.Lost() }

// Close releases the underlying backend's resources (e.g. the SQLite handle).
func (s *Store) Close() error { return s.backend.Close() }

// Global returns the server-global object space, used for collections such as
// "users" and "organizations" that are not scoped to an organization.
func (s *Store) Global() *Org {
	return s.org("")
}

// CreateOrg creates a new, empty organization. It returns ErrConflict if an
// organization with the same name already exists.
//
// The new organization starts empty, whatever was ever stored under its name:
// the backend discards any such rows, and derived indexes are told to drop
// anything they hold for it, with the same org-wide event a deletion sends.
func (s *Store) CreateOrg(name string) (*Org, error) {
	if keyTooLong(name, "", "") {
		return nil, ErrKeyTooLong
	}
	defer s.gateOrg(name)()
	ctx, cancel := s.writeContext()
	defer cancel()
	err := s.objs.CreateOrg(ctx, name)
	s.blobs.forget(blobKey{org: name})
	if err == nil || !connector.Refused(err) {
		s.reportOrg(name)
	}
	if err != nil {
		if !connector.Refused(err) {
			s.watch.logUnknown(name, "", "", err)
		}
		return nil, err
	}
	return s.org(name), nil
}

// gateOrg admits a write into the named org (see writeGate).
func (s *Store) gateOrg(name string) (done func()) {
	if s.gate == nil {
		return func() {}
	}
	return s.gate.write(s.gate.org(name))
}

// writeContext is the context of a write made under ctx: it carries ctx's
// values but not its end, because a client that hangs up must not be able to
// abandon a write halfway, and ends after limit if that is not zero.
func writeContext(ctx context.Context, limit time.Duration) (context.Context, context.CancelFunc) {
	ctx = context.WithoutCancel(ctx)
	if limit == 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, limit)
}

// writeContext is the context of creating or deleting an org: the transaction's
// own inside one.
func (s *Store) writeContext() (context.Context, context.CancelFunc) {
	if s.backend == nil {
		return s.ctx, func() {}
	}
	return writeContext(s.ctx, s.limits.Tx)
}

// sorted sorts names by byte, which a connector need not: a database may
// collate them some other way.
func sorted(names []string) []string {
	if !slices.IsSorted(names) {
		slices.Sort(names)
	}
	return names
}

// reportOrg reports an org dropped or created, or that may have been.
func (s *Store) reportOrg(name string) {
	ev := Event{Org: name, Reset: true}
	if s.pending != nil {
		s.pending.add(ev, false)
		return
	}
	s.order.reportOrg(ev, s.watch)
}

// Org returns the named organization and whether it exists.
func (s *Store) Org(name string) (*Org, bool, error) {
	ok, err := s.objs.HasOrg(s.ctx, name)
	if err != nil {
		return nil, false, err
	}
	if !ok {
		return nil, false, nil
	}
	return s.org(name), true, nil
}

// DeleteOrg removes an organization, reporting whether it existed.
func (s *Store) DeleteOrg(name string) (bool, error) {
	defer s.gateOrg(name)()
	ctx, cancel := s.writeContext()
	defer cancel()
	existed, err := s.objs.DeleteOrg(ctx, name)
	s.blobs.forget(blobKey{org: name})
	if (err == nil && existed) || (err != nil && !connector.Refused(err)) {
		// Derived indexes must discard everything they hold for this org, or a
		// name that is deleted and recreated would inherit the old contents.
		s.reportOrg(name)
	}
	return existed, err
}

// ListOrgs returns the organization names in sorted order.
func (s *Store) ListOrgs() ([]string, error) {
	names, err := s.objs.ListOrgs(s.ctx)
	return sorted(names), err
}

// Tx runs fn as a single atomic transaction over the store: every write fn makes
// through the *Store it receives commits together when fn returns nil, or is
// discarded when fn returns a non-nil error (which Tx propagates). Use it for
// multi-write operations that must not leave partial state behind on failure
// (e.g. creating an organization). The *Store passed to fn must not be used after
// fn returns.
//
// fn may run more than once: a transaction that loses a race with another
// writer is discarded and run again. So fn must derive what it writes from what
// it reads through tx, and set, not accumulate, anything it leaves outside.
func (s *Store) Tx(fn func(tx *Store) error) error {
	if s.gate != nil {
		s.gate.all.RLock()
		defer s.gate.all.RUnlock()
		s.gate.txs.RLock()
		defer s.gate.txs.RUnlock()
	}
	return s.tx(fn)
}

// TxExclusive is Tx with every other write held off (see the write gate):
// when fn runs, every write committed before it has been reported to the
// observers, and none can commit until it returns. fn must not write through
// any handle but its own transaction's, which would wait on itself.
func (s *Store) TxExclusive(fn func(tx *Store) error) error {
	if s.gate != nil {
		s.gate.all.Lock()
		defer s.gate.all.Unlock()
	}
	return s.tx(fn)
}

// TxExclusiveIn is TxExclusive for a transaction that writes only into the
// named org ("" for the global space) and needs only that org's writes held off
// and observed. Other orgs go on writing.
func (s *Store) TxExclusiveIn(org string, fn func(tx *Store) error) error {
	if s.gate != nil {
		s.gate.all.RLock()
		defer s.gate.all.RUnlock()
		s.gate.txs.Lock()
		defer s.gate.txs.Unlock()
		l := s.gate.org(org)
		l.Lock()
		defer l.Unlock()
	}
	return s.tx(fn)
}

// txAttempts bounds how often a transaction that keeps losing races is run.
const txAttempts = 8

func (s *Store) tx(fn func(tx *Store) error) error {
	for attempt := 1; ; attempt++ {
		err := s.txOnce(fn)
		if attempt == txAttempts || !errors.Is(err, ErrRetry) {
			return err
		}
		// Apart, so that two transactions losing to each other do not go on
		// doing so.
		time.Sleep(rand.N(time.Millisecond << attempt))
	}
}

func (s *Store) txOnce(fn func(tx *Store) error) error {
	// The transaction view shares the generation counter, so a group written
	// inside a transaction still invalidates the cached index. Its events are
	// buffered and only released if the transaction commits, so an index never
	// sees a write that was rolled back.
	//
	// That bump is not enough on its own: the write is invisible outside the
	// transaction until it commits, so an index built meanwhile records the
	// advanced generation but reads the groups as they were, and would be kept
	// as current. The generation of every org whose groups it wrote therefore
	// advances again once the transaction has ended, committed or not.
	pending := newTxWrites(s.order)
	defer pending.done()
	wroteGroups := &orgSet{}
	// ran is set once fn has asked for a commit. An error before that rolled
	// the transaction back; one after is the commit's, which may have landed.
	ran := false
	if s.backend == nil {
		return errors.New("store: nested transaction")
	}
	ctx, cancel := writeContext(s.ctx, s.limits.Tx)
	defer cancel()
	err := s.backend.Tx(ctx, func(tx connector.Tx) error {
		// Its operations need no limit of their own: ctx bounds them all.
		err := fn(&Store{objs: tx, ctx: ctx, blobs: s.blobs, groupsGens: s.groupsGens, txGroups: wroteGroups, watch: s.watch, order: s.order, pending: pending, counts: s.counts, now: s.now})
		ran = err == nil
		return err
	})
	for _, name := range wroteGroups.names() {
		s.groupsGens.get(name).Add(1)
	}
	if err == nil || (ran && !connector.Refused(err)) {
		if err != nil {
			s.watch.logUnknown("", "", "", err)
		}
		// A download that began before the commit may have shared a blob of an
		// org the transaction dropped.
		for _, name := range pending.resets() {
			s.blobs.forget(blobKey{org: name})
		}
		pending.flush(s.ctx, err != nil, s.backend, s.watch)
	}
	return err
}

// genTable holds a groups generation counter per organization name. A
// counter is never dropped, so it only ever advances, even across deleting
// and re-creating an org of the same name.
type genTable struct {
	mu sync.Mutex
	m  map[string]*atomic.Uint64
}

func (g *genTable) get(org string) *atomic.Uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	c, ok := g.m[org]
	if !ok {
		c = new(atomic.Uint64)
		g.m[org] = c
	}
	return c
}

// orgSet is a set of organization names, safe for concurrent use.
type orgSet struct {
	mu sync.Mutex
	m  map[string]struct{}
}

func (s *orgSet) add(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]struct{}{}
	}
	s.m[name] = struct{}{}
}

func (s *orgSet) names() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.m))
	for name := range s.m {
		out = append(out, name)
	}
	return out
}

// Org is a handle to a single organization's collection of objects. The empty
// name addresses the global space (see Store.Global).
type Org struct {
	// backend is nil on a transaction's view (see Store).
	backend   Backend
	objs      connector.Tx
	ctx       context.Context
	limits    Limits
	blobs     *blobShares
	name      string
	groupsGen *atomic.Uint64
	txGroups  *orgSet
	// watch, order and pending are the Store's: where this handle's writes
	// are reported.
	watch   *watchers
	order   *writeOrder
	pending *txWrites
	counts  *Counts
	// now and by stamp this handle's writes (see Meta): the store's clock, and
	// the actor set with As.
	now func() time.Time
	by  string
	// gate is the store's write gate, or nil on a transaction's view.
	gate    *writeGate
	orgGate *sync.RWMutex
}

// WithContext returns a handle on the same org whose operations run under ctx.
// Reads end early if it does. Writes take only its values: they are bounded by
// the store's own limits (see SetLimits). In a transaction it changes nothing:
// the transaction's context governs all of it.
func (o *Org) WithContext(ctx context.Context) *Org {
	if o.backend == nil {
		return o
	}
	cp := *o
	cp.ctx = ctx
	return &cp
}

// Detached returns a handle whose operations do not end with the request that
// o's context belongs to, for building something other requests share.
func (o *Org) Detached() *Org { return o.WithContext(context.WithoutCancel(o.ctx)) }

// As returns a handle on the same org whose writes record actor (such as
// "users/alice" or "clients/web01") as the one who made them.
func (o *Org) As(actor string) *Org {
	cp := *o
	cp.by = actor
	return &cp
}

func (o *Org) stamp() Stamp {
	at := time.Now
	if o.now != nil {
		at = o.now
	}
	return Stamp{At: at().UTC(), By: o.by}
}

// Meta returns when the object at coll/key was created and last changed, and by
// whom (see Meta). ok is false if there is no such object.
func (o *Org) Meta(coll, key string) (Meta, bool, error) {
	if o.counts != nil {
		o.counts.Reads.Add(1)
	}
	return o.objs.Meta(o.ctx, o.name, coll, key)
}

// SetMeta replaces the metadata of the object at coll/key, for importers that
// carry times from another server. It returns ErrNotFound if there is no such
// object.
func (o *Org) SetMeta(coll, key string, m Meta) error {
	if o.counts != nil {
		o.counts.Writes.Add(1)
	}
	ctx, cancel := o.writeContext(o.limits.Write)
	defer cancel()
	return o.objs.SetMeta(ctx, o.name, coll, key, m)
}

// write makes one backend write of coll/key, storing val or deleting, and
// reports it to the observers (see order.go), advancing the groups generation
// if it is to the groups collection. fn does the write and returns whether it
// changed anything. A write that fails without being refused is reported as
// one that may have been stored.
func (o *Org) write(coll, key string, val []byte, deleted bool, fn func(ctx context.Context) (changed bool, err error)) error {
	ctx, cancel := o.writeContext(o.limits.Write)
	defer cancel()
	var t ticket
	if o.pending != nil {
		o.pending.begin(o.name, coll, key)
	} else {
		t = o.order.begin(o.name, coll, key)
		defer o.order.done(t)
	}
	changed, err := fn(ctx)
	unsure := err != nil && !connector.Refused(err)
	if !unsure && (err != nil || !changed) {
		return err
	}
	if unsure {
		o.watch.logUnknown(o.name, coll, key, err)
	}
	o.noteWrite(coll)
	ev := Event{Org: o.name, Collection: coll, Key: key, Value: val, Deleted: deleted}
	if o.pending != nil {
		o.pending.add(ev, unsure)
	} else {
		o.order.report(o.ctx, t, ev, unsure, o.objs, o.watch)
	}
	return err
}

// groupsColl is the collection whose writes advance the groups generation.
const groupsColl = "groups"

// noteWrite advances the groups generation if coll is the groups collection.
// It runs after the write has landed: a reader that samples the generation
// before building an index and finds it unchanged afterwards is guaranteed to
// have seen that write, so the cache can never latch onto stale data. Inside a
// transaction the write has landed only for the transaction, so Tx advances
// the generation again when it ends.
func (o *Org) noteWrite(coll string) {
	if coll != groupsColl {
		return
	}
	if o.groupsGen != nil {
		o.groupsGen.Add(1)
	}
	if o.txGroups != nil {
		o.txGroups.add(o.name)
	}
}

// GroupsGeneration reports a counter that advances whenever this
// organization's groups are written. Sample it before reading groups; if it still matches
// after, whatever was derived from that read is current.
func (o *Org) GroupsGeneration() uint64 {
	if o.groupsGen == nil {
		return 0
	}
	return o.groupsGen.Load()
}

// Name returns the organization name.
func (o *Org) Name() string { return o.name }

// Create stores val under coll/key, returning ErrConflict if it already exists.
func (o *Org) Create(coll, key string, val []byte) error {
	if keyTooLong(o.name, coll, key) {
		return ErrKeyTooLong
	}
	if o.counts != nil {
		o.counts.Writes.Add(1)
	}
	defer o.gate.write(o.orgGate)()
	return o.write(coll, key, val, false, func(ctx context.Context) (bool, error) {
		return true, o.objs.Create(ctx, o.name, coll, key, val, o.stamp())
	})
}

// CreateWith creates first as Create does and stores the rest with it, as Put
// does, all or none: ErrConflict, storing nothing, if first already exists. It
// is for an object that is not whole without others. Unlike a Tx it takes no
// more of the backend than one write, so it stays cheap while a fleet
// registers.
func (o *Org) CreateWith(first Write, rest ...Write) error {
	writes := append([]Write{first}, rest...)
	for _, w := range writes {
		if keyTooLong(o.name, w.Collection, w.Key) {
			return ErrKeyTooLong
		}
	}
	if o.counts != nil {
		o.counts.Writes.Add(int64(len(writes)))
	}
	defer o.gate.write(o.orgGate)()
	pending := o.pending
	if pending == nil {
		pending = newTxWrites(o.order)
		defer pending.done()
	}
	for _, w := range writes {
		pending.begin(o.name, w.Collection, w.Key)
	}
	ctx, cancel := o.writeContext(o.limits.Write)
	defer cancel()
	err := o.objs.CreateAll(ctx, o.name, writes, o.stamp())
	if err != nil {
		if connector.Refused(err) {
			return err
		}
		o.watch.logUnknown(o.name, writes[0].Collection, writes[0].Key, err)
	}
	for _, w := range writes {
		o.noteWrite(w.Collection)
		pending.add(Event{Org: o.name, Collection: w.Collection, Key: w.Key, Value: w.Value}, err != nil)
	}
	if o.pending == nil {
		pending.flush(o.ctx, false, o.objs, o.watch)
	}
	return err
}

// Put stores val under coll/key, overwriting any existing value.
func (o *Org) Put(coll, key string, val []byte) error {
	if keyTooLong(o.name, coll, key) {
		// Only a new one is refused: what is stored can still be changed.
		if err := o.Update(coll, key, val); !errors.Is(err, ErrNotFound) {
			return err
		}
		return ErrKeyTooLong
	}
	if o.counts != nil {
		o.counts.Writes.Add(1)
	}
	defer o.gate.write(o.orgGate)()
	return o.write(coll, key, val, false, func(ctx context.Context) (bool, error) {
		return true, o.objs.Put(ctx, o.name, coll, key, val, o.stamp())
	})
}

// Update stores val under coll/key only if a value is there to replace, and
// returns ErrNotFound otherwise. An update that found its object uses it rather
// than Put, which would bring back one deleted in the meantime.
func (o *Org) Update(coll, key string, val []byte) error {
	if o.counts != nil {
		o.counts.Writes.Add(1)
	}
	defer o.gate.write(o.orgGate)()
	return o.write(coll, key, val, false, func(ctx context.Context) (bool, error) {
		return true, o.objs.Update(ctx, o.name, coll, key, val, o.stamp())
	})
}

// Get returns the value at coll/key. The returned slice is the caller's to keep.
func (o *Org) Get(coll, key string) ([]byte, bool, error) {
	if o.counts != nil {
		o.counts.Reads.Add(1)
	}
	return o.objs.Get(o.ctx, o.name, coll, key)
}

// View returns the value at coll/key for a caller that only reads it. The
// result is read-only: it may be the stored value itself (the memory backend
// lends it rather than copying a node of tens of kilobytes on every check-in),
// so writing into it would change what every later reader sees. It may be kept
// after the call: a stored value is never written in place, a later write
// replaces it. Use Get for a slice the caller may modify.
func (o *Org) View(coll, key string) ([]byte, bool, error) {
	if o.counts != nil {
		o.counts.Reads.Add(1)
	}
	return view(o.ctx, o.objs, o.name, coll, key)
}

// view reads a value for a caller that will not change it, without a copy
// where b can lend it.
func view(ctx context.Context, b connector.Tx, org, coll, key string) ([]byte, bool, error) {
	if v, ok := b.(connector.ObjectViewer); ok {
		return v.ViewObject(ctx, org, coll, key)
	}
	return b.Get(ctx, org, coll, key)
}

// Range calls fn for each key/value in coll. The raw slice passed to fn is
// read-only: fn must not write into it, but may keep it, as with View. fn must
// not call the store, which may hold a lock or its only connection. Returning false
// from fn stops iteration early. Callers that need sorted order must sort the
// values they collect.
func (o *Org) Range(coll string, fn func(key string, raw []byte) bool) error {
	if o.counts != nil {
		o.counts.Scans.Add(1)
	}
	return o.objs.Range(o.ctx, o.name, coll, fn)
}

// Delete removes coll/key, returning the removed value and whether it existed.
func (o *Org) Delete(coll, key string) ([]byte, bool, error) {
	if o.counts != nil {
		o.counts.Deletes.Add(1)
	}
	defer o.gate.write(o.orgGate)()
	var old []byte
	var existed bool
	err := o.write(coll, key, nil, true, func(ctx context.Context) (bool, error) {
		var err error
		old, existed, err = o.objs.Delete(ctx, o.name, coll, key)
		return existed, err
	})
	return old, existed, err
}

// Keys returns the sorted keys in a collection.
func (o *Org) Keys(coll string) ([]string, error) {
	keys, err := o.objs.Keys(o.ctx, o.name, coll)
	return sorted(keys), err
}

// PutBlob stores raw file content keyed by its checksum (hex MD5). The Chef
// cookbook upload flow uploads file bodies here before a cookbook manifest
// referencing those checksums is created.
func (o *Org) PutBlob(checksum string, data []byte) error {
	if o.backend == nil {
		return errBlobInTx
	}
	ctx, cancel := o.writeContext(o.blobLimit(len(data)))
	defer cancel()
	defer o.blobs.forget(blobKey{o.name, checksum})
	return o.backend.PutBlob(ctx, o.name, checksum, data)
}

// writeContext is the context of one of the org's writes: the transaction's own
// inside one (see the function writeContext otherwise).
func (o *Org) writeContext(limit time.Duration) (context.Context, context.CancelFunc) {
	if o.backend == nil {
		return o.ctx, func() {}
	}
	return writeContext(o.ctx, limit)
}

// blobBytesPerSecond is the slowest a store is allowed to take a file.
const blobBytesPerSecond = 1 << 20

// blobLimit is the limit on storing a blob of n bytes.
func (o *Org) blobLimit(n int) time.Duration {
	if o.limits.Write == 0 {
		return 0
	}
	return o.limits.Write + time.Duration(n)*time.Second/blobBytesPerSecond
}

// Blob returns the blob stored under checksum and whether it exists.
func (o *Org) Blob(checksum string) ([]byte, bool, error) {
	if o.backend == nil {
		return nil, false, errBlobInTx
	}
	return o.backend.Blob(o.ctx, o.name, checksum)
}

// BlobView returns the blob stored under checksum for a caller that only reads
// it, and a release func to call once the caller is done with the bytes (also
// when ok is false). The result is read-only: it is lent by the backend or
// shared between concurrent readers, rather than a copy of a file of up to the
// file-store's size limit for each one.
func (o *Org) BlobView(checksum string) (data []byte, release func(), ok bool, err error) {
	if o.backend == nil {
		return nil, func() {}, false, errBlobInTx
	}
	if v, isViewer := o.backend.(connector.BlobViewer); isViewer {
		return v.ViewBlob(o.ctx, o.name, checksum)
	}
	return o.blobs.view(blobKey{o.name, checksum}, func() ([]byte, bool, error) {
		// Other readers wait for this read, so it must not end with this one.
		return o.backend.Blob(context.WithoutCancel(o.ctx), o.name, checksum)
	})
}

// HasBlob reports whether a blob with the given checksum has been uploaded.
func (o *Org) HasBlob(checksum string) (bool, error) {
	if o.backend == nil {
		return false, errBlobInTx
	}
	return o.backend.HasBlob(o.ctx, o.name, checksum)
}

// DeleteBlob removes the blob stored under checksum, if any. It is used to
// garbage-collect file-store content no longer referenced by any cookbook or
// cookbook_artifact manifest.
func (o *Org) DeleteBlob(checksum string) error {
	if o.backend == nil {
		return errBlobInTx
	}
	ctx, cancel := o.writeContext(o.limits.Write)
	defer cancel()
	defer o.blobs.forget(blobKey{o.name, checksum})
	return o.backend.DeleteBlob(ctx, o.name, checksum)
}

// Collections returns the sorted collection names that contain at least one key.
func (o *Org) Collections() ([]string, error) {
	colls, err := o.objs.Collections(o.ctx, o.name)
	return sorted(colls), err
}
