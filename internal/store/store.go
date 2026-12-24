// Package store is the data store for cinc-server-ng. All Chef objects live here,
// namespaced by organization then by collection (e.g. "nodes", "roles") then by
// key. Values are stored as raw JSON in the form a real Chef Infra Server
// stores them (see internal/chefjson), so documents round-trip as they do
// through erchef.
//
// Store and Org are a thin facade over a pluggable Backend (see backend.go): the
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
	"sync"
	"sync/atomic"
	"time"
)

var (
	// ErrConflict is returned by Create when the key already exists.
	ErrConflict = errors.New("store: already exists")
	// ErrNotFound is returned when a requested object does not exist.
	ErrNotFound = errors.New("store: not found")
	// ErrOrgNotFound is returned by a write into an organization that does
	// not exist (or no longer does).
	ErrOrgNotFound = errors.New("store: organization not found")
	// ErrRetry is returned by a transaction that lost a race with another
	// writer and stored nothing. Running it again may succeed, which Store.Tx
	// does a few times before passing it on. It is not ErrConflict: nothing
	// says the name the caller wanted is taken.
	ErrRetry = errors.New("store: another writer changed the same data; try again")
	// ErrNotApplied marks a failed write that certainly stored nothing (see
	// NotApplied).
	ErrNotApplied = errors.New("store: not applied")
)

// NotApplied returns err marked as ErrNotApplied, for a backend that knows a
// write it failed was not stored. Its text is err's own.
func NotApplied(err error) error {
	if err == nil {
		return nil
	}
	return &notApplied{err}
}

type notApplied struct{ cause error }

func (e *notApplied) Error() string        { return e.cause.Error() }
func (e *notApplied) Unwrap() error        { return e.cause }
func (e *notApplied) Is(target error) bool { return target == ErrNotApplied }

// refused reports whether err, from a write, says the backend stored nothing
// by the write's own rules. After any other error the outcome is unknown: a
// commit can land and its answer still be lost. Assuming it did not would
// leave the derived indexes wrong for good, and for group membership that
// means a removed member keeps what the group grants.
func refused(err error) bool {
	for _, r := range []error{ErrConflict, ErrNotFound, ErrOrgNotFound, ErrRetry, ErrNotApplied} {
		if errors.Is(err, r) {
			return true
		}
	}
	return false
}

// Store holds every organization's data plus a global space for server-level
// objects (users and organization metadata) that live outside any org. It is a
// facade over a Backend.
type Store struct {
	backend Backend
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
	gate *sync.RWMutex
}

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
		backend: b, groupsGens: &genTable{m: map[string]*atomic.Uint64{}},
		watch: &watchers{}, order: newWriteOrder(), counts: &Counts{}, now: time.Now,
		gate: new(sync.RWMutex),
	}
}

// SetClock sets the clock every write is stamped with (see Meta). The server
// passes its own clock, so tests can pin it. It must be called before the store
// is shared.
func (s *Store) SetClock(now func() time.Time) { s.now = now }

// org returns a handle on the named org (or the global space for "").
func (s *Store) org(name string) *Org {
	return &Org{backend: s.backend, name: name, groupsGen: s.groupsGens.get(name), txGroups: s.txGroups, watch: s.watch, order: s.order, pending: s.pending, counts: s.counts, now: s.now, gate: s.gate}
}

// Backend returns the underlying Backend, for callers (e.g. the server) that need
// to close it or pass it to a transaction.
func (s *Store) Backend() Backend { return s.backend }

// Ping checks the backend is reachable (see Pinger). A backend with nothing to
// check reports nil.
func (s *Store) Ping(ctx context.Context) error {
	if p, ok := s.backend.(Pinger); ok {
		return p.Ping(ctx)
	}
	return nil
}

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
	if s.gate != nil {
		s.gate.RLock()
		defer s.gate.RUnlock()
	}
	err := s.backend.CreateOrg(name)
	if err == nil || !refused(err) {
		s.reportOrg(name)
	}
	if err != nil {
		return nil, err
	}
	return s.org(name), nil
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
	ok, err := s.backend.HasOrg(name)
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
	if s.gate != nil {
		s.gate.RLock()
		defer s.gate.RUnlock()
	}
	existed, err := s.backend.DeleteOrg(name)
	if (err == nil && existed) || (err != nil && !refused(err)) {
		// Derived indexes must discard everything they hold for this org, or a
		// name that is deleted and recreated would inherit the old contents.
		s.reportOrg(name)
	}
	return existed, err
}

// ListOrgs returns the organization names in sorted order.
func (s *Store) ListOrgs() ([]string, error) {
	return s.backend.ListOrgs()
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
		s.gate.RLock()
		defer s.gate.RUnlock()
	}
	return s.tx(fn)
}

// TxExclusive is Tx with every other write held off (see the write gate):
// when fn runs, every write committed before it has been reported to the
// observers, and none can commit until it returns. fn must not write through
// any handle but its own transaction's, which would wait on itself.
func (s *Store) TxExclusive(fn func(tx *Store) error) error {
	if s.gate != nil {
		s.gate.Lock()
		defer s.gate.Unlock()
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
	err := s.backend.Tx(func(b Backend) error {
		err := fn(&Store{backend: b, groupsGens: s.groupsGens, txGroups: wroteGroups, watch: s.watch, order: s.order, pending: pending, counts: s.counts, now: s.now})
		ran = err == nil
		return err
	})
	for _, name := range wroteGroups.names() {
		s.groupsGens.get(name).Add(1)
	}
	if err == nil || (ran && !refused(err)) {
		pending.flush(err != nil, s.backend, s.watch)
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
	backend   Backend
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
	gate *sync.RWMutex
}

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
	return o.backend.Meta(o.name, coll, key)
}

// SetMeta replaces the metadata of the object at coll/key, for importers that
// carry times from another server. It returns ErrNotFound if there is no such
// object.
func (o *Org) SetMeta(coll, key string, m Meta) error {
	if o.counts != nil {
		o.counts.Writes.Add(1)
	}
	return o.backend.SetMeta(o.name, coll, key, m)
}

// write makes one backend write of coll/key, storing val or deleting, and
// reports it to the observers (see order.go), advancing the groups generation
// if it is to the groups collection. fn does the write and returns whether it
// changed anything. A write that fails without being refused is reported as
// one that may have been stored.
func (o *Org) write(coll, key string, val []byte, deleted bool, fn func() (changed bool, err error)) error {
	var t ticket
	if o.pending != nil {
		o.pending.begin(o.name, coll, key)
	} else {
		t = o.order.begin(o.name, coll, key)
		defer o.order.done(t)
	}
	changed, err := fn()
	unsure := err != nil && !refused(err)
	if !unsure && (err != nil || !changed) {
		return err
	}
	o.noteWrite(coll)
	ev := Event{Org: o.name, Collection: coll, Key: key, Value: val, Deleted: deleted}
	if o.pending != nil {
		o.pending.add(ev, unsure)
	} else {
		o.order.report(t, ev, unsure, o.backend, o.watch)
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
	if o.counts != nil {
		o.counts.Writes.Add(1)
	}
	if o.gate != nil {
		o.gate.RLock()
		defer o.gate.RUnlock()
	}
	return o.write(coll, key, val, false, func() (bool, error) {
		return true, o.backend.Create(o.name, coll, key, val, o.stamp())
	})
}

// CreateWith creates first as Create does and stores the rest with it, as Put
// does, all or none: ErrConflict, storing nothing, if first already exists. It
// is for an object that is not whole without others. Unlike a Tx it takes no
// more of the backend than one write, so it stays cheap while a fleet
// registers.
func (o *Org) CreateWith(first Write, rest ...Write) error {
	writes := append([]Write{first}, rest...)
	if o.counts != nil {
		o.counts.Writes.Add(int64(len(writes)))
	}
	if o.gate != nil {
		o.gate.RLock()
		defer o.gate.RUnlock()
	}
	pending := o.pending
	if pending == nil {
		pending = newTxWrites(o.order)
		defer pending.done()
	}
	for _, w := range writes {
		pending.begin(o.name, w.Collection, w.Key)
	}
	err := o.backend.CreateAll(o.name, writes, o.stamp())
	if err != nil && refused(err) {
		return err
	}
	for _, w := range writes {
		o.noteWrite(w.Collection)
		pending.add(Event{Org: o.name, Collection: w.Collection, Key: w.Key, Value: w.Value}, err != nil)
	}
	if o.pending == nil {
		pending.flush(false, o.backend, o.watch)
	}
	return err
}

// Put stores val under coll/key, overwriting any existing value.
func (o *Org) Put(coll, key string, val []byte) error {
	if o.counts != nil {
		o.counts.Writes.Add(1)
	}
	if o.gate != nil {
		o.gate.RLock()
		defer o.gate.RUnlock()
	}
	return o.write(coll, key, val, false, func() (bool, error) {
		return true, o.backend.Put(o.name, coll, key, val, o.stamp())
	})
}

// Update stores val under coll/key only if a value is there to replace, and
// returns ErrNotFound otherwise. An update that found its object uses it rather
// than Put, which would bring back one deleted in the meantime.
func (o *Org) Update(coll, key string, val []byte) error {
	if o.counts != nil {
		o.counts.Writes.Add(1)
	}
	if o.gate != nil {
		o.gate.RLock()
		defer o.gate.RUnlock()
	}
	return o.write(coll, key, val, false, func() (bool, error) {
		return true, o.backend.Update(o.name, coll, key, val, o.stamp())
	})
}

// Get returns the value at coll/key. The returned slice is the caller's to keep.
func (o *Org) Get(coll, key string) ([]byte, bool, error) {
	if o.counts != nil {
		o.counts.Reads.Add(1)
	}
	return o.backend.Get(o.name, coll, key)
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
	if v, ok := o.backend.(viewer); ok {
		return v.view(o.name, coll, key)
	}
	return o.backend.Get(o.name, coll, key)
}

// viewer is a Backend that can lend a stored value without copying it, for
// View. A backend implements it only if it never writes a stored value in
// place.
type viewer interface {
	view(org, coll, key string) ([]byte, bool, error)
}

// Range calls fn for each key/value in coll. The raw slice passed to fn is
// read-only and valid only for the duration of the call: fn must not mutate or
// retain it, and must not call back into a mutating store method. Returning false
// from fn stops iteration early. Callers that need sorted order must sort the
// values they collect.
func (o *Org) Range(coll string, fn func(key string, raw []byte) bool) error {
	if o.counts != nil {
		o.counts.Scans.Add(1)
	}
	return o.backend.Range(o.name, coll, fn)
}

// Delete removes coll/key, returning the removed value and whether it existed.
func (o *Org) Delete(coll, key string) ([]byte, bool, error) {
	if o.counts != nil {
		o.counts.Deletes.Add(1)
	}
	if o.gate != nil {
		o.gate.RLock()
		defer o.gate.RUnlock()
	}
	var old []byte
	var existed bool
	err := o.write(coll, key, nil, true, func() (bool, error) {
		var err error
		old, existed, err = o.backend.Delete(o.name, coll, key)
		return existed, err
	})
	return old, existed, err
}

// Keys returns the sorted keys in a collection.
func (o *Org) Keys(coll string) ([]string, error) {
	return o.backend.Keys(o.name, coll)
}

// PutBlob stores raw file content keyed by its checksum (hex MD5). The Chef
// cookbook upload flow uploads file bodies here before a cookbook manifest
// referencing those checksums is created.
func (o *Org) PutBlob(checksum string, data []byte) error {
	return o.backend.PutBlob(o.name, checksum, data)
}

// Blob returns the blob stored under checksum and whether it exists.
func (o *Org) Blob(checksum string) ([]byte, bool, error) {
	return o.backend.Blob(o.name, checksum)
}

// BlobView returns the blob stored under checksum for a caller that only reads
// it, and a release func to call once the caller is done with the bytes (also
// when ok is false). The result is read-only: a BlobViewer backend lends it or
// shares it between concurrent readers rather than copying a file of up to the
// file-store's size limit for each one.
func (o *Org) BlobView(checksum string) (data []byte, release func(), ok bool, err error) {
	if v, isViewer := o.backend.(BlobViewer); isViewer {
		return v.ViewBlob(o.name, checksum)
	}
	data, ok, err = o.backend.Blob(o.name, checksum)
	return data, func() {}, ok, err
}

// HasBlob reports whether a blob with the given checksum has been uploaded.
func (o *Org) HasBlob(checksum string) (bool, error) {
	return o.backend.HasBlob(o.name, checksum)
}

// DeleteBlob removes the blob stored under checksum, if any. It is used to
// garbage-collect file-store content no longer referenced by any cookbook or
// cookbook_artifact manifest.
func (o *Org) DeleteBlob(checksum string) error {
	return o.backend.DeleteBlob(o.name, checksum)
}

// Collections returns the sorted collection names that contain at least one key.
func (o *Org) Collections() ([]string, error) {
	return o.backend.Collections(o.name)
}
