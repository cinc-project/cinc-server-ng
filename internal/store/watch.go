package store

import (
	"sync"
	"sync/atomic"
)

// The write stream.
//
// Anything derived from stored data — search postings, group membership — has
// to be kept current as writes land. Rebuilding it whenever something changes
// is what turns a fleet bootstrap quadratic, so instead the store reports each
// committed write and derived indexes patch themselves.
//
// The stream is defined by the properties an index can rely on:
//
//   - Every write that actually changed something is reported exactly once. A
//     Create that conflicted and a Delete that found nothing changed nothing,
//     so they report nothing.
//   - A write that failed without being refused may have been stored (see
//     refused), so it is reported too, with what the store now holds.
//   - Writes made inside a transaction are reported only once it commits, in
//     order. A rolled-back transaction reports nothing, so an index can never
//     describe data that never existed.
//   - The last report of a key carries the value stored for it. A write that
//     another of the same key overlapped reports what is stored when it is
//     reported, which may be the other's value, or none (see order.go).
//   - A Reset says that nothing reported before for its org still holds: the
//     org was dropped or created, or a write's outcome could not be read. An
//     index must discard what it has for the org, the global space ("")
//     included, and read it afresh when next asked.
//
// Observers are called synchronously on the writing goroutine, so they must be
// cheap and must not write back into the store.

// Event describes one committed write, or a reset of an org.
type Event struct {
	Org        string // "" for the global space
	Collection string
	Key        string
	// Value is the bytes stored, or nil for a delete. It aliases the stored
	// value and must not be modified.
	Value   []byte
	Deleted bool
	// Reset marks an event about all of Org rather than one key: only Org is
	// set with it.
	Reset bool
}

// watchers fans events out to the registered observers. The observer list is
// read on every write and written approximately never, so it is swapped
// atomically rather than guarded by a mutex on the hot path.
type watchers struct {
	mu  sync.Mutex
	fns atomic.Pointer[[]func(Event)]
	// unknown is told of writes whose outcome is not known (OnUnknownOutcome).
	unknown atomic.Pointer[func(org, coll, key string, err error)]
}

func (w *watchers) logUnknown(org, coll, key string, err error) {
	if w == nil {
		return
	}
	if fn := w.unknown.Load(); fn != nil {
		(*fn)(org, coll, key, err)
	}
}

// OnUnknownOutcome registers fn to be told of each write that failed without
// saying that nothing was stored. The indexes are brought back in step by
// themselves, but an operator wants to know, and a request that failed this way
// often has no client left whose error would be logged. A transaction names no
// key.
func (s *Store) OnUnknownOutcome(fn func(org, coll, key string, err error)) {
	s.watch.unknown.Store(&fn)
}

func (w *watchers) add(fn func(Event)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var next []func(Event)
	if cur := w.fns.Load(); cur != nil {
		next = append(next, *cur...)
	}
	next = append(next, fn)
	w.fns.Store(&next)
}

func (w *watchers) emit(ev Event) {
	fns := w.fns.Load()
	if fns == nil {
		return
	}
	for _, fn := range *fns {
		fn(ev)
	}
}

// Watch registers fn to receive every committed write. It may be called more
// than once; observers are invoked in registration order.
//
// fn runs synchronously on the goroutine performing the write, so it must be
// cheap and must not call back into the store.
func (s *Store) Watch(fn func(Event)) {
	if s.watch != nil {
		s.watch.add(fn)
	}
}
