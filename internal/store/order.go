package store

import (
	"context"
	"sync"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
)

// Order of the write stream.
//
// A write commits in the backend and is reported to the observers afterwards,
// on its writer's goroutine, so two writes of one key could be reported in
// the other order than they committed. An index applying what it is told
// would then keep the older value for good: a node searchable under
// attributes it no longer has, or a removed group member still a member.
//
// Holding a lock across commit and report would order them, but a transaction
// does not know its keys up front, and taking such locks as it goes can
// deadlock against a writer waiting for the database's one write connection.
// Instead a write only registers its key before it goes to the backend, which
// never waits. Reports of one key are made one at a time, and a report whose
// key had another write in progress alongside carries the value stored at
// that moment rather than the one written. The last report made therefore
// always carries the last value committed: any later commit still has its own
// report to come. The re-read costs nothing in the usual case of a key with
// one writer at a time.

// writeOrder tracks the writes in progress, from before their backend write
// until they have been reported.
type writeOrder struct {
	mu   sync.Mutex
	keys map[objKey]*keyOrder
	// orgs is never pruned: its generations must only advance.
	orgs map[string]*orgOrder
}

type objKey struct{ org, coll, key string }

// keyOrder is one key's writes in progress. It exists only while there are any.
type keyOrder struct {
	// writers counts them, and contended is set once there have been two at a
	// time; both are guarded by writeOrder.mu.
	writers   int
	contended bool
	// report is held while a write of the key is being reported.
	report sync.Mutex
}

// orgOrder orders reports of an org's keys against those of the org being
// dropped or created, after which a value written before says nothing.
type orgOrder struct {
	// report is held shared to report a key, exclusively to report the org.
	report sync.RWMutex
	// gen counts the reported drops and creations, guarded by writeOrder.mu.
	// It advances only with report held exclusively.
	gen uint64
}

// ticket is one registered write.
type ticket struct {
	k   objKey
	e   *keyOrder
	org *orgOrder
	gen uint64
}

func newWriteOrder() *writeOrder {
	return &writeOrder{keys: map[objKey]*keyOrder{}, orgs: map[string]*orgOrder{}}
}

// org returns name's entry. Caller holds o.mu.
func (o *writeOrder) org(name string) *orgOrder {
	e := o.orgs[name]
	if e == nil {
		e = &orgOrder{}
		o.orgs[name] = e
	}
	return e
}

// begin registers a write about to be made. Every ticket must be given to
// done, whatever became of the write.
func (o *writeOrder) begin(org, coll, key string) ticket {
	k := objKey{org, coll, key}
	o.mu.Lock()
	defer o.mu.Unlock()
	e := o.keys[k]
	if e == nil {
		e = &keyOrder{}
		o.keys[k] = e
	}
	e.writers++
	if e.writers > 1 {
		e.contended = true
	}
	oo := o.org(org)
	return ticket{k: k, e: e, org: oo, gen: oo.gen}
}

func (o *writeOrder) done(t ticket) {
	o.mu.Lock()
	defer o.mu.Unlock()
	t.e.writers--
	if t.e.writers == 0 {
		delete(o.keys, t.k)
	}
}

// report delivers ev, a write registered as t, to w. It reads the key's
// current value from b instead of trusting ev's if another write may have
// overtaken this one, or if unsure is set because this one may not have been
// stored.
func (o *writeOrder) report(ctx context.Context, t ticket, ev Event, unsure bool, b connector.Tx, w *watchers) {
	t.e.report.Lock()
	defer t.e.report.Unlock()
	t.org.report.RLock()
	defer t.org.report.RUnlock()
	o.mu.Lock()
	stale := unsure || t.e.contended || t.org.gen != t.gen
	o.mu.Unlock()
	if !stale {
		w.emit(ev)
		return
	}
	// The answer is the indexes', not the client's to abandon. Reports of the
	// key wait for it, so it must not take forever either.
	ctx, cancel := writeContext(ctx, reportReadLimit)
	defer cancel()
	val, ok, err := view(ctx, b, t.k.org, t.k.coll, t.k.key)
	if err != nil {
		// What is stored is unknown, so have the org's indexes rebuilt
		// rather than leave one wrong unnoticed.
		w.emit(Event{Org: t.k.org, Reset: true})
		return
	}
	ev.Value, ev.Deleted = val, !ok
	w.emit(ev)
}

// reportReadLimit bounds the re-read of a key whose value is in doubt. If it
// fails, the org's indexes are rebuilt instead.
const reportReadLimit = 10 * time.Second

// reportOrg delivers the event for an org dropped or created.
func (o *writeOrder) reportOrg(ev Event, w *watchers) {
	o.mu.Lock()
	oo := o.org(ev.Org)
	o.mu.Unlock()
	oo.report.Lock()
	defer oo.report.Unlock()
	o.mu.Lock()
	oo.gen++
	o.mu.Unlock()
	w.emit(ev)
}

// txWrites holds a transaction's writes until it ends: registered as they are
// made, and reported once it has committed.
type txWrites struct {
	order   *writeOrder
	mu      sync.Mutex
	tickets map[objKey]ticket
	events  []txEvent
}

// txEvent is a write made in a transaction. unsure marks one that failed and
// may have been stored regardless.
type txEvent struct {
	Event
	unsure bool
}

func newTxWrites(o *writeOrder) *txWrites {
	return &txWrites{order: o, tickets: map[objKey]ticket{}}
}

// begin registers a key the transaction is about to write. The key keeps one
// ticket however often it is written: the transaction does not overtake
// itself.
func (t *txWrites) begin(org, coll, key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	k := objKey{org, coll, key}
	if _, ok := t.tickets[k]; !ok {
		t.tickets[k] = t.order.begin(org, coll, key)
	}
}

func (t *txWrites) add(ev Event, unsure bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.events = append(t.events, txEvent{ev, unsure})
}

// resets returns the orgs the transaction dropped or created.
func (t *txWrites) resets() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	var names []string
	for _, ev := range t.events {
		if ev.Reset {
			names = append(names, ev.Org)
		}
	}
	return names
}

// flush reports the transaction's writes, in order, once it has committed, or
// with unsure set, once its commit has failed and may have landed.
func (t *txWrites) flush(ctx context.Context, unsure bool, b connector.Tx, w *watchers) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, ev := range t.events {
		if ev.Reset {
			t.order.reportOrg(ev.Event, w)
			continue
		}
		t.order.report(ctx, t.tickets[objKey{ev.Org, ev.Collection, ev.Key}], ev.Event, unsure || ev.unsure, b, w)
	}
}

// done ends the transaction's writes, whether or not it committed.
func (t *txWrites) done() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, tk := range t.tickets {
		t.order.done(tk)
	}
	t.tickets, t.events = nil, nil
}
