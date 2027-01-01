package api

import (
	"context"
	"runtime"
	"time"
)

// Turns for long searches and dependency solves.
//
// The limits on a query's size and running time leave room for one that keeps
// a CPU busy for the whole of maxSearchTime, and nothing in them stops a client
// from sending many at once; a run list whose dependencies take the solver all
// of its time is no different. Work that has gone on for longAfter therefore
// takes one of a few slots before it goes on, and gives it back when it is done.
// Searches and solves have slots of their own, as a solve has far less time to
// wait for one.
//
// Only long work does. If every search needed a slot, a handful of queries
// written to be slow could hold them all, and the searches of a whole fleet's
// chef-client runs, which take milliseconds, would wait behind them.

// longAfter is how long a query or a solve goes on before it needs a slot.
const longAfter = 250 * time.Millisecond

// longWork bounds how much long work of one kind goes on at once.
type longWork struct {
	slots chan struct{}
	after time.Duration
}

// newLongWork leaves half of the CPUs to everything else.
func newLongWork() longWork {
	return longWork{
		slots: make(chan struct{}, max(1, runtime.GOMAXPROCS(0)/2)),
		after: longAfter,
	}
}

// start begins one piece of work, which the caller must end.
func (l longWork) start() *turn {
	return &turn{long: l, began: time.Now()}
}

// turn is one query's or solve's, used by its goroutine alone.
type turn struct {
	long  longWork
	began time.Time
	held  bool
}

// due reports whether the work may not go on without a slot it has yet to take.
func (t *turn) due() bool { return !t.held && time.Since(t.began) >= t.long.after }

// wait returns at once unless the work is due to wait for a slot. Otherwise it
// waits for one until ctx is done, which the caller is left to notice. It must
// be called with no lock held.
func (t *turn) wait(ctx context.Context) {
	if !t.due() {
		return
	}
	select {
	case t.long.slots <- struct{}{}:
		t.held = true
	case <-ctx.Done():
	}
}

// end gives back the slot, if one was taken.
func (t *turn) end() {
	if t.held {
		<-t.long.slots
		t.held = false
	}
}
