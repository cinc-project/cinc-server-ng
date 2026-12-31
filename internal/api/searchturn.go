package api

import (
	"context"
	"runtime"
	"time"
)

// Turns for long searches.
//
// The limits on a query's size and running time leave room for one that keeps
// a CPU busy for the whole of maxSearchTime, and nothing in them stops a client
// from sending many at once. A query that has run for longSearchAfter therefore
// takes one of a few slots before it goes on, and gives it back when it has
// been evaluated.
//
// Only a long one does. If every search needed a slot, a handful of queries
// written to be slow could hold them all, and the searches of a whole fleet's
// chef-client runs, which take milliseconds, would wait behind them.

// longSearchAfter is how long a query is evaluated before it needs a slot.
const longSearchAfter = 250 * time.Millisecond

// longSearches bounds how many long queries are evaluated at once.
type longSearches struct {
	slots chan struct{}
	after time.Duration
}

// newLongSearches leaves half of the CPUs to everything else.
func newLongSearches() longSearches {
	return longSearches{
		slots: make(chan struct{}, max(1, runtime.GOMAXPROCS(0)/2)),
		after: longSearchAfter,
	}
}

// start begins the evaluation of a query, which the caller must end.
func (l longSearches) start() *searchTurn {
	return &searchTurn{long: l, began: time.Now()}
}

// searchTurn is one query's evaluation, used by its goroutine alone.
type searchTurn struct {
	long  longSearches
	began time.Time
	held  bool
}

// wait returns at once for a query that has not run for long or has a slot
// already. Otherwise it waits for one until ctx is done, which the caller is
// left to notice. It must be called with no lock held.
func (t *searchTurn) wait(ctx context.Context) {
	if t.held || time.Since(t.began) < t.long.after {
		return
	}
	select {
	case t.long.slots <- struct{}{}:
		t.held = true
	case <-ctx.Done():
	}
}

// end gives back the slot, if one was taken.
func (t *searchTurn) end() {
	if t.held {
		<-t.long.slots
		t.held = false
	}
}
