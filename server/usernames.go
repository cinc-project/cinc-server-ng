package server

import (
	"sync"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// userNames is the set of global user names, kept current from the store's
// write stream. Authentication uses it for one thing: to skip looking up a
// user when a client of the request's name exists and no user shares it,
// which is the fleet's hot path (a node signs as its client). Every other
// case still reads the user record, so the set never decides that a user is
// absent where that would lock the user out.
//
// A name in the set that is no user costs one extra read, while a user missing
// from it is not tried. So after a reset, until the names have been listed
// again, every name counts as a user's.
type userNames struct {
	st    *store.Store
	mu    sync.RWMutex
	names map[string]struct{}
	// resets counts the resets of the global space, and listed is the count
	// when the listing names holds began: the set is stale while they differ.
	resets, listed uint64
	relist         sync.Mutex // held while the names are listed again
}

// newUserNames builds the set from st and keeps it current. It must be called
// before st serves writes from anyone else: the observer and the initial
// listing are not serialized against a concurrent write.
func newUserNames(st *store.Store) (*userNames, error) {
	u := &userNames{st: st, names: map[string]struct{}{}}
	st.Watch(u.observe)
	names, err := st.Global().Keys("users")
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		u.names[n] = struct{}{}
	}
	return u, nil
}

// observe is a store.Watch observer: it runs on the writing goroutine, so it
// only updates the map.
func (u *userNames) observe(ev store.Event) {
	if ev.Org != "" || (ev.Collection != "users" && !ev.Reset) {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	switch {
	case ev.Reset:
		u.resets++
	case ev.Deleted:
		delete(u.names, ev.Key)
	default:
		u.names[ev.Key] = struct{}{}
	}
}

// has reports whether name may be a user's.
func (u *userNames) has(name string) bool {
	u.mu.RLock()
	_, ok := u.names[name]
	stale := u.listed != u.resets
	u.mu.RUnlock()
	if !stale {
		return ok
	}
	u.refresh()
	return true
}

// refresh lists the names again after a reset, unless another request already
// is. If the store cannot be read the set stays stale, for the next to retry.
func (u *userNames) refresh() {
	if !u.relist.TryLock() {
		return
	}
	defer u.relist.Unlock()
	u.mu.RLock()
	resets := u.resets
	u.mu.RUnlock()
	names, err := u.st.Global().Keys("users")
	if err != nil {
		return
	}
	// Added to the set rather than replacing it, so a user created while the
	// names were listed is kept. One deleted meanwhile may come back, which
	// costs a read.
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, n := range names {
		u.names[n] = struct{}{}
	}
	u.listed = resets
}
