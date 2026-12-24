package api

import (
	"errors"
	"slices"
	"strings"
	"sync"

	"github.com/cinc-project/cinc-server-ng/internal/chefjson"
	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// A user's email address is unique, whatever its case (erchef's users.email is
// UNIQUE, and it lower-cases the address on every write).
//
// Only a request that gives a user an address it does not hold already is
// checked. Older versions checked nothing, and a state directory or a bootstrap
// user is stored as given, so two users may already share an address: both keep
// working, and either can still be updated, until one of them changes it.

// emailIndex finds the users holding an address without reading every user. It
// maps a lower-cased address to the names that may hold it, built on first use
// and kept current from the write stream.
//
// It is a superset, like refIndex: a write adds the address it stores and
// nothing is removed, because observers of two writes can run in either order.
// A lookup reads each candidate's record to decide. Once the additions since
// the build outnumber what it built from, the index is dropped and rebuilt.
type emailIndex struct {
	mu           sync.Mutex
	names        map[string]map[string]struct{} // nil until built
	built, added int
}

// emailIndexSlack is how many additions an index absorbs beyond its build
// size before it is dropped.
const emailIndexSlack = 1024

// storedEmail is the address in a stored user, lower-cased, or "".
func storedEmail(raw []byte) string {
	email, _ := chefjson.String(raw, "email")
	return strings.ToLower(email)
}

// add records that name may hold email. The caller holds mu.
func (x *emailIndex) add(email, name string) {
	set := x.names[email]
	if set == nil {
		set = map[string]struct{}{}
		x.names[email] = set
	}
	if _, ok := set[name]; !ok {
		set[name] = struct{}{}
		x.added++
	}
}

// observe is a store.Watch observer.
func (x *emailIndex) observe(ev store.Event) {
	if ev.Org != "" {
		return
	}
	if ev.Reset {
		x.mu.Lock()
		x.names = nil
		x.mu.Unlock()
		return
	}
	if ev.Collection != "users" || ev.Deleted {
		return
	}
	email := storedEmail(ev.Value)
	if email == "" {
		return
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.names == nil {
		return // a build reads the committed write itself
	}
	x.add(email, ev.Key)
	if x.added > x.built+emailIndexSlack {
		x.names = nil
	}
}

// holders returns the users whose stored email is email, in any case, sorted.
func (x *emailIndex) holders(global *store.Org, email string) ([]string, error) {
	email = strings.ToLower(email)
	candidates, err := x.candidates(global, email)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, name := range candidates {
		raw, ok, err := global.View("users", name)
		if err != nil {
			return nil, err
		}
		if ok && storedEmail(raw) == email {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out, nil
}

func (x *emailIndex) candidates(global *store.Org, email string) ([]string, error) {
	// Held across the build, so a write committed meanwhile is either read by
	// it or observed after it, never lost in between.
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.names == nil {
		x.names, x.added = map[string]map[string]struct{}{}, 0
		// Detached: other requests share the index.
		if err := global.Detached().Range("users", func(name string, raw []byte) bool {
			if e := storedEmail(raw); e != "" {
				x.add(e, name)
			}
			return true
		}); err != nil {
			x.names = nil
			return nil, err
		}
		x.built, x.added = x.added, 0
	}
	out := make([]string, 0, len(x.names[email]))
	for name := range x.names[email] {
		out = append(out, name)
	}
	return out, nil
}

// errEmailTaken means the address an update gives a user is another user's.
var errEmailTaken = errors.New("email address already in use")

// emailTaken reports whether a user other than self holds email. An empty
// address is no address, which any number of users may have.
func (a *API) emailTaken(email, self string) (bool, error) {
	if email == "" {
		return false, nil
	}
	holders, err := a.emails.holders(a.store.Global(), email)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(holders, func(n string) bool { return n != self }), nil
}

// claimEmail is emailTaken for a write that stores email on self. It orders
// such writes, so of two giving one address to two users the second sees the
// first's: the caller writes the record before calling release, which is
// always safe to call. The lock is taken last, after actors and membership.
func (a *API) claimEmail(email, self string) (release func(), taken bool, err error) {
	if email == "" {
		return func() {}, false, nil
	}
	a.emailWrites.Lock()
	taken, err = a.emailTaken(email, self)
	return a.emailWrites.Unlock, taken, err
}
