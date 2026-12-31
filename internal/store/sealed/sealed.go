// Package sealed encrypts the credentials in a store: the server's private keys
// and the users' password hashes. Whoever can read a database or a backup of it
// could otherwise sign requests as the superuser, and so control every node.
//
// It wraps a backend, so that every connector gets it and none has to know. It
// does not protect against someone who can write to the store: they can replace
// a public key, or edit a group.
package sealed

import (
	"context"
	"errors"
	"fmt"

	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
)

var (
	// ErrUnreadable is returned for a value that none of the keys opens, or
	// that is not sealed though the store is.
	ErrUnreadable = errors.New("a stored credential cannot be opened")
	// ErrKeyNeeded is returned by Open for a store that cannot do without a key.
	ErrKeyNeeded = errors.New("a storage key is needed (--storage-key-file)")
)

// isSealed reports whether a collection holds credentials: api.ServerKeysCollection
// or api.PasswordsCollection.
func isSealed(coll string) bool { return coll == "server_keys" || coll == "passwords" }

var sealedCollections = []string{"server_keys", "passwords"}

// Collection is the global collection of what the server notes about the store
// itself. It is never sealed as a whole.
const Collection = "storage"

// The marker says that a store is sealed. It is sealed itself, which proves a
// key right before anything depends on it.
const (
	markerColl = Collection
	markerKey  = "sealed"
	markerText = "credentials are sealed"

	// eraseKey is there while the store may still hold, in parts it no longer
	// uses, credentials from before it was sealed. A crash or a full disk then
	// leaves the rest to the next Open.
	eraseKey = "erase"
)

var errCannotErase = errors.New("this storage cannot erase them")

// Options says how to open a store.
type Options struct {
	// Local is the connector's: such a store may go without a key, and is
	// sealed the first time it is given one.
	Local bool
	// Reset discards every credential that cannot be opened.
	Reset bool
	// Unreadable, if set, is told of each credential that was discarded, or
	// passed over in a listing.
	Unreadable func(org, coll, key string, err error)
	// Exposed, if set, is told that credentials stored in the clear have been
	// sealed. What they were may still be in backups. If err is not nil, it says
	// why they may also still be in unused parts of the store.
	Exposed func(err error)
}

// Open returns b with its credentials sealed by keys, or b itself if it is a
// local store that is not sealed and keys is nil. Everything is resealed if the
// first key has changed.
func Open(ctx context.Context, b connector.Backend, keys *Keys, o Options) (connector.Backend, error) {
	marker, marked, err := b.Get(ctx, "", markerColl, markerKey)
	if err != nil {
		return nil, err
	}
	if keys == nil {
		if marked {
			return nil, fmt.Errorf("%w: the credentials in this store are sealed", ErrKeyNeeded)
		}
		if !o.Local {
			return nil, fmt.Errorf("%w: this storage is shared, and holds private keys and password hashes", ErrKeyNeeded)
		}
		return b, nil
	}
	if o.Unreadable == nil {
		o.Unreadable = func(string, string, string, error) {}
	}
	s := &backend{Backend: b, box: box{keys: keys, sealed: isSealed, unreadable: o.Unreadable}}
	if marked && !o.Reset {
		if _, err := keys.open("", markerColl, markerKey, marker); err != nil {
			return nil, err
		}
		if id, _ := sealedBy(marker); id == keys.ring[0].id {
			if err := s.eraseExposed(ctx, false, o); err != nil {
				return nil, err
			}
			return s, nil
		}
	}
	run := b.Tx
	if e, ok := b.(connector.Eraser); ok && !marked {
		run = e.TxErasing
	}
	// Repeated if another writer interferes, which only this process could be.
	exposed := false
	for range 5 {
		exposed = false
		if err = run(ctx, func(tx connector.Tx) error { return s.reseal(ctx, tx, marked, &exposed, o) }); !errors.Is(err, connector.ErrRetry) {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("seal the stored credentials: %w", err)
	}
	if err := s.eraseExposed(ctx, exposed, o); err != nil {
		return nil, err
	}
	return s, nil
}

// eraseExposed erases what the store kept of credentials that were in the clear,
// if any were now or if an earlier attempt did not finish. That it fails is no
// reason not to serve: the store is no worse than it was.
func (s *backend) eraseExposed(ctx context.Context, exposed bool, o Options) error {
	e, ok := s.Backend.(connector.Eraser)
	if ok && !exposed {
		var err error
		if _, exposed, err = s.Backend.Get(ctx, "", markerColl, eraseKey); err != nil {
			return err
		}
	}
	if !exposed {
		return nil
	}
	err := errCannotErase
	if ok {
		if err = e.Erase(ctx); err == nil {
			_, _, err = s.Backend.Delete(ctx, "", markerColl, eraseKey)
		}
	}
	if o.Exposed != nil {
		o.Exposed(err)
	}
	return nil
}

// reseal seals every credential with the first key, and marks the store.
func (s *backend) reseal(ctx context.Context, tx connector.Tx, marked bool, exposed *bool, o Options) error {
	orgs, err := tx.ListOrgs(ctx)
	if err != nil {
		return err
	}
	for _, org := range append([]string{""}, orgs...) {
		for _, coll := range sealedCollections {
			keys, err := tx.Keys(ctx, org, coll)
			if err != nil {
				return err
			}
			for _, key := range keys {
				if err := s.resealOne(ctx, tx, org, coll, key, marked, exposed, o); err != nil {
					return err
				}
			}
		}
	}
	if _, ok := s.Backend.(connector.Eraser); ok && *exposed {
		if err := tx.Put(ctx, "", markerColl, eraseKey, []byte("{}"), connector.Stamp{}); err != nil {
			return err
		}
	}
	return tx.Put(ctx, "", markerColl, markerKey, s.keys.seal("", markerColl, markerKey, []byte(markerText)), connector.Stamp{})
}

func (s *backend) resealOne(ctx context.Context, tx connector.Tx, org, coll, key string, marked bool, exposed *bool, o Options) error {
	val, ok, err := tx.Get(ctx, org, coll, key)
	if err != nil || !ok {
		return err
	}
	if _, isSealed := sealedBy(val); isSealed || marked {
		opened, err := s.keys.open(org, coll, key, val)
		if err != nil {
			if o.Reset {
				o.Unreadable(org, coll, key, err)
				_, _, err = tx.Delete(ctx, org, coll, key)
				return err
			}
			// Left as it is. Reading it fails, for as long as its key is missing.
			return nil
		}
		val = opened
	} else if !o.Local && o.Reset {
		// Others may have read it, so sealing it now would not make it safe.
		o.Unreadable(org, coll, key, errors.New("it was stored in the clear in shared storage"))
		_, _, err = tx.Delete(ctx, org, coll, key)
		return err
	} else if !o.Local {
		return fmt.Errorf("%s/%s is stored in the clear in shared storage, where others may have read it: "+
			"make a new one with \"cinc-server-ng storage reset-credentials\"", coll, key)
	} else {
		*exposed = true
	}
	m, _, err := tx.Meta(ctx, org, coll, key)
	if err != nil {
		return err
	}
	if err := tx.Put(ctx, org, coll, key, s.keys.seal(org, coll, key, val), connector.Stamp{}); err != nil {
		return err
	}
	return tx.SetMeta(ctx, org, coll, key, m)
}

// box seals and opens values on their way to and from a store.
type box struct {
	keys       *Keys
	sealed     func(coll string) bool
	unreadable func(org, coll, key string, err error)
}

func (b box) in(org, coll, key string, val []byte) []byte {
	if !b.sealed(coll) {
		return val
	}
	return b.keys.seal(org, coll, key, val)
}

func (b box) out(org, coll, key string, val []byte, ok bool, err error) ([]byte, bool, error) {
	if err != nil || !ok || !b.sealed(coll) {
		return val, ok, err
	}
	if val, err = b.keys.open(org, coll, key, val); err != nil {
		return nil, false, err
	}
	return val, true, nil
}

// objects is connector.Objects over another, with the credentials sealed. It
// has none of the optional interfaces, which save copies that sealing makes.
type objects struct {
	connector.Objects
	box
}

func (o objects) Get(ctx context.Context, org, coll, key string) ([]byte, bool, error) {
	val, ok, err := o.Objects.Get(ctx, org, coll, key)
	return o.out(org, coll, key, val, ok, err)
}

func (o objects) Put(ctx context.Context, org, coll, key string, val []byte, st connector.Stamp) error {
	return o.Objects.Put(ctx, org, coll, key, o.in(org, coll, key, val), st)
}

func (o objects) Create(ctx context.Context, org, coll, key string, val []byte, st connector.Stamp) error {
	return o.Objects.Create(ctx, org, coll, key, o.in(org, coll, key, val), st)
}

func (o objects) CreateAll(ctx context.Context, org string, writes []connector.Write, st connector.Stamp) error {
	in := make([]connector.Write, len(writes))
	for i, w := range writes {
		w.Value = o.in(org, w.Collection, w.Key, w.Value)
		in[i] = w
	}
	return o.Objects.CreateAll(ctx, org, in, st)
}

func (o objects) Update(ctx context.Context, org, coll, key string, val []byte, st connector.Stamp) error {
	return o.Objects.Update(ctx, org, coll, key, o.in(org, coll, key, val), st)
}

// Delete deletes a value that cannot be opened too, and returns nothing for it:
// that must stay possible.
func (o objects) Delete(ctx context.Context, org, coll, key string) ([]byte, bool, error) {
	old, existed, err := o.Objects.Delete(ctx, org, coll, key)
	if err != nil || !existed || !o.sealed(coll) {
		return old, existed, err
	}
	old, err = o.keys.open(org, coll, key, old)
	if err != nil {
		o.unreadable(org, coll, key, err)
	}
	return old, true, nil
}

// Range passes over a value that cannot be opened, so that one does not keep
// the rest from being read.
func (o objects) Range(ctx context.Context, org, coll string, fn func(key string, raw []byte) bool) error {
	if !o.sealed(coll) {
		return o.Objects.Range(ctx, org, coll, fn)
	}
	return o.Objects.Range(ctx, org, coll, func(key string, raw []byte) bool {
		val, err := o.keys.open(org, coll, key, raw)
		if err != nil {
			o.unreadable(org, coll, key, err)
			return true
		}
		return fn(key, val)
	})
}

type txView struct {
	objects
	connector.Orgs
}

type backend struct {
	connector.Backend
	box
}

func (s *backend) objects() objects { return objects{s.Backend, s.box} }

func (s *backend) Get(ctx context.Context, org, coll, key string) ([]byte, bool, error) {
	return s.objects().Get(ctx, org, coll, key)
}

func (s *backend) Put(ctx context.Context, org, coll, key string, val []byte, st connector.Stamp) error {
	return s.objects().Put(ctx, org, coll, key, val, st)
}

func (s *backend) Create(ctx context.Context, org, coll, key string, val []byte, st connector.Stamp) error {
	return s.objects().Create(ctx, org, coll, key, val, st)
}

func (s *backend) CreateAll(ctx context.Context, org string, writes []connector.Write, st connector.Stamp) error {
	return s.objects().CreateAll(ctx, org, writes, st)
}

func (s *backend) Update(ctx context.Context, org, coll, key string, val []byte, st connector.Stamp) error {
	return s.objects().Update(ctx, org, coll, key, val, st)
}

func (s *backend) Delete(ctx context.Context, org, coll, key string) ([]byte, bool, error) {
	return s.objects().Delete(ctx, org, coll, key)
}

func (s *backend) Range(ctx context.Context, org, coll string, fn func(key string, raw []byte) bool) error {
	return s.objects().Range(ctx, org, coll, fn)
}

func (s *backend) Tx(ctx context.Context, fn func(tx connector.Tx) error) error {
	return s.Backend.Tx(ctx, func(tx connector.Tx) error {
		return fn(txView{objects{tx, s.box}, tx})
	})
}
