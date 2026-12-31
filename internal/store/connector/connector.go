// Package connector is the contract between the server and a storage system.
//
// A connector implements Backend and describes itself with a Connector value;
// adding one to the server is a package that does so and a line in package all.
// The contract is tested by package backendtest, which every connector's tests
// run.
//
// This package imports nothing of the server's, so a connector depends on this
// and its driver alone.
//
// # What a storage system must offer
//
// Strongly consistent reads (one that begins after a write returned sees it),
// an atomic conditional write, atomic writes across keys, and some way to
// refuse the writes of a process that no longer owns the store. The server
// keeps indexes in memory, including the one that decides group membership,
// so a store that serves a stale read or loses an acknowledged write grants
// access that was revoked.
//
// # Keys and values
//
// Organizations, collections, keys and checksums are opaque byte strings.
// Compare them byte for byte: never normalize, fold case, trim or split them.
// They contain "/", ":" and NUL. A store that merges two keys merges two
// principals. The empty organization is the server-global space: distinct from
// every named one, always writable, and never listed.
//
// Values are arbitrary bytes, not necessarily UTF-8 or JSON. A slice from Get
// or Blob belongs to the caller. One from Range, ObjectViewer or BlobViewer is
// read-only, may be kept, and must never be rewritten, so a connector that
// reuses a read buffer has to copy out of it.
//
// # Errors
//
// What an error from a write says decides whether the server's indexes are
// still right, so it matters which one is returned:
//
//   - ErrConflict, ErrNotFound, ErrOrgNotFound and ErrRetry mean what their
//     documentation says, and that nothing was stored.
//   - ErrNotOwner means nothing was stored because this process no longer owns
//     the store. It must never look like ErrNotFound or "did not exist".
//   - An error marked by NotApplied failed and certainly stored nothing.
//   - Any other error may have stored the write. The server reads the key back.
//
// The last is the careful default, so a connector need not classify an error to
// be safe. But the outcome must be settled when the method returns: the write
// has either committed or never will. While a connector cannot tell, Held
// must report false. It must never run a write again whose outcome it does not
// know, alone or in a batch: a delete run twice reports that there was nothing
// to delete.
//
// Error text reaches the log, never a client. It must not contain a secret.
package connector

import (
	"context"
	"errors"
)

var (
	// ErrConflict is returned by a create whose key, or organization, exists.
	ErrConflict = errors.New("store: already exists")
	// ErrNotFound is returned when a requested object does not exist.
	ErrNotFound = errors.New("store: not found")
	// ErrOrgNotFound is returned by a write into an organization that does
	// not exist (or no longer does).
	ErrOrgNotFound = errors.New("store: organization not found")
	// ErrRetry is returned by a transaction that lost a race with another
	// writer and stored nothing. Running it again may succeed. It is not
	// ErrConflict: nothing says the name the caller wanted is taken.
	ErrRetry = errors.New("store: another writer changed the same data; try again")
	// ErrNotOwner is returned by a write refused because another process has
	// taken over the store.
	ErrNotOwner = errors.New("store: another process has taken over this store")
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

// Refused reports whether err, from a write, says that nothing was stored.
// After any other error the outcome is unknown: a commit can land and its
// answer still be lost.
func Refused(err error) bool {
	for _, r := range []error{ErrConflict, ErrNotFound, ErrOrgNotFound, ErrRetry, ErrNotOwner, ErrNotApplied} {
		if errors.Is(err, r) {
			return true
		}
	}
	return false
}

// Write is one object to store.
type Write struct {
	Collection, Key string
	Value           []byte
}

// Objects stores values by organization, collection and key.
//
// A context that ends may end a read early, with an error. A write's context
// carries a deadline at most, never a client's disconnection, and one that ends
// leaves the write's outcome to be classified like any other error. Every
// method may ignore its context if it cannot block for long.
type Objects interface {
	Get(ctx context.Context, org, coll, key string) (val []byte, ok bool, err error)
	// Put stores val, replacing any value there.
	Put(ctx context.Context, org, coll, key string, val []byte, st Stamp) error
	// Create stores val, or returns ErrConflict if the key exists.
	Create(ctx context.Context, org, coll, key string, val []byte, st Stamp) error
	// CreateAll creates writes[0] as Create does and stores the rest with it
	// as Put does, all or none. If writes[0] exists it returns ErrConflict and
	// stores nothing.
	CreateAll(ctx context.Context, org string, writes []Write, st Stamp) error
	// Update is Put for an object that must exist: ErrNotFound, storing
	// nothing, if it does not (or its org does not).
	Update(ctx context.Context, org, coll, key string, val []byte, st Stamp) error
	// Delete removes the object and returns what it held. Of several deletes
	// racing for one object, exactly one reports that it existed.
	Delete(ctx context.Context, org, coll, key string) (old []byte, existed bool, err error)
	// Keys returns a collection's keys, in any order.
	Keys(ctx context.Context, org, coll string) ([]string, error)
	// Range calls fn for each object in a collection, in any order, until fn
	// returns false. fn does not call the store.
	Range(ctx context.Context, org, coll string, fn func(key string, raw []byte) bool) error
	// Collections returns the names of the non-empty collections, in any order.
	Collections(ctx context.Context, org string) ([]string, error)

	// Meta returns an object's metadata. It lives with the object: Delete and
	// DeleteOrg drop it, and a transaction commits or discards it with the
	// body. Times keep nanoseconds, and an unknown time stays zero.
	Meta(ctx context.Context, org, coll, key string) (m Meta, ok bool, err error)
	// SetMeta replaces an object's metadata without touching its body, for
	// importers carrying times from another server. ErrNotFound if no object.
	SetMeta(ctx context.Context, org, coll, key string, m Meta) error
}

// Orgs tracks the named organizations. Writes that store something are accepted
// only into the global space or a named organization, and otherwise fail with
// ErrOrgNotFound, checked atomically with the write: a request that found an
// org before it was deleted cannot leave data under its name.
type Orgs interface {
	// CreateOrg returns ErrConflict if the org exists. The org starts empty:
	// anything held under the name is discarded in the same step.
	CreateOrg(ctx context.Context, name string) error
	// DeleteOrg drops the org with every object and blob belonging to it.
	DeleteOrg(ctx context.Context, name string) (existed bool, err error)
	// ListOrgs returns the named organizations, in any order.
	ListOrgs(ctx context.Context) ([]string, error)
	HasOrg(ctx context.Context, name string) (bool, error)
}

// Blobs stores cookbook file content by organization and checksum. It is no
// part of a transaction, so that a store may keep files elsewhere than objects.
type Blobs interface {
	PutBlob(ctx context.Context, org, checksum string, data []byte) error
	Blob(ctx context.Context, org, checksum string) (data []byte, ok bool, err error)
	HasBlob(ctx context.Context, org, checksum string) (bool, error)
	DeleteBlob(ctx context.Context, org, checksum string) error
}

// Tx is what a transaction can do. It has no Tx, Close, Ping or blob methods, so
// nesting one or closing the store from inside it does not compile.
type Tx interface {
	Objects
	Orgs
}

// Backend is an open store, owned by this process alone until Close. It must be
// safe for concurrent use.
type Backend interface {
	Objects
	Orgs
	Blobs

	// Tx runs fn as one atomic unit: all of its writes commit when fn returns
	// nil, none do when it returns an error (which Tx propagates), and nobody
	// else sees any of them before. Reads inside fn see fn's own writes.
	//
	// If another writer changed an object after fn read it and fn writes that
	// object, Tx stores nothing and returns ErrRetry. Nothing is promised about
	// objects fn read but did not write. Tx does not run fn again itself.
	Tx(ctx context.Context, fn func(tx Tx) error) error

	// Ping reports whether the store can serve reads. It never decides
	// ownership.
	Ping(ctx context.Context) error
	// Held reports, without I/O, whether this process can still be sure that it
	// owns the store and that no write's outcome is unsettled. The server
	// answers no request while it is false. It may become true again, but only
	// if no other process can have owned the store in between.
	Held() bool
	// Lost returns a channel closed, for good, once another process may have
	// owned the store. A backend that cannot lose it returns nil.
	Lost() <-chan struct{}
	// Close ends ownership and releases the store. Closing twice is harmless,
	// and a write after it is an error.
	Close() error
}

// The interfaces below are optional. Apart from Eraser, an optional interface may
// only make things faster: with it hidden, as an embedding decorator does, the
// server must behave the same and stay as safe.

// ObjectViewer is implemented by a Backend, or its Tx, that can lend a stored
// value without copying it.
type ObjectViewer interface {
	// ViewObject is Get, except that the value is read-only.
	ViewObject(ctx context.Context, org, coll, key string) (val []byte, ok bool, err error)
}

// BlobViewer is implemented by a Backend that can lend a blob without copying
// it. Without it the server shares one copy between concurrent readers.
type BlobViewer interface {
	// ViewBlob returns the blob, read-only, and a release func the caller calls
	// once it is done with the bytes (also when ok is false). The bytes stay
	// valid after a later write replaces or deletes the blob.
	ViewBlob(ctx context.Context, org, checksum string) (data []byte, release func(), ok bool, err error)
}

// Eraser is implemented by a Backend whose files keep what was overwritten or
// deleted until the space is used again. The server uses it when it opens a
// store and seals credentials that were in the clear. Without it, the operator
// is told that the old values may still be there.
type Eraser interface {
	// TxErasing is Tx, except that what fn overwrites or deletes is not left
	// behind where it was, as far as the store can tell.
	TxErasing(ctx context.Context, fn func(tx Tx) error) error
	// Erase removes every trace of earlier values from the store's own files.
	// It may take as long as rewriting the store, and is called before the
	// store is in use. It changes nothing that can be read through the Backend,
	// whether or not it fails.
	Erase(ctx context.Context) error
}
