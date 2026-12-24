package store

import "context"

// Write is one object to store.
type Write struct {
	Collection, Key string
	Value           []byte
}

// Backend is the pluggable persistence layer beneath Store/Org. It stores opaque
// canonical-JSON object bodies keyed by (org, collection, key) and opaque blob
// content keyed by (org, checksum). The empty org string ("") addresses the
// server-global space (the users/organizations collections), mirroring
// Store.Global().
//
// CreateOrg/DeleteOrg/ListOrgs/HasOrg track the set of *named* organizations
// (the global space is never listed). Writes that store something (Put, Create,
// PutBlob) are accepted only into the global space or a named organization, and
// otherwise fail with ErrOrgNotFound, checked atomically with the write: a
// request that found an org before it was deleted cannot leave rows under the
// name afterwards. Reads and deletes take any org. DeleteOrg drops every object
// and blob belonging to the org, and CreateOrg starts the org empty, discarding
// anything held under the name in the same step. Create and CreateOrg return
// ErrConflict when the target key or org already exists.
//
// A Backend must be safe for concurrent use by multiple goroutines.
// Implementations live in subpackages (store/memory, store/sqlite).
type Backend interface {
	// Object store.
	Get(org, coll, key string) (val []byte, ok bool, err error)
	Put(org, coll, key string, val []byte, st Stamp) error
	Create(org, coll, key string, val []byte, st Stamp) error // ErrConflict if key exists
	// CreateAll creates writes[0] as Create does and stores the rest with it
	// as Put does, all or none. If writes[0] exists it returns ErrConflict and
	// stores nothing.
	CreateAll(org string, writes []Write, st Stamp) error
	// Update is Put for an object that must exist: ErrNotFound, storing
	// nothing, if it does not (or its org does not).
	Update(org, coll, key string, val []byte, st Stamp) error
	Delete(org, coll, key string) (old []byte, existed bool, err error)
	Keys(org, coll string) ([]string, error) // sorted
	Range(org, coll string, fn func(key string, raw []byte) bool) error
	Collections(org string) ([]string, error) // non-empty collections, sorted

	// Object metadata (see Meta). It lives with the object: Delete and DeleteOrg
	// drop it, and a transaction commits or discards it with the body.
	Meta(org, coll, key string) (m Meta, ok bool, err error)
	// SetMeta replaces an object's metadata without touching its body, for
	// importers carrying times from another server. ErrNotFound if no object.
	SetMeta(org, coll, key string, m Meta) error

	// Blob store (cookbook file content).
	PutBlob(org, checksum string, data []byte) error
	Blob(org, checksum string) (data []byte, ok bool, err error)
	HasBlob(org, checksum string) (bool, error)
	DeleteBlob(org, checksum string) error

	// Org lifecycle.
	CreateOrg(name string) error // ErrConflict if org exists
	DeleteOrg(name string) (existed bool, err error)
	ListOrgs() ([]string, error) // named orgs only, sorted
	HasOrg(name string) (bool, error)

	// Tx runs fn as a single atomic unit: the Backend passed to fn applies all of
	// its writes together when fn returns nil, and discards them when fn returns a
	// non-nil error (which Tx propagates). Implementations must not be entered
	// recursively. Reads inside fn observe fn's own prior writes.
	//
	// If another writer changed an object after fn read it and fn writes that
	// object, Tx stores nothing and returns ErrRetry.
	Tx(fn func(tx Backend) error) error

	Close() error
}

// Pinger is implemented by a Backend that has something to check: a database
// handle that can be closed or lose its file. A Backend without it (the memory
// backend) is always reachable.
type Pinger interface {
	// Ping reports whether the backend can serve reads, cheaply enough for a
	// load balancer to call it on every health check.
	Ping(ctx context.Context) error
}

// BlobViewer is implemented by a Backend that can serve a blob for a reader
// without handing each reader a copy of its own. A file-store download can be
// as large as the largest cookbook file and is held until a possibly slow
// client has read it, so concurrent downloads of one file must share it.
type BlobViewer interface {
	// ViewBlob returns the blob stored under checksum, read-only, and a release
	// func the caller must call once it is done with the bytes (also when ok is
	// false). The bytes stay valid after a later write replaces or deletes the
	// blob; that write is seen by the next ViewBlob.
	ViewBlob(org, checksum string) (data []byte, release func(), ok bool, err error)
}
