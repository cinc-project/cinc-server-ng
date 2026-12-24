// Package memory is the in-memory storage connector.
package memory

import (
	"context"
	"sync"

	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
)

// Connector describes the in-memory store.
var Connector = connector.Connector{
	Name:    "memory",
	Summary: "in this process; lost when it exits",
	Local:   true,
	Open: func(context.Context, connector.Options) (connector.Backend, error) {
		return New(), nil
	},
}

// Backend keeps everything in maps. It is the default, and the reference the
// shared conformance suite is written against.
type Backend struct {
	mu    sync.RWMutex
	orgs  map[string]bool                                 // named orgs (for ListOrgs/HasOrg)
	data  map[string]map[string]map[string][]byte         // org -> coll -> key -> body
	meta  map[string]map[string]map[string]connector.Meta // org -> coll -> key -> times and actor
	blobs map[string]map[string][]byte                    // org -> checksum -> content
}

// New returns an empty Backend.
func New() *Backend {
	return &Backend{
		orgs:  map[string]bool{},
		data:  map[string]map[string]map[string][]byte{},
		meta:  map[string]map[string]map[string]connector.Meta{},
		blobs: map[string]map[string][]byte{},
	}
}

func clone(b []byte) []byte {
	cp := make([]byte, len(b))
	copy(cp, b)
	return cp
}

func (m *Backend) Get(ctx context.Context, org, coll, key string) ([]byte, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.data[org][coll][key]
	if !ok {
		return nil, false, nil
	}
	return clone(v), true, nil
}

// ViewObject implements connector.ObjectViewer by lending the stored value. set always stores a fresh copy and
// nothing writes a stored value in place, so the slice stays as it is for as
// long as the caller holds it.
func (m *Backend) ViewObject(ctx context.Context, org, coll, key string) ([]byte, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.data[org][coll][key]
	return v, ok, nil
}

// set stores a defensive copy of val and stamps its metadata: an existing key
// keeps its creation time. Caller holds the write lock.
func (m *Backend) set(org, coll, key string, val []byte, st connector.Stamp) {
	md := connector.Meta{CreatedAt: st.At, UpdatedAt: st.At, UpdatedBy: st.By}
	if _, existed := m.data[org][coll][key]; existed {
		md.CreatedAt = m.meta[org][coll][key].CreatedAt
	}
	m.store(org, coll, key, clone(val), md)
}

// store keeps val, which the caller hands over, as org/coll/key with metadata
// md. Caller holds the write lock.
func (m *Backend) store(org, coll, key string, val []byte, md connector.Meta) {
	if m.data[org] == nil {
		m.data[org] = map[string]map[string][]byte{}
	}
	if m.data[org][coll] == nil {
		m.data[org][coll] = map[string][]byte{}
	}
	m.data[org][coll][key] = val
	m.putMeta(org, coll, key, md)
}

// putMeta records md for coll/key. Caller holds the write lock.
func (m *Backend) putMeta(org, coll, key string, md connector.Meta) {
	if m.meta[org] == nil {
		m.meta[org] = map[string]map[string]connector.Meta{}
	}
	if m.meta[org][coll] == nil {
		m.meta[org][coll] = map[string]connector.Meta{}
	}
	m.meta[org][coll][key] = md
}

// exists reports whether writes into org are accepted: it is the global space
// or a named org. Caller holds the lock.
func (m *Backend) exists(org string) bool {
	return org == "" || m.orgs[org]
}

func (m *Backend) Put(ctx context.Context, org, coll, key string, val []byte, st connector.Stamp) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.exists(org) {
		return connector.ErrOrgNotFound
	}
	m.set(org, coll, key, val, st)
	return nil
}

func (m *Backend) Create(ctx context.Context, org, coll, key string, val []byte, st connector.Stamp) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.exists(org) {
		return connector.ErrOrgNotFound
	}
	if _, ok := m.data[org][coll][key]; ok {
		return connector.ErrConflict
	}
	m.set(org, coll, key, val, st)
	return nil
}

func (m *Backend) CreateAll(ctx context.Context, org string, writes []connector.Write, st connector.Stamp) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.exists(org) {
		return connector.ErrOrgNotFound
	}
	if _, ok := m.data[org][writes[0].Collection][writes[0].Key]; ok {
		return connector.ErrConflict
	}
	for _, w := range writes {
		m.set(org, w.Collection, w.Key, w.Value, st)
	}
	return nil
}

func (m *Backend) Update(ctx context.Context, org, coll, key string, val []byte, st connector.Stamp) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.data[org][coll][key]; !ok {
		return connector.ErrNotFound
	}
	m.set(org, coll, key, val, st)
	return nil
}

func (m *Backend) Meta(ctx context.Context, org, coll, key string) (connector.Meta, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.data[org][coll][key]; !ok {
		return connector.Meta{}, false, nil
	}
	return m.meta[org][coll][key], true, nil
}

func (m *Backend) SetMeta(ctx context.Context, org, coll, key string, md connector.Meta) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.data[org][coll][key]; !ok {
		return connector.ErrNotFound
	}
	m.putMeta(org, coll, key, md)
	return nil
}

func (m *Backend) Delete(ctx context.Context, org, coll, key string) ([]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.data[org][coll][key]
	if !ok {
		return nil, false, nil
	}
	delete(m.data[org][coll], key)
	delete(m.meta[org][coll], key)
	return clone(v), true, nil
}

func (m *Backend) Keys(ctx context.Context, org, coll string) ([]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	keys := make([]string, 0, len(m.data[org][coll]))
	for k := range m.data[org][coll] {
		keys = append(keys, k)
	}
	return keys, nil
}

func (m *Backend) Range(ctx context.Context, org, coll string, fn func(key string, raw []byte) bool) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for k, v := range m.data[org][coll] {
		if !fn(k, v) {
			return nil
		}
	}
	return nil
}

func (m *Backend) Collections(ctx context.Context, org string) ([]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	colls := make([]string, 0, len(m.data[org]))
	for c, keys := range m.data[org] {
		if len(keys) > 0 {
			colls = append(colls, c)
		}
	}
	return colls, nil
}

func (m *Backend) PutBlob(ctx context.Context, org, checksum string, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.exists(org) {
		return connector.ErrOrgNotFound
	}
	if m.blobs[org] == nil {
		m.blobs[org] = map[string][]byte{}
	}
	m.blobs[org][checksum] = clone(data)
	return nil
}

func (m *Backend) Blob(ctx context.Context, org, checksum string) ([]byte, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.blobs[org][checksum]
	if !ok {
		return nil, false, nil
	}
	return clone(v), true, nil
}

// ViewBlob implements connector.BlobViewer by lending the stored blob. PutBlob always
// stores a fresh copy and nothing writes a stored blob in place, so the slice
// stays as it is for as long as the caller holds it, and the lock is held only
// for the map lookup, not for a copy of a file that may be hundreds of MiB.
func (m *Backend) ViewBlob(ctx context.Context, org, checksum string) ([]byte, func(), bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.blobs[org][checksum]
	return v, func() {}, ok, nil
}

func (m *Backend) HasBlob(ctx context.Context, org, checksum string) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.blobs[org][checksum]
	return ok, nil
}

func (m *Backend) DeleteBlob(ctx context.Context, org, checksum string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.blobs[org], checksum)
	return nil
}

func (m *Backend) CreateOrg(ctx context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.orgs[name] {
		return connector.ErrConflict
	}
	m.drop(name)
	m.orgs[name] = true
	return nil
}

func (m *Backend) DeleteOrg(ctx context.Context, name string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.orgs[name] {
		return false, nil
	}
	delete(m.orgs, name)
	m.drop(name)
	return true, nil
}

// drop discards every object, metadata row and blob held under name. A new
// org starts with it too: nothing can be written under a name that is not an
// org, but a new org must not inherit whatever might be there regardless.
// Caller holds the write lock.
func (m *Backend) drop(name string) {
	delete(m.data, name)
	delete(m.meta, name)
	delete(m.blobs, name)
}

func (m *Backend) ListOrgs(ctx context.Context) ([]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	names := make([]string, 0, len(m.orgs))
	for n := range m.orgs {
		names = append(names, n)
	}
	return names, nil
}

func (m *Backend) HasOrg(ctx context.Context, name string) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.orgs[name], nil
}

// Tx runs fn against a transaction over this backend (see memTx): fn's writes
// land together if it returns nil, and are discarded if it returns an error,
// leaving everything other writers did meanwhile in place.
func (m *Backend) Tx(ctx context.Context, fn func(tx connector.Tx) error) error {
	tx := newMemTx(m)
	if err := fn(tx); err != nil {
		return err
	}
	return tx.commit()
}

// Ping implements connector.Backend: a map is always reachable.
func (m *Backend) Ping(context.Context) error { return nil }

// Held implements connector.Backend. No other process can reach the maps, so
// ownership cannot be lost.
func (m *Backend) Held() bool { return true }

// Lost implements connector.Backend.
func (m *Backend) Lost() <-chan struct{} { return nil }

func (m *Backend) Close() error { return nil }
