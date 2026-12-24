package store

import (
	"sort"
	"sync"
)

// memoryBackend is the in-memory Backend: the default, ephemeral backend that
// keeps all state in maps. It lives in the store package (rather than a subpackage)
// so New can default to it without an import cycle, and it is the reference
// implementation the shared conformance suite is written against.
type memoryBackend struct {
	mu    sync.RWMutex
	orgs  map[string]bool                         // named orgs (for ListOrgs/HasOrg)
	data  map[string]map[string]map[string][]byte // org -> coll -> key -> body
	meta  map[string]map[string]map[string]Meta   // org -> coll -> key -> times and actor
	blobs map[string]map[string][]byte            // org -> checksum -> content
}

// NewMemoryBackend returns an empty in-memory Backend.
func NewMemoryBackend() Backend {
	return &memoryBackend{
		orgs:  map[string]bool{},
		data:  map[string]map[string]map[string][]byte{},
		meta:  map[string]map[string]map[string]Meta{},
		blobs: map[string]map[string][]byte{},
	}
}

func clone(b []byte) []byte {
	cp := make([]byte, len(b))
	copy(cp, b)
	return cp
}

func (m *memoryBackend) Get(org, coll, key string) ([]byte, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.data[org][coll][key]
	if !ok {
		return nil, false, nil
	}
	return clone(v), true, nil
}

// view lends the stored value for Org.View. set always stores a fresh copy and
// nothing writes a stored value in place, so the slice stays as it is for as
// long as the caller holds it.
func (m *memoryBackend) view(org, coll, key string) ([]byte, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.data[org][coll][key]
	return v, ok, nil
}

// set stores a defensive copy of val and stamps its metadata: an existing key
// keeps its creation time. Caller holds the write lock.
func (m *memoryBackend) set(org, coll, key string, val []byte, st Stamp) {
	md := Meta{CreatedAt: st.At, UpdatedAt: st.At, UpdatedBy: st.By}
	if _, existed := m.data[org][coll][key]; existed {
		md.CreatedAt = m.meta[org][coll][key].CreatedAt
	}
	m.store(org, coll, key, clone(val), md)
}

// store keeps val, which the caller hands over, as org/coll/key with metadata
// md. Caller holds the write lock.
func (m *memoryBackend) store(org, coll, key string, val []byte, md Meta) {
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
func (m *memoryBackend) putMeta(org, coll, key string, md Meta) {
	if m.meta[org] == nil {
		m.meta[org] = map[string]map[string]Meta{}
	}
	if m.meta[org][coll] == nil {
		m.meta[org][coll] = map[string]Meta{}
	}
	m.meta[org][coll][key] = md
}

// exists reports whether writes into org are accepted: it is the global space
// or a named org. Caller holds the lock.
func (m *memoryBackend) exists(org string) bool {
	return org == "" || m.orgs[org]
}

func (m *memoryBackend) Put(org, coll, key string, val []byte, st Stamp) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.exists(org) {
		return ErrOrgNotFound
	}
	m.set(org, coll, key, val, st)
	return nil
}

func (m *memoryBackend) Create(org, coll, key string, val []byte, st Stamp) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.exists(org) {
		return ErrOrgNotFound
	}
	if _, ok := m.data[org][coll][key]; ok {
		return ErrConflict
	}
	m.set(org, coll, key, val, st)
	return nil
}

func (m *memoryBackend) CreateAll(org string, writes []Write, st Stamp) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.exists(org) {
		return ErrOrgNotFound
	}
	if _, ok := m.data[org][writes[0].Collection][writes[0].Key]; ok {
		return ErrConflict
	}
	for _, w := range writes {
		m.set(org, w.Collection, w.Key, w.Value, st)
	}
	return nil
}

func (m *memoryBackend) Update(org, coll, key string, val []byte, st Stamp) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.data[org][coll][key]; !ok {
		return ErrNotFound
	}
	m.set(org, coll, key, val, st)
	return nil
}

func (m *memoryBackend) Meta(org, coll, key string) (Meta, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.data[org][coll][key]; !ok {
		return Meta{}, false, nil
	}
	return m.meta[org][coll][key], true, nil
}

func (m *memoryBackend) SetMeta(org, coll, key string, md Meta) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.data[org][coll][key]; !ok {
		return ErrNotFound
	}
	m.putMeta(org, coll, key, md)
	return nil
}

func (m *memoryBackend) Delete(org, coll, key string) ([]byte, bool, error) {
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

func (m *memoryBackend) Keys(org, coll string) ([]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	keys := make([]string, 0, len(m.data[org][coll]))
	for k := range m.data[org][coll] {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys, nil
}

func (m *memoryBackend) Range(org, coll string, fn func(key string, raw []byte) bool) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for k, v := range m.data[org][coll] {
		if !fn(k, v) {
			return nil
		}
	}
	return nil
}

func (m *memoryBackend) Collections(org string) ([]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	colls := make([]string, 0, len(m.data[org]))
	for c, keys := range m.data[org] {
		if len(keys) > 0 {
			colls = append(colls, c)
		}
	}
	sort.Strings(colls)
	return colls, nil
}

func (m *memoryBackend) PutBlob(org, checksum string, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.exists(org) {
		return ErrOrgNotFound
	}
	if m.blobs[org] == nil {
		m.blobs[org] = map[string][]byte{}
	}
	m.blobs[org][checksum] = clone(data)
	return nil
}

func (m *memoryBackend) Blob(org, checksum string) ([]byte, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.blobs[org][checksum]
	if !ok {
		return nil, false, nil
	}
	return clone(v), true, nil
}

// ViewBlob implements BlobViewer by lending the stored blob. PutBlob always
// stores a fresh copy and nothing writes a stored blob in place, so the slice
// stays as it is for as long as the caller holds it, and the lock is held only
// for the map lookup, not for a copy of a file that may be hundreds of MiB.
func (m *memoryBackend) ViewBlob(org, checksum string) ([]byte, func(), bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.blobs[org][checksum]
	return v, func() {}, ok, nil
}

func (m *memoryBackend) HasBlob(org, checksum string) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.blobs[org][checksum]
	return ok, nil
}

func (m *memoryBackend) DeleteBlob(org, checksum string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.blobs[org], checksum)
	return nil
}

func (m *memoryBackend) CreateOrg(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.orgs[name] {
		return ErrConflict
	}
	m.drop(name)
	m.orgs[name] = true
	return nil
}

func (m *memoryBackend) DeleteOrg(name string) (bool, error) {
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
func (m *memoryBackend) drop(name string) {
	delete(m.data, name)
	delete(m.meta, name)
	delete(m.blobs, name)
}

func (m *memoryBackend) ListOrgs() ([]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	names := make([]string, 0, len(m.orgs))
	for n := range m.orgs {
		names = append(names, n)
	}
	sort.Strings(names)
	return names, nil
}

func (m *memoryBackend) HasOrg(name string) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.orgs[name], nil
}

// Tx runs fn against a transaction over this backend (see memTx): fn's writes
// land together if it returns nil, and are discarded if it returns an error,
// leaving everything other writers did meanwhile in place.
func (m *memoryBackend) Tx(fn func(tx Backend) error) error {
	tx := newMemTx(m)
	if err := fn(tx); err != nil {
		return err
	}
	return tx.commit()
}

func (m *memoryBackend) Close() error { return nil }
