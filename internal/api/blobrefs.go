package api

import "sync"

// blobRefLocks orders, per org, the code that comes to depend on a stored
// blob against the code that deletes blobs nothing depends on.
//
// A handler that checks a blob exists and then records a dependence on it (a
// sandbox told the file needs no upload, a committed sandbox, a cookbook or
// artifact manifest) holds its org's lock shared from the check through the
// write. A blob GC (gcOrphanedBlobs, SweepSandboxes) holds it exclusively from
// finding what is still referenced through the deletes. Otherwise a GC could
// read the references, a handler could then pass its check and write, and the
// GC would delete a blob the new write needs. A handler that also runs a GC
// releases its shared hold first; a hold is never upgraded in place.
//
// putFile takes no lock: an upload can be slow, and the sweep never deletes a
// file an open sandbox names. It is independent of API.membership.
type blobRefLocks struct {
	mu   sync.Mutex // guards orgs
	orgs map[string]*sync.RWMutex
}

func (l *blobRefLocks) org(name string) *sync.RWMutex {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.orgs == nil {
		l.orgs = map[string]*sync.RWMutex{}
	}
	m, ok := l.orgs[name]
	if !ok {
		m = &sync.RWMutex{}
		l.orgs[name] = m
	}
	return m
}
