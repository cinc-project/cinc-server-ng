package api

import (
	"hash/maphash"
	"sync"
)

// actorLock serializes the updates of one actor's record: a PUT of the actor
// and the keys API, each of which reads the record, changes part of it and
// writes the whole back. Unordered, a PUT that read the record before its key
// was deleted, or before its superuser flag was cleared, would write the old
// value back and undo the revocation, which whoever holds a revoked key could
// bring about at will by updating the actor in a loop.
//
// It is striped, so two actors may share a lock; a holder therefore never takes
// a second one, and does its slow work (hashing a password, generating a key)
// first. It is always taken before API.membership. Deleting an actor needs only
// the latter, held exclusively, since every writer here holds that too.
type actorLock struct {
	stripes [256]sync.Mutex
}

var actorLockSeed = maphash.MakeSeed()

// Lock takes the lock of the actor name of kind segment in scope (an org name,
// or "" for the global space) and returns the function that releases it.
func (l *actorLock) Lock(scope, segment, name string) (unlock func()) {
	h := maphash.Comparable(actorLockSeed, [3]string{scope, segment, name})
	m := &l.stripes[h%uint64(len(l.stripes))]
	m.Lock()
	return m.Unlock
}
