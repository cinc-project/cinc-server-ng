package api

import (
	"encoding/json"
	"sync"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// Which documents name an actor or a group.
//
// A rename rewrites every ACL entry and group membership naming the renamed
// object (rename.go). Finding them by scanning every ACL, group document and
// membership row of the org (of every org, for a user) made one rename, which
// any client or user may do to itself at will, cost work in proportion to the
// size of the server, inside the write transaction and under the exclusive
// membership lock.
//
// refIndex inverts those three collections into name -> documents, built once
// per space on the first rename there and kept current from the write stream.
// It is a superset, never exact: a write adds what its new value names, but
// nothing is ever removed, because observers of two writes to the same key can
// run in either order (each runs on its own writer's goroutine, after its
// commit) and dropping on the later-observed one could lose a reference the
// store still holds. A rename reads each candidate in its transaction and
// rewrites only what does name the old name, so a stale candidate costs one
// read. To keep stale entries from piling up, an index that has observed more
// writes than it held when built is dropped and rebuilt on the next rename.
//
// What a rename rewrites is decided by the same decoding the index uses
// (aclRefs, groupDocRefs, splitMemberKey), so the index cannot miss a document
// the rewrite would change.
//
// The index learns of a write only after the write commits. A rename that read
// it in between would miss a committed ACL naming the old name and leave it
// there for the next actor created under that name, so a rename reads the
// index and runs its transaction inside store.TxExclusive: every write that
// committed before it has been observed, and none can commit until it ends
// (see renameTx). A request authenticated under the old name that writes
// after the rename can still name it, as with the scan this replaced.

// refKey is a name as ACLs and groups list it: kind is memberUsers,
// memberClients or memberGroups.
type refKey struct{ kind, name string }

// refIndex is one space's references. All access is under refIndexCache.mu.
type refIndex struct {
	acls map[refKey]map[string]struct{} // name -> keys of ACLs listing it
	docs map[refKey]map[string]struct{} // name -> groups whose document lists it
	rows map[refKey]map[string]struct{} // name -> groups with a membership row for it
	// built counts the documents read at build; observed, the writes applied
	// since. Once observed passes built (plus slack) the index is dropped.
	built, observed int
}

// refIndexSlack is how many writes an index absorbs beyond its build size
// before it is dropped, so a small org is not rebuilt on every few writes.
const refIndexSlack = 1024

func newRefIndex() *refIndex {
	return &refIndex{
		acls: map[refKey]map[string]struct{}{},
		docs: map[refKey]map[string]struct{}{},
		rows: map[refKey]map[string]struct{}{},
	}
}

func addRef(m map[refKey]map[string]struct{}, k refKey, doc string) {
	set := m[k]
	if set == nil {
		set = map[string]struct{}{}
		m[k] = set
	}
	set[doc] = struct{}{}
}

// aclRefs returns every name raw, a stored ACL, lists: the decoding
// renamedACL rewrites by.
func aclRefs(raw []byte) []refKey {
	kinds := []string{memberUsers, memberClients, memberGroups}
	var out []refKey
	// The usual shape decodes typed, at a fraction of the cost. Map keys
	// match exactly, as renamedACL's lookups do (struct fields would match
	// case-insensitively); anything else in the document fails this decode
	// and takes the general one below.
	var typed map[string]map[string][]string
	if json.Unmarshal(raw, &typed) == nil {
		for _, perm := range aclPerms {
			ace, ok := typed[perm]
			if !ok || ace == nil {
				continue
			}
			for _, kind := range kinds {
				for _, n := range ace[kind] {
					out = append(out, refKey{kind, n})
				}
			}
		}
		return out
	}
	var acl map[string]any
	if json.Unmarshal(raw, &acl) != nil {
		return nil
	}
	for _, perm := range aclPerms {
		ace, ok := acl[perm].(map[string]any)
		if !ok {
			continue
		}
		for _, kind := range kinds {
			for _, n := range anyStrings(ace[kind]) {
				out = append(out, refKey{kind, n})
			}
		}
	}
	return out
}

// groupDocRefs returns every member raw, a stored group document, lists: the
// decoding renamedGroupDoc rewrites by.
func groupDocRefs(raw []byte) []refKey {
	var g map[string]any
	if json.Unmarshal(raw, &g) != nil {
		return nil
	}
	users, clients, groups := groupMembers(g)
	out := make([]refKey, 0, len(users)+len(clients)+len(groups))
	for _, n := range users {
		out = append(out, refKey{memberUsers, n})
	}
	for _, n := range clients {
		out = append(out, refKey{memberClients, n})
	}
	for _, n := range groups {
		out = append(out, refKey{memberGroups, n})
	}
	return out
}

// buildRefIndex reads a space's ACLs, groups and membership rows once.
func buildRefIndex(org *store.Org) (*refIndex, error) {
	idx := newRefIndex()
	if err := org.Range("acls", func(key string, raw []byte) bool {
		idx.built++
		for _, k := range aclRefs(raw) {
			addRef(idx.acls, k, key)
		}
		return true
	}); err != nil {
		return nil, err
	}
	if err := org.Range("groups", func(name string, raw []byte) bool {
		idx.built++
		for _, k := range groupDocRefs(raw) {
			addRef(idx.docs, k, name)
		}
		return true
	}); err != nil {
		return nil, err
	}
	if err := org.Range(groupMembersColl, func(key string, _ []byte) bool {
		idx.built++
		if group, kind, actor, ok := splitMemberKey(key); ok {
			addRef(idx.rows, refKey{kind, actor}, group)
		}
		return true
	}); err != nil {
		return nil, err
	}
	return idx, nil
}

// refCandidates are the documents of one space that may name an actor or
// group: ACL keys, and the names of groups whose document, or whose
// membership rows, may list it.
type refCandidates struct {
	acls, docs, rows []string
}

// refIndexCache holds the current index per space ("" is the global one).
// mu serializes builds against observers, as groupIndexCache does: a write
// committed during a build is either read by the build or observed after the
// build is installed, never lost in between.
type refIndexCache struct {
	mu sync.Mutex
	m  map[string]*refIndex
}

func newRefIndexCache() *refIndexCache {
	return &refIndexCache{m: map[string]*refIndex{}}
}

// candidates returns the documents of org that may name kind/name, building
// org's index first if it has none.
func (c *refIndexCache) candidates(org *store.Org, kind, name string) (refCandidates, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	idx, ok := c.m[org.Name()]
	if !ok {
		built, err := buildRefIndex(org)
		if err != nil {
			return refCandidates{}, err
		}
		idx = built
		c.m[org.Name()] = idx
	}
	k := refKey{kind, name}
	keys := func(set map[string]struct{}) []string {
		out := make([]string, 0, len(set))
		for s := range set {
			out = append(out, s)
		}
		return out
	}
	return refCandidates{acls: keys(idx.acls[k]), docs: keys(idx.docs[k]), rows: keys(idx.rows[k])}, nil
}

// observe adds what a committed write names to its space's index. It runs on
// the writer's goroutine: an ACL or group document is decoded only when its
// space has an index, and outside the lock.
func (c *refIndexCache) observe(ev store.Event) {
	if ev.Deleted && ev.Collection == "" {
		// An org dropped or created afresh: its index describes another org.
		c.mu.Lock()
		delete(c.m, ev.Org)
		c.mu.Unlock()
		return
	}
	if ev.Collection != "acls" && ev.Collection != "groups" && ev.Collection != groupMembersColl {
		return
	}
	c.mu.Lock()
	idx, ok := c.m[ev.Org]
	c.mu.Unlock()
	if !ok {
		return // no index; a build reads the committed write itself
	}
	var refs []refKey
	if !ev.Deleted {
		switch ev.Collection {
		case "acls":
			refs = aclRefs(ev.Value)
		case "groups":
			refs = groupDocRefs(ev.Value)
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m[ev.Org] != idx {
		// Dropped, or rebuilt since the lookup: a build that started after
		// this write committed has read it.
		return
	}
	idx.observed++
	if idx.observed > idx.built+refIndexSlack {
		delete(c.m, ev.Org)
		return
	}
	if ev.Deleted {
		return // superset: see above
	}
	switch ev.Collection {
	case "acls":
		for _, k := range refs {
			addRef(idx.acls, k, ev.Key)
		}
	case "groups":
		for _, k := range refs {
			addRef(idx.docs, k, ev.Key)
		}
	case groupMembersColl:
		if group, kind, actor, ok := splitMemberKey(ev.Key); ok {
			addRef(idx.rows, refKey{kind, actor}, group)
		}
	}
}
