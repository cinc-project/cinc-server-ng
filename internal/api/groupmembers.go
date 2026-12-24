package api

import (
	"encoding/json"
	"strings"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// Membership as rows.
//
// A group document carries its whole membership, so adding one member rewrites
// a document containing every existing member. During a fleet bootstrap each
// registration joins the org's "clients" group, which makes standing up N nodes
// cost O(N²) — 8000 nodes spent 17 seconds doing nothing but rewriting that one
// document, and it gets worse from there.
//
// Incremental membership is therefore written as one row per member, which
// costs the same whether the group has ten members or a hundred thousand. The
// group document remains the representation the API reads and writes, and an
// explicit write of a group is still authoritative: it replaces the document
// and clears the rows. Effective membership is the union of the two, so data
// written either way — including a hand-authored state directory — behaves the
// same.

// Ordering membership changes against revocation.
//
// A group PUT reads the group's membership and writes back the kinds it keeps,
// and adding a member checks the actor exists before writing its row. Either
// would undo a revocation (deleting an actor, dropping a user from the org,
// deleting a group) that landed between its read and its write, leaving the
// revoked name in a group for whatever is created under it next. The store
// cannot order these: the memory backend's Tx is not isolated against
// concurrent writers. So API.membership does:
//
//   - Read-modify-write of a group, and every revocation (through to deleting
//     the actor's record), hold it exclusively. Both are rare admin operations.
//   - Adding one member holds it shared, from the existence check through the
//     row write, so concurrent registrations still proceed in parallel and a
//     fleet bootstrap stays linear.
//
// It is scoped to the org written (see membershipLock), so an exclusive
// holder in one org never holds up another org; only revoking a user, which
// spans every org, excludes all of them.
//
// The helpers below take no lock themselves; their callers hold it.

// groupMembersColl holds incremental membership, one key per (group, kind,
// actor).
const groupMembersColl = "group_members"

// Membership kinds, matching the group document's member arrays.
const (
	memberUsers   = "users"
	memberClients = "clients"
	memberGroups  = "groups"
)

// memberKey identifies one membership row. The separator cannot appear in a
// Chef actor or group name, so the parts are unambiguous.
func memberKey(group, kind, actor string) string {
	return group + "\x00" + kind + "\x00" + actor
}

// splitMemberKey reverses memberKey.
func splitMemberKey(key string) (group, kind, actor string, ok bool) {
	parts := strings.Split(key, "\x00")
	if len(parts) != 3 {
		return "", "", "", false
	}
	return parts[0], parts[1], parts[2], true
}

// addMember records one membership row. It is a single write regardless of how
// large the group already is, which is the whole point.
func addMember(org *store.Org, group, kind, actor string) error {
	w := memberRow(group, kind, actor)
	return org.Put(w.Collection, w.Key, w.Value)
}

// memberRow is the write addMember makes.
func memberRow(group, kind, actor string) store.Write {
	return store.Write{Collection: groupMembersColl, Key: memberKey(group, kind, actor), Value: []byte(`{}`)}
}

// replaceMembership writes doc, which records group's whole membership, as its
// document, and drops the rows it absorbed along with those of a replaced
// kind. by is the actor the write is recorded under.
//
// Both land in one transaction. With the rows cleared first, a member the
// update keeps would be in neither half until the document was written, and
// refused everything the group grants; a failure in between would lose it for
// good. A row cannot appear between the scan and the transaction: the caller
// holds the membership lock exclusively.
func (a *API) replaceMembership(scope *store.Org, group string, doc []byte, by string) error {
	rows, err := memberRows(scope, group)
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		return scope.Put("groups", group, doc)
	}
	return a.store.Tx(func(tx *store.Store) error {
		org, err := txScope(tx, scope)
		if err != nil {
			return err
		}
		if err := org.As(by).Put("groups", group, doc); err != nil {
			return err
		}
		return deleteMemberRows(org, rows)
	})
}

// clearMembers drops every membership row for a group.
func (a *API) clearMembers(org *store.Org, group string) error {
	rows, err := memberRows(org, group)
	if err != nil {
		return err
	}
	return a.dropMemberRows(org, rows)
}

// clearMembersTx is clearMembers on a transaction's handle.
func clearMembersTx(org *store.Org, group string) error {
	rows, err := memberRows(org, group)
	if err != nil {
		return err
	}
	return deleteMemberRows(org, rows)
}

// dropMemberRows deletes the membership rows at keys in one transaction: a
// group can have a row per node, and a commit for each is most of the cost.
func (a *API) dropMemberRows(scope *store.Org, keys []string) error {
	if len(keys) <= 1 {
		return deleteMemberRows(scope, keys)
	}
	return a.store.Tx(func(tx *store.Store) error {
		org, err := txScope(tx, scope)
		if err != nil {
			return err
		}
		return deleteMemberRows(org, keys)
	})
}

// memberRows returns the keys of a group's membership rows.
func memberRows(org *store.Org, group string) ([]string, error) {
	prefix := group + "\x00"
	var keys []string
	if err := org.Range(groupMembersColl, func(key string, _ []byte) bool {
		if strings.HasPrefix(key, prefix) {
			keys = append(keys, key)
		}
		return true
	}); err != nil {
		return nil, err
	}
	return keys, nil
}

// deleteMemberRows deletes the membership rows at keys.
func deleteMemberRows(org *store.Org, keys []string) error {
	for _, key := range keys {
		if _, _, err := org.Delete(groupMembersColl, key); err != nil {
			return err
		}
	}
	return nil
}

// removeActorFromAllGroups revokes an actor's membership in every group of the
// org.
//
// Joining a group is how an actor acquires permission here: association puts a
// user in "users" and registration puts a client in "clients", and the default
// ACL grants those groups read/update/delete on the org's objects. Removing the
// actor from the org therefore has to remove it from the groups too, or the
// membership view says it is gone while every permission it held is still live.
//
// Effective membership is the union of the group document and the incremental
// rows, so both have to be cleared: dropping only the rows would leave a
// hand-authored (or explicitly written) group document still naming the actor.
func (a *API) removeActorFromAllGroups(org *store.Org, kind, actor string) error {
	if err := a.removeMemberRows(org, kind, actor); err != nil {
		return err
	}
	return removeFromGroupDocs(org, kind, actor)
}

// removeMemberRows deletes every incremental membership row for an actor, in any
// group. Rows are keyed (group, kind, actor), so they are found by suffix. Keys
// are collected during the scan and deleted after it, since a Range callback
// must not write back into the store.
func (a *API) removeMemberRows(org *store.Org, kind, actor string) error {
	suffix := "\x00" + kind + "\x00" + actor
	var keys []string
	if err := org.Range(groupMembersColl, func(key string, _ []byte) bool {
		if strings.HasSuffix(key, suffix) {
			keys = append(keys, key)
		}
		return true
	}); err != nil {
		return err
	}
	return a.dropMemberRows(org, keys)
}

// removeFromGroupDocs rewrites every group document that names the actor
// directly, without it. Only groups that actually change are written, so this
// does not churn the groups generation (and the authorization index built from
// it) for an actor that was never a declared member.
func removeFromGroupDocs(org *store.Org, kind, actor string) error {
	names, err := org.Keys("groups")
	if err != nil {
		return err
	}
	for _, name := range names {
		raw, ok, err := org.Get("groups", name)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		var g map[string]any
		if json.Unmarshal(raw, &g) != nil {
			continue
		}
		users, clients, groups := groupMembers(g)
		var changed bool
		switch kind {
		case memberUsers:
			users, changed = without(users, actor)
		case memberClients:
			clients, changed = without(clients, actor)
		case memberGroups:
			groups, changed = without(groups, actor)
		}
		if !changed {
			continue
		}
		if err := org.Put("groups", name, groupJSON(name, "", users, clients, groups)); err != nil {
			return err
		}
	}
	return nil
}

// without returns s with every occurrence of v removed, and whether it changed.
func without(s []string, v string) ([]string, bool) {
	out := s[:0:0]
	for _, e := range s {
		if e != v {
			out = append(out, e)
		}
	}
	return out, len(out) != len(s)
}

// groupMembership returns a group's effective membership: what its document
// records, plus any rows added incrementally since.
//
// The rows are read before the document. A group PUT moves members from the
// rows into the document (replaceMembership), and only that way, so a reader
// not holding the membership lock that read the document first could find a
// member in neither half.
func groupMembership(org *store.Org, group string) (users, clients, groups []string, err error) {
	rows, err := memberRows(org, group)
	if err != nil {
		return nil, nil, nil, err
	}
	raw, ok, err := org.Get("groups", group)
	if err != nil {
		return nil, nil, nil, err
	}
	if ok {
		var g map[string]any
		if json.Unmarshal(raw, &g) == nil {
			users, clients, groups = groupMembers(g)
		}
	}
	if len(rows) == 0 {
		return users, clients, groups, nil
	}
	// Rows are distinct, so one can only repeat a name the document lists.
	listed := make(map[refKey]bool, len(users)+len(clients)+len(groups))
	for _, m := range []struct {
		kind  string
		names []string
	}{{memberUsers, users}, {memberClients, clients}, {memberGroups, groups}} {
		for _, n := range m.names {
			listed[refKey{m.kind, n}] = true
		}
	}
	for _, key := range rows {
		_, kind, actor, ok := splitMemberKey(key)
		if !ok || listed[refKey{kind, actor}] {
			continue
		}
		switch kind {
		case memberUsers:
			users = append(users, actor)
		case memberClients:
			clients = append(clients, actor)
		case memberGroups:
			groups = append(groups, actor)
		}
	}
	return users, clients, groups, nil
}

// groupDocWithMembers renders a group in its API shape, with the rows folded in
// and the name of the org it belongs to.
func groupDocWithMembers(org *store.Org, name string) ([]byte, bool, error) {
	_, hasDoc, err := org.Get("groups", name)
	if err != nil {
		return nil, false, err
	}
	users, clients, groups, err := groupMembership(org, name)
	if err != nil {
		return nil, false, err
	}
	// A group exists if it has a document or any membership: joining a group
	// that was never explicitly created is how association has always behaved.
	if !hasDoc && len(users)+len(clients)+len(groups) == 0 {
		return nil, false, nil
	}
	return groupJSON(name, org.Name(), users, clients, groups), true, nil
}

// GroupMembership reports a group's effective membership — its document plus
// any rows added incrementally. Callers outside this package (the state loader
// and its tests) need it because membership is no longer readable from the
// stored group document alone.
func GroupMembership(org *store.Org, group string) (users, clients, groups []string, err error) {
	return groupMembership(org, group)
}
