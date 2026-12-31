package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// Renaming through PUT.
//
// erchef renames a client, user or group when an update's body names another
// object than the path (oc_chef_wm_base:update_from_json, handle_rename): the
// row's name changes, the reply is a 201 with a Location for the new name, and
// the old name is gone. Everything else refers to the object by its authz id
// (ACL entries, group membership) or by its row id (keys, org associations,
// invitations), so all of it follows the object.
//
// Here those references are by name, so a rename rewrites each of them from
// the old name to the new one: the object's own ACL, every ACL entry and group
// membership (document and rows) naming it, and, for a user, its keys,
// password, server-admins membership, org associations and invitations. Left
// behind, they would be grants waiting for the next object created under the
// old name. It all happens in one store transaction, under the exclusive
// membership lock a revocation takes (see groupmembers.go). The ACLs and
// groups to rewrite come from a reference index (refindex.go), so a rename
// costs what refers to the object, not what the org (or, for a user, the
// server) holds.
//
// erchef keeps a renamed client's keys only in principle: a client created at
// API v1 has no public_key column, and the clients update trigger
// (keys_update_trigger) deletes the "default" key of any client row updated
// with none. So a renamed client loses its default key unless the update
// itself carries one (an API v0 public_key or private_key: true). Its other
// keys move with it.

// renamedLocation answers a rename as webmachine does when update_from_json
// sets a Location: 201, with the new object's URL.
func renamedLocation(w http.ResponseWriter, url string) int {
	w.Header().Set("Location", url)
	return http.StatusCreated
}

// renameTx runs a rename's transaction with every other write that could touch
// scope held off (store.TxExclusiveIn, or TxExclusive for the global space: a
// user is named in every org). The rename finds what to rewrite through the reference
// index, which learns of a write only after it commits: in an ordinary
// transaction it could read the index while a committed ACL naming the old
// name was not yet in it, and leave that name behind. Held off, every earlier
// write is indexed and none lands mid-rename, so the documents it reads and
// rewrites cannot change under it either; store.ErrConflict means the new
// name is taken.
func renameTx(st *store.Store, scope string, fn func(tx *store.Store) error) error {
	if scope != "" {
		return st.TxExclusiveIn(scope, fn)
	}
	return st.TxExclusive(fn)
}

// txScope returns the transaction's handle on the space named like scope: the
// global space for "", otherwise the organization.
func txScope(tx *store.Store, scope *store.Org) (*store.Org, error) {
	if scope.Name() == "" {
		return tx.Global(), nil
	}
	org, ok, err := tx.Org(scope.Name())
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("organization " + scope.Name() + " disappeared")
	}
	return org, nil
}

// moveKey moves one stored document from oldKey to newKey in coll, replacing
// whatever is at newKey. It does nothing when there is nothing at oldKey.
func moveKey(org *store.Org, coll, oldKey, newKey string) error {
	raw, ok, err := org.Get(coll, oldKey)
	if err != nil || !ok {
		return err
	}
	if err := org.Put(coll, newKey, raw); err != nil {
		return err
	}
	_, _, err = org.Delete(coll, oldKey)
	return err
}

// movePassword moves a user's password row to its new name. A user without
// one (externally authenticated) must not pick up a row left under the new
// name, so that row is dropped.
func movePassword(global *store.Org, oldName, newName string) error {
	if _, ok, err := global.Get(PasswordsCollection, oldName); err != nil {
		return err
	} else if !ok {
		_, _, err := global.Delete(PasswordsCollection, newName)
		return err
	}
	return moveKey(global, PasswordsCollection, oldName, newName)
}

// moveACL moves an object's stored ACL to its new name. Without one, the
// renamed object falls back as the old one did, and a stale ACL under the new
// name (there should be none) is dropped so it cannot take effect.
func moveACL(org *store.Org, typ, oldName, newName string) error {
	if _, ok, err := org.Get("acls", aclKey(typ, oldName)); err != nil {
		return err
	} else if !ok {
		return deleteACL(org, typ, newName)
	}
	return moveKey(org, "acls", aclKey(typ, oldName), aclKey(typ, newName))
}

// mayName reports whether raw, a stored JSON document, can hold name as a
// string. A rename reads documents that may name the renamed object (every
// invitation of an org, the reference index's candidates), and decoding is
// what costs: one that cannot name it is skipped unread. A name is ruled
// out only when JSON writes it literally (no character an encoder escapes) and
// neither its quoted form nor any \u escape, which could spell it another way,
// appears in raw.
func mayName(raw []byte, name string) bool {
	for i := 0; i < len(name); i++ {
		if c := name[i]; c < 0x20 || c > 0x7e || strings.IndexByte(`"\/<>&`, c) >= 0 {
			return true
		}
	}
	return bytes.Contains(raw, []byte(`"`+name+`"`)) || bytes.Contains(raw, []byte(`\u`))
}

// renamedACL returns raw, a stored ACL, with oldName replaced by newName in the
// actors or groups (kind) of every ACE, and whether it named oldName there.
// aclRefs decodes the same way, so the reference index offers every ACL this
// would change.
func renamedACL(raw []byte, kind, oldName, newName string) ([]byte, bool) {
	if !mayName(raw, oldName) {
		return nil, false
	}
	var acl map[string]any
	if json.Unmarshal(raw, &acl) != nil {
		return nil, false
	}
	var dirty bool
	for _, perm := range aclPerms {
		ace, ok := acl[perm].(map[string]any)
		if !ok {
			continue
		}
		if names, renamed := renamedIn(anyStrings(ace[kind]), oldName, newName); renamed {
			ace[kind] = names
			dirty = true
		}
	}
	if !dirty {
		return nil, false
	}
	return mustEncode(acl), true
}

// renameInACLs replaces oldName with newName in the actors or groups (kind) of
// every ACE of the ACLs at keys in org, as erchef's authz ids follow a renamed
// object. keys are the reference index's candidates (see refindex.go), plus
// any key the transaction itself moved an ACL naming oldName to.
func renameInACLs(org *store.Org, keys []string, kind, oldName, newName string) error {
	for _, key := range dedupe(keys) {
		raw, ok, err := org.Get("acls", key)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if out, renamed := renamedACL(raw, kind, oldName, newName); renamed {
			if err := org.Put("acls", key, out); err != nil {
				return err
			}
		}
	}
	return nil
}

// dedupe returns s sorted without repeats.
func dedupe(s []string) []string {
	out := slices.Clone(s)
	slices.Sort(out)
	return slices.Compact(out)
}

// renamedIn returns names with oldName replaced by newName, in its place, or
// dropped when newName is already there, and whether oldName was there.
func renamedIn(names []string, oldName, newName string) ([]string, bool) {
	if !slices.Contains(names, oldName) {
		return names, false
	}
	has := slices.Contains(names, newName)
	out := make([]string, 0, len(names))
	for _, n := range names {
		if n == oldName {
			if has {
				continue
			}
			n, has = newName, true
		}
		out = append(out, n)
	}
	return out, true
}

// renamedGroupDoc returns raw, group name's stored document, with member
// oldName of kind replaced by newName, and whether it listed oldName.
// groupDocRefs decodes the same way, so the reference index offers every
// group this would change.
func renamedGroupDoc(name string, raw []byte, kind, oldName, newName string) ([]byte, bool) {
	if !mayName(raw, oldName) {
		return nil, false
	}
	var g map[string]any
	if json.Unmarshal(raw, &g) != nil {
		return nil, false
	}
	users, clients, groups := groupMembers(g)
	var renamed bool
	switch kind {
	case memberUsers:
		users, renamed = renamedIn(users, oldName, newName)
	case memberClients:
		clients, renamed = renamedIn(clients, oldName, newName)
	case memberGroups:
		groups, renamed = renamedIn(groups, oldName, newName)
	}
	if !renamed {
		return nil, false
	}
	return groupJSON(name, "", users, clients, groups), true
}

// renameInGroups renames a member of kind in the groups of org that may list
// it: both halves of membership, the group documents and the incremental rows
// (see groupMembership). refs are the reference index's candidates (see
// refindex.go), plus any group the transaction itself wrote listing oldName.
func renameInGroups(org *store.Org, refs refCandidates, kind, oldName, newName string) error {
	for _, g := range dedupe(refs.rows) {
		_, ok, err := org.Delete(groupMembersColl, memberKey(g, kind, oldName))
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if err := addMember(org, g, kind, newName); err != nil {
			return err
		}
	}
	for _, name := range dedupe(refs.docs) {
		raw, ok, err := org.Get("groups", name)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if out, renamed := renamedGroupDoc(name, raw, kind, oldName, newName); renamed {
			if err := org.Put("groups", name, out); err != nil {
				return err
			}
		}
	}
	return nil
}

// renameRefs returns the documents of org that may name kind/oldName, from
// the reference index. org is the transaction's handle: an index not built yet
// is built through it, since a backend may have a single connection (SQLite's
// in-memory one), which the transaction holds.
//
// An index outlives the transaction even if that rolls back, so a rename calls
// this before it removes any ACL, group or membership row of org: the index
// may list a document that does not name the object, never lack one that does.
func (a *API) renameRefs(org *store.Org, kind, oldName string) (refCandidates, error) {
	return a.refs.candidates(org, kind, oldName)
}

// renameInviter rewrites the inviter recorded on org's pending invitations
// (see createInvite), so an invitation a renamed actor issued is still judged
// by that actor's authority, and not by whoever is later created under its
// old name.
func renameInviter(org *store.Org, client bool, oldName, newName string) error {
	return editInvitationsFrom(org, client, oldName, func(inv map[string]any) { inv["inviter"] = newName })
}

// voidInvitationsFrom marks org's pending invitations issued by a deleted actor
// so that they can never be accepted. They name it by bare name, and the next
// actor given the name must not lend them its authority. They are kept, not
// deleted, so that the invited user gets erchef's answer for an invitation
// whose issuer is gone (see respondInvite).
func voidInvitationsFrom(org *store.Org, client bool, name string) error {
	return editInvitationsFrom(org, client, name, func(inv map[string]any) { inv["inviter_deleted"] = true })
}

// editInvitationsFrom applies edit to each of org's pending invitations that
// the named actor issued.
func editInvitationsFrom(org *store.Org, client bool, name string, edit func(inv map[string]any)) error {
	changed := map[string][]byte{}
	if err := org.Range(assocReqColl, func(key string, raw []byte) bool {
		if !mayName(raw, name) {
			return true
		}
		var inv map[string]any
		if json.Unmarshal(raw, &inv) != nil {
			return true
		}
		isClient, _ := inv["inviter_client"].(bool)
		if inv["inviter"] == name && isClient == client && inv["inviter_deleted"] != true {
			edit(inv)
			changed[key] = mustEncode(inv)
		}
		return true
	}); err != nil {
		return err
	}
	for key, raw := range changed {
		if err := org.Put(assocReqColl, key, raw); err != nil {
			return err
		}
	}
	return nil
}

// moveActorKeys moves an actor's stored keys to its new name. dropDefault
// leaves the "default" key behind to be deleted, as a renamed client's is.
//
// Keys authenticate by actor name, so none may stay under the old name (a
// later actor of that name would inherit it) and none may already wait under
// the new one (the renamed actor would gain it): rows left at either name by
// anything else are deleted.
func moveActorKeys(org *store.Org, segment, oldName, newName string, dropDefault bool) error {
	from, to := keysColl(segment, oldName), keysColl(segment, newName)
	if err := deleteActorKeys(org, segment, newName); err != nil {
		return err
	}
	names, err := org.Keys(from)
	if err != nil {
		return err
	}
	for _, kn := range names {
		if dropDefault && kn == defaultKeyName {
			continue
		}
		raw, ok, err := org.Get(from, kn)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if err := org.Put(to, kn, raw); err != nil {
			return err
		}
	}
	return deleteActorKeys(org, segment, oldName)
}

// renameClient moves client oldName of org to newName, storing doc as its
// record. It returns store.ErrConflict when newName is taken.
func (a *API) renameClient(r *http.Request, scope *store.Org, oldName, newName string, doc []byte) error {
	return renameTx(a.store, scope.Name(), func(tx *store.Store) error {
		org, err := txScope(tx, scope)
		if err != nil {
			return err
		}
		if err := org.As(actorID(r)).Create("clients", newName, doc); err != nil {
			return err
		}
		if _, ok, err := org.Delete("clients", oldName); err != nil {
			return err
		} else if !ok {
			return store.ErrNotFound
		}
		refs, err := a.renameRefs(org, memberClients, oldName)
		if err != nil {
			return err
		}
		for _, step := range []func() error{
			func() error { return moveACL(org, "clients", oldName, newName) },
			// The client's own ACL, which names it, has just moved.
			func() error {
				return renameInACLs(org, append(refs.acls, aclKey("clients", newName)), memberClients, oldName, newName)
			},
			func() error { return renameInGroups(org, refs, memberClients, oldName, newName) },
			func() error { return renameInviter(org, true, oldName, newName) },
			func() error { return moveActorKeys(org, "clients", oldName, newName, true) },
		} {
			if err := step(); err != nil {
				return err
			}
		}
		return nil
	})
}

// renameUser moves global user oldName to newName, storing doc as its record
// and, when set, password (a hash) as its password: across the global space and every
// organization. It returns store.ErrConflict when newName is taken, and
// store.ErrNotFound when oldName is gone.
func (a *API) renameUser(r *http.Request, oldName, newName string, doc, password []byte) error {
	return renameTx(a.store, "", func(tx *store.Store) error {
		global := tx.Global()
		if err := global.As(actorID(r)).Create("users", newName, doc); err != nil {
			return err
		}
		if _, ok, err := global.Delete("users", oldName); err != nil {
			return err
		} else if !ok {
			return store.ErrNotFound
		}
		refs, err := a.renameRefs(global, memberUsers, oldName)
		if err != nil {
			return err
		}
		for _, step := range []func() error{
			func() error { return moveACL(global, "users", oldName, newName) },
			// The user's own ACL has just moved.
			func() error {
				return renameInACLs(global, append(refs.acls, aclKey("users", newName)), memberUsers, oldName, newName)
			},
			func() error { return movePassword(global, oldName, newName) },
			func() error { return moveKey(global, serverAdminsColl, oldName, newName) },
			func() error { return moveActorKeys(global, "users", oldName, newName, false) },
		} {
			if err := step(); err != nil {
				return err
			}
		}
		if password != nil {
			if err := global.Put(PasswordsCollection, newName, password); err != nil {
				return err
			}
		}
		orgs, err := tx.ListOrgs()
		if err != nil {
			return err
		}
		for _, name := range orgs {
			org, ok, err := tx.Org(name)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			orgRefs, err := a.renameRefs(org, memberUsers, oldName)
			if err != nil {
				return err
			}
			if err := renameUserInOrg(org, orgRefs, oldName, newName); err != nil {
				return err
			}
		}
		return nil
	})
}

// renameUserInOrg rewrites one organization's references to a renamed user:
// its association, its pending invitation, the invitations it issued, its
// group memberships and its ACL entries.
func renameUserInOrg(org *store.Org, refs refCandidates, oldName, newName string) error {
	if _, ok, err := org.Get(assocColl, oldName); err != nil {
		return err
	} else if ok {
		if err := org.Put(assocColl, newName, mustEncode(map[string]any{"username": newName})); err != nil {
			return err
		}
		if _, _, err := org.Delete(assocColl, oldName); err != nil {
			return err
		}
	}
	oldID, newID := inviteID(oldName, org.Name()), inviteID(newName, org.Name())
	if raw, ok, err := org.Get(assocReqColl, oldID); err != nil {
		return err
	} else if ok {
		var inv map[string]any
		if err := json.Unmarshal(raw, &inv); err != nil {
			return err
		}
		inv["id"], inv["username"] = newID, newName
		if err := org.Put(assocReqColl, newID, mustEncode(inv)); err != nil {
			return err
		}
		if _, _, err := org.Delete(assocReqColl, oldID); err != nil {
			return err
		}
	}
	if err := renameInviter(org, false, oldName, newName); err != nil {
		return err
	}
	if err := renameInGroups(org, refs, memberUsers, oldName, newName); err != nil {
		return err
	}
	return renameInACLs(org, refs.acls, memberUsers, oldName, newName)
}

// renameGroup moves group oldName of org to newName, with doc (holding its
// whole membership) as its record. It returns store.ErrConflict when newName
// is taken.
func (a *API) renameGroup(r *http.Request, scope *store.Org, oldName, newName string, doc []byte) error {
	return renameTx(a.store, scope.Name(), func(tx *store.Store) error {
		org, err := txScope(tx, scope)
		if err != nil {
			return err
		}
		if err := org.As(actorID(r)).Create("groups", newName, doc); err != nil {
			return err
		}
		refs, err := a.renameRefs(org, memberGroups, oldName)
		if err != nil {
			return err
		}
		// The group's own ACL moves below, and its new document, written
		// above, may list it.
		refs.acls = append(refs.acls, aclKey("groups", newName))
		refs.docs = append(refs.docs, newName)
		for _, step := range []func() error{
			func() error { _, _, err := org.Delete("groups", oldName); return err },
			// The new document records the whole membership.
			func() error { return clearMembersTx(org, oldName) },
			func() error { return clearMembersTx(org, newName) },
			func() error { return moveACL(org, "groups", oldName, newName) },
			func() error { return renameInACLs(org, refs.acls, memberGroups, oldName, newName) },
			func() error { return renameInGroups(org, refs, memberGroups, oldName, newName) },
		} {
			if err := step(); err != nil {
				return err
			}
		}
		return nil
	})
}
