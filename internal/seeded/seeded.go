// Package seeded keeps the objects that grant access from being loaded into a
// store twice.
//
// A chef-repo or state directory is loaded at every start. On a store that
// outlives the server, loading a user, client, member or group again would put
// back a key, password or membership that was replaced or removed over the API.
// So the store records which of them were loaded, by name only, and each is
// written once.
package seeded

import (
	"log/slog"
	"strings"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// Collection is the private global collection that holds the record. It is an
// ordinary one, so that copying a store copies it. An organization's entries are
// here too, not in the organization, so that they outlive its deletion.
const Collection = "seeded"

// completeKey is there if everything ever seeded into the store is recorded. No
// object's key is like it, since those have a slash.
const completeKey = "complete"

const orgKind = "organizations"

// Begin marks an empty store as one whose record is complete.
func Begin(st *store.Store) error {
	return st.Global().Put(Collection, completeKey, []byte(`{}`))
}

// Record is what was seeded into a store. A nil Record writes everything, for a
// store that starts empty.
type Record struct {
	st *store.Store
	// fresh is set when the store was empty at this start, and freshOrgs has the
	// organizations created in it: nothing there can have been changed by
	// anyone, so what bootstrapping put there may be replaced.
	fresh     bool
	freshOrgs map[string]bool
	complete  bool
	// written has the keys written at this start, which a second file of the
	// same name may write again.
	written map[string]bool
	kept    []string // objects left as they are, and
	missing []string // those left missing, neither recorded before
}

// Open returns the record of st. fresh says that st was empty at this start.
func Open(st *store.Store, fresh bool) (*Record, error) {
	_, complete, err := st.Global().Get(Collection, completeKey)
	if err != nil {
		return nil, err
	}
	return &Record{
		st: st, fresh: fresh, complete: complete || fresh,
		freshOrgs: map[string]bool{}, written: map[string]bool{},
	}, nil
}

func recordKey(org, kind, name string) string {
	if org == "" {
		return kind + "/" + name
	}
	return orgKind + "/" + org + "/" + kind + "/" + name
}

// Write has write store the object, which is name in the collection kind of
// org, and records it in the same transaction, unless it is recorded already.
// write must use the Org it is given, and may run more than once.
//
// An object that is not recorded but exists was made over the API, and is left
// alone. One that does not exist is written, unless the record is incomplete:
// then it may have been removed, which cannot be told from being new, and not
// granting access is the mistake that can be put right.
func (r *Record) Write(org *store.Org, kind, name string, write func(*store.Org) error) error {
	if r == nil {
		return write(org)
	}
	key := recordKey(org.Name(), kind, name)
	var outcome *[]string
	var wrote bool
	err := r.st.Tx(func(tx *store.Store) error {
		outcome, wrote = nil, false
		global, org, err := inTx(tx, org.Name())
		if err != nil {
			return err
		}
		if _, done, err := global.Get(Collection, key); err != nil || done && !r.written[key] {
			return err
		}
		if !r.fresh && !r.freshOrgs[org.Name()] && !r.written[key] {
			exists, untouched, err := look(org, kind, name)
			switch {
			case err != nil:
				return err
			case !r.complete && !exists:
				outcome = &r.missing
			case exists && (!r.complete || !untouched):
				outcome = &r.kept
			}
		}
		if outcome == nil {
			if err := write(org); err != nil {
				return err
			}
			wrote = true
		}
		return global.Put(Collection, key, []byte(`{}`))
	})
	if err != nil {
		return err
	}
	if wrote {
		r.written[key] = true
	}
	if outcome != nil {
		*outcome = append(*outcome, key)
	}
	return nil
}

func inTx(tx *store.Store, name string) (global, org *store.Org, err error) {
	global = tx.Global()
	if name == "" {
		return global, global, nil
	}
	org, ok, err := tx.Org(name)
	if err == nil && !ok {
		err = store.ErrOrgNotFound
	}
	return global, org, err
}

// look reports whether the object exists, and if so whether it is a group that
// is still as the server made it with the organization: a seed that a failed
// start left unfinished has yet to replace those.
func look(org *store.Org, kind, name string) (exists, untouched bool, err error) {
	if _, exists, err = org.Get(kind, name); err != nil || !exists || kind != "groups" {
		return exists, false, err
	}
	m, _, err := org.Meta(kind, name)
	return true, m.UpdatedBy == "" && !m.CreatedAt.IsZero() && m.CreatedAt.Equal(m.UpdatedAt), err
}

// MayCreateOrg reports whether an organization that is missing may be created:
// not if it was seeded before, and so has been deleted.
func (r *Record) MayCreateOrg(name string) (bool, error) {
	if r == nil {
		return true, nil
	}
	_, done, err := r.st.Global().Get(Collection, orgKind+"/"+name)
	if err != nil || done {
		return false, err
	}
	if !r.complete {
		r.missing = append(r.missing, orgKind+"/"+name)
		return false, r.NoteOrg(name)
	}
	return true, nil
}

// NoteOrg records an organization that is there.
func (r *Record) NoteOrg(name string) error {
	if r == nil {
		return nil
	}
	return r.st.Global().Put(Collection, orgKind+"/"+name, []byte(`{}`))
}

// CreatedOrg records an organization that was created at this start.
func (r *Record) CreatedOrg(name string) error {
	if r == nil {
		return nil
	}
	r.freshOrgs[name] = true
	return r.NoteOrg(name)
}

// Done ends the loading, after which the record is complete, and logs what was
// not loaded. Later starts say nothing of those, which are recorded now.
func (r *Record) Done(log *slog.Logger) error {
	if r == nil {
		return nil
	}
	if len(r.kept) > 0 {
		log.Warn("these were in the store already, and were not replaced from the seed directory",
			"count", len(r.kept), "objects", some(r.kept))
	}
	if len(r.missing) > 0 {
		log.Warn("these are in the seed directory but not in the store, which was made by a version that did not record what it seeded. "+
			"They may have been deleted, so they were not loaded: create over the API those that are wanted",
			"count", len(r.missing), "objects", some(r.missing))
	}
	return Begin(r.st)
}

// some lists names, but not thousands of them.
func some(names []string) string {
	const most = 20
	if len(names) > most {
		return strings.Join(names[:most], ", ") + ", ..."
	}
	return strings.Join(names, ", ")
}
