// Package state loads a complete cinc-server-ng server's state from an on-disk
// directory: global users, every organization, and each org's chef-objects
// plus authz groups. It is a superset of internal/repo, which loads only a
// single org's chef-objects; state reuses repo.Load for those and adds the
// pieces the chef-repo format cannot express (global users, multiple orgs,
// groups).
//
// Layout:
//
//	<root>/
//	  users/<name>.json                       global users
//	  organizations/<org>/                     one dir per org
//	    nodes/ roles/ environments/ clients/    loaded via repo.Load
//	    policies/ policy_groups/ data_bags/ cookbooks/
//	    groups/<group>.json                     authz groups
//
// A missing users/, organizations/, or any per-org subdirectory is not an
// error — it simply loads nothing.
package state

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/cinc-project/cinc-server-ng/internal/api"
	"github.com/cinc-project/cinc-server-ng/internal/chefjson"
	"github.com/cinc-project/cinc-server-ng/internal/repo"
	"github.com/cinc-project/cinc-server-ng/internal/seeded"
	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// Summary reports what Load hydrated.
type Summary struct {
	// Users is the number of global users loaded.
	Users int
	// Orgs maps each organization name to its load summary.
	Orgs map[string]OrgSummary
}

// OrgSummary reports what was loaded into a single organization.
type OrgSummary struct {
	// Counts maps collection name to the number of objects loaded (from the
	// underlying repo loader).
	Counts map[string]int
	// Groups is the number of authz groups loaded.
	Groups int
}

// Load hydrates the entire server from the state directory at root.
//
// Everything is written, over what the store holds. See LoadRecorded.
func Load(st *store.Store, root string) (*Summary, error) { return LoadRecorded(st, root, nil) }

// LoadRecorded is Load for a store that may hold what an earlier Load put there.
// Organizations, users, members, clients and groups go through rec, which
// writes each only once.
func LoadRecorded(st *store.Store, root string, rec *seeded.Record) (*Summary, error) {
	sum := &Summary{Orgs: map[string]OrgSummary{}}

	users, err := loadGlobalUsers(st, filepath.Join(root, "users"), rec)
	if err != nil {
		return nil, err
	}
	sum.Users = users

	orgsRoot := filepath.Join(root, "organizations")
	orgNames, err := subdirs(orgsRoot)
	if err != nil {
		return nil, err
	}
	for _, name := range orgNames {
		org, err := orgOrCreate(st, name, rec)
		if err != nil {
			return nil, err
		}
		if org == nil {
			continue // deleted since it was first loaded
		}
		orgDir := filepath.Join(orgsRoot, name)

		repoSum, err := repo.LoadRecorded(org, orgDir, rec)
		if err != nil {
			return nil, fmt.Errorf("org %q: %w", name, err)
		}
		groups, err := loadGroups(org, filepath.Join(orgDir, "groups"), rec)
		if err != nil {
			return nil, fmt.Errorf("org %q: %w", name, err)
		}
		if err := loadMembers(org, filepath.Join(orgDir, "members.json"), rec); err != nil {
			return nil, fmt.Errorf("org %q: %w", name, err)
		}
		sum.Orgs[name] = OrgSummary{Counts: repoSum.Counts, Groups: groups}
	}
	return sum, nil
}

// orgOrCreate returns the existing org, or creates it (with its _default
// environment, validator client, and default groups/ACLs) if absent. It returns
// nil for one that rec says is not to be created again.
func orgOrCreate(st *store.Store, name string, rec *seeded.Record) (*store.Org, error) {
	org, ok, err := st.Org(name)
	if err != nil {
		return nil, err
	}
	if ok {
		return org, rec.NoteOrg(name)
	}
	if may, err := rec.MayCreateOrg(name); err != nil || !may {
		return nil, err
	}
	if _, err := api.CreateOrganization(st, name, name); err != nil {
		return nil, fmt.Errorf("create org %q: %w", name, err)
	}
	if err := rec.CreatedOrg(name); err != nil {
		return nil, err
	}
	org, _, err = st.Org(name)
	if err != nil {
		return nil, err
	}
	return org, nil
}

// loadGlobalUsers stores every *.json file in dir as a global user, keyed by
// its "username" field (falling back to the filename).
func loadGlobalUsers(st *store.Store, dir string, rec *seeded.Record) (int, error) {
	files, err := jsonFiles(dir)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, path := range files {
		obj, raw, err := readObject(path)
		if err != nil {
			return 0, err
		}
		name := objectKey(obj, "username", path)
		if err := rec.Write(st.Global(), "users", name, func(global *store.Org) error {
			// Mirror POST /users: a "password" field is moved out-of-band into the
			// passwords collection and stripped from the stored (and returned) user.
			// From a copy, since a transaction may run this more than once.
			obj, raw := maps.Clone(obj), raw
			stashed, err := api.StashPassword(global, name, obj)
			if err != nil {
				return err
			}
			if stashed {
				if raw, err = json.Marshal(obj); err != nil {
					return fmt.Errorf("%s: %w", path, err)
				}
			}
			return global.Put("users", name, raw)
		}); err != nil {
			return 0, err
		}
		count++
	}
	return count, nil
}

// loadGroups stores every *.json file in dir as an authz group in the org's
// "groups" collection, keyed by its "groupname" field (falling back to the
// filename).
func loadGroups(org *store.Org, dir string, rec *seeded.Record) (int, error) {
	files, err := jsonFiles(dir)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, path := range files {
		obj, raw, err := readObject(path)
		if err != nil {
			return 0, err
		}
		name := objectKey(obj, "groupname", path)
		if err := rec.Write(org, "groups", name, func(org *store.Org) error { return org.Put("groups", name, raw) }); err != nil {
			return 0, err
		}
		count++
	}
	return count, nil
}

// loadMembers associates the usernames in members.json with the org (its
// association_users collection), mirroring POST /organizations/<org>/users.
// The file is optional; each entry may be a bare "username" string or an object
// shaped {"username":…} or {"user":{"username":…}} (knife-ec-backup style).
func loadMembers(org *store.Org, path string, rec *seeded.Record) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var raw []json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	for _, item := range raw {
		name := memberName(item)
		if name == "" {
			return fmt.Errorf("%s: member entry has no username", path)
		}
		val, _ := json.Marshal(map[string]any{"username": name})
		if err := rec.Write(org, api.AssociationUsersCollection, name, func(org *store.Org) error {
			if err := org.Put(api.AssociationUsersCollection, name, val); err != nil {
				return err
			}
			// Mirror associateUser: an org member joins the "users" group, so under
			// ACL enforcement they inherit the default read grant (admins/users/
			// clients) on the org's objects.
			return api.AddUserToOrgGroup(org, "users", name)
		}); err != nil {
			return err
		}
	}
	return nil
}

// memberName extracts a username from a members.json entry in any of the
// accepted shapes.
func memberName(item json.RawMessage) string {
	var s string
	if json.Unmarshal(item, &s) == nil {
		return s
	}
	var obj struct {
		Username string `json:"username"`
		User     struct {
			Username string `json:"username"`
		} `json:"user"`
	}
	if json.Unmarshal(item, &obj) == nil {
		if obj.Username != "" {
			return obj.Username
		}
		return obj.User.Username
	}
	return ""
}

// subdirs returns the names of the immediate subdirectories of dir, sorted for
// deterministic load order. A missing dir yields no names and no error.
func subdirs(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names, nil
}

// jsonFiles returns the *.json files in dir, or nil if dir does not exist.
func jsonFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(out)
	return out, nil
}

// readObject reads a JSON object file and returns it both decoded (the first
// of a repeated name winning) and in the form the API handlers store
// (chefjson.Normalize).
func readObject(path string) (map[string]any, []byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	raw, err := chefjson.Normalize(bytes.NewReader(data))
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	obj, err := chefjson.DecodeObject(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	return obj, raw, nil
}

// objectKey returns the value of nameField, or the filename without its
// extension when that field is absent.
func objectKey(obj map[string]any, nameField, path string) string {
	if name, ok := obj[nameField].(string); ok && name != "" {
		return name
	}
	base := filepath.Base(path)
	return strings.TrimSuffix(base, filepath.Ext(base))
}
