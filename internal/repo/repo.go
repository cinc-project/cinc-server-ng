// Package repo loads an on-disk chef-repo into an organization's store,
// mirroring the directory shapes that `knife upload` expects: nodes, roles,
// environments, and clients load as name-keyed JSON objects; data bags register
// each bag and its items; cookbook directories are checksummed into the blob
// store; policy locks under policies/ load as revisions keyed by their
// revision_id (where the policy API reads them); and policy_groups/ pin
// policies to groups.
package repo

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/cinc-project/cinc-server-ng/internal/chefjson"
	"github.com/cinc-project/cinc-server-ng/internal/chefobj"
	"github.com/cinc-project/cinc-server-ng/internal/runlist"
	"github.com/cinc-project/cinc-server-ng/internal/seeded"
	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// Summary reports how many objects of each kind were loaded.
type Summary struct {
	Counts map[string]int
}

// These collection names mirror the storage layout used by the API handlers.
const (
	dataBagsColl = "data_bags"
)

func dataBagItemsColl(bag string) string { return "databag_items:" + bag }

func policyRevColl(policy string) string { return "policy_revisions:" + policy }

// objectDir maps a chef-repo directory to its store collection and the field
// that names each object.
type objectDir struct {
	dir, collection, nameField string
}

var objectDirs = []objectDir{
	{"nodes", "nodes", "name"},
	{"roles", "roles", "name"},
	{"environments", "environments", "name"},
	{"clients", "clients", "name"},
	// Policies are not a plain name-keyed collection: each file is a policy
	// lock loaded by loadPolicies into "policy_revisions:<name>". Policy groups,
	// however, are name-keyed JSON the policy-group API reads directly.
	{"policy_groups", "policy_groups", "name"},
}

// Load walks the chef-repo at root, inserting its objects into org. A missing
// root (or missing subdirectory) is not an error — it simply loads nothing.
//
// Everything is written, over what the org holds. See LoadRecorded.
func Load(org *store.Org, root string) (*Summary, error) { return LoadRecorded(org, root, nil) }

// LoadRecorded is Load for a store that may hold what an earlier Load put there.
// Clients hold credentials, so each goes through rec, which writes it only once.
func LoadRecorded(org *store.Org, root string, rec *seeded.Record) (*Summary, error) {
	sum := &Summary{Counts: map[string]int{}}

	for _, od := range objectDirs {
		n, err := loadObjects(org, filepath.Join(root, od.dir), od.collection, od.nameField, rec)
		if err != nil {
			return nil, err
		}
		if n > 0 {
			sum.Counts[od.collection] += n
		}
	}

	revisions, err := loadPolicies(org, filepath.Join(root, "policies"))
	if err != nil {
		return nil, err
	}
	if revisions > 0 {
		sum.Counts["policy_revisions"] = revisions
	}

	bags, items, err := loadDataBags(org, filepath.Join(root, dataBagsColl))
	if err != nil {
		return nil, err
	}
	if bags > 0 {
		sum.Counts["data_bags"] = bags
		sum.Counts["data_bag_items"] = items
	}

	cookbooks, err := loadCookbooks(org, filepath.Join(root, "cookbooks"))
	if err != nil {
		return nil, err
	}
	if cookbooks > 0 {
		sum.Counts["cookbooks"] = cookbooks
	}
	return sum, nil
}

// loadObjects stores every *.json file in dir under collection, keyed by the
// object's nameField (falling back to the filename).
func loadObjects(org *store.Org, dir, collection, nameField string, rec *seeded.Record) (int, error) {
	entries, err := jsonFiles(dir)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, path := range entries {
		obj, raw, err := readObject(path)
		if err != nil {
			return 0, err
		}
		// Stored as erchef stores an uploaded object: missing fields filled in
		// and run lists normalized.
		key := objectKey(obj, nameField, path)
		raw = chefobj.Complete(collection, key, raw, obj)
		switch collection {
		case "nodes":
			raw, err = runlist.NormalizeNode(raw)
		case "roles":
			raw, err = runlist.NormalizeRole(raw)
		}
		if err != nil {
			return 0, fmt.Errorf("%s: %w", path, err)
		}
		if collection == "clients" {
			err = rec.Write(org, collection, key, func(org *store.Org) error { return org.Put(collection, key, raw) })
		} else {
			err = org.Put(collection, key, raw)
		}
		if err != nil {
			return 0, err
		}
		count++
	}
	return count, nil
}

// loadPolicies stores each policy lock in dir under "policy_revisions:<name>"
// keyed by its revision_id — the same place the policy API persists and reads
// revisions. A chef-repo names these files "<name>-<revision_id>.json", but the
// lock's own "name" and "revision_id" fields are authoritative; both are
// required.
func loadPolicies(org *store.Org, dir string) (int, error) {
	entries, err := jsonFiles(dir)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, path := range entries {
		obj, raw, err := readObject(path)
		if err != nil {
			return 0, err
		}
		name, _ := obj["name"].(string)
		rev, _ := obj["revision_id"].(string)
		if name == "" || rev == "" {
			return 0, fmt.Errorf(`%s: policy lock needs both "name" and "revision_id"`, path)
		}
		if err := org.Put(policyRevColl(name), rev, raw); err != nil {
			return 0, err
		}
		count++
	}
	return count, nil
}

// loadDataBags registers each subdirectory of dir as a data bag and loads its
// items (keyed by "id"). Returns the bag and item counts.
func loadDataBags(org *store.Org, dir string) (bags, items int, err error) {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return 0, 0, nil
	}
	if err != nil {
		return 0, 0, err
	}
	for _, e := range entries {
		if !e.IsDir() || hidden(e.Name()) {
			continue
		}
		bag := e.Name()
		if err := org.Put(dataBagsColl, bag, fmt.Appendf(nil, `{"name":%q}`, bag)); err != nil {
			return 0, 0, err
		}
		bags++

		files, err := jsonFiles(filepath.Join(dir, bag))
		if err != nil {
			return 0, 0, err
		}
		for _, path := range files {
			_, raw, err := readObject(path)
			if err != nil {
				return 0, 0, err
			}
			// A file knife download wrote holds the wrapped form.
			raw = chefobj.UnwrapDataBagItem(raw)
			item, err := chefjson.DecodeObject(raw)
			if err != nil {
				return 0, 0, fmt.Errorf("%s: %w", path, err)
			}
			if err := org.Put(dataBagItemsColl(bag), objectKey(item, "id", path), raw); err != nil {
				return 0, 0, err
			}
			items++
		}
	}
	return bags, items, nil
}

// hidden reports whether Chef ignores a file or directory of this name in a
// chef-repo (name_valid? in Chef::ChefFS::FileSystem::Repository).
func hidden(name string) bool { return strings.HasPrefix(name, ".") }

// jsonFiles returns the *.json files in dir that Chef would read, or nil if dir does not exist.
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
		if !e.IsDir() && !hidden(e.Name()) && strings.HasSuffix(e.Name(), ".json") {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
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

// canonicalize encodes a document built here (a cookbook manifest) in the form
// the API handlers store.
func canonicalize(obj map[string]any) []byte {
	b, err := json.Marshal(obj)
	if err != nil {
		return nil
	}
	raw, err := chefjson.Normalize(bytes.NewReader(b))
	if err != nil {
		return b
	}
	return raw
}
