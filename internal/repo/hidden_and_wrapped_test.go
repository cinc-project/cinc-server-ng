package repo

import (
	"slices"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

func collKeys(t *testing.T, org *store.Org, coll string) []string {
	t.Helper()
	keys, err := org.Keys(coll)
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

// knife download and Chef::DataBagItem#to_json write an item with its fields
// under raw_data. It is loaded as knife upload would send it: as its fields.
func TestLoadUnwrapsDataBagItems(t *testing.T) {
	dir := t.TempDir()
	writeRepo(t, dir, map[string]string{
		"data_bags/users/file1.json": `{"name":"data_bag_item_users_bob","json_class":"Chef::DataBagItem",` +
			`"chef_type":"data_bag_item","data_bag":"users","raw_data":{"id":"bob","uid":1001}}`,
		// Not the wrapped form: raw_data is this item's own field.
		"data_bags/users/carol.json": `{"id":"carol","raw_data":{"id":"x"}}`,
	})
	org, _ := store.New().CreateOrg("acme")
	if _, err := Load(org, dir); err != nil {
		t.Fatal(err)
	}
	if got := collKeys(t, org, "databag_items:users"); !slices.Equal(got, []string{"bob", "carol"}) {
		t.Fatalf("items = %v, want [bob carol]", got)
	}
	for id, want := range map[string]string{
		"bob":   `{"id":"bob","uid":1001}`,
		"carol": `{"id":"carol","raw_data":{"id":"x"}}`,
	} {
		if raw, _, _ := org.Get("databag_items:users", id); string(raw) != want {
			t.Errorf("item %s = %s, want %s", id, raw, want)
		}
	}
}

// Chef skips every name in a chef-repo that begins with a dot
// (ChefFS name_valid?), so editor and version control leavings are not objects.
func TestLoadSkipsDotNames(t *testing.T) {
	dir := t.TempDir()
	writeRepo(t, dir, map[string]string{
		"data_bags/.git/x.json":          `{"id":"x"}`,
		"data_bags/users/.bob.json":      `{"id":"hidden"}`,
		"data_bags/users/bob.json":       `{"id":"bob"}`,
		"nodes/.web1.json":               `{"name":"hidden"}`,
		"nodes/web1.json":                `{"name":"web1"}`,
		"policies/.p.json":               `not json`,
		"environments/.#production.json": `not json`,
	})
	org, _ := store.New().CreateOrg("acme")
	if _, err := Load(org, dir); err != nil {
		t.Fatal(err)
	}
	for coll, want := range map[string][]string{
		"data_bags":           {"users"},
		"databag_items:users": {"bob"},
		"nodes":               {"web1"},
	} {
		if got := collKeys(t, org, coll); !slices.Equal(got, want) {
			t.Errorf("%s = %v, want %v", coll, got, want)
		}
	}
}
