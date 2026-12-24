package repo

import (
	"strings"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// A two-part version is stored where the API looks for it. metadata.rb's is
// written out in three parts, as Chef::Version does; metadata.json's is kept.
func TestLoadCookbookTwoPartVersion(t *testing.T) {
	dir := t.TempDir()
	writeRepo(t, dir, map[string]string{
		"cookbooks/rb/metadata.rb":     "name 'rb'\nversion '1.2'\n",
		"cookbooks/json/metadata.json": `{"name":"json","version":"1.2"}`,
	})
	org, _ := store.New().CreateOrg("acme")
	if _, err := Load(org, dir); err != nil {
		t.Fatal(err)
	}
	for name, version := range map[string]string{"rb": "1.2.0", "json": "1.2"} {
		raw, ok, _ := org.Get("cookbooks", name+"/1.2.0")
		if !ok {
			t.Errorf("%s/1.2.0 is not stored; have %v", name, collKeys(t, org, "cookbooks"))
		} else if !strings.Contains(string(raw), `"version":"`+version+`"`) {
			t.Errorf("%s = %s, want version %s", name, raw, version)
		}
	}
}
