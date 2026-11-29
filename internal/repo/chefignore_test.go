package repo

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// loadedPaths loads dir into a fresh org and returns the sorted all_files
// paths of the stored cookbook name/version.
func loadedPaths(t *testing.T, dir, key string) []string {
	t.Helper()
	st := store.New()
	org, _ := st.CreateOrg("acme")
	if _, err := Load(org, dir); err != nil {
		t.Fatalf("Load: %v", err)
	}
	raw, ok, err := org.Get("cookbooks", key)
	if err != nil || !ok {
		t.Fatalf("cookbook %s not stored (err %v)", key, err)
	}
	var m struct {
		AllFiles []struct {
			Path string `json:"path"`
		} `json:"all_files"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, f := range m.AllFiles {
		paths = append(paths, f.Path)
	}
	slices.Sort(paths)
	return paths
}

// Chef's CookbookVersionLoader skips directories at the cookbook's root
// whose names begin with a dot, and the .uploaded-cookbook-version.json
// chef-zero writes; other dotfiles and nested dot directories are kept.
func TestLoadCookbookSkipsTopLevelDotDirs(t *testing.T) {
	dir := t.TempDir()
	writeRepo(t, dir, map[string]string{
		"cookbooks/apache2/metadata.rb":                           "name 'apache2'\nversion '1.0.0'\n",
		"cookbooks/apache2/recipes/default.rb":                    "",
		"cookbooks/apache2/.git/config":                           "[remote]\n",
		"cookbooks/apache2/.kitchen/default-ubuntu.pem":           "KEY",
		"cookbooks/apache2/.rubocop.yml":                          "",
		"cookbooks/apache2/files/default/.hidden/x":               "",
		"cookbooks/apache2/.uploaded-cookbook-version.json":       "{}",
		"cookbooks/apache2/files/.uploaded-cookbook-version.json": "{}",
	})
	got := loadedPaths(t, dir, "apache2/1.0.0")
	want := []string{".rubocop.yml", "files/default/.hidden/x", "metadata.rb", "recipes/default.rb"}
	if !slices.Equal(got, want) {
		t.Fatalf("all_files = %q, want %q", got, want)
	}
}

// A dot-named directory under cookbooks/ (cookbooks/.git) is not a cookbook.
func TestLoadCookbooksSkipsDotDirs(t *testing.T) {
	dir := t.TempDir()
	writeRepo(t, dir, map[string]string{
		"cookbooks/apache2/metadata.rb": "name 'apache2'\nversion '1.0.0'\n",
		"cookbooks/.git/config":         "[remote]\n",
	})
	st := store.New()
	org, _ := st.CreateOrg("acme")
	sum, err := Load(org, dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if sum.Counts["cookbooks"] != 1 {
		t.Fatalf("cookbook count = %+v", sum.Counts)
	}
	if _, ok, _ := org.Get("cookbooks", ".git/0.0.0"); ok {
		t.Fatal(".git loaded as a cookbook")
	}
}

// The nearest chefignore at or above the cookbook directory applies (the
// repo's, unless the cookbook has its own); its globs match the path
// relative to the cookbook root.
func TestLoadCookbookHonoursChefignore(t *testing.T) {
	dir := t.TempDir()
	writeRepo(t, dir, map[string]string{
		"chefignore":                                   "# editor files\n\n  *.swp  \ntest/*\n",
		"cookbooks/apache2/metadata.rb":                "name 'apache2'\nversion '1.0.0'\n",
		"cookbooks/apache2/recipes/default.rb":         "",
		"cookbooks/apache2/recipes/.default.rb.swp":    "",
		"cookbooks/apache2/test/integration/x_test.rb": "",
		"cookbooks/own/metadata.rb":                    "name 'own'\nversion '1.0.0'\n",
		"cookbooks/own/chefignore":                     "secrets/*\n",
		"cookbooks/own/secrets/token":                  "s3cr3t",
		"cookbooks/own/a.swp":                          "",
	})
	if got, want := loadedPaths(t, dir, "apache2/1.0.0"), []string{"metadata.rb", "recipes/default.rb"}; !slices.Equal(got, want) {
		t.Fatalf("apache2 all_files = %q, want %q", got, want)
	}
	// The cookbook's own chefignore replaces the repo's: *.swp is kept.
	if got, want := loadedPaths(t, dir, "own/1.0.0"), []string{"a.swp", "chefignore", "metadata.rb"}; !slices.Equal(got, want) {
		t.Fatalf("own all_files = %q, want %q", got, want)
	}
}

// A chefignore in the cookbooks/ directory applies too.
func TestLoadCookbookChefignoreInCookbooksDir(t *testing.T) {
	dir := t.TempDir()
	writeRepo(t, dir, map[string]string{
		"cookbooks/chefignore":           ".kitchen.yml\n",
		"cookbooks/apache2/metadata.rb":  "name 'apache2'\nversion '1.0.0'\n",
		"cookbooks/apache2/.kitchen.yml": "",
	})
	if got, want := loadedPaths(t, dir, "apache2/1.0.0"), []string{"metadata.rb"}; !slices.Equal(got, want) {
		t.Fatalf("all_files = %q, want %q", got, want)
	}
}

// Chef skips anything that is not a regular file once symlinks are
// followed (a broken link, a link to a directory) rather than failing.
func TestLoadCookbookSkipsNonRegularFiles(t *testing.T) {
	dir := t.TempDir()
	writeRepo(t, dir, map[string]string{
		"cookbooks/apache2/metadata.rb": "name 'apache2'\nversion '1.0.0'\n",
		"cookbooks/apache2/files/real":  "x",
	})
	cb := filepath.Join(dir, "cookbooks", "apache2")
	if err := os.Symlink(filepath.Join(cb, "missing"), filepath.Join(cb, "broken")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(cb, "files"), filepath.Join(cb, "linkdir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(cb, "files", "real"), filepath.Join(cb, "linkfile")); err != nil {
		t.Fatal(err)
	}
	if got, want := loadedPaths(t, dir, "apache2/1.0.0"), []string{"files/real", "linkfile", "metadata.rb"}; !slices.Equal(got, want) {
		t.Fatalf("all_files = %q, want %q", got, want)
	}
}

// rubyFnmatch matches Ruby's File.fnmatch? with no flags, which is what
// Chef::Cookbook::Chefignore uses. Expectations come from Ruby itself.
func TestRubyFnmatch(t *testing.T) {
	cases := []struct {
		pat, s string
		want   bool
	}{
		{"*", "a/b.rb", true},
		{"*", ".git/config", false},
		{".*", ".git/config", true},
		{"*.swp", "a/.b.swp", true},
		{"*.swp", ".b.swp", false},
		{"?git/x", ".git/x", false},
		{"[.]git/x", ".git/x", false},
		{"**/*.rb", "a.rb", false},
		{"**/*.rb", "x/a.rb", true},
		{"a/**", "a/b/c", true},
		{"{a,b}", "a", false},
		{`\*`, "*", true},
		{`\*`, "a", false},
		{"[!a]", "b", true},
		{"[^a]", "b", true},
		{"[!a]", "a", false},
		{"[a-c]", "b", true},
		{"[a-c]", "d", false},
		{"*/.kitchen/*", "x/.kitchen/k", true},
		{"*~", "a/b~", true},
		{"test/*", "test/a/b", true},
		{"[a", "[a", false},
		{`a\`, `a\`, false},
		{`*\`, `a\`, true},
		{"[]a]", "]", false},
		{"[a-]", "-", true},
		{"README.md", "README.md", true},
		{"README.md", "x/README.md", false},
		{"*/README.md", "x/README.md", true},
		{"é?", "éü", true},
		{"[c-a]", "a", true},
		{"[c-a]", "b", false},
	}
	for _, c := range cases {
		if got := rubyFnmatch(c.pat, c.s); got != c.want {
			t.Errorf("rubyFnmatch(%q, %q) = %v, want %v", c.pat, c.s, got, c.want)
		}
	}
}
