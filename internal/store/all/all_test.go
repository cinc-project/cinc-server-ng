package all

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
)

func TestConnectors(t *testing.T) {
	name := regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	seen := map[string]bool{}
	for _, c := range Connectors() {
		if !name.MatchString(c.Name) || seen[c.Name] || c.Summary == "" || c.Open == nil {
			t.Errorf("connector %q is misnamed, listed twice or incomplete", c.Name)
		}
		seen[c.Name] = true
		if got, ok := Find(c.Name); !ok || got.Name != c.Name {
			t.Errorf("Find(%q) = %q, %v", c.Name, got.Name, ok)
		}
		values := map[string]string{}
		for _, o := range c.Options {
			if !name.MatchString(o.Name) || strings.HasSuffix(o.Name, "_file") || o.Doc == "" {
				t.Errorf("%s: option %q is misnamed or undocumented", c.Name, o.Name)
			}
			if o.Required && o.Default != "" {
				t.Errorf("%s: option %q is required and has a default", c.Name, o.Name)
			}
			if o.Required && o.Type == connector.String {
				values[o.Name] = "x"
			} else if o.Default != "" {
				values[o.Name] = o.Default // must be of its own type
			}
		}
		if _, err := c.ParseOptions(values); err != nil {
			t.Errorf("%s: %v", c.Name, err)
		}
	}
	if _, ok := Find("nope"); ok {
		t.Error("found a connector there is not")
	}
}

// A connector depends on the contract and its driver, not on the server, so
// that the contract is all there is to know to write one.
func TestConnectorImports(t *testing.T) {
	const module = "github.com/cinc-project/cinc-server-ng/"
	for _, c := range append(Connectors(), connector.Connector{Name: "connector"}) {
		files, err := filepath.Glob("../" + c.Name + "/*.go")
		if err != nil || len(files) == 0 {
			t.Fatalf("no source for %s in ../%s (%v)", c.Name, c.Name, err)
		}
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
			if err != nil {
				t.Fatal(err)
			}
			for _, i := range f.Imports {
				path := strings.Trim(i.Path.Value, `"`)
				if strings.HasPrefix(path, module) && !strings.HasPrefix(path, module+"internal/store/connector") {
					t.Errorf("%s imports %s", file, path)
				}
			}
		}
	}
}
