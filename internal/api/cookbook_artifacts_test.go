package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
)

// artifactManifest is manifest for a cookbook artifact, which names the
// cookbook and its identifier rather than a version.
func artifactManifest(name, ident, checksum string) string {
	return strings.Replace(manifest(name, "1.0.0", checksum),
		`"name": "`+name+`-1.0.0"`, `"name": "`+name+`", "identifier": "`+ident+`"`, 1)
}

func TestCookbookArtifactsEmptyList(t *testing.T) {
	srv, _ := newTestAPI(t)
	base := srv.URL + "/organizations/acme"
	resp, body := doAt(t, "2", "GET", base+"/cookbook_artifacts", "")
	if resp.StatusCode != 200 {
		t.Fatalf("empty list = %d, want 200: %s", resp.StatusCode, body)
	}
	if strings.TrimSpace(body) != "{}" {
		t.Fatalf("empty list body = %q, want {}", body)
	}
}

func TestCookbookArtifactImmutableReupload(t *testing.T) {
	srv, _ := newTestAPI(t)
	base := srv.URL + "/organizations/acme"
	sum := uploadBlob(t, base, "package 'nginx'\n")
	const ident = "1234567890abcdef1234567890abcdef12345678"
	if resp, body := doAt(t, "2", "PUT", base+"/cookbook_artifacts/nginx/"+ident, artifactManifest("nginx", ident, sum)); resp.StatusCode != 201 {
		t.Fatalf("first put = %d: %s", resp.StatusCode, body)
	}
	resp, body := doAt(t, "2", "PUT", base+"/cookbook_artifacts/nginx/"+ident, artifactManifest("nginx", ident, sum))
	// erchef's conflict_message for artifacts is a string, not a list.
	if want := `{"error":"Cookbook artifact already exists"}`; resp.StatusCode != 409 || strings.TrimSpace(body) != want {
		t.Fatalf("re-upload = %d %s, want 409 %s", resp.StatusCode, body, want)
	}
}

// uploadBlob pushes content into the file store so a manifest referencing its
// checksum will validate. Returns the checksum.
func uploadBlob(t *testing.T, base, content string) string {
	t.Helper()
	sum := md5hex(content)
	resp, body := doAt(t, "2", "PUT", base+"/file_store/"+sum, content)
	if resp.StatusCode != 200 {
		t.Fatalf("upload blob = %d: %s", resp.StatusCode, body)
	}
	return sum
}

func TestCookbookArtifactLifecycle(t *testing.T) {
	srv, _ := newTestAPI(t)
	base := srv.URL + "/organizations/acme"

	sum := uploadBlob(t, base, "package 'nginx'\n")
	const ident = "1234567890abcdef1234567890abcdef12345678"

	// PUT the artifact under an opaque identifier.
	resp, body := doAt(t, "2", "PUT", base+"/cookbook_artifacts/nginx/"+ident, artifactManifest("nginx", ident, sum))
	if resp.StatusCode != 201 && resp.StatusCode != 200 {
		t.Fatalf("put artifact = %d: %s", resp.StatusCode, body)
	}

	// List exposes the artifact keyed by identifier (not version).
	_, body = doAt(t, "2", "GET", base+"/cookbook_artifacts", "")
	var list map[string]struct {
		URL      string `json:"url"`
		Versions []struct {
			URL        string `json:"url"`
			Identifier string `json:"identifier"`
		} `json:"versions"`
	}
	json.Unmarshal([]byte(body), &list)
	if len(list["nginx"].Versions) != 1 || list["nginx"].Versions[0].Identifier != ident {
		t.Fatalf("artifact list = %s", body)
	}

	// GET the artifact: file URLs injected from the shared blob store.
	_, body = doAt(t, "2", "GET", base+"/cookbook_artifacts/nginx/"+ident, "")
	var cb map[string]any
	json.Unmarshal([]byte(body), &cb)
	files, _ := cb["all_files"].([]any)
	if len(files) != 1 {
		t.Fatalf("artifact all_files = %s", body)
	}
	if url, _ := files[0].(map[string]any)["url"].(string); url == "" {
		t.Fatalf("artifact file url not injected: %s", body)
	}

	// GET single artifact by name.
	resp, body = doAt(t, "2", "GET", base+"/cookbook_artifacts/nginx", "")
	if resp.StatusCode != 200 {
		t.Fatalf("get artifact by name = %d: %s", resp.StatusCode, body)
	}

	// Delete it.
	resp, _ = doAt(t, "2", "DELETE", base+"/cookbook_artifacts/nginx/"+ident, "")
	if resp.StatusCode != 200 {
		t.Fatalf("delete artifact = %d", resp.StatusCode)
	}
	resp, _ = doAt(t, "2", "GET", base+"/cookbook_artifacts/nginx/"+ident, "")
	if resp.StatusCode != 404 {
		t.Fatalf("get deleted artifact = %d", resp.StatusCode)
	}
}

func TestCookbookArtifactMissingChecksum(t *testing.T) {
	srv, _ := newTestAPI(t)
	base := srv.URL + "/organizations/acme"
	resp, body := doAt(t, "2", "PUT", base+"/cookbook_artifacts/nginx/abc", artifactManifest("nginx", "abc", md5hex("nope")))
	if resp.StatusCode != 400 || !strings.Contains(body, "hasn't been uploaded") {
		t.Fatalf("artifact with missing checksum = %d, want 400: %s", resp.StatusCode, body)
	}
}

func TestCookbookArtifactMissing404(t *testing.T) {
	srv, _ := newTestAPI(t)
	base := srv.URL + "/organizations/acme"
	resp, _ := doAt(t, "2", "GET", base+"/cookbook_artifacts/ghost", "")
	if resp.StatusCode != 404 {
		t.Fatalf("missing artifact = %d, want 404", resp.StatusCode)
	}
	resp, _ = doAt(t, "2", "GET", base+"/cookbook_artifacts/ghost/abc", "")
	if resp.StatusCode != 404 {
		t.Fatalf("missing artifact identifier = %d, want 404", resp.StatusCode)
	}
}

func TestUniverse(t *testing.T) {
	srv, _ := newTestAPI(t)
	base := srv.URL + "/organizations/acme"

	sum := uploadBlob(t, base, "package 'nginx'\n")
	// A manifest whose metadata declares a dependency.
	m := `{
		"name": "nginx-1.0.0",
		"cookbook_name": "nginx",
		"version": "1.0.0",
		"metadata": {"name": "nginx", "version": "1.0.0", "dependencies": {"apt": ">= 2.0.0"}},
		"all_files": [
			{"name": "recipes/default.rb", "path": "recipes/default.rb", "checksum": "` + sum + `", "specificity": "default"}
		]
	}`
	if resp, body := doAt(t, "2", "PUT", base+"/cookbooks/nginx/1.0.0", m); resp.StatusCode >= 300 {
		t.Fatalf("put cookbook = %d: %s", resp.StatusCode, body)
	}

	_, body := doAt(t, "2", "GET", base+"/universe", "")
	var universe map[string]map[string]struct {
		LocationType string         `json:"location_type"`
		LocationPath string         `json:"location_path"`
		DownloadURL  string         `json:"download_url"`
		Dependencies map[string]any `json:"dependencies"`
	}
	if err := json.Unmarshal([]byte(body), &universe); err != nil {
		t.Fatalf("decode universe: %v (%s)", err, body)
	}
	entry, ok := universe["nginx"]["1.0.0"]
	if !ok {
		t.Fatalf("universe missing nginx 1.0.0: %s", body)
	}
	if entry.LocationType != "chef_server" || entry.DownloadURL == "" {
		t.Fatalf("universe entry = %+v", entry)
	}
	if entry.Dependencies["apt"] != ">= 2.0.0" {
		t.Fatalf("universe dependencies = %+v", entry.Dependencies)
	}
}

// oc_chef_cookbook_artifact_version:validation_constraints and
// oc_chef_wm_named_cookbook_artifact_version:validate_url_param: the body needs
// a valid name and identifier, and both must be the URL's.
func TestCookbookArtifactValidatesNameAndIdentifier(t *testing.T) {
	const id = "1111111111111111111111111111111111111111"
	const other = "ffffffffffffffffffffffffffffffffffffffff"
	long := strings.Repeat("a", 256)
	for _, c := range []struct{ name, path, body, want string }{
		{"no name", "foo/" + id, `{}`, "Field 'name' missing"},
		{"no identifier", "foo/" + id, `{"name":"foo"}`, "Field 'identifier' missing"},
		{"bad name", "first@second/" + id, `{"name":"first@second","identifier":"` + id + `"}`, "Field 'name' invalid"},
		{"name not a string", "foo/" + id, `{"name":1,"identifier":"` + id + `"}`, "Field 'name' invalid"},
		{"slash in name", "foo%2Fbar/" + id, `{"name":"foo/bar","identifier":"` + id + `"}`, "Field 'name' invalid"},
		{"bad identifier", "foo/foo@bar", `{"name":"foo","identifier":"foo@bar"}`, "Field 'identifier' invalid"},
		{"long identifier", "foo/" + long, `{"name":"foo","identifier":"` + long + `"}`, "Field 'identifier' invalid"},
		{"other name", "foo/" + id, `{"name":"foobar","identifier":"` + id + `"}`, "Field 'name' invalid : foo does not match foobar"},
		{"other identifier", "foo/" + id, `{"name":"foo","identifier":"` + other + `"}`,
			"Field 'identifier' invalid : " + id + " does not match " + other},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv, _ := newTestAPI(t)
			base := srv.URL + "/organizations/acme"
			resp, body := doAt(t, "2", "PUT", base+"/cookbook_artifacts/"+c.path, c.body)
			if want := `{"error":["` + c.want + `"]}`; resp.StatusCode != 400 || strings.TrimSpace(body) != want {
				t.Errorf("= %d %s, want 400 %s", resp.StatusCode, body, want)
			}
			if _, list := do(t, "GET", base+"/cookbook_artifacts", ""); strings.TrimSpace(list) != "{}" {
				t.Errorf("stored anyway: %s", list)
			}
		})
	}
	// An identifier is any policy identifier, not only a hash.
	srv, _ := newTestAPI(t)
	if resp, body := doAt(t, "2", "PUT", srv.URL+"/organizations/acme/cookbook_artifacts/foo/a.b_c-d:1",
		`{"name":"foo","identifier":"a.b_c-d:1"}`); resp.StatusCode != 201 {
		t.Errorf("valid artifact = %d: %s", resp.StatusCode, body)
	}
}

// Of several uploads of one identifier, exactly one is stored and told so.
func TestConcurrentCookbookArtifactPutsCreateOnce(t *testing.T) {
	for name, open := range sweepBackends {
		t.Run(name, func(t *testing.T) {
			_, base, _ := newSweepAPI(t, open(t))
			const writers = 8
			for round := range 40 {
				ident := fmt.Sprintf("%040d", round)
				url := base + "/cookbook_artifacts/foo/" + ident
				var wg sync.WaitGroup
				var codes [writers]int
				for i := range writers {
					wg.Go(func() {
						resp, _ := doAt(t, "2", "PUT", url, fmt.Sprintf(`{"name":"foo","identifier":"%s","writer":%d}`, ident, i))
						codes[i] = resp.StatusCode
					})
				}
				wg.Wait()
				winner := -1
				for i, code := range codes {
					switch {
					case code == 201 && winner < 0:
						winner = i
					case code != 409:
						t.Fatalf("round %d: statuses %v, want one 201 and the rest 409", round, codes)
					}
				}
				if winner < 0 {
					t.Fatalf("round %d: nobody created it: %v", round, codes)
				}
				if _, body := doAt(t, "2", "GET", url, ""); !strings.Contains(body, fmt.Sprintf(`"writer":%d`, winner)) {
					t.Fatalf("round %d: writer %d was told 201, but stored is %s", round, winner, body)
				}
			}
		})
	}
}
