package api

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

func storedCookbooks(t *testing.T, org *store.Org) []string {
	t.Helper()
	keys, err := org.Keys("cookbooks")
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

// A cookbook version is its numbers (chef_cookbook_version:parse_version), so
// 1.0 and 1.0.0 are one version, listed as 1.0.0.
func TestCookbookVersionSpellings(t *testing.T) {
	srv, st := newTestAPI(t)
	org, _, _ := st.Org("acme")
	base := srv.URL + "/organizations/acme/cookbooks/cb"

	if resp, body := do(t, "PUT", base+"/1.0", cookbookChecksumManifest("cb", "1.0")); resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT 1.0 = %d %s", resp.StatusCode, body)
	}
	if resp, body := do(t, "PUT", base+"/1.0.0", cookbookChecksumManifest("cb", "1.0.0")); resp.StatusCode != http.StatusOK {
		t.Errorf("PUT 1.0.0 = %d %s, want 200: it is the same version", resp.StatusCode, body)
	}
	if got := storedCookbooks(t, org); !slices.Equal(got, []string{"cb/1.0.0"}) {
		t.Errorf("stored %v, want only cb/1.0.0", got)
	}
	for _, v := range []string{"1.0", "1", "1.0.0", "01.0"} {
		if resp, body := do(t, "GET", base+"/"+v, ""); resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s = %d %s", v, resp.StatusCode, body)
		}
	}
	if resp, body := do(t, "DELETE", base+"/1.0", ""); resp.StatusCode != http.StatusOK {
		t.Errorf("DELETE 1.0 = %d %s", resp.StatusCode, body)
	}
	if got := storedCookbooks(t, org); len(got) != 0 {
		t.Errorf("after the delete: %v", got)
	}
}

// A version stored under the spelling it was sent, by an older server, answers
// to every spelling and is replaced where it is.
func TestCookbookVersionStoredInAnotherSpelling(t *testing.T) {
	srv, st := newTestAPI(t)
	org, _, _ := st.Org("acme")
	base := srv.URL + "/organizations/acme/cookbooks/cb"
	if err := org.Put("cookbooks", "cb/2.0", []byte(cookbookChecksumManifest("cb", "2.0"))); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"2.0", "2.0.0"} {
		if resp, _ := do(t, "GET", base+"/"+v, ""); resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s = %d", v, resp.StatusCode)
		}
	}
	if resp, body := do(t, "PUT", base+"/2.0.0", cookbookChecksumManifest("cb", "2.0.0")); resp.StatusCode != http.StatusOK {
		t.Errorf("PUT = %d %s, want 200", resp.StatusCode, body)
	}
	if got := storedCookbooks(t, org); !slices.Equal(got, []string{"cb/2.0"}) {
		t.Errorf("stored %v, want one version", got)
	}
	if resp, _ := do(t, "DELETE", base+"/2.0.0", ""); resp.StatusCode != http.StatusOK {
		t.Errorf("DELETE = %d", resp.StatusCode)
	}
}

// What is not a version at all is a 400 on every method, not a missing version.
func TestCookbookInvalidVersion(t *testing.T) {
	srv, _ := newTestAPI(t)
	base := srv.URL + "/organizations/acme/cookbooks/cb/"
	for _, method := range []string{"GET", "DELETE"} {
		resp, body := do(t, method, base+"1.2.3.4", "")
		if want := `{"error":["Invalid cookbook version '1.2.3.4'."]}`; resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != want {
			t.Errorf("%s = %d %s, want 400 %s", method, resp.StatusCode, body, want)
		}
		if resp, _ := do(t, method, base+"1.2.3", ""); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s of a missing version = %d, want 404", method, resp.StatusCode)
		}
	}
}
