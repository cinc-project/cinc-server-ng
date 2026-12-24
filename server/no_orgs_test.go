package server

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func listOrgs(t *testing.T, srv *Server) (int, string) {
	t.Helper()
	resp, err := http.DefaultClient.Do(signed(t, srv, "GET", srv.URL()+"/organizations", ""))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(body)
}

// An empty, non-nil Orgs starts a server with no organizations, for an
// operator who creates them over the API (knife org create).
func TestEmptyOrgsCreatesNone(t *testing.T) {
	srv := startServer(t, Options{Orgs: []string{}, EnforceACL: true})
	if code, body := listOrgs(t, srv); code != 200 || strings.TrimSpace(body) != "{}" {
		t.Fatalf("GET /organizations = %d %q, want 200 {}", code, body)
	}
	if n := srv.prewarm(); n == 0 {
		t.Error("prewarm reached no handler without an organization")
	}
}

func TestNilOrgsDefaultsToAcme(t *testing.T) {
	srv := startServer(t, Options{})
	if _, body := listOrgs(t, srv); !strings.Contains(body, "acme") {
		t.Fatalf("GET /organizations = %q, want acme", body)
	}
}

func TestRepoWithoutAnOrgIsAnError(t *testing.T) {
	_, err := New(Options{Orgs: []string{}, Repo: t.TempDir()})
	if err == nil || !strings.Contains(err.Error(), "organization") {
		t.Fatalf("New = %v, want an error about the missing organization", err)
	}
}
