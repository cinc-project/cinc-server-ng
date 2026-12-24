package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/store"
	"github.com/cinc-project/cinc-server-ng/internal/store/sqlite"
)

// An in-memory SQLite database has a single connection, which a transaction
// holds: a rename that reads through the store from inside its transaction
// waits for itself, and every other request waits behind it.
func TestRenameOnInMemorySQLite(t *testing.T) {
	be, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	st := store.NewWithBackend(be)
	if _, err := CreateOrganization(st, "acme", "acme"); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(st).Handler())
	client := &http.Client{Timeout: 5 * time.Second}
	send := func(method, path, body string) int {
		t.Helper()
		req, err := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			// The server cannot be closed with a request stuck in it.
			t.Fatalf("%s %s: %v", method, path, err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for _, c := range []struct{ coll, body, renamed string }{
		{"/organizations/acme/clients", `{"name":"old"}`, `{"name":"new"}`},
		{"/organizations/acme/groups", `{"groupname":"old"}`, `{"groupname":"new"}`},
		{"/users", `{"username":"old","display_name":"o","email":"o@example.com","password":"secret123"}`,
			`{"username":"new","display_name":"o","email":"o@example.com"}`},
	} {
		if got := send("POST", c.coll, c.body); got != http.StatusCreated {
			t.Fatalf("POST %s = %d", c.coll, got)
		}
		if got := send("PUT", c.coll+"/old", c.renamed); got != http.StatusCreated {
			t.Fatalf("rename in %s = %d, want 201", c.coll, got)
		}
		if got := send("GET", c.coll+"/new", ""); got != http.StatusOK {
			t.Errorf("GET %s/new = %d", c.coll, got)
		}
		if got := send("GET", c.coll+"/old", ""); got != http.StatusNotFound {
			t.Errorf("GET %s/old = %d, want 404", c.coll, got)
		}
	}
	srv.Close()
	_ = st.Close()
}
