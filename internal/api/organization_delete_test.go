package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// Deleting an org removes its metadata and its contents together: if the
// store fails partway, the org is still all there and the delete can be
// retried.
func TestDeleteOrganizationIsAtomic(t *testing.T) {
	eachRawBackend(t, func(t *testing.T, b store.Backend) {
		fb := newFaultyBackend(b)
		srv := httptest.NewServer(New(store.NewWithBackend(fb)).Handler())
		defer srv.Close()
		foo := srv.URL + "/organizations/foo"
		const body = `{"name":"foo","full_name":"foo"}`
		status := func(method, url, body string) int {
			t.Helper()
			resp, _ := do(t, method, url, body)
			return resp.StatusCode
		}
		if code := status("POST", srv.URL+"/organizations", body); code != http.StatusCreated {
			t.Fatalf("create = %d", code)
		}

		*fb.fail = func(op, _, _ string) bool { return op == "deleteorg" }
		if code := status("DELETE", foo, ""); code != http.StatusInternalServerError {
			t.Fatalf("delete with a failing store = %d, want 500", code)
		}
		*fb.fail = nil
		if code := status("GET", foo, ""); code != http.StatusOK {
			t.Errorf("GET org after the failed delete = %d, want 200", code)
		}

		if code := status("DELETE", foo, ""); code != http.StatusOK {
			t.Fatalf("retried delete = %d, want 200", code)
		}
		if code := status("GET", foo+"/clients", ""); code != http.StatusNotFound {
			t.Errorf("GET clients of the deleted org = %d, want 404", code)
		}
		if code := status("DELETE", foo, ""); code != http.StatusNotFound {
			t.Errorf("second delete = %d, want 404", code)
		}
		if code := status("POST", srv.URL+"/organizations", body); code != http.StatusCreated {
			t.Errorf("re-create = %d, want 201", code)
		}
	})
}

// An earlier version could leave an org without its metadata when a delete
// failed partway. Such an org can still be deleted.
func TestDeleteOrganizationWithoutMetadata(t *testing.T) {
	eachRawBackend(t, func(t *testing.T, b store.Backend) {
		st := store.NewWithBackend(b)
		srv := httptest.NewServer(New(st).Handler())
		defer srv.Close()
		if _, err := CreateOrganization(st, "foo", "foo"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := st.Global().Delete(orgsColl, "foo"); err != nil {
			t.Fatal(err)
		}
		if resp, body := do(t, "DELETE", srv.URL+"/organizations/foo", ""); resp.StatusCode != http.StatusOK {
			t.Fatalf("delete = %d, want 200: %s", resp.StatusCode, body)
		}
		if _, ok, err := st.Org("foo"); ok || err != nil {
			t.Errorf("org still there after its delete (err %v)", err)
		}
	})
}
