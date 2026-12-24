package api

import "testing"

// A null body is malformed, not an empty update, and must not panic.
func TestActorPutNullBody(t *testing.T) {
	srv, _ := newTestAPI(t)
	base := srv.URL + "/organizations/acme"
	do(t, "POST", base+"/clients", `{"name":"web01"}`)
	resp, body := do(t, "PUT", base+"/clients/web01", `null`)
	if resp.StatusCode != 400 {
		t.Fatalf("PUT null = %d %s, want 400", resp.StatusCode, body)
	}
}
