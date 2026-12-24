package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// lateBackend holds a node write containing "old" between its commit and its
// report to the indexes, as the scheduler may.
type lateBackend struct {
	store.Backend
	reached, release chan struct{}
}

// Update is what a PUT of a node writes with.
func (b *lateBackend) Update(ctx context.Context, org, coll, key string, val []byte, st store.Stamp) error {
	err := b.Backend.Update(ctx, org, coll, key, val, st)
	if coll == "nodes" && strings.Contains(string(val), `"old"`) {
		close(b.reached)
		<-b.release
	}
	return err
}

// Two saves of one node can reach the search index in the other order than
// they were stored. A search finds the node as it is stored all the same.
func TestSearchFollowsTheStoredNode(t *testing.T) {
	eachRawBackend(t, func(t *testing.T, b store.Backend) {
		lb := &lateBackend{Backend: b, reached: make(chan struct{}), release: make(chan struct{})}
		st := store.NewWithBackend(lb)
		if _, err := st.CreateOrg("acme"); err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(New(st).Handler())
		defer srv.Close()
		base := srv.URL + "/organizations/acme"
		node := func(color string) string { return `{"name":"web","normal":{"color":"` + color + `"}}` }
		total := func(color string) int {
			t.Helper()
			_, body := do(t, "GET", base+"/search/node?q=color:"+color, "")
			res := struct{ Total int }{-1}
			if err := json.Unmarshal([]byte(body), &res); err != nil {
				t.Fatalf("search: %v: %s", err, body)
			}
			return res.Total
		}
		if resp, body := do(t, "POST", base+"/nodes", node("first")); resp.StatusCode != http.StatusCreated {
			t.Fatalf("create = %d: %s", resp.StatusCode, body)
		}
		if got := total("first"); got != 1 {
			t.Fatalf("search before = %d, want 1", got)
		}

		done := make(chan struct{})
		go func() {
			defer close(done)
			req, _ := http.NewRequest("PUT", base+"/nodes/web", strings.NewReader(node("old")))
			if resp, err := http.DefaultClient.Do(req); err != nil {
				t.Error(err)
			} else {
				resp.Body.Close()
			}
		}()
		select {
		case <-lb.reached:
		case <-done:
			t.Fatal("the first save was not held")
		}
		if resp, body := do(t, "PUT", base+"/nodes/web", node("new")); resp.StatusCode != http.StatusOK {
			t.Errorf("second save = %d: %s", resp.StatusCode, body)
		}
		close(lb.release)
		<-done

		if _, body := do(t, "GET", base+"/nodes/web", ""); !strings.Contains(body, `"new"`) {
			t.Fatalf("stored node = %s, want the second save", body)
		}
		if got := total("new"); got != 1 {
			t.Errorf("search for the stored value = %d, want 1", got)
		}
		if got := total("old"); got != 0 {
			t.Errorf("search for the overwritten value = %d, want 0", got)
		}
	})
}
