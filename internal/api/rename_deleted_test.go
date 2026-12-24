package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// getHook runs fn once, before the first read of key in coll.
type getHook struct {
	store.Backend
	coll, key string
	once      sync.Once
	fn        func()
}

func (h *getHook) Get(ctx context.Context, org, coll, key string) ([]byte, bool, error) {
	if coll == h.coll && key == h.key {
		h.once.Do(h.fn)
	}
	return h.Backend.Get(ctx, org, coll, key)
}

// A rename writes the actor under its new name from what it read of the old
// record. If the actor is deleted in between, writing it would bring the
// deleted actor, and its key, back under the new name.
func TestRenameDoesNotReviveADeletedActor(t *testing.T) {
	for _, tc := range []struct{ segment, base, create, rename string }{
		{"users", "", `{"username":"bob","display_name":"Bob","email":"bob@example.com","password":"secret1"}`,
			`{"username":"bob2","display_name":"Bob","email":"bob@example.com"}`},
		{"clients", "/organizations/acme", `{"name":"bob"}`, `{"name":"bob2"}`},
	} {
		t.Run(tc.segment, func(t *testing.T) {
			hook := &getHook{Backend: store.NewMemoryBackend(), coll: tc.segment, key: "bob2"}
			st := store.NewWithBackend(hook)
			if _, err := st.CreateOrg("acme"); err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewServer(New(st).Handler())
			t.Cleanup(srv.Close)
			coll := srv.URL + tc.base + "/" + tc.segment
			if resp, body := do(t, "POST", coll, tc.create); resp.StatusCode != http.StatusCreated {
				t.Fatalf("create = %d %s", resp.StatusCode, body)
			}
			deleted := 0
			// The rename looks for the new name after reading the record.
			hook.fn = func() {
				req, _ := http.NewRequest("DELETE", coll+"/bob", nil)
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Error(err)
					return
				}
				_ = resp.Body.Close()
				deleted = resp.StatusCode
			}

			resp, body := do(t, "PUT", coll+"/bob", tc.rename)
			if deleted != http.StatusOK {
				t.Fatalf("delete during the rename = %d, want 200", deleted)
			}
			if resp.StatusCode != http.StatusNotFound {
				t.Errorf("rename of a deleted actor = %d %s, want 404", resp.StatusCode, body)
			}
			for _, name := range []string{"bob", "bob2"} {
				if resp, body := do(t, "GET", coll+"/"+name, ""); resp.StatusCode != http.StatusNotFound {
					t.Errorf("GET %s after the delete = %d %s, want 404", name, resp.StatusCode, body)
				}
			}
		})
	}
}

// A password sent for a client, of any length or type, is never kept in its
// record, which GET returns.
func TestClientUpdateNeverStoresAPassword(t *testing.T) {
	srv, st := newTestAPI(t)
	clients := srv.URL + "/organizations/acme/clients"
	do(t, "POST", clients, `{"name":"web"}`)
	for _, pw := range []string{`"hunt"`, `"hunter22"`, `12345`, `{"a":"hunt"}`} {
		resp, body := do(t, "PUT", clients+"/web", `{"name":"web","password":`+pw+`}`)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("PUT = %d %s", resp.StatusCode, body)
		}
		org, _, err := st.Org("acme")
		if err != nil {
			t.Fatal(err)
		}
		raw, _, err := org.Get("clients", "web")
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "password") || strings.Contains(body, "password") {
			t.Errorf("password %s: stored %s, answered %s", pw, raw, body)
		}
	}
}
