package server

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// longKeys counts reads of keys no object can have.
type longKeys struct {
	store.Backend
	n *atomic.Int32
}

func (b longKeys) Get(ctx context.Context, org, coll, key string) ([]byte, bool, error) {
	if len(key) > store.MaxKeyBytes {
		b.n.Add(1)
	}
	return b.Backend.Get(ctx, org, coll, key)
}

// A name too long for any actor is answered as any unknown one is, and does not
// reach the store, which might fail on it.
func TestOverLongNameIsAnUnknownActor(t *testing.T) {
	var reads atomic.Int32
	srv := startServer(t, Options{Orgs: []string{"acme"}, Backend: longKeys{store.NewMemoryBackend(), &reads}})
	answer := func(name string) string {
		resp, err := http.DefaultClient.Do(signedAs(t, name, srv.AdminKey(), "GET", srv.URL()+"/organizations/acme/nodes", ""))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.Status + strings.ReplaceAll(string(body), name, "NAME")
	}
	long, short := answer(strings.Repeat("a", store.MaxKeyBytes+1)), answer("nobody")
	if long != short || !strings.HasPrefix(long, "401") {
		t.Errorf("long name: %s\nunknown name: %s", long, short)
	}
	if n := reads.Load(); n != 0 {
		t.Errorf("%d reads of the long name", n)
	}
}
