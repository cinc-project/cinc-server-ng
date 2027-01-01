package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// panickyBackend panics inside each transaction while on is set.
type panickyBackend struct {
	store.Backend
	on bool
}

func (p *panickyBackend) Tx(ctx context.Context, fn func(tx store.Tx) error) error {
	return p.Backend.Tx(ctx, func(tx store.Tx) error {
		if p.on {
			panic("in a transaction, under locks")
		}
		return fn(tx)
	})
}

// A handler that panics is answered for, and the server goes on, so neither a
// lock nor a transaction it held may stay behind: the next write would wait for
// it forever.
func TestPanicLeavesNothingHeld(t *testing.T) {
	eachRawBackend(t, func(t *testing.T, b store.Backend) {
		if err := b.CreateOrg(t.Context(), "acme"); err != nil {
			t.Fatal(err)
		}
		pb := &panickyBackend{Backend: b}
		srv := httptest.NewServer(New(store.NewWithBackend(pb)).Handler())
		defer srv.Close()
		http.DefaultClient.Timeout = 10 * time.Second
		defer func() { http.DefaultClient.Timeout = 0 }()
		clients := srv.URL + "/organizations/acme/clients"
		if resp, body := do(t, "POST", clients, `{"name":"old"}`); resp.StatusCode != http.StatusCreated {
			t.Fatalf("create = %d %s", resp.StatusCode, body)
		}
		pb.on = true
		if resp, body := do(t, "PUT", clients+"/old", `{"name":"new"}`); resp.StatusCode != http.StatusInternalServerError {
			t.Fatalf("rename = %d %s, want the panic's 500", resp.StatusCode, body)
		}
		pb.on = false
		if resp, body := do(t, "PUT", clients+"/old", `{"name":"new"}`); resp.StatusCode != http.StatusCreated {
			t.Errorf("rename after the panic = %d %s", resp.StatusCode, body)
		}
	})
}
