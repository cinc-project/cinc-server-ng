package server

import (
	"fmt"
	"net/http"
	"path/filepath"
	"sync"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store/sqlite"
)

// Clients registered one by one are members of the clients group through rows,
// which a group PUT folds into the group document. One that changes nothing
// must not refuse a client anything while it runs.
func TestGroupPutDoesNotInterruptClients(t *testing.T) {
	for _, backend := range []string{"memory", "sqlite"} {
		t.Run(backend, func(t *testing.T) {
			opts := Options{Orgs: []string{"acme"}, EnforceACL: true}
			if backend == "sqlite" {
				be, err := sqlite.Open(filepath.Join(t.TempDir(), "x.db"))
				if err != nil {
					t.Fatal(err)
				}
				opts.Backend = be
			}
			srv := startServer(t, opts)
			acme := srv.URL() + "/organizations/acme"
			org, _, err := srv.Store().Org("acme")
			if err != nil {
				t.Fatal(err)
			}
			addRow := func(client string) {
				if err := org.Put("group_members", "clients\x00clients\x00"+client, []byte(`{}`)); err != nil {
					t.Fatal(err)
				}
			}
			key := createClientAndKey(t, srv, acme, "web0")
			const n = 300
			for i := range n {
				name := fmt.Sprintf("node%d", i)
				if err := org.Put("clients", name, []byte(`{"name":"`+name+`"}`)); err != nil {
					t.Fatal(err)
				}
			}
			get := func() int { return statusOf(t, signedAs(t, "web0", key, "GET", acme+"/roles", "")) }
			if code := get(); code != http.StatusOK {
				t.Fatalf("baseline GET /roles = %d, want 200", code)
			}

			for range 3 {
				addRow("web0")
				for i := range n {
					addRow(fmt.Sprintf("node%d", i))
				}
				done := make(chan struct{})
				var wg sync.WaitGroup
				for range 4 {
					wg.Go(func() {
						for {
							if code := get(); code != http.StatusOK {
								t.Errorf("GET /roles during a group PUT = %d, want 200", code)
								return
							}
							select {
							case <-done:
								return
							default:
							}
						}
					})
				}
				code := statusOf(t, signed(t, srv, "PUT", acme+"/groups/clients", `{"groupname":"clients"}`))
				close(done)
				wg.Wait()
				if code != http.StatusOK {
					t.Fatalf("PUT = %d, want 200", code)
				}
			}
		})
	}
}
