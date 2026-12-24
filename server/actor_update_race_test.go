package server

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/api"
)

// A user updating itself while an administrator revokes something it holds must
// not write the revoked value back. Hashing the password is what keeps a real
// update in flight long enough to matter, so it runs at a realistic cost here.
func TestActorUpdateDoesNotUndoRevocation(t *testing.T) {
	const rounds = 5
	for _, tc := range []struct {
		name, method, path, body string
		// probe is a request the revocation must make fail.
		probe string
		want  int
	}{
		{"key deleted", "DELETE", "/keys/default", "", "", http.StatusUnauthorized},
		{"superuser demoted", "PUT", "", `{"display_name":"M","email":"NAME@example.test","admin":false}`, "/users/pivotal", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := startServer(t, Options{Orgs: []string{"acme"}, EnforceACL: true})
			for i := range rounds {
				name := "mallory" + string(rune('a'+i))
				key := []byte(createUser(t, srv, `{"name":"`+name+`"}`))
				self := srv.URL() + "/users/" + name
				profile := `{"display_name":"M","email":"` + name + `@example.test","password":"secret-password"}`
				if tc.method == "PUT" {
					mustStatus(t, signed(t, srv, "PUT", self, `{"display_name":"M","email":"`+name+`@example.test","admin":true}`), http.StatusOK)
				}
				probe := self
				if tc.probe != "" {
					probe = srv.URL() + tc.probe
				}
				// Baseline: before the revocation the request is allowed.
				mustStatus(t, signedAs(t, name, key, "GET", probe, ""), http.StatusOK)

				restore := api.SetPasswordIterations(api.DefaultPasswordIterations)
				update := signedAs(t, name, key, "PUT", self, profile)
				var wg sync.WaitGroup
				wg.Go(func() {
					resp, err := http.DefaultClient.Do(update)
					if err != nil {
						t.Error(err)
						return
					}
					_, _ = io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
				})
				time.Sleep(20 * time.Millisecond)
				mustStatus(t, signed(t, srv, tc.method, self+tc.path, strings.Replace(tc.body, "NAME", name, 1)), http.StatusOK)
				wg.Wait()
				restore()

				if code := statusOf(t, signedAs(t, name, key, "GET", probe, "")); code != tc.want {
					t.Fatalf("round %d: GET %s after the revocation = %d, want %d", i, probe, code, tc.want)
				}
			}
		})
	}
}
