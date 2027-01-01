package server

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/auth"
)

// A key an older version stored with megabytes after it is not read for every
// request that names its owner, whose other keys go on working. One with a
// little after it is still a key in use.
func TestOversizedStoredKeyIsIgnored(t *testing.T) {
	var log bytes.Buffer
	srv := startServer(t, Options{Orgs: []string{"acme"}, EnforceACL: true, Logger: slog.New(slog.NewTextHandler(&log, nil))})
	url := srv.URL() + "/organizations/acme/nodes"
	org, _, err := srv.Store().Org("acme")
	if err != nil {
		t.Fatal(err)
	}
	holder := func(after string) []byte {
		key, err := auth.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		pub, err := auth.EncodePublicKeyPEM(&key.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		row, _ := json.Marshal(map[string]string{"name": "k", "public_key": string(pub) + after, "expiration_date": "infinity"})
		if err := org.Put("clients_keys:acme-validator", "k", row); err != nil {
			t.Fatal(err)
		}
		return auth.EncodePrivateKeyPEM(key)
	}

	annotated := holder("# laptop")
	if got := statusOf(t, signedAs(t, "acme-validator", annotated, "GET", url, "")); got == http.StatusUnauthorized {
		t.Fatalf("a key with a comment after it = %d, want it to sign as before", got)
	}
	for _, size := range []int{auth.MaxPublicKeyPEM, 1_900_000} {
		huge := holder(strings.Repeat("x", size))
		for range 3 {
			if got := statusOf(t, signedAs(t, "acme-validator", huge, "GET", url, "")); got != http.StatusUnauthorized {
				t.Fatalf("a key of %d bytes = %d, want 401", size, got)
			}
			if got := statusOf(t, signedAs(t, "acme-validator", srv.ValidatorKey("acme"), "GET", url, "")); got == http.StatusUnauthorized {
				t.Fatalf("the actor's other key = %d", got)
			}
		}
	}
	if n := strings.Count(log.String(), "too long to be real"); n != 1 {
		t.Errorf("logged %d times, want once:\n%s", n, log.String())
	}
}
