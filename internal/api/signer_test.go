package api

import (
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/auth"
	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// A request that waited its turn to have a key generated gets none if the key
// that signed it was revoked meanwhile.
func TestSlowCredentialWritesRecheckTheSigner(t *testing.T) {
	key, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pubPEM, _ := auth.EncodePublicKeyPEM(&key.PublicKey)
	for _, tc := range []struct{ name, method, path, version, body string }{
		{"add key", "POST", "/organizations/acme/clients/web1/keys", "1", `{"name":"new","create_key":true,"expiration_date":"infinity"}`},
		{"replace key", "PUT", "/organizations/acme/clients/web1/keys/default", "1", `{"name":"default","create_key":true}`},
		{"reregister", "PUT", "/organizations/acme/clients/web1", "0", `{"name":"web1","private_key":true}`},
		{"create client", "POST", "/organizations/acme/clients", "1", `{"name":"web2","create_key":true}`},
		{"create org", "POST", "/organizations", "1", `{"name":"beta","full_name":"Beta"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, revoked := range []bool{false, true} {
				st := store.New()
				if _, err := CreateOrganizationWithKey(st, "acme", "Acme", key); err != nil {
					t.Fatal(err)
				}
				org, _, _ := st.Org("acme")
				if err := org.Put("clients", "web1", mustEncode(map[string]any{"name": "web1", "public_key": string(pubPEM)})); err != nil {
					t.Fatal(err)
				}
				a := New(st, WithACLEnforcement(true))
				current := true
				a.generateKey = func() (*rsa.PrivateKey, error) {
					current = !revoked
					return key, nil
				}
				h := a.Handler()
				r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
				r.Header.Set("X-Ops-Server-API-Version", tc.version)
				ctx := WithActor(r.Context(), Actor{Name: "root", IsGlobalAdmin: true})
				r = r.WithContext(WithSignerCheck(ctx, func() (bool, error) { return current, nil }))
				writes := st.Counts().Writes.Load()
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, r)
				if !revoked {
					if rec.Code >= 300 {
						t.Fatalf("baseline = %d: %s", rec.Code, rec.Body)
					}
					continue
				}
				if rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), "PRIVATE KEY") {
					t.Errorf("signer revoked while the key was made: %d %s, want 401", rec.Code, rec.Body)
				}
				if n := st.Counts().Writes.Load() - writes; n != 0 {
					t.Errorf("the refused request made %d writes", n)
				}
			}
		})
	}
}
