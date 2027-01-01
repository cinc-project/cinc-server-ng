package api

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/auth"
)

// A public key is read, whole, for every request that names its owner, signed
// or not, and an actor may register many: what follows the PEM block must not
// be a place to store megabytes.
func TestPublicKeySizeIsBounded(t *testing.T) {
	key := testPublicKey(t)
	for name, tc := range map[string]struct {
		key  string
		want bool
	}{
		"as generated":         {key, true},
		"no final newline":     {strings.TrimSpace(key), true},
		"CRLF":                 {strings.ReplaceAll(key, "\n", "\r\n"), true},
		"blank lines after":    {key + "\n \t\r\n", true},
		"text after":           {key + "x", false},
		"another key after":    {key + key, false},
		"blank space past max": {key + strings.Repeat("\n", auth.MaxPublicKeyPEM), false},
		"headers past max": {strings.Replace(key, "KEY-----\n", "KEY-----\nComment: "+
			strings.Repeat("x", auth.MaxPublicKeyPEM)+"\n\n", 1), false},
	} {
		if got := validPublicKey(tc.key); got != tc.want {
			t.Errorf("%s: valid = %v, want %v", name, got, tc.want)
		}
	}

	// Every route that stores one.
	srv, _ := newTestAPI(t)
	acme := srv.URL + "/organizations/acme"
	body := func(format string, key string) string {
		raw, _ := json.Marshal(key)
		return strings.Replace(format, "KEY", string(raw), 1)
	}
	user := `{"username":"bob","display_name":"Bob","email":"bob@example.com","password":"secret123","public_key":KEY}`
	for _, tc := range []struct{ v, method, url, body string }{
		{"0", "POST", acme + "/clients", `{"name":"web1","public_key":KEY}`},
		{"0", "PUT", acme + "/clients/web1", `{"name":"web1","public_key":KEY}`},
		{"1", "POST", acme + "/clients", `{"name":"web2","public_key":KEY}`},
		{"1", "POST", acme + "/clients", `{"name":"web3","chef_key":{"public_key":KEY}}`},
		{"1", "POST", acme + "/clients/web1/keys", `{"name":"k","public_key":KEY,"expiration_date":"infinity"}`},
		{"1", "PUT", acme + "/clients/web1/keys/k", `{"public_key":KEY}`},
		{"1", "POST", srv.URL + "/users", user},
		{"0", "PUT", srv.URL + "/users/bob", user},
		{"1", "POST", srv.URL + "/users/bob/keys", `{"name":"k","public_key":KEY,"expiration_date":"infinity"}`},
		{"1", "PUT", srv.URL + "/users/bob/keys/k", `{"public_key":KEY}`},
	} {
		if resp, got := doAt(t, tc.v, tc.method, tc.url, body(tc.body, key+strings.Repeat("x", 1000))); resp.StatusCode != http.StatusBadRequest || !strings.Contains(got, invalidPublicKeyMessage) {
			t.Errorf("%s %s with text after the key = %d %.200s, want 400", tc.method, tc.url, resp.StatusCode, got)
		}
		if resp, got := doAt(t, tc.v, tc.method, tc.url, body(tc.body, key)); resp.StatusCode >= 300 {
			t.Errorf("%s %s = %d %.200s", tc.method, tc.url, resp.StatusCode, got)
		}
	}
}

// Checking a junk signature against a key of the longest kind takes
// milliseconds, so an actor may not hold a hundred of them.
func TestLargeKeysPerActorAreBounded(t *testing.T) {
	key := func(bits int) string {
		n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
		der, err := x509.MarshalPKIXPublicKey(&rsa.PublicKey{N: n.SetBit(n, 0, 1), E: 65537})
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	}
	srv, _ := newTestAPI(t)
	web1 := srv.URL + "/organizations/acme/clients/web1"
	send := func(method, url, name, pub string) int {
		raw, _ := json.Marshal(map[string]string{"name": name, "public_key": pub, "expiration_date": "infinity"})
		resp, _ := doAt(t, "1", method, url, string(raw))
		return resp.StatusCode
	}
	if code := send("POST", srv.URL+"/organizations/acme/clients", "web1", key(2048)); code != 201 {
		t.Fatalf("create the client = %d", code)
	}
	for i := range maxLargeKeys {
		if code := send("POST", web1+"/keys", fmt.Sprint("big", i), key(8192)); code != 201 {
			t.Fatalf("large key %d = %d, want 201", i, code)
		}
	}
	for _, tc := range []struct {
		what, method, path, name string
		bits, want               int
	}{
		{"one more", "POST", "/keys", "more", 8192, 403},
		{"an ordinary one", "POST", "/keys", "plain", 4096, 201},
		{"an ordinary one made large", "PUT", "/keys/plain", "plain", 8192, 403},
		{"a large one replaced", "PUT", "/keys/big0", "big0", 8192, 200},
		{"the default made large", "PUT", "/keys/default", "default", 8192, 403},
	} {
		if code := send(tc.method, web1+tc.path, tc.name, key(tc.bits)); code != tc.want {
			t.Errorf("%s = %d, want %d", tc.what, code, tc.want)
		}
	}
}
