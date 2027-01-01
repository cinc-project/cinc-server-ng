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

// publicKeyOf returns a key of that many bits, which nothing can sign for.
func publicKeyOf(t *testing.T, bits int) string {
	t.Helper()
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	der, err := x509.MarshalPKIXPublicKey(&rsa.PublicKey{N: n.SetBit(n, 0, 1), E: 65537})
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// Checking a junk signature against a key of the longest kind takes
// milliseconds, so an actor may not hold a hundred of them.
func TestLargeKeysPerActorAreBounded(t *testing.T) {
	srv, _ := newTestAPI(t)
	web1 := srv.URL + "/organizations/acme/clients/web1"
	send := func(method, url, name, pub string) int {
		raw, _ := json.Marshal(map[string]string{"name": name, "public_key": pub, "expiration_date": "infinity"})
		resp, _ := doAt(t, "1", method, url, string(raw))
		return resp.StatusCode
	}
	if code := send("POST", srv.URL+"/organizations/acme/clients", "web1", publicKeyOf(t, 2048)); code != 201 {
		t.Fatalf("create the client = %d", code)
	}
	for i := range maxLargeKeys {
		if code := send("POST", web1+"/keys", fmt.Sprint("big", i), publicKeyOf(t, 8192)); code != 201 {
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
		if code := send(tc.method, web1+tc.path, tc.name, publicKeyOf(t, tc.bits)); code != tc.want {
			t.Errorf("%s = %d, want %d", tc.what, code, tc.want)
		}
	}
}

// Renaming the default key away leaves room for another, which an API v0
// update of the client provides, so each step of that is held to the limits.
func TestKeyLimitsHoldForTheDefaultKey(t *testing.T) {
	srv, st := newTestAPI(t)
	clients := srv.URL + "/organizations/acme/clients"
	small := testPublicKey(t)
	send := func(v, method, url string, body map[string]string) int {
		raw, _ := json.Marshal(body)
		resp, _ := doAt(t, v, method, url, string(raw))
		return resp.StatusCode
	}
	// cycle gives the client the default key first, replaces it with pub once it
	// is stored as a row, and moves it to another name.
	cycle := func(client, pub, first string, i int) bool {
		url := clients + "/" + client
		return send("0", "PUT", url, map[string]string{"name": client, "public_key": first}) < 300 &&
			send("1", "PUT", url+"/keys/default", map[string]string{"expiration_date": "infinity"}) < 300 &&
			send("0", "PUT", url, map[string]string{"name": client, "public_key": pub}) < 300 &&
			send("1", "PUT", url+"/keys/default", map[string]string{"name": fmt.Sprint("k", i)}) < 300
	}
	large := publicKeyOf(t, 8192)
	for _, tc := range []struct {
		client, pub, first string
		most               int
	}{
		{"large", large, large, maxLargeKeys},
		{"swapped", large, small, maxLargeKeys},
		{"many", small, small, maxActorKeys},
	} {
		if code := send("1", "POST", clients, map[string]string{"name": tc.client, "public_key": small}); code != 201 {
			t.Fatalf("create %s = %d", tc.client, code)
		}
		done := 0
		for done <= tc.most+2 && cycle(tc.client, tc.pub, tc.first, done) {
			done++
		}
		org, _, err := st.Org("acme")
		if err != nil {
			t.Fatal(err)
		}
		keys, err := org.Keys(keysColl("clients", tc.client))
		if err != nil {
			t.Fatal(err)
		}
		if done != tc.most || len(keys) > tc.most+1 {
			t.Errorf("%s: %d keys made, %d stored; want %d", tc.client, done, len(keys), tc.most)
		}
	}
}
