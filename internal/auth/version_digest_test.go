package auth

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"net/http"
	"testing"
	"time"
)

// Version 1.3 is SHA-256, as Mixlib has it. A 1.3 request that hashes its body
// with SHA-1 and says so in X-Ops-Sign is refused even if it is signed
// correctly: a server set to refuse SHA-1 goes by the version.
func TestVersion13RefusesOtherDigests(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	request := func(algorithm string) *http.Request {
		t.Helper()
		req, err := http.NewRequest("GET", "http://chef.example.com/nodes", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := SignRequest(req, "web01", time.Now().UTC().Format(time.RFC3339), nil, key); err != nil {
			t.Fatal(err)
		}
		if algorithm != "sha1" {
			return req
		}
		p, err := Parse(req.Header)
		if err != nil {
			t.Fatal(err)
		}
		p.Algorithm, p.ContentHash = "sha1", hashB64(sha1.New(), nil)
		sum := sha256.Sum256([]byte(canonicalString("GET", "/nodes", nil, p, "")))
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Ops-Content-Hash", p.ContentHash)
		setSignatureHeaders(req, sig)
		return req
	}
	for _, c := range []struct {
		algorithm, sign string
		ok              bool
	}{
		{"sha256", "algorithm=sha256;version=1.3;", true},
		{"sha256", "version=1.3", true}, // as cinc and cinc-console send it
		{"sha1", "algorithm=sha1;version=1.3;", false},
	} {
		req := request(c.algorithm)
		req.Header.Set("X-Ops-Sign", c.sign)
		err := VerifyRequest("GET", "/nodes", nil, req.Header, &key.PublicKey)
		if (err == nil) != c.ok {
			t.Errorf("%s: %v, want accepted = %v", c.sign, err, c.ok)
		}
	}
}
