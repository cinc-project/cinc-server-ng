package server

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/auth"
)

// signedSHA1 is signedAs with protocol 1.0 or 1.1, which clients use unless
// told otherwise: SHA-1 digests, and the raw RSA operation Mixlib's
// private_encrypt does.
func signedSHA1(t *testing.T, version, name string, keyPEM []byte, method, url, body string) *http.Request {
	t.Helper()
	key, err := auth.ParsePrivateKey(keyPEM)
	if err != nil {
		t.Fatalf("parse key for %s: %v", name, err)
	}
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	digest := func(s string) string {
		sum := sha1.Sum([]byte(s))
		return base64.StdEncoding.EncodeToString(sum[:])
	}
	user := name
	if version == "1.1" {
		user = digest(name)
	}
	ts := time.Now().UTC().Format(time.RFC3339)
	sig, err := rsa.SignPKCS1v15(nil, key, crypto.Hash(0), []byte(strings.Join([]string{
		"Method:" + method,
		"Hashed Path:" + digest(req.URL.EscapedPath()),
		"X-Ops-Content-Hash:" + digest(body),
		"X-Ops-Timestamp:" + ts,
		"X-Ops-UserId:" + user,
	}, "\n")))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Ops-Server-API-Version", "1")
	req.Header.Set("X-Ops-Sign", "algorithm=sha1;version="+version+";")
	req.Header.Set("X-Ops-Userid", name)
	req.Header.Set("X-Ops-Timestamp", ts)
	req.Header.Set("X-Ops-Content-Hash", digest(body))
	enc := base64.StdEncoding.EncodeToString(sig)
	for n := 1; enc != ""; n++ {
		c := min(60, len(enc))
		req.Header.Set("X-Ops-Authorization-"+strconv.Itoa(n), enc[:c])
		enc = enc[c:]
	}
	return req
}

// signingActor is one entry of GET /organizations/{org}/_cinc/signing.
type signingActor struct {
	Name       string `json:"name"`
	Version    string `json:"version"`
	LastSigned string `json:"last_signed"`
	LastSHA1   string `json:"last_sha1"`
}

type signingReport struct {
	Since   string         `json:"since"`
	Clients []signingActor `json:"clients"`
	Users   []signingActor `json:"users"`
}

func signingOf(t *testing.T, srv *Server, org string) signingReport {
	t.Helper()
	resp, err := http.DefaultClient.Do(signed(t, srv, "GET", srv.URL()+"/organizations/"+org+"/_cinc/signing", ""))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET signing = %d: %s", resp.StatusCode, raw)
	}
	var out signingReport
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	return out
}

func actorNamed(actors []signingActor, name string) (signingActor, bool) {
	for _, a := range actors {
		if a.Name == name {
			return a, true
		}
	}
	return signingActor{}, false
}

func signedRequests(srv *Server, version string) float64 {
	for _, f := range srv.Metrics().Gather() {
		if f.Name != "cinc_server_ng_signed_requests_total" {
			continue
		}
		for _, s := range f.Metrics {
			if len(s.Labels) == 1 && s.Labels[0].Value == version {
				return s.Value
			}
		}
	}
	return -1
}

func TestSignedRequestsAreCountedByVersion(t *testing.T) {
	srv := startServer(t, Options{EnforceACL: true})
	base := srv.URL() + "/organizations/acme"
	key := createClientAndKey(t, srv, base, "web01")
	before := map[string]float64{}
	for _, v := range []string{"1.0", "1.1", "1.3"} {
		before[v] = signedRequests(srv, v)
	}
	for _, v := range []string{"1.0", "1.1", "1.1"} {
		if code := statusOf(t, signedSHA1(t, v, "web01", key, "GET", base+"/nodes", "")); code != 200 {
			t.Fatalf("%s request = %d, want 200", v, code)
		}
	}
	if code := statusOf(t, signedAs(t, "web01", key, "GET", base+"/nodes", "")); code != 200 {
		t.Fatalf("1.3 request = %d, want 200", code)
	}
	// Neither a wrong signature nor an unknown name is a client that signs.
	if code := statusOf(t, signedSHA1(t, "1.1", "nobody", key, "GET", base+"/nodes", "")); code != 401 {
		t.Fatalf("unknown actor = %d, want 401", code)
	}
	for v, want := range map[string]float64{"1.0": 1, "1.1": 2, "1.3": 1} {
		if got := signedRequests(srv, v) - before[v]; got != want {
			t.Errorf("%s counted %v times, want %v", v, got, want)
		}
	}
}

func TestSigningVersionsOfAnOrg(t *testing.T) {
	srv := startServer(t, Options{Orgs: []string{"acme", "other"}, EnforceACL: true})
	base := srv.URL() + "/organizations/acme"
	oldNode := createClientAndKey(t, srv, base, "old")
	moved := createClientAndKey(t, srv, base, "moved")
	createClientAndKey(t, srv, base, "silent")
	alice := associateUser(t, srv, "alice")
	outsider := []byte(createUser(t, srv, `{"name":"outsider"}`))

	statusOf(t, signedSHA1(t, "1.1", "old", oldNode, "GET", base+"/nodes", ""))
	statusOf(t, signedSHA1(t, "1.1", "moved", moved, "GET", base+"/nodes", ""))
	statusOf(t, signedAs(t, "moved", moved, "GET", base+"/nodes", ""))
	statusOf(t, signedSHA1(t, "1.0", "alice", alice, "GET", base+"/nodes", ""))
	if code := statusOf(t, signedSHA1(t, "1.1", "outsider", outsider, "GET", base+"/nodes", "")); code != 403 {
		t.Fatalf("outsider = %d, want 403", code)
	}

	got := signingOf(t, srv, "acme")
	if _, err := time.Parse(time.RFC3339, got.Since); err != nil {
		t.Errorf("since = %q: %v", got.Since, err)
	}
	if a, _ := actorNamed(got.Clients, "old"); a.Version != "1.1" || a.LastSHA1 == "" || a.LastSigned == "" {
		t.Errorf("old = %+v, want version 1.1 with both times", a)
	}
	if a, _ := actorNamed(got.Clients, "moved"); a.Version != "1.3" || a.LastSHA1 == "" {
		t.Errorf("moved = %+v, want version 1.3 and when it last used SHA-1", a)
	}
	// A client that has not been heard from is there too: leaving it out
	// would make a fleet look finished when it is not.
	if a, ok := actorNamed(got.Clients, "silent"); !ok || a != (signingActor{Name: "silent"}) {
		t.Errorf("silent = %+v (listed %v), want its name alone", a, ok)
	}
	if a, _ := actorNamed(got.Users, "alice"); a.Version != "1.0" {
		t.Errorf("alice = %+v, want version 1.0", a)
	}
	if _, ok := actorNamed(got.Users, "outsider"); ok {
		t.Error("a user outside the org is listed")
	}
	for i := 1; i < len(got.Clients); i++ {
		if got.Clients[i-1].Name >= got.Clients[i].Name {
			t.Errorf("clients are not in order: %q before %q", got.Clients[i-1].Name, got.Clients[i].Name)
		}
	}
	// What a user does elsewhere is not this org's to know.
	mustStatus(t, signed(t, srv, "POST", srv.URL()+"/organizations/other/users", `{"username":"alice"}`), http.StatusCreated)
	if a, ok := actorNamed(signingOf(t, srv, "other").Users, "alice"); !ok || a != (signingActor{Name: "alice"}) {
		t.Errorf("alice in the other org = %+v (listed %v), want her name alone", a, ok)
	}
	if other := signingOf(t, srv, "other"); len(other.Clients) != 1 || other.Clients[0].Version != "" {
		t.Errorf("other org = %+v, want only its silent validator", other.Clients)
	}
}

// A name taken again belongs to somebody new, who has not signed anything.
func TestSigningVersionIsForgottenWithTheClient(t *testing.T) {
	srv := startServer(t, Options{EnforceACL: true})
	base := srv.URL() + "/organizations/acme"
	key := createClientAndKey(t, srv, base, "web01")
	statusOf(t, signedSHA1(t, "1.1", "web01", key, "GET", base+"/nodes", ""))
	if a, _ := actorNamed(signingOf(t, srv, "acme").Clients, "web01"); a.Version != "1.1" {
		t.Fatalf("web01 = %+v, want version 1.1", a)
	}
	if code := statusOf(t, signed(t, srv, "DELETE", base+"/clients/web01", "")); code != 200 {
		t.Fatalf("delete = %d", code)
	}
	if _, ok := actorNamed(signingOf(t, srv, "acme").Clients, "web01"); ok {
		t.Fatal("a deleted client is listed")
	}
	createClientAndKey(t, srv, base, "web01")
	if a, _ := actorNamed(signingOf(t, srv, "acme").Clients, "web01"); a.Version != "" {
		t.Errorf("the new web01 = %+v, want nothing recorded", a)
	}
}

func TestSigningVersionsNeedReadOnClients(t *testing.T) {
	srv := startServer(t, Options{EnforceACL: true})
	url := srv.URL() + "/organizations/acme/_cinc/signing"
	node := createClientAndKey(t, srv, srv.URL()+"/organizations/acme", "web01")
	member := associateUser(t, srv, "member")
	outsider := []byte(createUser(t, srv, `{"name":"outsider"}`))
	for _, c := range []struct {
		name string
		key  []byte
		want int
	}{
		{"member", member, 200},
		{"outsider", outsider, 403},
		{"web01", node, 403},
		{"acme-validator", srv.ValidatorKey("acme"), 403},
	} {
		if code := statusOf(t, signedAs(t, c.name, c.key, "GET", url, "")); code != c.want {
			t.Errorf("%s = %d, want %d", c.name, code, c.want)
		}
	}
	// The list names the org's users too, so reading the clients is not
	// enough: GET /users takes read on the organization.
	mustStatus(t, signed(t, srv, "PUT", srv.URL()+"/organizations/acme/organizations/_acl/read",
		`{"read":{"actors":[],"groups":["admins"]}}`), http.StatusOK)
	if code := statusOf(t, signedAs(t, "member", member, "GET", srv.URL()+"/organizations/acme/clients", "")); code != 200 {
		t.Fatalf("member lists clients = %d, want 200", code)
	}
	if code := statusOf(t, signedAs(t, "member", member, "GET", url, "")); code != 403 {
		t.Errorf("member without read on the organization = %d, want 403", code)
	}
	if code := statusOf(t, signed(t, srv, "GET", srv.URL()+"/organizations/nope/_cinc/signing", "")); code != 404 {
		t.Errorf("missing org = %d, want 404", code)
	}
}

func TestSigningVersionsConcurrently(t *testing.T) {
	srv := startServer(t, Options{EnforceACL: true, Storage: "sqlite", DB: filepath.Join(t.TempDir(), "x.db")})
	base := srv.URL() + "/organizations/acme"
	key := createClientAndKey(t, srv, base, "web01")
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for range 10 {
				if i%2 == 0 {
					statusOf(t, signedSHA1(t, "1.1", "web01", key, "GET", base+"/nodes", ""))
				} else {
					signingOf(t, srv, "acme")
				}
			}
		})
	}
	wg.Wait()
}

func TestMinSignVersion(t *testing.T) {
	for _, c := range []struct {
		min  string
		want map[string]int
	}{
		{"", map[string]int{"1.0": 200, "1.1": 200, "1.3": 200}},
		{"1.0", map[string]int{"1.0": 200, "1.1": 200, "1.3": 200}},
		{"1.1", map[string]int{"1.0": 401, "1.1": 200, "1.3": 200}},
		{"1.3", map[string]int{"1.0": 401, "1.1": 401, "1.3": 200}},
	} {
		t.Run("min="+c.min, func(t *testing.T) {
			srv := startServer(t, Options{EnforceACL: true, MinSignVersion: c.min})
			base := srv.URL() + "/organizations/acme"
			key := createClientAndKey(t, srv, base, "web01")
			for v, want := range c.want {
				req := signedAs(t, "web01", key, "GET", base+"/nodes", "")
				if v != "1.3" {
					req = signedSHA1(t, v, "web01", key, "GET", base+"/nodes", "")
				}
				if code := statusOf(t, req); code != want {
					t.Errorf("version %s = %d, want %d", v, code, want)
				}
			}
		})
	}
}

// The refusal says what to change, and the same for a name that exists as for
// one that does not. It holds for the web UI's requests too.
func TestMinSignVersionRefusal(t *testing.T) {
	srv := startServer(t, Options{EnforceACL: true, MinSignVersion: "1.3"})
	base := srv.URL() + "/organizations/acme"
	key := createClientAndKey(t, srv, base, "web01")
	body := func(req *http.Request) string {
		t.Helper()
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401: %s", resp.StatusCode, raw)
		}
		return string(raw)
	}
	known := body(signedSHA1(t, "1.1", "web01", key, "GET", base+"/nodes", ""))
	if !strings.Contains(known, "authentication_protocol_version '1.3'") {
		t.Errorf("the refusal does not name the setting: %s", known)
	}
	if unknown := body(signedSHA1(t, "1.1", "nobody", key, "GET", base+"/nodes", "")); unknown != known {
		t.Errorf("the refusal tells names apart:\n%s\n%s", known, unknown)
	}
	web := signedSHA1(t, "1.1", "pivotal", srv.AdminKey(), "GET", srv.URL()+"/users", "")
	web.Header.Set("X-Ops-Request-Source", "web")
	body(web)
	// What needs no signature still needs none.
	resp, err := http.Get(srv.URL() + "/_status")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("/_status = %d, want 200", resp.StatusCode)
	}
}

func TestMinSignVersionIsChecked(t *testing.T) {
	for _, v := range []string{"1.2", "2", "sha256", "1.30"} {
		if srv, err := New(Options{MinSignVersion: v}); err == nil {
			_ = srv.Stop(context.Background())
			t.Errorf("MinSignVersion %q was accepted", v)
		}
	}
}
