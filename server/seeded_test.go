package server

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/auth"
	"github.com/cinc-project/cinc-server-ng/internal/store/sqlite"
)

// What a --repo or --state directory seeds is loaded at every start. On a store
// that outlives the server, that must not undo what was done over the API since.

func keyPair(t *testing.T) (private []byte, public string) {
	t.Helper()
	k, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	p, err := auth.EncodePublicKeyPEM(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return auth.EncodePrivateKeyPEM(k), string(p)
}

func asJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

type seedFixture struct {
	dir  string
	opts Options
	logs *bytes.Buffer
	keys map[string][]byte
}

// newSeed is a state directory with the users mallory, alice and carol, the
// first two in acme, a client, and the group ops and admins naming mallory.
func newSeed(t *testing.T) *seedFixture {
	t.Helper()
	f := &seedFixture{dir: t.TempDir(), logs: &bytes.Buffer{}, keys: map[string][]byte{}}
	files := map[string]string{
		"state/organizations/acme/members.json": `["mallory","alice"]`,
		"state/organizations/acme/nodes/n.json": `{"name":"n"}`,
	}
	for _, u := range []string{"mallory", "alice", "carol"} {
		priv, pub := keyPair(t)
		f.keys[u] = priv
		files["state/users/"+u+".json"] = asJSON(t, map[string]any{"username": u, "display_name": u, "email": u + "@example.com", "public_key": pub, "password": "first password"})
	}
	priv, pub := keyPair(t)
	f.keys["web"] = priv
	files["state/organizations/acme/clients/web.json"] = asJSON(t, map[string]any{"name": "web", "public_key": pub})
	for _, g := range []string{"ops", "admins"} {
		files["state/organizations/acme/groups/"+g+".json"] = `{"groupname":"` + g + `","name":"` + g + `","actors":{"users":["mallory"],"clients":[],"groups":[]},"users":["mallory"],"clients":[],"groups":[]}`
	}
	writeRepoFiles(t, f.dir, files)
	f.opts = Options{
		Storage: "sqlite", DB: filepath.Join(f.dir, "x.db"), Orgs: []string{"acme"}, EnforceACL: true,
		StatePath: filepath.Join(f.dir, "state"), Logger: slog.New(slog.NewTextHandler(f.logs, nil)),
	}
	return f
}

func (f *seedFixture) start(t *testing.T) *Server {
	t.Helper()
	srv, err := New(f.opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	return srv
}

func admin(t *testing.T, srv *Server, method, path, body string) {
	t.Helper()
	if code := statusOf(t, signed(t, srv, method, srv.URL()+path, body)); code/100 != 2 {
		t.Fatalf("%s %s = %d", method, path, code)
	}
}

// codes is what each actor's own requests answer, and who may log in.
func (f *seedFixture) codes(t *testing.T, srv *Server) map[string]int {
	t.Helper()
	nodes := srv.URL() + "/organizations/acme/nodes"
	out := map[string]int{}
	for _, name := range []string{"mallory", "alice"} {
		out[name] = statusOf(t, signedAs(t, name, f.keys[name], "GET", nodes, ""))
	}
	out["web"] = statusOf(t, signedAs(t, "web", f.keys["web"], "GET", srv.URL()+"/organizations/acme/clients/web", ""))
	// Reading an ACL takes grant on the object, which here is the admins'.
	out["mallory admin"] = statusOf(t, signedAs(t, "mallory", f.keys["mallory"], "GET", srv.URL()+"/organizations/acme/groups/admins/_acl", ""))
	out["carol"] = statusOf(t, signedAs(t, "carol", f.keys["carol"], "GET", srv.URL()+"/users/carol", ""))
	out["carol login"] = statusOf(t, signed(t, srv, "POST", srv.URL()+"/authenticate_user", `{"username":"carol","password":"first password"}`))
	return out
}

func wantCodes(t *testing.T, when string, got, want map[string]int) {
	t.Helper()
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s: %s = %d, want %d", when, k, got[k], w)
		}
	}
}

func TestSeedDoesNotUndoWhatTheAPIChanged(t *testing.T) {
	f := newSeed(t)
	srv := f.start(t)
	wantCodes(t, "seeded", f.codes(t, srv), map[string]int{"mallory": 200, "mallory admin": 200, "alice": 200, "web": 200, "carol": 200, "carol login": 200})

	_, other := keyPair(t)
	admin(t, srv, "PUT", "/organizations/acme/groups/admins", `{"groupname":"admins","actors":{"users":[],"clients":[],"groups":[]}}`)
	admin(t, srv, "DELETE", "/organizations/acme/groups/ops", "")
	admin(t, srv, "DELETE", "/organizations/acme/users/alice", "")
	admin(t, srv, "DELETE", "/organizations/acme/clients/web", "")
	admin(t, srv, "PUT", "/users/carol", asJSON(t, map[string]any{"username": "carol", "display_name": "c", "email": "carol@example.com", "password": "second password"}))
	admin(t, srv, "PUT", "/users/carol/keys/default", asJSON(t, map[string]any{"name": "default", "public_key": other, "expiration_date": "infinity"}))
	admin(t, srv, "DELETE", "/organizations/acme/nodes/n", "")
	want := map[string]int{"mallory": 200, "mallory admin": 403, "alice": 403, "web": 401, "carol": 401, "carol login": 401}
	wantCodes(t, "changed", f.codes(t, srv), want)

	for range 2 {
		stopServer(t, srv)
		srv = f.start(t)
		wantCodes(t, "restarted", f.codes(t, srv), want)
		if code := statusOf(t, signed(t, srv, "GET", srv.URL()+"/organizations/acme/groups/ops", "")); code != http.StatusNotFound {
			t.Errorf("the deleted group = %d, want 404", code)
		}
		// Objects that grant nothing are still loaded every time.
		if code := statusOf(t, signed(t, srv, "GET", srv.URL()+"/organizations/acme/nodes/n", "")); code != http.StatusOK {
			t.Errorf("the seeded node = %d, want 200", code)
		}
	}
	admin(t, srv, "DELETE", "/users/mallory", "")
	stopServer(t, srv)

	// The record goes with a copy.
	to := Options{Storage: "sqlite", DB: filepath.Join(f.dir, "copy.db")}
	if _, err := CopyStore(Options{Storage: "sqlite", DB: f.opts.DB}, to); err != nil {
		t.Fatal(err)
	}
	f.opts.DB = to.DB
	srv = f.start(t)
	defer stopServer(t, srv)
	want["mallory"], want["mallory admin"] = 401, 401
	wantCodes(t, "copied", f.codes(t, srv), want)
}

// Replacing the key on the client itself, which leaves no row in the keys
// collection, was undone too.
func TestRepoDoesNotUndoAKeyChange(t *testing.T) {
	dir := t.TempDir()
	priv, pub := keyPair(t)
	_, other := keyPair(t)
	writeRepoFiles(t, dir, map[string]string{"repo/clients/web.json": asJSON(t, map[string]any{"name": "web", "public_key": pub})})
	f := &seedFixture{opts: Options{Storage: "sqlite", DB: filepath.Join(dir, "x.db"), Orgs: []string{"acme"}, EnforceACL: true, Repo: filepath.Join(dir, "repo")}}
	self := "/organizations/acme/clients/web"
	srv := f.start(t)
	if code := statusOf(t, signedAs(t, "web", priv, "GET", srv.URL()+self, "")); code != 200 {
		t.Fatalf("seeded client = %d", code)
	}
	if code := statusOf(t, signedAt(t, srv, "0", "PUT", srv.URL()+self, asJSON(t, map[string]any{"name": "web", "public_key": other}))); code != 200 {
		t.Fatalf("replace the key = %d", code)
	}
	stopServer(t, srv)
	srv = f.start(t)
	defer stopServer(t, srv)
	if code := statusOf(t, signedAs(t, "web", priv, "GET", srv.URL()+self, "")); code != 401 {
		t.Errorf("the replaced key = %d after a restart, want 401", code)
	}
}

// An organization deleted over the API comes back only if --orgs lists it, and
// then without the actors it had.
func TestSeedDoesNotRestoreADeletedOrganization(t *testing.T) {
	f := newSeed(t)
	srv := f.start(t)
	admin(t, srv, "DELETE", "/organizations/acme", "")
	stopServer(t, srv)

	f.opts.Orgs = []string{}
	srv = f.start(t)
	if code := statusOf(t, signed(t, srv, "GET", srv.URL()+"/organizations/acme", "")); code != http.StatusNotFound {
		t.Errorf("the deleted organization = %d, want 404", code)
	}
	stopServer(t, srv)

	f.opts.Orgs = []string{"acme"}
	srv = f.start(t)
	defer stopServer(t, srv)
	wantCodes(t, "created again", f.codes(t, srv), map[string]int{"mallory": 403, "alice": 403, "web": 401})
}

// What is added to the directory later is loaded, once, but not over an object
// that was made over the API.
func TestSeedLoadsWhatIsAddedLater(t *testing.T) {
	f := newSeed(t)
	srv := f.start(t)
	mine := []byte(createUser(t, srv, `{"name":"dave"}`))
	stopServer(t, srv)

	priv, pub := keyPair(t)
	files := map[string]string{
		"state/organizations/acme/members.json":      `["mallory","alice","erin"]`,
		"state/organizations/new/nodes/n.json":       `{"name":"n"}`,
		"state/organizations/new/members.json":       `["erin"]`,
		"state/organizations/new/groups/admins.json": `{"groupname":"admins","name":"admins","actors":{"users":["erin"],"clients":[],"groups":[]},"users":["erin"],"clients":[],"groups":[]}`,
	}
	for _, u := range []string{"erin", "dave"} {
		files["state/users/"+u+".json"] = asJSON(t, map[string]any{"username": u, "display_name": u, "email": u + "@example.com", "public_key": pub})
	}
	writeRepoFiles(t, f.dir, files)
	srv = f.start(t)
	defer stopServer(t, srv)
	for path, want := range map[string]int{"/organizations/acme/nodes": 200, "/organizations/new/nodes": 200, "/organizations/new/groups/admins/_acl": 200} {
		if code := statusOf(t, signedAs(t, "erin", priv, "GET", srv.URL()+path, "")); code != want {
			t.Errorf("erin GET %s = %d, want %d", path, code, want)
		}
	}
	if code := statusOf(t, signedAs(t, "dave", priv, "GET", srv.URL()+"/users/dave", "")); code != 401 {
		t.Errorf("the seed's key for a user made over the API = %d, want 401", code)
	}
	if code := statusOf(t, signedAs(t, "dave", mine, "GET", srv.URL()+"/users/dave", "")); code != 200 {
		t.Errorf("the user's own key = %d, want 200", code)
	}
	if !strings.Contains(f.logs.String(), "users/dave") {
		t.Errorf("nothing was logged about dave:\n%s", f.logs)
	}
}

// A store seeded by a version that kept no record does not say whether what is
// missing from it was removed, so nothing is put back.
func TestSeedOnAStoreWithoutARecord(t *testing.T) {
	f := newSeed(t)
	srv := f.start(t)
	admin(t, srv, "DELETE", "/organizations/acme/clients/web", "")
	admin(t, srv, "DELETE", "/users/mallory", "")
	stopServer(t, srv)
	forgetSeeded(t, f.opts.DB)

	f.logs.Reset()
	for i := range 2 {
		srv = f.start(t)
		wantCodes(t, "without a record", f.codes(t, srv), map[string]int{"mallory": 401, "web": 401, "alice": 200, "carol login": 200})
		if got := strings.Contains(f.logs.String(), "organizations/acme/clients/web,") || strings.Contains(f.logs.String(), "organizations/acme/clients/web\""); got != (i == 0) {
			t.Errorf("start %d: warned of the missing client: %v\n%s", i, got, f.logs)
		}
		f.logs.Reset()
		stopServer(t, srv)
	}
}

// A first start that fails on a broken file goes on from there once it is mended.
func TestSeedResumesAfterAFailedStart(t *testing.T) {
	f := newSeed(t)
	broken := filepath.Join(f.dir, "state/organizations/acme/groups/zz.json")
	if err := os.WriteFile(broken, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(f.opts); err == nil {
		t.Fatal("a broken file was accepted")
	}
	if err := os.Remove(broken); err != nil {
		t.Fatal(err)
	}
	srv := f.start(t)
	defer stopServer(t, srv)
	wantCodes(t, "mended", f.codes(t, srv), map[string]int{"mallory": 200, "mallory admin": 200, "alice": 200, "web": 200, "carol login": 200})
}

// forgetSeeded makes the database look as an older version left it.
func forgetSeeded(t *testing.T, db string) {
	t.Helper()
	b, err := sqlite.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := b.Keys(t.Context(), "", "seeded")
	if err != nil || len(keys) == 0 {
		t.Fatalf("keys = %q, %v; the record is not where this test looks", keys, err)
	}
	for _, k := range keys {
		if _, _, err := b.Delete(t.Context(), "", "seeded", k); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
}
