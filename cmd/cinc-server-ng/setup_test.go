package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/auth"
	"github.com/cinc-project/cinc-server-ng/server"
)

// setupFixture is a packaged server as setup finds it: no organizations, TLS
// with a self-signed certificate, and pivotal's key in a file.
type setupFixture struct {
	t                  *testing.T
	srv                *server.Server
	cert, pivotal, dir string
	addr               string
	env                setupEnv
	prompts            int
}

func newSetupFixture(t *testing.T) *setupFixture {
	t.Helper()
	conf := t.TempDir()
	cert, key := writeCert(t, conf, "chef.example.com")
	srv, err := server.New(server.Options{Orgs: []string{}, EnforceACL: true, TLSCertFile: cert, TLSKeyFile: key})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Stop(context.Background()) })
	f := &setupFixture{t: t, srv: srv, cert: cert, pivotal: filepath.Join(conf, "pivotal.pem"), dir: t.TempDir(), addr: strings.TrimPrefix(srv.URL(), "https://")}
	if err := os.WriteFile(f.pivotal, srv.AdminKey(), 0o600); err != nil {
		t.Fatal(err)
	}
	f.env = setupEnv{
		stdin:     strings.NewReader(""),
		sudoUser:  "ops",
		keyOwners: []int{os.Getuid()},
		chown:     func(*os.File) error { return nil },
		password:  func(string) (string, error) { f.prompts++; return "correct horse", nil },
	}
	return f
}

func (f *setupFixture) args(extra ...string) []string {
	return append([]string{"--org", "myorg", "--user", "alice", "--email", "alice@example.com",
		"--addr", f.addr, "--tls-cert", f.cert, "--admin-key", f.pivotal, "--key-dir", f.dir}, extra...)
}

func (f *setupFixture) run(extra ...string) (string, error) {
	var out bytes.Buffer
	err := runSetup(f.args(extra...), &out, f.env)
	return out.String(), err
}

func (f *setupFixture) key(name string) *rsa.PrivateKey {
	f.t.Helper()
	raw, err := os.ReadFile(filepath.Join(f.dir, name))
	if err != nil {
		f.t.Fatal(err)
	}
	key, err := auth.ParsePrivateKey(raw)
	if err != nil {
		f.t.Fatal(err)
	}
	return key
}

// status makes a signed request the way any client would.
func (f *setupFixture) status(as string, key *rsa.PrivateKey, method, path, body string) (int, []byte) {
	f.t.Helper()
	c, err := newSetupClient(strings.TrimPrefix(f.srv.URL(), "https://"), f.cert)
	if err != nil {
		f.t.Fatal(err)
	}
	var b any
	if body != "" {
		b = json.RawMessage(body)
	}
	code, raw, err := c.do(as, key, method, path, b)
	if err != nil {
		f.t.Fatal(err)
	}
	return code, raw
}

func TestSetupCreatesAWorkingAdmin(t *testing.T) {
	f := newSetupFixture(t)
	out, err := f.run()
	if err != nil {
		t.Fatalf("setup: %v\n%s", err, out)
	}
	alice := f.key("alice.pem")
	for _, tc := range []struct{ method, path, body string }{
		{"GET", "/organizations/myorg/clients", ""},
		{"GET", "/organizations/myorg/nodes", ""},
		{"POST", "/organizations/myorg/clients", `{"name":"node1","create_key":true}`}, // an org admin
		{"POST", "/organizations", `{"name":"second","full_name":"Second"}`},           // a server admin
	} {
		if code, body := f.status("alice", alice, tc.method, tc.path, tc.body); code/100 != 2 {
			t.Errorf("alice: %s %s = %d %s", tc.method, tc.path, code, body)
		}
	}
	if code, body := f.status("myorg-validator", f.key("myorg-validator.pem"), "POST", "/organizations/myorg/clients", `{"name":"node2","create_key":true}`); code != 201 {
		t.Errorf("validator registering a node = %d %s", code, body)
	}
	for _, name := range []string{"alice.pem", "myorg-validator.pem"} {
		fi, err := os.Stat(filepath.Join(f.dir, name))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v, want mode 0600", name, fi, err)
		}
	}
}

// What it prints is all the user has to go on, on another machine.
func TestSetupPrintsTheWorkstationSteps(t *testing.T) {
	f := newSetupFixture(t)
	out, err := f.run("--url", "https://chef.example.com")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(f.cert)
	block, _ := pem.Decode(raw)
	sum := sha256.Sum256(block.Bytes)
	for _, want := range []string{
		fingerprint(sum),
		"scp ops@chef.example.com:" + filepath.Join(f.dir, "alice.pem") + " ~/.cinc/alice.pem",
		"--server-url https://chef.example.com/organizations/myorg",
		"--client-name alice --client-key ~/.cinc/alice.pem",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "PRIVATE KEY") || strings.Contains(out, "correct horse") {
		t.Errorf("output holds a secret:\n%s", out)
	}
}

func TestSetupAgainChangesNothing(t *testing.T) {
	f := newSetupFixture(t)
	if _, err := f.run(); err != nil {
		t.Fatal(err)
	}
	read := func(n string) string { b, _ := os.ReadFile(filepath.Join(f.dir, n)); return string(b) }
	alice, validator := read("alice.pem"), read("myorg-validator.pem")
	out, err := f.run()
	if err != nil {
		t.Fatalf("second run: %v", err)
	}
	if read("alice.pem") != alice || read("myorg-validator.pem") != validator {
		t.Error("the second run replaced a key")
	}
	if f.prompts != 1 {
		t.Errorf("asked for a password %d times, want only for the new user", f.prompts)
	}
	if !strings.Contains(out, "already") || !strings.Contains(out, "cinc config create") {
		t.Errorf("second run should say what exists and repeat the steps:\n%s", out)
	}
}

// setup does not take over a user it cannot show it created.
func TestSetupRefusesAUserWhoseKeyIsNotHere(t *testing.T) {
	f := newSetupFixture(t)
	if _, err := f.run(); err != nil {
		t.Fatal(err)
	}
	f.dir = t.TempDir()
	_, err := f.run("--org", "other")
	if err == nil || !strings.Contains(err.Error(), "alice") || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("err = %v", err)
	}
	pivotal, _ := auth.ParsePrivateKey(f.srv.AdminKey())
	if code, _ := f.status("pivotal", pivotal, "GET", "/organizations/other", ""); code != 404 {
		t.Errorf("a refused setup created the organization (%d)", code)
	}
	// Someone else's key under the right name is no better.
	other, _ := auth.GenerateKey()
	os.WriteFile(filepath.Join(f.dir, "alice.pem"), auth.EncodePrivateKeyPEM(other), 0o600)
	if _, err := f.run("--org", "other"); err == nil || !strings.Contains(err.Error(), "alice.pem") {
		t.Errorf("wrong key: err = %v", err)
	}
}

// Everything checkable is checked before the server is changed.
func TestSetupChecksBeforeChangingAnything(t *testing.T) {
	for name, tc := range map[string]struct {
		args    []string
		prepare func(*setupFixture)
		want    string
	}{
		"bad org name":         {args: []string{"--org", "../evil"}, want: "--org"},
		"bad user name":        {args: []string{"--user", "../evil"}, want: "ser name"},
		"bad email":            {args: []string{"--email", "nope"}, want: "email"},
		"missing key dir":      {args: []string{"--key-dir", "/nonexistent/dir"}, want: "/nonexistent/dir"},
		"same file twice":      {args: []string{"--user", "myorg-validator"}, want: "myorg-validator.pem"},
		"short password":       {prepare: func(f *setupFixture) { f.env.password = func(string) (string, error) { return "abc", nil } }, want: "6 characters"},
		"interrupted password": {prepare: func(f *setupFixture) { f.env.password = func(string) (string, error) { return "", errors.New("gone") } }, want: "gone"},
		"validator file taken": {prepare: func(f *setupFixture) {
			os.WriteFile(filepath.Join(f.dir, "myorg-validator.pem"), []byte("mine"), 0o600)
		}, want: "myorg-validator.pem"},
		"no such admin key": {args: []string{"--admin-key", "/nonexistent.pem"}, want: "/nonexistent.pem"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSetupFixture(t)
			if tc.prepare != nil {
				tc.prepare(f)
			}
			before, _ := os.ReadDir(f.dir)
			_, err := f.run(tc.args...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to mention %q", err, tc.want)
			}
			pivotal, _ := auth.ParsePrivateKey(f.srv.AdminKey())
			if _, body := f.status("pivotal", pivotal, "GET", "/users", ""); strings.Contains(string(body), "alice") {
				t.Error("the user was created")
			}
			if _, body := f.status("pivotal", pivotal, "GET", "/organizations", ""); strings.TrimSpace(string(body)) != "{}" {
				t.Errorf("an organization was created: %s", body)
			}
			if after, _ := os.ReadDir(f.dir); len(after) != len(before) {
				t.Errorf("left files behind: %v", after)
			}
		})
	}
}

// failing is f behind a proxy that fails one request, to stop setup part way.
func (f *setupFixture) failing(method, path string) *setupFixture {
	f.t.Helper()
	c, err := newSetupClient(strings.TrimPrefix(f.srv.URL(), "https://"), f.cert)
	if err != nil {
		f.t.Fatal(err)
	}
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == method && r.URL.Path == path {
			w.WriteHeader(500)
			io.WriteString(w, `{"error":["broken on purpose"]}`)
			return
		}
		out, _ := http.NewRequest(r.Method, f.srv.URL()+r.URL.EscapedPath(), r.Body)
		out.Header = r.Header
		resp, err := c.http.Do(out)
		if err != nil {
			w.WriteHeader(502)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body)
	}))
	f.t.Cleanup(proxy.Close)
	g := *f
	g.cert = ""
	g.addr = strings.TrimPrefix(proxy.URL, "http://")
	return &g
}

func TestSetupResumesAfterEachPartialFailure(t *testing.T) {
	for _, step := range []struct{ method, path string }{
		{"POST", "/users"},
		{"POST", "/organizations"},
		{"POST", "/organizations/myorg/users"},
		{"PUT", "/organizations/myorg/groups/admins"},
		{"PUT", "/_cinc/server_admins/alice"},
	} {
		t.Run(step.method+step.path, func(t *testing.T) {
			f := newSetupFixture(t)
			_, err := f.failing(step.method, step.path).run()
			if err == nil || !strings.Contains(err.Error(), "broken on purpose") || !strings.Contains(err.Error(), "again") {
				t.Fatalf("err = %v, want the cause and that setup can be run again", err)
			}
			if out, err := f.run(); err != nil {
				t.Fatalf("resume: %v\n%s", err, out)
			}
			if code, body := f.status("alice", f.key("alice.pem"), "POST", "/organizations/myorg/clients", `{"name":"n","create_key":true}`); code != 201 {
				t.Errorf("alice is not an admin after resuming: %d %s", code, body)
			}
			f.key("myorg-validator.pem")
		})
	}
}

// Plain HTTP would carry the password, so it is only for loopback, where a
// proxy on this host terminates TLS.
func TestSetupRefusesPlainHTTPToAnotherHost(t *testing.T) {
	f := newSetupFixture(t)
	_, err := f.run("--tls-cert", "", "--addr", "192.0.2.1:80")
	if err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("err = %v", err)
	}
}

// The certificate is checked against the file, not against a CA or a name.
func TestSetupRefusesAnotherCertificate(t *testing.T) {
	f := newSetupFixture(t)
	f.cert, _ = writeCert(t, t.TempDir(), "impostor.example.com")
	if _, err := f.run(); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("err = %v", err)
	}
}

func TestSetupPasswordFile(t *testing.T) {
	f := newSetupFixture(t)
	f.env.stdin = strings.NewReader("from stdin\n")
	if _, err := f.run("--password-file", "-"); err != nil {
		t.Fatal(err)
	}
	if f.prompts != 0 {
		t.Error("prompted despite --password-file")
	}
}

func TestSetupSaysWhatIsMissing(t *testing.T) {
	var out bytes.Buffer
	err := runSetup([]string{"--org", "myorg"}, &out, setupEnv{})
	if err == nil || !strings.Contains(err.Error(), "--user") {
		t.Fatalf("err = %v", err)
	}
	if err := runSetup([]string{"--help"}, &out, setupEnv{}); err != nil || !strings.Contains(out.String(), "-org") {
		t.Errorf("--help: %v\n%s", err, out.String())
	}
}

func TestSetupServerNotRunning(t *testing.T) {
	f := newSetupFixture(t)
	start := time.Now()
	_, err := f.run("--addr", "127.0.0.1:1")
	if err == nil || !strings.Contains(err.Error(), "--addr") || time.Since(start) > 10*time.Second {
		t.Fatalf("err = %v after %s", err, time.Since(start))
	}
}

func TestShellQuote(t *testing.T) {
	for in, want := range map[string]string{"/home/ops/alice.pem": "/home/ops/alice.pem", "/a b/x": "'/a b/x'", "it's": `'it'\''s'`} {
		if got := shellQuote(in); got != want {
			t.Errorf("%q = %s, want %s", in, got, want)
		}
	}
}

func TestAskTwice(t *testing.T) {
	for in, want := range map[string]string{"secret one\nsecret one\n": "secret one", "a\nb\n": "", "only\n": ""} {
		got, err := askTwice(bufio.NewReader(strings.NewReader(in)), io.Discard, "Password")
		if got != want || (err == nil) != (want != "") {
			t.Errorf("%q = %q, %v", in, got, err)
		}
	}
}

// "systemctl enable --now" returns before the server listens or has written
// the superuser's key.
func TestSetupWaitsForAServerThatIsStarting(t *testing.T) {
	f := newSetupFixture(t)
	target, _ := url.Parse(f.srv.URL())
	c, err := newSetupClient(target.Host, f.cert)
	if err != nil {
		t.Fatal(err)
	}
	var polls atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/_status" {
			switch polls.Add(1) {
			case 1, 2:
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			case 3:
				os.WriteFile(f.pivotal, f.srv.AdminKey(), 0o600)
			}
		}
		(&httputil.ReverseProxy{Transport: c.http.Transport, Rewrite: func(p *httputil.ProxyRequest) { p.SetURL(target) }}).ServeHTTP(w, r)
	}))
	defer proxy.Close()
	os.Remove(f.pivotal)
	f.cert, f.addr, f.env.wait = "", strings.TrimPrefix(proxy.URL, "http://"), 10*time.Second
	if out, err := f.run(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// Whoever can write to the key directory could leave a key of their own there,
// to have it become the new admin's.
func TestSetupRefusesAPlantedKey(t *testing.T) {
	plant := func(t *testing.T, path string, mode os.FileMode) {
		t.Helper()
		key, err := auth.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, auth.EncodePrivateKeyPEM(key), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	for name, tc := range map[string]struct {
		prepare func(t *testing.T, f *setupFixture, path string)
		want    string
	}{
		"another owner": {func(t *testing.T, f *setupFixture, path string) {
			plant(t, path, 0o600)
			f.env.keyOwners = []int{os.Getuid() + 1}
		}, "belongs to another user"},
		"readable by others": {func(t *testing.T, f *setupFixture, path string) { plant(t, path, 0o644) }, "others"},
		"writable by group":  {func(t *testing.T, f *setupFixture, path string) { plant(t, path, 0o620) }, "others"},
		"symbolic link": {func(t *testing.T, f *setupFixture, path string) {
			target := filepath.Join(t.TempDir(), "k.pem")
			plant(t, target, 0o600)
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		}, "not a regular file"},
		"dangling link": {func(t *testing.T, f *setupFixture, path string) {
			if err := os.Symlink(filepath.Join(t.TempDir(), "none"), path); err != nil {
				t.Fatal(err)
			}
		}, "not a regular file"},
		"directory": {func(t *testing.T, f *setupFixture, path string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}, "not a regular file"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSetupFixture(t)
			tc.prepare(t, f, filepath.Join(f.dir, "alice.pem"))
			_, err := f.run()
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "--key-dir") {
				t.Errorf("err = %v, want %q and what to do about it", err, tc.want)
			}
			pivotal, _ := auth.ParsePrivateKey(f.srv.AdminKey())
			if code, _ := f.status("pivotal", pivotal, "GET", "/users/alice", ""); code != 404 {
				t.Errorf("GET /users/alice = %d, want no such user", code)
			}
		})
	}
}

// The same goes for the key that shows an existing user to be setup's own.
func TestSetupRefusesAnUnsafeKeyOfAnExistingUser(t *testing.T) {
	f := newSetupFixture(t)
	if _, err := f.run(); err != nil {
		t.Fatal(err)
	}
	f.env.keyOwners = []int{os.Getuid() + 1}
	if _, err := f.run("--org", "other"); err == nil || !strings.Contains(err.Error(), "belongs to another user") {
		t.Errorf("err = %v", err)
	}
}

func TestSetupSaysWhenItReusesAKey(t *testing.T) {
	f := newSetupFixture(t)
	key, _ := auth.GenerateKey()
	path := filepath.Join(f.dir, "alice.pem")
	os.WriteFile(path, auth.EncodePrivateKeyPEM(key), 0o600)
	out, err := f.run()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "existing key "+path) {
		t.Errorf("output does not mention the reused key:\n%s", out)
	}
	if code, _ := f.status("alice", key, "GET", "/organizations/myorg/nodes", ""); code != 200 {
		t.Errorf("alice with the reused key = %d", code)
	}
}

// Neither key is written through a link or over a file.
func TestSetupDoesNotWriteThroughALink(t *testing.T) {
	f := newSetupFixture(t)
	target := filepath.Join(t.TempDir(), "victim")
	os.WriteFile(target, nil, 0o600)
	os.Symlink(target, filepath.Join(f.dir, "myorg-validator.pem"))
	if _, err := f.run(); err == nil || !strings.Contains(err.Error(), "myorg-validator.pem") {
		t.Errorf("err = %v", err)
	}
	s := &setup{env: f.env}
	link := filepath.Join(f.dir, "bob.pem")
	os.Symlink(target, link)
	if err := s.saveKey(link, []byte("key")); err == nil {
		t.Error("saveKey followed a link")
	}
	if raw, err := os.ReadFile(target); err != nil || len(raw) != 0 {
		t.Errorf("target = %q, %v", raw, err)
	}
	if _, err := os.Lstat(link); err != nil {
		t.Errorf("saveKey removed a file that is not its own: %v", err)
	}
}
