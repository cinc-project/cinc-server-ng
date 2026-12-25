package main

import (
	"bytes"
	"cmp"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/api"
	"github.com/cinc-project/cinc-server-ng/internal/auth"
)

const setupUsage = `usage: sudo cinc-server-ng setup --org <name> --user <name> --email <address>

Creates the first organization and a user to manage it, on the server this runs
on. The user becomes an admin of the organization and may create users and
organizations. The user's private key and the organization's validator key are
written to the current directory; the superuser's key stays where it is.

Run again after a failure, it carries on from where it stopped.
`

const superuser = "pivotal"

// setupEnv is what setup takes from its process, so that tests can replace it.
type setupEnv struct {
	stdin     io.Reader
	sudoUser  string               // who called sudo, or ""
	keyOwners []int                // whose key files to trust, by user ID
	chown     func(*os.File) error // gives a key file to that user
	password  func(prompt string) (string, error)
	wait      time.Duration // for a server that is still starting
}

func setupCommand(args []string, out io.Writer) error {
	return runSetup(args, out, setupEnv{
		stdin:     os.Stdin,
		sudoUser:  os.Getenv("SUDO_USER"),
		keyOwners: keyOwners(),
		chown:     chownToSudoUser,
		password:  promptPassword,
		wait:      15 * time.Second,
	})
}

// chownToSudoUser gives f to the user who called sudo, who has to copy it to
// another machine. Through the open file, so a path swapped meanwhile is safe.
func chownToSudoUser(f *os.File) error {
	uid, uidErr := strconv.Atoi(os.Getenv("SUDO_UID"))
	gid, gidErr := strconv.Atoi(os.Getenv("SUDO_GID"))
	if os.Geteuid() != 0 || uidErr != nil || gidErr != nil {
		return nil
	}
	return f.Chown(uid, gid)
}

// setup is one run of the command.
type setup struct {
	org, fullName, user, email string
	adminKey                   *rsa.PrivateKey
	client                     *setupClient
	env                        setupEnv
	out                        io.Writer
}

func runSetup(args []string, out io.Writer, env setupEnv) error {
	fset := flag.NewFlagSet("cinc-server-ng setup", flag.ContinueOnError)
	fset.SetOutput(out)
	org := fset.String("org", "", "short name of the organization, used in its URL")
	fullName := fset.String("org-full-name", "", "full name of the organization (default: the short name)")
	user := fset.String("user", "", "name of the user")
	email := fset.String("email", "", "email address of the user (default \"<user>@localhost.localdomain\")")
	passwordFile := fset.String("password-file", "", "file holding the user's password, for the web console, or - for standard input (default: ask for it)")
	keyDir := fset.String("key-dir", ".", "directory for the user's and the validator's private keys")
	addr := fset.String("addr", "127.0.0.1:443", "address of the running server (host:port)")
	cert := fset.String("tls-cert", "/etc/cinc-server-ng/tls/server.crt", "the server's certificate; empty if it serves plain HTTP to a proxy on this host")
	adminKeyFile := fset.String("admin-key", "/etc/cinc-server-ng/keys/pivotal.pem", "the superuser's private key")
	publicURL := fset.String("url", "", "URL that workstations and nodes reach the server at (default: from the certificate)")
	fset.Usage = func() {
		fmt.Fprintln(out, setupUsage+"\nflags:")
		fset.PrintDefaults()
	}
	if err := fset.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	if fset.NArg() > 0 {
		return fmt.Errorf("setup: unexpected argument %q", fset.Arg(0))
	}
	for _, f := range []struct{ name, value string }{{"--org", *org}, {"--user", *user}} {
		if f.value == "" {
			return fmt.Errorf("setup: %s is required, for example:\n  sudo cinc-server-ng setup --org myorg --user alice --email alice@example.com", f.name)
		}
	}
	s := &setup{org: *org, fullName: cmp.Or(*fullName, *org), user: *user, email: *email, env: env, out: out}

	// The names become file names below, so they are checked first.
	if why := api.ValidateOrganization(s.org, s.fullName); why != "" {
		return fmt.Errorf("setup: --org %q: %s", s.org, why)
	}
	if s.user == superuser {
		return fmt.Errorf("setup: %q is the superuser; choose another --user", superuser)
	}
	if err := s.checkUser("placeholder"); err != nil {
		return fmt.Errorf("setup: %w", err)
	}
	dir, err := filepath.Abs(*keyDir)
	if err != nil {
		return fmt.Errorf("setup: --key-dir: %w", err)
	}
	if fi, err := os.Stat(dir); err != nil {
		return fmt.Errorf("setup: --key-dir: %w", err)
	} else if !fi.IsDir() {
		return fmt.Errorf("setup: --key-dir %s is not a directory", dir)
	}
	userFile, validatorFile := filepath.Join(dir, s.user+".pem"), filepath.Join(dir, s.org+"-validator.pem")
	if userFile == validatorFile {
		return fmt.Errorf("setup: the user's key and the validator's would both be %s; choose another --user", userFile)
	}
	if s.client, err = newSetupClient(*addr, *cert); err != nil {
		return fmt.Errorf("setup: %w", err)
	}
	base, err := s.client.publicURL(*publicURL)
	if err != nil {
		return fmt.Errorf("setup: %w", err)
	}
	// "systemctl enable --now" returns before the server listens, and the first
	// start writes the superuser's key only shortly before that.
	if err := s.client.waitUp(env.wait); err != nil {
		return fmt.Errorf("setup: %w", err)
	}
	if s.adminKey, err = readPrivateKey(*adminKeyFile); errors.Is(err, fs.ErrPermission) {
		return fmt.Errorf("setup: %w; run it with sudo", err)
	} else if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("setup: %w; name the file with --admin-key", err)
	} else if err != nil {
		return fmt.Errorf("setup: %w", err)
	}

	if err := s.apply(userFile, validatorFile, *passwordFile); err != nil {
		return fmt.Errorf("setup: %w", err)
	}
	s.printNextSteps(base, userFile, validatorFile)
	return nil
}

func (s *setup) newUser(password string) api.BootstrapUser {
	return api.BootstrapUser{Name: s.user, Email: cmp.Or(s.email, api.DefaultBootstrapEmail(s.user)), Password: password}
}

// checkUser reports why the server would refuse the user.
func (s *setup) checkUser(password string) error {
	if err := s.newUser(password).Validate(); err != nil {
		return errors.New(strings.TrimPrefix(err.Error(), "bootstrap "))
	}
	return nil
}

// apply does the work: first everything that can fail without changing the
// server, then the changes, each of which a later run can find done.
func (s *setup) apply(userFile, validatorFile, passwordFile string) error {
	orgExists, err := s.exists("/organizations/" + s.org)
	if err != nil {
		return err
	}
	userExists, err := s.exists("/users/" + s.user)
	if err != nil {
		return err
	}

	// The user's key is on disk before the user exists, so that it cannot be
	// lost, and having it is how a later run knows the user is its own.
	key, err := s.readOwnKey(userFile)
	haveKey := err == nil
	switch {
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("%w; move it away, or choose another --user or --key-dir", err)
	case userExists && !haveKey:
		return fmt.Errorf("the user %q already exists, and its key is not at %s, so it may be someone else's; choose another --user, or run this where the key is", s.user, userFile)
	case userExists:
		if code, _, err := s.client.do(s.user, key, "GET", "/users/"+s.user, nil); err != nil {
			return err
		} else if code != http.StatusOK {
			return fmt.Errorf("the user %q already exists, and %s is not its key; choose another --user, or run this where the key is", s.user, userFile)
		}
	}
	password := ""
	if !userExists {
		if password, err = s.readPassword(passwordFile); err != nil {
			return err
		}
		if err := s.checkUser(password); err != nil {
			return err
		}
	}
	var validator *os.File
	if !orgExists {
		if validator, err = s.createKeyFile(validatorFile); err != nil {
			return fmt.Errorf("%w; it would hold the key of the new organization: move it away or choose another --key-dir", err)
		}
		defer func() {
			fi, err := validator.Stat()
			empty := err == nil && fi.Size() == 0
			_ = validator.Close()
			if empty {
				_ = os.Remove(validatorFile)
			}
		}()
	}
	if !haveKey {
		if key, err = auth.GenerateKey(); err != nil {
			return err
		}
		if err := s.saveKey(userFile, auth.EncodePrivateKeyPEM(key)); err != nil {
			return err
		}
	}

	if haveKey && !userExists {
		s.say("using the existing key %s for %s", userFile, s.user)
	}

	again := func(err error) error {
		return fmt.Errorf("%w\nwhat was done so far is kept; run the same command again to carry on", err)
	}
	if userExists {
		s.say("user %s already exists", s.user)
	} else {
		if refused, err := s.createUser(key, password); err != nil {
			if refused && !haveKey {
				_ = os.Remove(userFile) // it is nobody's key
			}
			return again(err)
		}
		s.say("created user %s", s.user)
	}
	if orgExists {
		s.say("organization %s already exists", s.org)
	} else {
		if err := s.createOrg(validator); err != nil {
			return again(err)
		}
		s.say("created organization %s", s.org)
	}
	if err := s.grant(); err != nil {
		return again(err)
	}
	s.say("%s is an admin of %s, and may create users and organizations", s.user, s.org)
	return nil
}

func (s *setup) say(format string, a ...any) { fmt.Fprintf(s.out, format+"\n", a...) }

func (s *setup) readPassword(file string) (string, error) {
	switch file {
	case "":
		return s.env.password(fmt.Sprintf("Password for %s, for the web console", s.user))
	case "-":
		raw, err := io.ReadAll(io.LimitReader(s.env.stdin, 1<<16))
		if err != nil {
			return "", fmt.Errorf("read the password: %w", err)
		}
		return trimNewline(string(raw)), nil
	}
	p, err := readPasswordFile(file)
	if err != nil {
		return "", fmt.Errorf("--password-file: %w", err)
	}
	return p, nil
}

// createKeyFile creates path, which must not exist, for a private key. O_EXCL
// also refuses a symbolic link: the directory may be another user's than root.
func (s *setup) createKeyFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if err := s.env.chown(f); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, err
	}
	return f, nil
}

func (s *setup) saveKey(path string, key []byte) error {
	f, err := s.createKeyFile(path)
	if err != nil {
		return err
	}
	_, err = f.Write(key)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

func (s *setup) exists(path string) (bool, error) {
	code, body, err := s.client.do(superuser, s.adminKey, "GET", path, nil)
	switch {
	case err != nil:
		return false, err
	case code == http.StatusOK:
		return true, nil
	case code == http.StatusNotFound:
		return false, nil
	case code == http.StatusUnauthorized:
		return false, fmt.Errorf("the server does not accept the superuser's key: %s; if it was replaced through the API, name the new one with --admin-key", serverSaid(code, body))
	}
	return false, fmt.Errorf("GET %s: %s", path, serverSaid(code, body))
}

// createUser reports refused if the server certainly did not create the user.
func (s *setup) createUser(key *rsa.PrivateKey, password string) (refused bool, err error) {
	pub, err := auth.EncodePublicKeyPEM(&key.PublicKey)
	if err != nil {
		return true, err
	}
	u := s.newUser(password)
	code, body, err := s.client.do(superuser, s.adminKey, "POST", "/users", map[string]any{
		"name": u.Name, "display_name": u.Name, "email": u.Email, "password": u.Password, "public_key": string(pub),
	})
	if err != nil {
		return false, err
	}
	if code != http.StatusCreated {
		return code/100 == 4, fmt.Errorf("could not create user %s: %s", s.user, serverSaid(code, body))
	}
	return false, nil
}

func (s *setup) createOrg(validator *os.File) error {
	code, body, err := s.client.do(superuser, s.adminKey, "POST", "/organizations", map[string]any{"name": s.org, "full_name": s.fullName})
	if err != nil {
		return err
	}
	if code != http.StatusCreated {
		return fmt.Errorf("could not create organization %s: %s", s.org, serverSaid(code, body))
	}
	var created struct {
		PrivateKey string `json:"private_key"`
	}
	if err := json.Unmarshal(body, &created); err != nil || created.PrivateKey == "" {
		return fmt.Errorf("created organization %s, but the server sent no validator key", s.org)
	}
	if _, err := io.WriteString(validator, created.PrivateKey); err != nil {
		return fmt.Errorf("created organization %s, but could not save its validator key: %w", s.org, err)
	}
	return nil
}

// grant makes the user a member and admin of the organization, and a server
// admin. Each step may have been done by an earlier run.
func (s *setup) grant() error {
	code, body, err := s.client.do(superuser, s.adminKey, "POST", "/organizations/"+s.org+"/users", map[string]any{"username": s.user})
	if err != nil {
		return err
	}
	if code != http.StatusCreated && code != http.StatusConflict {
		return fmt.Errorf("could not add %s to %s: %s", s.user, s.org, serverSaid(code, body))
	}

	path := "/organizations/" + s.org + "/groups/admins"
	code, body, err = s.client.do(superuser, s.adminKey, "GET", path, nil)
	if err != nil {
		return err
	}
	var admins struct{ Users, Clients, Groups []string }
	if code != http.StatusOK {
		return fmt.Errorf("could not read the admins of %s: %s", s.org, serverSaid(code, body))
	}
	if err := json.Unmarshal(body, &admins); err != nil {
		return fmt.Errorf("could not read the admins of %s: %w", s.org, err)
	}
	if !slices.Contains(admins.Users, s.user) {
		code, body, err = s.client.do(superuser, s.adminKey, "PUT", path, map[string]any{
			"groupname": "admins",
			"actors": map[string]any{
				"users":   append(admins.Users, s.user),
				"clients": append([]string{}, admins.Clients...),
				"groups":  append([]string{}, admins.Groups...),
			},
		})
		if err != nil {
			return err
		}
		if code != http.StatusOK {
			return fmt.Errorf("could not make %s an admin of %s: %s", s.user, s.org, serverSaid(code, body))
		}
	}

	code, body, err = s.client.do(superuser, s.adminKey, "PUT", "/_cinc/server_admins/"+s.user, nil)
	if err != nil {
		return err
	}
	if code != http.StatusCreated && code != http.StatusOK {
		return fmt.Errorf("could not make %s a server admin: %s", s.user, serverSaid(code, body))
	}
	return nil
}

func (s *setup) printNextSteps(base *url.URL, userFile, validatorFile string) {
	login := base.Hostname()
	if s.env.sudoUser != "" {
		login = s.env.sudoUser + "@" + login
	}
	fmt.Fprintf(s.out, "\nPrivate keys, which the server cannot show again:\n  %s  signs in as %s\n", userFile, s.user)
	if _, err := os.Stat(validatorFile); err == nil {
		fmt.Fprintf(s.out, "  %s  registers nodes set up by hand; bootstrap does not need it\n", validatorFile)
	} else {
		fmt.Fprintf(s.out, "The key of %s-validator is not in this directory. If it is lost, and you need it, replace it:\n  cinc client reregister %s-validator --key-file %s-validator.pem\n", s.org, s.org, s.org)
	}
	fmt.Fprintf(s.out, `
On your workstation, with the cinc command line installed:

  mkdir -p ~/.cinc
  scp %s ~/.cinc/%s.pem
  cinc config create \
    --server-url %s/organizations/%s \
    --client-name %s --client-key ~/.cinc/%s.pem
`, shellQuote(login+":"+userFile), s.user, base, s.org, s.user, s.user)
	if s.client.leaf != nil {
		fmt.Fprintf(s.out, `
If it asks whether to trust the certificate, answer yes only if it shows this
SHA256 fingerprint:

  %s
`, fingerprint(sha256.Sum256(s.client.leaf.Raw)))
	}
	fmt.Fprintf(s.out, "\nThen delete the copy here:\n\n  rm %s\n", shellQuote(userFile))
}

// setupClient makes signed requests to the server on this host.
type setupClient struct {
	base, addr string
	http       *http.Client
	leaf       *x509.Certificate // nil over plain HTTP
}

var errOtherCertificate = errors.New("it presented another certificate than the one in the file")

// newSetupClient returns a client for the server at addr. It accepts only the
// certificate in certFile, whoever issued it, and verifies it by a name of its
// own rather than by addr: a loopback address is not in most certificates.
func newSetupClient(addr, certFile string) (*setupClient, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("--addr: %w", err)
	}
	// No proxy: this is a connection to the same host.
	transport := &http.Transport{}
	c := &setupClient{base: "https://" + addr, addr: addr, http: &http.Client{
		Timeout:       time.Minute,
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	if certFile == "" {
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return nil, fmt.Errorf("--addr %s: without --tls-cert the password would be sent in the clear, so only a loopback address is allowed", addr)
		}
		c.base = "http://" + addr
		return c, nil
	}
	raw, err := os.ReadFile(certFile)
	if errors.Is(err, fs.ErrPermission) {
		return nil, fmt.Errorf("--tls-cert: %w; run it with sudo", err)
	} else if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("--tls-cert: %w; the first start of the server creates it: sudo systemctl enable --now cinc-server-ng", err)
	} else if err != nil {
		return nil, fmt.Errorf("--tls-cert: %w", err)
	}
	block, _ := pem.Decode(raw) // the server's own comes first, before any intermediates
	if block == nil {
		return nil, fmt.Errorf("--tls-cert: no certificate in %s", certFile)
	}
	if c.leaf, err = x509.ParseCertificate(block.Bytes); err != nil {
		return nil, fmt.Errorf("--tls-cert %s: %w", certFile, err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(c.leaf)
	serverName, err := certificateName(c.leaf, roots)
	if err != nil {
		return nil, fmt.Errorf("--tls-cert %s: %w", certFile, err)
	}
	transport.TLSClientConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    roots,
		ServerName: serverName,
		// If the certificate is itself a CA, RootCAs also allows what it issued.
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || !bytes.Equal(cs.PeerCertificates[0].Raw, c.leaf.Raw) {
				return errOtherCertificate
			}
			return nil
		},
	}
	return c, nil
}

// certificateName returns a name that leaf is valid for, to verify it by: it
// rarely has the loopback address that setup connects to.
func certificateName(leaf *x509.Certificate, roots *x509.CertPool) (string, error) {
	var names []string
	for _, name := range leaf.DNSNames {
		names = append(names, strings.Replace(name, "*", "setup", 1))
	}
	for _, ip := range leaf.IPAddresses {
		names = append(names, ip.String())
	}
	err := errors.New("the certificate has no subject alternative name, so clients will refuse it; replace it with one that names this server")
	for _, name := range names {
		if _, err = leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: name}); err == nil {
			return name, nil
		}
	}
	return "", err
}

// isOtherCertificate reports whether a request failed because the server
// presented another certificate. The one in the file was verified beforehand,
// so any that fails verification is another.
func isOtherCertificate(err error) bool {
	_, invalid := errors.AsType[*tls.CertificateVerificationError](err)
	return invalid || errors.Is(err, errOtherCertificate)
}

// publicURL is where other machines reach the server: given, or worked out
// from the certificate, whose first name is the one it was made for.
func (c *setupClient) publicURL(given string) (*url.URL, error) {
	if given != "" {
		u, err := url.Parse(given)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.User != nil {
			return nil, fmt.Errorf("--url %q must be scheme://host[:port]", given)
		}
		return &url.URL{Scheme: u.Scheme, Host: u.Host}, nil
	}
	host, err := os.Hostname()
	if err != nil {
		return nil, err
	}
	_, port, _ := net.SplitHostPort(c.addr)
	if c.leaf == nil {
		port = "443" // a proxy's, which is not known here
	} else if i := slices.IndexFunc(c.leaf.DNSNames, func(n string) bool { return n != "localhost" && !strings.HasPrefix(n, "*") }); i >= 0 {
		host = c.leaf.DNSNames[i]
	}
	if port != "443" {
		host = net.JoinHostPort(host, port)
	}
	return &url.URL{Scheme: "https", Host: host}, nil
}

// waitUp waits for the server to take requests.
func (c *setupClient) waitUp(limit time.Duration) error {
	for deadline := time.Now().Add(limit); ; time.Sleep(200 * time.Millisecond) {
		resp, err := c.http.Get(c.base + "/_status")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
			err = fmt.Errorf("the server at %s is not ready (%d); see journalctl -u cinc-server-ng", c.addr, resp.StatusCode)
		} else {
			err = c.unreachable(err)
		}
		if isOtherCertificate(err) || !time.Now().Before(deadline) {
			return err
		}
	}
}

func (c *setupClient) unreachable(err error) error {
	if isOtherCertificate(err) {
		return fmt.Errorf("the server at %s: %w; if you replaced it, run: sudo systemctl reload cinc-server-ng", c.addr, errOtherCertificate)
	}
	return fmt.Errorf("could not reach the server at %s: %w; check that it is running (systemctl status cinc-server-ng), and if it listens elsewhere, name the address with --addr", c.addr, err)
}

// do sends a request signed as name, and returns the status and body.
func (c *setupClient) do(name string, key *rsa.PrivateKey, method, path string, body any) (int, []byte, error) {
	var raw []byte
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			return 0, nil, err
		}
	}
	req, err := http.NewRequest(method, c.base+path, bytes.NewReader(raw))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Ops-Server-API-Version", "1")
	if err := auth.SignRequest(req, name, time.Now().UTC().Format("2006-01-02T15:04:05Z"), raw, key); err != nil {
		return 0, nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, c.unreachable(err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	return resp.StatusCode, out, nil
}

// serverSaid is the server's own words for a failure.
func serverSaid(code int, body []byte) string {
	var e struct {
		Error any `json:"error"`
	}
	if json.Unmarshal(body, &e) == nil {
		switch m := e.Error.(type) {
		case string:
			return fmt.Sprintf("%s (%d)", m, code)
		case []any:
			if len(m) > 0 {
				return fmt.Sprintf("%v (%d)", m[0], code)
			}
		}
	}
	return fmt.Sprintf("the server answered %d", code)
}

func readPrivateKey(path string) (*rsa.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parsePrivateKey(path, raw)
}

// readOwnKey reads a private key an earlier run may have written.
func (s *setup) readOwnKey(path string) (*rsa.PrivateKey, error) {
	f, err := openKeyFile(path, s.env.keyOwners)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 1<<16))
	if err != nil {
		return nil, err
	}
	return parsePrivateKey(path, raw)
}

func parsePrivateKey(path string, raw []byte) (*rsa.PrivateKey, error) {
	key, err := auth.ParsePrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("%s is not a private key: %w", path, err)
	}
	return key, nil
}

// fingerprint is written as "openssl x509 -fingerprint" and cinc write it.
func fingerprint(sum [sha256.Size]byte) string {
	return strings.ToUpper(strings.ReplaceAll(fmt.Sprintf("% x", sum), " ", ":"))
}

// shellQuote quotes s for a shell, unless it needs none.
func shellQuote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-:@") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// keyOwners are the users whose key files setup trusts: root, the one it runs
// as, and the one who called sudo.
func keyOwners() []int {
	owners := []int{0, os.Geteuid()}
	if uid, err := strconv.Atoi(os.Getenv("SUDO_UID")); err == nil && os.Geteuid() == 0 {
		owners = append(owners, uid)
	}
	return owners
}
