// Command cinc-server-ng runs the in-memory Chef Infra Server as a standalone
// process for use in test pipelines.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
	"github.com/cinc-project/cinc-server-ng/server"
)

// Build metadata, injected at link time via -ldflags (see the Makefile).
var (
	version   = "dev"
	commit    = "none"
	buildDate = "unknown"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		log.Fatal(err)
	}
}

// cliFlags holds the parsed command-line options.
type cliFlags struct {
	addr           string
	orgsCSV        string
	admin          string
	keyFile        string
	noAuth         bool
	enforceACLs    bool
	enforceACLsSet bool // whether --enforce-acls was passed explicitly
	repo           string
	state          string
	webuiKey       string
	storage        string
	conn           connector.Connector // the one --storage names
	storageOpts    map[string]string
	storageShown   string // the options that may be printed
	initOnly       bool
	statsUser      string
	statsPassword  string

	bootstrapUser         string
	bootstrapPasswordFile string
	bootstrapPassword     string // from CINC_SERVER_NG_BOOTSTRAP_PASSWORD
	bootstrapEmail        string

	tlsCert         string
	tlsKey          string
	tlsMinVersion   uint16
	minSignVersion  string
	externalURL     string
	storageWait     time.Duration
	storageKeyFile  string
	shutdownDelay   time.Duration
	shutdownTimeout time.Duration
	maxRequestSize  int64
	maxFileSize     int64
	bodyTimeout     time.Duration
	sendTimeout     time.Duration
	maxConnections  int

	logLevel  slog.Level
	logFormat string
	accessLog bool
}

// hiddenFlags are registered and functional but omitted from usage/help output
// (experimental knobs). --state is hidden while its on-disk format settles.
var hiddenFlags = map[string]bool{"state": true}

// parseFlags defines the cinc-server-ng flag set, writing usage to out, and parses
// args into cliFlags. The usage printer suppresses any flag in hiddenFlags.
func parseFlags(args []string, out io.Writer) (*cliFlags, error) {
	fs := flag.NewFlagSet("cinc-server-ng", flag.ContinueOnError)
	fs.SetOutput(out)

	var f cliFlags
	fs.StringVar(&f.addr, "addr", "127.0.0.1:8889", "listen address (host:port)")
	fs.StringVar(&f.orgsCSV, "orgs", "acme", "comma-separated organizations to create at startup; empty for none, to create them over the API (cinc org create)")
	fs.StringVar(&f.admin, "admin", "pivotal", "bootstrap admin user name")
	fs.StringVar(&f.keyFile, "key-out", "", "write the admin private key to this file")
	fs.BoolVar(&f.noAuth, "no-auth", false, "disable request signature verification (also disables ACL enforcement)")
	fs.BoolVar(&f.enforceACLs, "enforce-acls", true, "enforce object ACLs and group membership; pass --enforce-acls=false for a permissive server")
	fs.StringVar(&f.repo, "repo", "", "path to a chef-repo to load into the first org at startup. On a durable --storage, each client in it is loaded only once, so that a key replaced or a client deleted since stays so; everything else is loaded at every start")
	fs.StringVar(&f.state, "state", "", "path to a full server-state directory to load at startup. On a durable --storage, each organization, user, member, client and group in it is loaded only once")
	fs.StringVar(&f.webuiKey, "webui-key", "", "path to a webui public/private key for X-Ops-Request-Source: web impersonation (defaults to the admin user's current keys)")
	fs.StringVar(&f.storage, "storage", envOr("CINC_SERVER_NG_STORAGE", "memory"), storageUsageText())
	storageOpts := optFlag{}
	fs.Var(storageOpts, "storage-opt", "an option of the --storage in use, as name=value; repeatable. Also CINC_SERVER_NG_STORAGE_OPT_<NAME>, which is the only way to give a secret, other than naming a file that holds it with <name>_file")
	storageWait := fs.String("storage-wait", envOr("CINC_SERVER_NG_STORAGE_WAIT", "2m"), "how long to wait at startup for a store that another server is using or that cannot be reached, before giving up: a duration, 0 not to wait, or \"forever\" (for a standby)")
	fs.StringVar(&f.storageKeyFile, "storage-key-file", os.Getenv("CINC_SERVER_NG_STORAGE_KEY_FILE"), "file of keys that encrypt the private keys and password hashes in the store, one per line, each as \"openssl rand -base64 32\" prints it. The first encrypts; the rest only decrypt what an earlier first line encrypted. Once a store has had one it cannot be opened without it: keep it with neither the database nor its backups")
	db := fs.String("db", os.Getenv("CINC_SERVER_NG_DB"), "sqlite database file path: short for --storage-opt path=<file>")
	groupCommit := fs.Bool("sqlite-group-commit", true, "short for --storage-opt group_commit=<true|false>")
	fs.StringVar(&f.statsUser, "stats-user", envOr("CINC_SERVER_NG_STATS_USER", server.DefaultStatsUser), "HTTP Basic user for GET /_stats")
	// The password's flag default stays empty so a value taken from the
	// environment never appears in --help; the environment is applied after
	// parsing instead.
	fs.StringVar(&f.statsPassword, "stats-password", "", "HTTP Basic password for GET /_stats (or CINC_SERVER_NG_STATS_PASSWORD, which keeps it off the command line); when unset, a random one is generated and printed at startup")
	fs.StringVar(&f.tlsCert, "tls-cert", os.Getenv("CINC_SERVER_NG_TLS_CERT"), "PEM certificate (chain) to serve HTTPS with; requires --tls-key. Send SIGHUP to reload a renewed pair")
	fs.StringVar(&f.tlsKey, "tls-key", os.Getenv("CINC_SERVER_NG_TLS_KEY"), "PEM private key for --tls-cert")
	tlsMin := fs.String("tls-min-version", envOr("CINC_SERVER_NG_TLS_MIN_VERSION", "1.2"), "lowest TLS version accepted with --tls-cert: 1.2 or 1.3. 1.3 guarantees every connection the hybrid post-quantum key exchange, but refuses TLS 1.2-only clients")
	fs.StringVar(&f.minSignVersion, "min-sign-version", envOr("CINC_SERVER_NG_MIN_SIGN_VERSION", "1.0"), "oldest version of the request signing protocol accepted: 1.0, 1.1 or 1.3. 1.3 refuses SHA-1 signatures, which clients make unless client.rb sets authentication_protocol_version '1.3'")
	fs.StringVar(&f.externalURL, "external-url", os.Getenv("CINC_SERVER_NG_EXTERNAL_URL"), "public scheme://host[:port] used in every URL the server returns (default: derived from each request's Host and X-Forwarded-Proto)")
	fs.DurationVar(&f.shutdownDelay, "shutdown-delay", 0, "on SIGTERM/SIGINT, fail /_status with 503 and keep serving for this long before stopping, so a load balancer drains this instance first (a second signal skips the wait)")
	fs.DurationVar(&f.shutdownTimeout, "shutdown-timeout", 30*time.Second, "how long to wait for in-flight requests when stopping before cutting them off")
	fs.Int64Var(&f.maxRequestSize, "max-request-size", server.DefaultMaxBodyBytes, "largest API request body, in bytes, accepted (413 above it, as opscode_erchef['max_request_size']); negative for no limit")
	fs.Int64Var(&f.maxFileSize, "max-file-size", server.DefaultMaxFileStoreBytes, "largest cookbook file, in bytes, accepted at the file store (413 above it); negative for no limit")
	fs.DurationVar(&f.bodyTimeout, "body-timeout", server.DefaultBodyTimeout, "how long a client may take to send an API request body, which is read before its signature is checked; a cookbook file upload is instead cut off only after sending nothing for this long. Negative for no limit")
	fs.DurationVar(&f.sendTimeout, "send-timeout", server.DefaultSendTimeout, "how long a client may take nothing of a response before it is cut off; the whole of one may take any time. Negative for no limit")
	fs.IntVar(&f.maxConnections, "max-connections", 0, "most client connections held open at once; more wait to be accepted until one closes. 0 for no limit")
	logLevel := fs.String("log-level", envOr("CINC_SERVER_NG_LOG_LEVEL", "info"), "least severe messages to log: debug, info, warn or error")
	fs.StringVar(&f.logFormat, "log-format", envOr("CINC_SERVER_NG_LOG_FORMAT", "text"), "format of the log, which goes to standard error: text, or json for one JSON object per line")
	accessLog, accessLogErr := strconv.ParseBool(envOr("CINC_SERVER_NG_ACCESS_LOG", "false"))
	fs.BoolVar(&f.accessLog, "access-log", accessLog, "log every request, at level info, and not only those the server fails to serve")
	fs.StringVar(&f.bootstrapUser, "bootstrap-user", "", "create this user at startup as the first console admin: a password user in server-admins and a member and admin of every --orgs org. Its password comes from --bootstrap-password-file or CINC_SERVER_NG_BOOTSTRAP_PASSWORD. If the user already exists (a restart on --storage sqlite), its password and profile are left unchanged and only its memberships are ensured, and only if it is the user the bootstrap created")
	fs.StringVar(&f.bootstrapPasswordFile, "bootstrap-password-file", "", "file holding the --bootstrap-user password (one trailing newline is dropped); takes precedence over CINC_SERVER_NG_BOOTSTRAP_PASSWORD")
	fs.StringVar(&f.bootstrapEmail, "bootstrap-email", "", "email address for --bootstrap-user (default \"<user>@localhost.localdomain\")")
	fs.BoolVar(&f.initOnly, "init", false, "seed the store (bootstrap plus any configured seed) and exit without serving; use to pre-bake a SQLite database")

	fs.Usage = func() {
		fmt.Fprintf(out, "Usage of cinc-server-ng:\n")
		fs.VisitAll(func(fl *flag.Flag) {
			if hiddenFlags[fl.Name] {
				return
			}
			line := fmt.Sprintf("  -%s", fl.Name)
			if fl.DefValue != "" {
				line += fmt.Sprintf(" (default %q)", fl.DefValue)
			}
			fmt.Fprintf(out, "%s\n    \t%s\n", line, fl.Usage)
		})
	}

	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if err := strayArgument(fs, args); err != nil {
		return nil, err
	}
	switch *tlsMin {
	case "1.2":
		f.tlsMinVersion = tls.VersionTLS12
	case "1.3":
		f.tlsMinVersion = tls.VersionTLS13
	default:
		return nil, fmt.Errorf("--tls-min-version must be 1.2 or 1.3, not %q", *tlsMin)
	}
	if v := f.minSignVersion; v != "1.0" && v != "1.1" && v != "1.3" {
		return nil, fmt.Errorf("--min-sign-version must be 1.0, 1.1 or 1.3, not %q", v)
	}
	switch *logLevel {
	case "debug", "info", "warn", "error":
		_ = f.logLevel.UnmarshalText([]byte(*logLevel)) // it knows these four
	default:
		return nil, fmt.Errorf("--log-level must be debug, info, warn or error, not %q", *logLevel)
	}
	if f.logFormat != "text" && f.logFormat != "json" {
		return nil, fmt.Errorf("--log-format must be text or json, not %q", f.logFormat)
	}
	if accessLogErr != nil {
		return nil, fmt.Errorf("CINC_SERVER_NG_ACCESS_LOG must be true or false, not %q", os.Getenv("CINC_SERVER_NG_ACCESS_LOG"))
	}
	if *storageWait == "forever" {
		f.storageWait = server.WaitForever
	} else if d, err := time.ParseDuration(*storageWait); err != nil || d < 0 {
		return nil, fmt.Errorf("--storage-wait must be a duration or \"forever\", not %q", *storageWait)
	} else {
		f.storageWait = d
	}
	set := map[string]bool{}
	fs.Visit(func(fl *flag.Flag) { set[fl.Name] = true })
	if err := f.resolveStorage(storageOpts, *db, set["db"], *groupCommit, set["sqlite-group-commit"]); err != nil {
		return nil, err
	}
	// Record whether --enforce-acls was set explicitly (vs. left at its default),
	// so --no-auth can override the implicit default but conflict loudly with an
	// explicit request for enforcement.
	f.enforceACLsSet = set["enforce-acls"]
	if f.statsPassword == "" {
		f.statsPassword = os.Getenv("CINC_SERVER_NG_STATS_PASSWORD")
	}
	// Like the stats password, read after parsing so it never shows in --help.
	f.bootstrapPassword = os.Getenv("CINC_SERVER_NG_BOOTSTRAP_PASSWORD")
	return &f, nil
}

func run(args []string, out io.Writer) error {
	if len(args) > 0 {
		switch args[0] {
		case "version", "--version", "-version":
			fmt.Fprintf(out, "cinc-server-ng %s (commit %s, built %s)\n", version, commit, buildDate)
			return nil
		case "healthcheck":
			return healthcheck(args[1:], out)
		case "storage":
			return storageCommand(args[1:], out)
		case "setup":
			return setupCommand(args[1:], out)
		}
	}

	f, err := parseFlags(args, out)
	if err != nil {
		// -h/-help is a clean exit, not a failure.
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	for _, w := range unknownEnv(os.Environ()) {
		fmt.Fprintln(out, w)
	}

	var webuiKey []byte
	if f.webuiKey != "" {
		webuiKey, err = os.ReadFile(f.webuiKey)
		if err != nil {
			return fmt.Errorf("read webui key: %w", err)
		}
	}

	if f.bootstrapPasswordFile != "" {
		if f.bootstrapPassword, err = readPasswordFile(f.bootstrapPasswordFile); err != nil {
			return fmt.Errorf("read bootstrap password file: %w", err)
		}
	}

	// ACL enforcement requires an authenticated actor. --no-auth on its own simply
	// turns off the default-on enforcement; but explicitly asking for both is a
	// contradiction we fail loudly on rather than silently dropping enforcement.
	if f.noAuth {
		if f.enforceACLsSet && f.enforceACLs {
			return errors.New("--no-auth cannot be combined with --enforce-acls: ACL enforcement requires authentication")
		}
		f.enforceACLs = false
	}

	opts := f.serverOptions(webuiKey)
	opts.Logger = newLogger(f.logLevel, f.logFormat, os.Stderr)

	// --init seeds the store (bootstrap plus any --state/--repo load happened in
	// server.New) and exits without serving, leaving a populated database behind.
	if f.initOnly {
		srv, err := server.New(opts)
		if err != nil {
			return err
		}
		if err := f.saveAdminKey(srv, out); err != nil {
			_ = srv.Stop(context.Background()) // the key is the error to report
			return err
		}
		if f.conn.Durable {
			fmt.Fprintf(out, "initialized %s storage (%s); exiting without serving\n", f.storage, f.storageShown)
		} else {
			fmt.Fprintln(out, "initialized in-memory store; nothing persisted (use --storage sqlite --db to pre-bake a database)")
		}
		return srv.Stop(context.Background())
	}

	if f.noAuth && openToNetwork(f.addr) {
		fmt.Fprintf(out, "WARNING: authentication is off (--no-auth) and the server listens on %s: anyone who can reach it can read and change everything in it\n", f.addr)
	}

	// The store is opened once the address is bound (see server.Runner), so what
	// there is to say about it is said then, and again if it is lost and regained.
	out = &lockedWriter{w: out}
	run, err := server.NewRunner(opts, server.RunnerOptions{
		StorageWait: f.storageWait,
		Ready:       func(srv *server.Server) error { return f.saveAdminKey(srv, out) },
		Serving:     func(srv *server.Server) { f.printBanner(srv, out) },
	})
	if err != nil {
		return err
	}
	if err := run.Start(); err != nil {
		return err
	}

	sigs := make(chan os.Signal, 2)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigs)
	return serveUntilSignal(run, sigs, f.shutdownDelay, f.shutdownTimeout, out)
}

// newLogger returns the server's log. Text is the format of the log package,
// which goes wherever that one does: to standard error.
func newLogger(level slog.Level, format string, w io.Writer) *slog.Logger {
	if format == "json" {
		return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level}))
	}
	slog.SetLogLoggerLevel(level)
	return slog.Default()
}

// saveAdminKey writes the superuser's private key to --key-out, if given.
func (f *cliFlags) saveAdminKey(srv *server.Server, out io.Writer) error {
	// The server holds only the private key it bootstrapped the admin with. If
	// the admin has since replaced, deleted or let that key expire, it no
	// longer authenticates, and the file is left as it is (it may hold the
	// operator's copy of the new key) rather than overwritten with a dead one.
	if f.keyFile != "" && !srv.AdminKeyCurrent() {
		fmt.Fprintf(out, "WARNING: admin key not written to %s: %q no longer holds the key it was bootstrapped with (rotated, deleted or expired through the keys API)\n",
			f.keyFile, srv.AdminName())
	} else if f.keyFile != "" {
		if err := writeKeyFile(f.keyFile, srv.AdminKey()); err != nil {
			return fmt.Errorf("write key file: %w", err)
		}
		fmt.Fprintf(out, "Admin key for %q written to %s\n", srv.AdminName(), f.keyFile)
	}
	return nil
}

// printBanner says what is being served, and how.
func (f *cliFlags) printBanner(srv *server.Server, out io.Writer) {
	fmt.Fprintf(out, "cinc-server-ng listening on %s\n", srv.URL())
	fmt.Fprintf(out, "  orgs: %s\n  admin user: %s (auth %s, acl-enforcement %s)\n",
		f.orgsCSV, srv.AdminName(), authState(f.noAuth), enforceState(f.enforceACLs))
	if f.conn.Durable {
		fmt.Fprintf(out, "  storage: %s (%s)\n", f.storage, f.storageShown)
	} else {
		fmt.Fprintf(out, "  storage: memory (ephemeral)\n")
	}
	if f.repo != "" {
		fmt.Fprintf(out, "  loaded chef-repo from %s\n", f.repo)
	}
	if f.state != "" {
		fmt.Fprintf(out, "  loaded server state from %s\n", f.state)
	}
	statsUser, statsPassword := srv.StatsCredentials()
	fmt.Fprintln(out, statsBanner(statsUser, statsPassword, f.statsPassword == "", f.noAuth))
	if !f.noAuth {
		webuiSrc := "the admin user's current keys"
		if f.webuiKey != "" {
			webuiSrc = f.webuiKey
		}
		fmt.Fprintf(out, "  webui impersonation: enabled (key: %s)\n", webuiSrc)
	}

	if f.externalURL != "" {
		fmt.Fprintf(out, "  external url: %s\n", f.externalURL)
	}
	if w := srv.BootstrapWarning(); w != "" {
		fmt.Fprintf(out, "  WARNING: %s\n", w)
	} else if f.bootstrapUser != "" {
		fmt.Fprintf(out, "  bootstrap user: %s (server-admin, admin of %s)\n", f.bootstrapUser, f.orgsCSV)
	}
}

// lockedWriter lets the Runner's goroutine and the signal loop both write.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// service is a running server.Server or server.Runner.
type service interface {
	Failed() <-chan error
	ReloadTLS() error
	Drain()
	Stop(ctx context.Context) error
}

// serveUntilSignal runs a started server until SIGTERM or SIGINT, reloading the
// TLS certificate on each SIGHUP. Stopping drains first: for delay, /_status
// fails so a load balancer stops routing here while requests are still served
// (a second stop signal cuts the wait short). Then in-flight requests get up to
// timeout to finish before their connections are cut.
//
// If the listener fails there is nothing left to drain: it stops at once and
// returns the failure, so that the process exits and a supervisor notices.
func serveUntilSignal(srv service, sigs <-chan os.Signal, delay, timeout time.Duration, out io.Writer) error {
	stop := func() error {
		fmt.Fprintln(out, "shutting down...")
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		return srv.Stop(ctx)
	}
serving:
	for {
		var sig os.Signal
		select {
		case err := <-srv.Failed():
			_ = stop() // the listener's failure is the one to report
			return err
		case sig = <-sigs:
		}
		if sig != syscall.SIGHUP {
			break serving
		}
		if err := srv.ReloadTLS(); err != nil {
			fmt.Fprintf(out, "SIGHUP: TLS not reloaded: %v\n", err)
			continue
		}
		fmt.Fprintln(out, "SIGHUP: reloaded TLS certificate")
	}

	if delay > 0 {
		srv.Drain()
		fmt.Fprintf(out, "draining for %s (signal again to stop now)...\n", delay)
		timer := time.NewTimer(delay)
	wait:
		for {
			select {
			case <-timer.C:
				break wait
			case sig := <-sigs:
				if sig != syscall.SIGHUP {
					timer.Stop()
					break wait
				}
			}
		}
	}

	return stop()
}

// envOr returns the value of environment variable key, or def when it is unset
// or empty. It lets storage flags default from CINC_SERVER_NG_* (handy in containers).
func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// readPasswordFile reads a password from path, dropping one trailing newline
// ("\n" or "\r\n") so a file written with echo works. Anything else, including
// surrounding spaces, is part of the password.
func readPasswordFile(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return trimNewline(string(raw)), nil
}

func trimNewline(s string) string {
	if t, ok := strings.CutSuffix(s, "\r\n"); ok {
		return t
	}
	return strings.TrimSuffix(s, "\n")
}

// splitCSV returns the non-empty items of a comma-separated list. The result is
// never nil: to server.Options.Orgs, nil means the default organization.
func splitCSV(s string) []string {
	out := []string{}
	for part := range strings.SplitSeq(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// statsBanner describes how to reach /_stats. A generated password is printed,
// since the banner is the only place an operator can read it; a configured one
// is theirs already and is not echoed into logs.
func statsBanner(user, password string, generated, noAuth bool) string {
	switch {
	case noAuth:
		return "  stats: GET /_stats is open (auth disabled)"
	case generated:
		return fmt.Sprintf("  stats: GET /_stats with HTTP Basic user %q, password %q (generated; set --stats-password or CINC_SERVER_NG_STATS_PASSWORD to fix it)", user, password)
	default:
		return fmt.Sprintf("  stats: GET /_stats with HTTP Basic user %q (password configured)", user)
	}
}

func authState(disabled bool) string {
	if disabled {
		return "disabled"
	}
	return "enabled"
}

func enforceState(enabled bool) string {
	if enabled {
		return "enabled"
	}
	return "permissive"
}

// serverOptions maps the parsed flags onto server.Options.
func (f *cliFlags) serverOptions(webuiKey []byte) server.Options {
	return server.Options{
		Addr:        f.addr,
		Orgs:        splitCSV(f.orgsCSV),
		AdminName:   f.admin,
		DisableAuth: f.noAuth,
		EnforceACL:  f.enforceACLs,
		Repo:        f.repo,
		StatePath:   f.state,
		WebUIKey:    webuiKey,
		Storage:     f.storage,
		StorageOpts: f.storageOpts,

		StorageKeyFile: f.storageKeyFile,

		StatsUser:     f.statsUser,
		StatsPassword: f.statsPassword,

		BootstrapUser:     f.bootstrapUser,
		BootstrapPassword: f.bootstrapPassword,
		BootstrapEmail:    f.bootstrapEmail,

		ExternalURL: f.externalURL,
		TLSCertFile: f.tlsCert,
		TLSKeyFile:  f.tlsKey,

		TLSMinVersion:  f.tlsMinVersion,
		MinSignVersion: f.minSignVersion,

		MaxBodyBytes:      f.maxRequestSize,
		MaxFileStoreBytes: f.maxFileSize,
		BodyTimeout:       f.bodyTimeout,
		SendTimeout:       f.sendTimeout,
		MaxConnections:    f.maxConnections,

		AccessLog: f.accessLog,
	}
}
