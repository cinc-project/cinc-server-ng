// Package server assembles the in-memory store, the Chef API handlers, and the
// authentication layer into a runnable, embeddable Chef Infra Server. It is the
// public entry point for Go test suites:
//
//	srv, _ := server.New(server.Options{Orgs: []string{"test"}})
//	srv.Start()
//	defer srv.Stop(context.Background())
//	// talk to srv.URL() with a client signed by srv.AdminKey()
package server

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/api"
	"github.com/cinc-project/cinc-server-ng/internal/auth"
	"github.com/cinc-project/cinc-server-ng/internal/metrics"
	"github.com/cinc-project/cinc-server-ng/internal/repo"
	"github.com/cinc-project/cinc-server-ng/internal/seeded"
	"github.com/cinc-project/cinc-server-ng/internal/state"
	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// Options configures a Server. The zero value is usable: it creates a single
// organization named "acme", an admin user named "pivotal", and enforces real
// Mixlib authentication with a 15-minute clock-skew window.
type Options struct {
	// Addr is the listen address. Defaults to "127.0.0.1:0" (random port).
	Addr string
	// Orgs are the organizations to create at startup. Nil defaults to
	// ["acme"]; empty but not nil creates none, leaving them to the API.
	Orgs []string
	// AdminName is the bootstrap admin user. Defaults to "pivotal".
	AdminName string
	// DisableAuth skips signature verification entirely (useful for tests that
	// do not want to sign requests).
	DisableAuth bool
	// EnforceACL turns on authorization enforcement: object ACLs and group
	// membership actually gate requests, and unauthorized operations return
	// 403. Defaults to false (every authenticated actor is permitted), which
	// keeps existing test pipelines unaffected. Requires authentication, so it
	// cannot be combined with DisableAuth.
	EnforceACL bool
	// SkewSeconds is the allowed clock skew for request timestamps. Defaults to
	// 900 (15 minutes).
	SkewSeconds int
	// MinSignVersion is the oldest version of the signing protocol accepted:
	// "1.0", "1.1" or "1.3". Empty means "1.0", which refuses none. Versions
	// 1.0 and 1.1 sign with SHA-1, and Cinc Client uses 1.1 unless told
	// otherwise, so "1.3" refuses every client not set to it.
	MinSignVersion string
	// Now is the clock used for skew checks. Defaults to time.Now.
	Now func() time.Time
	// Repo is an optional path to a chef-repo whose objects (nodes, roles,
	// environments, clients, policies, policy_groups, data bags) are loaded
	// into the first organization at startup, mirroring `knife upload`. They are
	// loaded at every start, except that each client is loaded only once, so
	// that a durable store keeps what was changed or removed since.
	Repo string
	// StatePath is an optional path to a full server-state directory (global
	// users, every organization, and each org's chef-objects plus authz
	// groups), loaded at startup. Unlike Repo it can populate multiple orgs and
	// the global users/groups the chef-repo format cannot express. It cannot be
	// combined with Repo, which a state directory already subsumes. As with
	// Repo's clients, each user, member, client, group and organization is
	// loaded only once.
	StatePath string
	// WebUIKey is an optional PEM-encoded key (public or private) that a
	// management console (e.g. cinc-console) uses to sign requests on behalf of
	// users via the "X-Ops-Request-Source: web" header — the Chef Infra Server
	// webui-impersonation mechanism. When empty, the bootstrap admin key doubles
	// as the webui key, so the key written by --key-out works out of the box.
	WebUIKey []byte
	// MaxBodyBytes caps the size of an API request body, which the server reads
	// into memory whole (a signed body's hash is part of its signature). A body
	// over it is refused with 413, as Chef Infra Server refuses one over
	// opscode_erchef['max_request_size'], whose default of 2,000,000 bytes is
	// this one's. Set a negative value to disable the limit.
	MaxBodyBytes int64
	// MaxFileStoreBytes caps the size of a cookbook file uploaded to the
	// pre-signed file-store URL, whose handler also reads it into memory.
	// Defaults to 250 MiB, the nginx['client_max_body_size'] that is Chef
	// Infra Server's only limit on cookbook files. Set a negative value to
	// disable the limit.
	MaxFileStoreBytes int64
	// BodyTimeout bounds how long a client may take to send a request body.
	// An API body, which is read whole before its signature is checked, must
	// arrive within it in all; a cookbook file-store upload, which may be
	// large and slow, is cut off only when it sends nothing for this long
	// (nginx's client_body_timeout). Defaults to DefaultBodyTimeout; a
	// negative value disables it.
	BodyTimeout time.Duration
	// SendTimeout is how long a client may take nothing of a response before
	// it is cut off (nginx's send_timeout). There is no limit on the whole of
	// one: a cookbook file may be large and the link slow. Defaults to
	// DefaultSendTimeout; a negative value disables it.
	SendTimeout time.Duration
	// MaxConnections caps how many client connections the server holds at
	// once. A connection past it waits in the listen backlog until another
	// closes. Zero or less means no cap.
	MaxConnections int
	// Logger receives server-side diagnostics, such as the specific reason a
	// request failed to authenticate (the client is told only that it did).
	// Defaults to slog.Default().
	Logger *slog.Logger
	// AccessLog logs every request, at level info, and not only those that the
	// server fails to serve.
	AccessLog bool
	// sandboxSweepEvery is how often the running server reclaims expired
	// sandboxes and the unreferenced files they announced
	// (api.SweepSandboxes). Defaults to defaultSandboxSweepEvery; tests
	// shorten it.
	sandboxSweepEvery time.Duration
	// Storage selects where the server keeps its data: "memory" (default, lost
	// on exit) or "sqlite" (durable). Ignored when Backend is set.
	Storage string
	// StorageOpts are the options of the selected storage, such as sqlite's
	// "path". A secret may be given as "<name>_file", naming a file to read it
	// from.
	StorageOpts map[string]string
	// DB is the SQLite database file path.
	//
	// Deprecated: set StorageOpts["path"].
	DB string
	// SQLiteGroupCommit enables the SQLite coalescing writer (group commit): under
	// concurrent fleet write load it batches pending writes into shared
	// transactions for higher throughput, at a small single-client latency cost.
	// Ignored unless Storage is "sqlite".
	//
	// Deprecated: set StorageOpts["group_commit"], which is on by default. While
	// StorageOpts is nil this field decides.
	SQLiteGroupCommit bool
	// StatsUser is the HTTP Basic user name that GET /_stats accepts. As on
	// Chef Infra Server, /_stats is not protected by Mixlib signing but by Basic
	// auth (nginx's job there). Defaults to "statsuser", Chef Infra Server's.
	StatsUser string
	// StatsPassword is the HTTP Basic password for StatsUser. When empty, a
	// random password is generated at New (Chef Infra Server likewise generates
	// its stats_password at install) and is readable via StatsCredentials.
	// Ignored, like all authentication, when DisableAuth is set.
	StatsPassword string
	// ExternalURL is the public scheme://host[:port] clients reach the server
	// on, used for every absolute URL in a response (erchef's
	// base_resource_url). Leave it empty to derive the prefix from each
	// request's Host and X-Forwarded-Proto; set it when a load balancer
	// rewrites Host or terminates TLS without sending X-Forwarded-Proto.
	ExternalURL string
	// TLSCertFile and TLSKeyFile are a PEM certificate (chain) and private key
	// to serve HTTPS with. Set both or neither; when empty the server speaks
	// plain HTTP and expects TLS to be terminated in front of it. The pair is
	// read at New and again on ReloadTLS.
	TLSCertFile string
	TLSKeyFile  string
	// TLSMinVersion is the lowest TLS version the listener accepts:
	// tls.VersionTLS12 (the default when zero) or tls.VersionTLS13. TLS 1.3
	// is required for the hybrid post-quantum key exchange (X25519MLKEM768),
	// so setting it keeps every connection's traffic safe from later
	// decryption by a quantum computer, at the cost of refusing TLS 1.2-only
	// clients.
	TLSMinVersion uint16
	// BootstrapUser, when set, names a human administrator created at startup
	// with BootstrapPassword, so a fresh server has someone who can log in to a
	// web console (cinc-console authenticates by password, then signs as the
	// user with the webui key). The user joins the global server-admins group
	// and becomes a member of every organization in Orgs and of its users and
	// admins groups. On a store that already holds the user (a restart on
	// SQLite), its password and profile are left alone, since an operator may
	// have changed them; only the memberships are ensured. BootstrapPassword is
	// required with it, and neither it nor BootstrapEmail may be set without it.
	BootstrapUser     string
	BootstrapPassword string
	// BootstrapEmail is the bootstrap user's email address, which a password
	// user must have. Defaults to "<BootstrapUser>@localhost.localdomain".
	BootstrapEmail string
	// Backend, when non-nil, is used directly and overrides Storage/DB. It lets
	// embedding tests inject a specific store.Backend (e.g. a shared in-memory
	// SQLite DB).
	Backend store.Backend
	// StorageKeyFile is a file of keys that encrypt the private keys and
	// password hashes in the store: 32 random bytes in base64 on each line. The
	// first encrypts, and any of them decrypts, so that putting a new one first
	// and restarting replaces it. Storage that is not local to this host needs
	// one, and a store that has been given one cannot be opened without it.
	StorageKeyFile string

	// certs, set by a Runner, is the certificate it already loaded, and ctx ends
	// an attempt to open the store.
	certs *certLoader
	ctx   context.Context
}

// The default body caps, Chef Infra Server's: opscode_erchef's
// max_request_size as packaged (erchef's built-in fallback is 1,000,000; every
// Chef Infra Server package sets 2,000,000, and pedant checks a body of exactly
// that size is accepted), and nginx's client_max_body_size of 250m, the only
// cap on a cookbook file.
const (
	DefaultMaxBodyBytes      = 2000000
	DefaultMaxFileStoreBytes = 250 << 20
)

// DefaultBodyTimeout is BodyTimeout's default. A full-size API body
// (DefaultMaxBodyBytes) arrives within it at about 130 kbit/s, and a
// chef-client node save is usually a small fraction of that; a file-store
// upload only has to keep sending.
const DefaultBodyTimeout = 2 * time.Minute

// DefaultSendTimeout is SendTimeout's default.
const DefaultSendTimeout = 2 * time.Minute

func (o *Options) withDefaults() {
	if o.Addr == "" {
		o.Addr = "127.0.0.1:0"
	}
	if o.Storage == "" {
		o.Storage = "memory"
	}
	if o.Orgs == nil {
		o.Orgs = []string{"acme"}
	}
	if o.AdminName == "" {
		o.AdminName = "pivotal"
	}
	if o.SkewSeconds == 0 {
		o.SkewSeconds = 900
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.StatsUser == "" {
		o.StatsUser = DefaultStatsUser
	}
	if o.MaxBodyBytes == 0 {
		o.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if o.MaxFileStoreBytes == 0 {
		o.MaxFileStoreBytes = DefaultMaxFileStoreBytes
	}
	if o.BodyTimeout == 0 {
		o.BodyTimeout = DefaultBodyTimeout
	}
	if o.SendTimeout == 0 {
		o.SendTimeout = DefaultSendTimeout
	}
	if o.sandboxSweepEvery == 0 {
		o.sandboxSweepEvery = defaultSandboxSweepEvery
	}
}

// defaultSandboxSweepEvery is how often a running server sweeps expired
// sandboxes, as bookshelf's cleanup task runs on a timer.
const defaultSandboxSweepEvery = 10 * time.Minute

// bootstrapUser validates the Bootstrap* options and returns the user to
// create, or nil when none is configured. Called after withDefaults, so
// AdminName is set.
func (o *Options) bootstrapUser() (*api.BootstrapUser, error) {
	if o.BootstrapUser == "" {
		if o.BootstrapPassword != "" || o.BootstrapEmail != "" {
			return nil, errors.New("BootstrapPassword and BootstrapEmail require BootstrapUser (--bootstrap-user)")
		}
		return nil, nil
	}
	if o.BootstrapUser == o.AdminName {
		return nil, fmt.Errorf("bootstrap user %q is the superuser (--admin); choose another name", o.BootstrapUser)
	}
	u := &api.BootstrapUser{Name: o.BootstrapUser, Password: o.BootstrapPassword, Email: o.BootstrapEmail}
	if err := u.Validate(); err != nil {
		return nil, err
	}
	return u, nil
}

// serverKeyAdmin is the server_keys key under which the admin private key lives.
const serverKeyAdmin = "admin"

// ErrAdminKeyMissing is returned by New for a store that holds data but not the
// superuser's private key, as after restoring a backup made without the
// server_keys collection. Making a new key would lock out every holder of the
// old one, so that takes an explicit ResetCredentials.
var ErrAdminKeyMissing = errors.New("the store holds data but not the superuser's private key (server_keys/" + serverKeyAdmin + "): " +
	"restore it from a backup, or make a new one with \"cinc-server-ng storage reset-credentials\"")

// requireFresh returns ErrAdminKeyMissing unless st holds no users and no
// organizations, that is, unless a first install is what it needs.
func requireFresh(st *store.Store) error {
	orgs, err := st.ListOrgs()
	if err != nil {
		return err
	}
	users, err := st.Global().Keys("users")
	if err != nil {
		return err
	}
	if len(orgs) > 0 || len(users) > 0 {
		return ErrAdminKeyMissing
	}
	return nil
}

// ResetCredentials gives the superuser of the store opts names a new key,
// replacing every key it holds, and returns the private half as PEM. It is the
// way back for a store New refuses with ErrAdminKeyMissing, and serves nothing
// itself: no server may be running on the store. If the storage key has been
// lost, StorageKeyFile names a new one, and every credential the old one sealed
// is discarded and logged. The store must exist.
func ResetCredentials(opts Options) (keyPEM []byte, err error) {
	opts.withDefaults()
	if opts.Backend == nil {
		// Opening one that does not exist would create it, and a mistyped path
		// would pass for a reset.
		conn, o, err := opts.storage()
		if err != nil {
			return nil, err
		}
		if conn.Status != nil {
			if _, err := conn.Status(context.Background(), o); err != nil {
				return nil, fmt.Errorf("storage %q (%s): %w", conn.Name, o.Describe(), err)
			}
		}
	}
	st, err := buildStore(opts, true)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := st.Close(); err == nil {
			err = cerr
		}
	}()
	st.SetClock(opts.Now)
	keys, err := generateKeys(1)
	if err != nil {
		return nil, err
	}
	if err := writeAdmin(st, opts.AdminName, keys[0]); err != nil {
		return nil, err
	}
	return auth.EncodePrivateKeyPEM(keys[0]), nil
}

// writeAdmin stores the superuser with key as its only key, and the key's
// private half, together: one without the other is a store nobody can
// administer.
func writeAdmin(st *store.Store, name string, key *rsa.PrivateKey) error {
	return st.Tx(func(tx *store.Store) error {
		if err := api.PutSuperuser(tx, name, &key.PublicKey); err != nil {
			return err
		}
		return storeServerKey(tx, serverKeyAdmin, key)
	})
}

// loadServerKey reads a persisted bootstrap private key from the global
// server_keys collection. It returns (key, fresh, err): fresh is true when no key
// was stored yet, signalling the caller to generate and persist one.
func loadServerKey(st *store.Store, name string) (key *rsa.PrivateKey, fresh bool, err error) {
	raw, ok, err := st.Global().Get(api.ServerKeysCollection, name)
	if err != nil {
		return nil, false, err
	}
	if !ok {
		return nil, true, nil
	}
	key, err = auth.ParsePrivateKey(raw)
	if err != nil {
		return nil, false, fmt.Errorf("parse stored %q key: %w", name, err)
	}
	return key, false, nil
}

// storeServerKey persists a bootstrap private key in the global server_keys
// collection.
func storeServerKey(st *store.Store, name string, key *rsa.PrivateKey) error {
	return st.Global().Put(api.ServerKeysCollection, name, auth.EncodePrivateKeyPEM(key))
}

// Server is a running (or ready-to-run) cinc-server-ng instance.
type Server struct {
	opts          Options
	store         *store.Store
	handler       http.Handler
	httpSrv       *http.Server
	listener      net.Listener
	adminKey      []byte            // PEM-encoded admin private key
	validatorKeys map[string][]byte // org name -> PEM-encoded validator private key
	keyCache      *auth.PublicKeyCache
	oversizedKeys sync.Map       // the actors logged for holding one
	users         *userNames     // global user names, for resolveAuth
	adminPub      *rsa.PublicKey // public half of adminKey
	// webuiPub verifies X-Ops-Request-Source: web requests when a WebUIKey
	// was configured. When nil, the admin user's current keys do (webuiKeys).
	webuiPub     *rsa.PublicKey
	fileStoreKey []byte // signs/verifies pre-signed cookbook file-store URLs
	api          *api.API
	url          string
	certs        *certLoader // nil unless serving TLS
	// bootstrapWarning says why the bootstrap user was not granted its
	// memberships at startup, or is empty.
	bootstrapWarning string
	// onVerify, when set (by tests), is called each time authMiddleware
	// checks a request's signature.
	onVerify func()
	// stopSweep ends the sandbox sweep Start runs; sweepDone closes when it
	// has. Both are nil until Start.
	stopSweep chan struct{}
	sweepDone chan struct{}
	failed    chan error // see Failed
}

// upgradeOrgACLs brings every org in st to erchef's org ACL policy (see
// api.UpgradeOrgACLs and api.UpgradePublicKeyReaders). It is idempotent and a no-op on a fresh store.
func upgradeOrgACLs(st *store.Store) error {
	names, err := st.ListOrgs()
	if err != nil {
		return err
	}
	for _, name := range names {
		org, ok, err := st.Org(name)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if err := api.UpgradeOrgACLs(org); err != nil {
			return fmt.Errorf("upgrade org %q ACLs: %w", name, err)
		}
		if err := api.UpgradePublicKeyReaders(org); err != nil {
			return fmt.Errorf("upgrade org %q groups: %w", name, err)
		}
	}
	return nil
}

// upgradeACLActors types the ACL entries of the global space and every org
// (see api.UpgradeACLActors). On a store with none to convert it reads each
// acls collection once and writes nothing.
func upgradeACLActors(st *store.Store) error {
	if err := api.UpgradeACLActors(st.Global(), nil); err != nil {
		return fmt.Errorf("upgrade user ACLs: %w", err)
	}
	names, err := st.ListOrgs()
	if err != nil {
		return err
	}
	for _, name := range names {
		org, ok, err := st.Org(name)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if err := api.UpgradeACLActors(st.Global(), org); err != nil {
			return fmt.Errorf("upgrade org %q ACL actors: %w", name, err)
		}
	}
	return nil
}

// upgradeValidatorClientACLs takes each org's validators off the stored ACLs
// of the clients they registered, and off the clients container's (see
// api.UpgradeValidatorClientACLs and api.UpgradeValidatorCreate).
func upgradeValidatorClientACLs(st *store.Store, logger *slog.Logger) error {
	names, err := st.ListOrgs()
	if err != nil {
		return err
	}
	for _, name := range names {
		org, ok, err := st.Org(name)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if err := api.UpgradeValidatorClientACLs(org); err != nil {
			return fmt.Errorf("upgrade org %q client ACLs: %w", name, err)
		}
		flagged, err := api.UpgradeValidatorCreate(org)
		if err != nil {
			return fmt.Errorf("upgrade org %q clients container ACL: %w", name, err)
		}
		if len(flagged) > 0 {
			logger.Warn("these clients are flagged validator, which now lets them register clients; "+
				"clear the flag of any that should not", "org", name, "clients", flagged)
		}
	}
	return nil
}

// upgradeObjectACLs stores every org's objects' creation ACLs (see
// api.UpgradeObjectACLs). On a store with nothing to change it writes nothing.
func upgradeObjectACLs(st *store.Store) error {
	names, err := st.ListOrgs()
	if err != nil {
		return err
	}
	for _, name := range names {
		org, ok, err := st.Org(name)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if err := api.UpgradeObjectACLs(org); err != nil {
			return fmt.Errorf("upgrade org %q object ACLs: %w", name, err)
		}
	}
	return nil
}

// upgradePasswords hashes any plain-text password a durable store holds from
// an older version, in the global scope (users) and every org. On a store
// with none it reads each passwords collection once and writes nothing.
func upgradePasswords(st *store.Store) error {
	if _, err := api.UpgradePasswords(st.Global()); err != nil {
		return fmt.Errorf("upgrade user passwords: %w", err)
	}
	names, err := st.ListOrgs()
	if err != nil {
		return err
	}
	for _, name := range names {
		org, ok, err := st.Org(name)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if _, err := api.UpgradePasswords(org); err != nil {
			return fmt.Errorf("upgrade org %q passwords: %w", name, err)
		}
	}
	return nil
}

// orgPlan is what New does with one configured org: create it with priv as its
// validator key, or adopt it with the key stored for it, if any.
type orgPlan struct {
	name   string
	priv   *rsa.PrivateKey
	create bool
}

// New builds a Server: it creates the store, bootstraps the admin user and the
// configured organizations, and wires the API behind the auth layer. It does
// not begin listening; call Start for that.
func New(opts Options) (_ *Server, err error) {
	opts.withDefaults()
	if opts.DisableAuth && opts.EnforceACL {
		return nil, errors.New("EnforceACL requires authentication; do not set DisableAuth")
	}
	if opts.MinSignVersion != "" && !slices.Contains(api.SigningVersions, opts.MinSignVersion) {
		return nil, fmt.Errorf("MinSignVersion must be one of %s, not %q", strings.Join(api.SigningVersions, ", "), opts.MinSignVersion)
	}
	if opts.Repo != "" && opts.StatePath != "" {
		return nil, errors.New("options Repo and StatePath are mutually exclusive; a state directory already subsumes a chef-repo")
	}
	bootstrapUser, err := opts.bootstrapUser()
	if err != nil {
		return nil, err
	}
	if opts.ExternalURL != "" {
		base, err := normalizeExternalURL(opts.ExternalURL)
		if err != nil {
			return nil, err
		}
		opts.ExternalURL = base
	}
	certs := opts.certs
	if certs == nil {
		if certs, err = opts.loadCerts(); err != nil {
			return nil, err
		}
	}
	st, err := buildStore(opts, false)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = st.Close() // already failing; a close error adds nothing
		}
	}()
	var unknownOutcomes atomic.Int64
	st.OnUnknownOutcome(func(org, coll, key string, err error) {
		unknownOutcomes.Add(1)
		opts.Logger.Error("a write failed without saying whether it was stored; reading back what is",
			"org", org, "collection", coll, "key", key, "error", err)
	})
	if opts.Now != nil {
		// Writes are stamped on the server's clock (store.Meta), the one tests pin.
		st.SetClock(opts.Now)
	}

	// Bootstrap (or, against a durable backend that already holds state, reload)
	// the admin user and each organization. The private keys for the admin and the
	// per-org validators are persisted in the global server_keys collection, so a
	// restart on a populated store keeps stable credentials rather than
	// regenerating them and invalidating existing clients. On the in-memory backend
	// the store always starts empty, so this is identical to a clean bootstrap.
	//
	// Whether an org is created is decided by the org itself, not by its stored
	// key: an org created over the API has none and is adopted as it is, and one
	// deleted since (by a version that left its key behind) is created again
	// with a new key.
	adminPriv, adminFresh, err := loadServerKey(st, serverKeyAdmin)
	if err != nil {
		return nil, err
	}
	if adminFresh {
		if err := requireFresh(st); err != nil {
			return nil, err
		}
	}
	plans := make([]orgPlan, len(opts.Orgs))
	nGen := 0
	if adminFresh {
		nGen++
	}
	for i, name := range opts.Orgs {
		_, exists, err := st.Org(name)
		if err != nil {
			return nil, err
		}
		plans[i] = orgPlan{name: name, create: !exists}
		if !exists {
			nGen++
			continue
		}
		if plans[i].priv, _, err = loadServerKey(st, api.ValidatorKeyName(name)); err != nil {
			return nil, err
		}
	}

	// RSA-2048 generation is the dominant startup cost; generate only the keys we
	// actually need — all of them on a fresh store, none on a clean restart — in
	// parallel.
	gen, err := generateKeys(nGen)
	if err != nil {
		return nil, err
	}
	gi := 0
	if adminFresh {
		adminPriv = gen[gi]
		gi++
	}
	for i := range plans {
		if plans[i].create {
			plans[i].priv = gen[gi]
			gi++
		}
	}

	// On a fresh store, write the admin user record and persist its private key.
	if adminFresh {
		// First: a store left without it by a crash looks seeded by an older
		// version, into which seeds are not loaded.
		if err := seeded.Begin(st); err != nil {
			return nil, err
		}
		if err := writeAdmin(st, opts.AdminName, adminPriv); err != nil {
			return nil, err
		}
	}

	// The webui key verifies management-console requests (X-Ops-Request-Source:
	// web). A distinct key may be supplied via WebUIKey. Without one, the admin
	// user's keys serve, read per request (webuiKeys), so the --key-out key acts
	// as the webui key without extra setup and a key the admin rotates away,
	// deletes or lets expire stops verifying web requests with it.
	var webuiPub *rsa.PublicKey
	if len(opts.WebUIKey) > 0 {
		webuiPub, err = parseWebUIKey(opts.WebUIKey)
		if err != nil {
			return nil, fmt.Errorf("parse webui key: %w", err)
		}
	}

	validatorKeys := make(map[string][]byte, len(opts.Orgs))
	for _, p := range plans {
		if !p.create {
			// The org exists: reuse its stored validator key, if it has one.
			if p.priv != nil {
				validatorKeys[p.name] = auth.EncodePrivateKeyPEM(p.priv)
			}
			continue
		}
		validator, err := api.BootstrapOrganization(st, p.name, p.priv)
		if err != nil {
			return nil, fmt.Errorf("create org %q: %w", p.name, err)
		}
		validatorKeys[p.name] = validator
	}

	// Orgs a durable store already held may have been created by an older
	// version, whose stored clients container ACL predates erchef's org policy.
	if err := upgradeOrgACLs(st); err != nil {
		return nil, err
	}

	// Versions before typed ACL entries stored one untyped actors list per
	// entry. It is converted before anything can create a client named like a
	// user (see api.UpgradeACLActors).
	if err := upgradeACLActors(st); err != nil {
		return nil, err
	}

	// Versions before it gave a validator every permission on each client it
	// registered. It runs after upgradeACLActors, which types the lists it edits.
	if err := upgradeValidatorClientACLs(st, opts.Logger); err != nil {
		return nil, err
	}

	// Versions before password hashing stored passwords as plain text.
	if err := upgradePasswords(st); err != nil {
		return nil, err
	}

	// What grants access is loaded from a seed only once (see seeded.Record).
	var seeds *seeded.Record
	if opts.Repo != "" || opts.StatePath != "" {
		if seeds, err = seeded.Open(st, adminFresh); err != nil {
			return nil, err
		}
		for _, p := range plans {
			if p.create {
				if err := seeds.CreatedOrg(p.name); err != nil {
					return nil, err
				}
			}
		}
	}

	// Load a chef-repo into the first organization, if configured.
	if opts.Repo != "" {
		if len(opts.Orgs) == 0 {
			return nil, errors.New("loading a chef-repo needs an organization to load it into")
		}
		org, ok, err := st.Org(opts.Orgs[0])
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("repo target org %q not found", opts.Orgs[0])
		}
		if _, err := repo.LoadRecorded(org, opts.Repo, seeds); err != nil {
			return nil, fmt.Errorf("load repo %q: %w", opts.Repo, err)
		}
	}

	// Hydrate the full server (global users, every org, groups) from disk, if
	// configured. Orgs already bootstrapped above are loaded into; any extra
	// orgs present in the state directory are created on the fly.
	if opts.StatePath != "" {
		if _, err := state.LoadRecorded(st, opts.StatePath, seeds); err != nil {
			return nil, fmt.Errorf("load state %q: %w", opts.StatePath, err)
		}
	}

	if err := seeds.Done(opts.Logger); err != nil {
		return nil, err
	}

	// Under enforcement every object needs the ACL erchef would have created
	// it with: those loaded just above have none, and an older version wrote
	// none for some kinds and an over-broad one for clients (see
	// api.UpgradeObjectACLs).
	if opts.EnforceACL {
		if err := upgradeObjectACLs(st); err != nil {
			return nil, err
		}
	}

	// After the orgs (it joins each) and any state load (which may already
	// define the user). A store that was fresh this startup holds only what
	// the operator loaded into it, so a user of the name there is trusted.
	var bootstrapWarning string
	if bootstrapUser != nil {
		res, err := bootstrapUser.Apply(st, opts.Orgs, adminFresh)
		if err != nil {
			return nil, err
		}
		bootstrapWarning = res.Refused
	}

	// The cookbook file store cannot use Mixlib signing (clients transfer file
	// bodies at URLs the server hands them, unsigned), so with authentication on
	// it is protected by pre-signed URLs instead. The key is per-process: grants
	// are short-lived and never persisted, so a restart simply invalidates any
	// still-outstanding URL. With authentication off there is nothing to protect.
	var fileStoreKey []byte
	if !opts.DisableAuth {
		fileStoreKey = make([]byte, 32)
		if _, err := rand.Read(fileStoreKey); err != nil {
			return nil, fmt.Errorf("generate file store key: %w", err)
		}
	}

	// No fixed default password: one shipped in the source would be public. A
	// fresh one per process is what an unconfigured server gets instead.
	if opts.StatsPassword == "" {
		if opts.StatsPassword, err = generateStatsPassword(); err != nil {
			return nil, err
		}
	}

	users, err := newUserNames(st)
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	s := &Server{
		users:         users,
		opts:          opts,
		store:         st,
		adminKey:      auth.EncodePrivateKeyPEM(adminPriv),
		validatorKeys: validatorKeys,
		keyCache:      auth.NewPublicKeyCache(),
		adminPub:      &adminPriv.PublicKey,
		webuiPub:      webuiPub,
		fileStoreKey:  fileStoreKey,
		certs:         certs,

		bootstrapWarning: bootstrapWarning,
		failed:           make(chan error, 1),
	}
	if err := s.dropRetiredValidatorKeys(plans); err != nil {
		return nil, err
	}
	apiInstance := api.New(st,
		api.WithACLEnforcement(opts.EnforceACL),
		api.WithFileStoreKey(fileStoreKey),
		api.WithClock(opts.Now),
		api.WithExternalURL(opts.ExternalURL),
		api.WithSuperuser(opts.AdminName),
		api.WithLogger(opts.Logger),
		api.WithAccessLog(opts.AccessLog),
	)
	s.api = apiInstance
	apiInstance.Metrics().Gauge("cinc_server_ng_store_held",
		"1 while this server is sure that it owns its store; it answers 503 otherwise",
		func() float64 {
			if st.Held() {
				return 1
			}
			return 0
		})
	apiInstance.Metrics().CounterFunc("cinc_server_ng_store_unknown_outcomes_total",
		"Writes that failed without saying whether they were stored, so that what is stored was read back",
		func() float64 { return float64(unknownOutcomes.Load()) })
	handler := s.enforceBodySize(apiInstance.Handler())
	if !opts.DisableAuth {
		handler = s.authMiddleware(handler)
	}
	// erchef judges the API version header in service_available, before the
	// signature: an unacceptable version is a 406 even unsigned, and a 401
	// carries the negotiation header too.
	handler = api.WithAPIVersion(handler)
	// Judge the store before anything reads it, and inside the measurements, so
	// that an outage shows in them.
	handler = s.whileHeld(handler)
	// Measure outside authentication, so requests rejected before they reach a
	// route are counted too — a flood of bad credentials is worth seeing.
	handler = apiInstance.Instrument(handler)
	// Cap the request body outermost, so the limit is in force before any layer
	// (auth, or a handler on an auth-exempt path) reads the body.
	handler = s.limitBody(handler)
	// Trim a trailing slash before anything judges the path, so that the body
	// cap, the auth layer's exemptions (/_status, /_stats with HTTP Basic, the
	// pre-signed file store) and the router all decide on the same path. The
	// signature is unaffected: Mixlib's canonical path drops a trailing slash.
	handler = api.WithoutTrailingSlash(handler)
	s.handler = s.boundStreams(handler)
	return s, nil
}

// loadCerts loads the configured certificate, or returns nil if there is none.
func (o *Options) loadCerts() (*certLoader, error) {
	if o.TLSCertFile == "" && o.TLSKeyFile == "" {
		return nil, nil
	}
	return newCertLoader(o.TLSCertFile, o.TLSKeyFile, o.TLSMinVersion)
}

// generateKeys generates n RSA key pairs concurrently and returns them in order.
// Key generation is CPU-bound and independent, so running it in parallel cuts
// startup well below the serial (n × keygen) cost. Each goroutine reads entropy
// through its own buffered reader so they do not serialize on crypto/rand's
// global lock during prime search.
func generateKeys(n int) ([]*rsa.PrivateKey, error) {
	keys := make([]*rsa.PrivateKey, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	wg.Add(n)
	for i := range keys {
		go func(i int) {
			defer wg.Done()
			keys[i], errs[i] = auth.GenerateKeyFrom(bufio.NewReaderSize(rand.Reader, 1<<16))
		}(i)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return nil, fmt.Errorf("generate key: %w", err)
		}
	}
	return keys, nil
}

// Start binds the listener and serves in a background goroutine.
func (s *Server) Start() error {
	var err error
	if s.httpSrv, s.listener, s.url, err = listen(&s.opts, s.certs, s.handler, s.failed); err != nil {
		return err
	}
	s.startSweep()

	// Warm the serving path so the first real client request is not the one that
	// pays for cold connection handling, code paths, pools, and GC heap growth.
	s.prewarm()
	return nil
}

// listen binds opts.Addr and serves handler on it, delivering to failed the
// error that ends serving, unless it was the returned server being closed.
func listen(opts *Options, certs *certLoader, handler http.Handler, failed chan<- error) (*http.Server, net.Listener, string, error) {
	ln, err := net.Listen("tcp", opts.Addr)
	if err != nil {
		return nil, nil, "", err
	}
	if opts.MaxConnections > 0 {
		ln = limitListener(ln, opts.MaxConnections)
	}
	if opts.SendTimeout > 0 {
		ln = sendTimeoutListener{ln, opts.SendTimeout}
	}
	url := "http://" + ln.Addr().String()
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          log.New(httpLog{opts.Logger}, "", 0),
	}
	serve := srv.Serve
	if certs != nil {
		url = "https://" + ln.Addr().String()
		srv.TLSConfig = certs.config()
		// The certificate comes from TLSConfig.GetCertificate, so no files here.
		serve = func(ln net.Listener) error { return srv.ServeTLS(ln, "", "") }
	}
	go func() {
		// ErrServerClosed is Stop. Anything else means the process is up but
		// answers nobody.
		if err := serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			opts.Logger.Error("stopped serving: the listener failed", "error", err)
			failed <- fmt.Errorf("serve %s: %w", url, err)
		}
	}()
	return srv, ln, url, nil
}

// httpLog is where net/http reports a failed TLS handshake or the like. The text
// can quote the client, so it is a value, which the logger escapes, and not the
// message, which it may not.
type httpLog struct{ logger *slog.Logger }

func (l httpLog) Write(p []byte) (int, error) {
	l.logger.Warn("http server", "error", api.ClipForLog(strings.TrimSpace(string(p))))
	return len(p), nil
}

func (s *Server) startSweep() {
	s.stopSweep, s.sweepDone = make(chan struct{}), make(chan struct{})
	go s.sweepSandboxes(s.stopSweep, s.sweepDone)
}

// sweepSandboxes reclaims expired sandboxes and the files only they named,
// every Options.sandboxSweepEvery until stop is closed, and then closes done. A
// failed sweep is logged and retried on the next tick.
func (s *Server) sweepSandboxes(stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	tick := time.NewTicker(s.opts.sandboxSweepEvery)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
			if err := s.api.SweepSandboxes(); err != nil {
				s.opts.Logger.Warn("sandbox sweep failed", "error", err)
			}
		}
	}
}

// Failed delivers the error that ended serving, if the listener fails after
// Start. Nothing is delivered for a Stop. The server does not recover: its
// caller should stop it, and exit if serving is what it is for.
func (s *Server) Failed() <-chan error { return s.failed }

// closeGrace is how long Stop waits for the store to close once its deadline
// has passed. Closing usually takes milliseconds, and a store left open may
// hold a lock its successor needs.
const closeGrace = 2 * time.Second

// Stop gracefully shuts the server down and releases the store backend (e.g.
// closes the SQLite handle). It returns ctx's error if work was still in
// progress when ctx ended.
func (s *Server) Stop(ctx context.Context) error {
	return s.stop(ctx, s.httpSrv)
}

// stop is Stop for a server whose requests arrive through httpSrv, or not at
// all if it is nil.
func (s *Server) stop(ctx context.Context, httpSrv *http.Server) error {
	if httpSrv == nil && s.stopSweep == nil {
		return s.store.Close()
	}
	var swept <-chan struct{}
	if s.stopSweep != nil {
		close(s.stopSweep)
		s.stopSweep, swept = nil, s.sweepDone
	}
	var err error
	if httpSrv != nil {
		if err = httpSrv.Shutdown(ctx); err != nil {
			// The deadline passed with requests still in flight: cut them off
			// rather than leave them running against a closed store.
			_ = httpSrv.Close()
		}
	}
	if swept != nil {
		select {
		case <-swept:
		case <-ctx.Done():
			// Its next store call fails once the store is closed.
			if err == nil {
				err = ctx.Err()
			}
		}
	}
	closed := make(chan error, 1)
	go func() { closed <- s.store.Close() }()
	var cerr error
	select {
	case cerr = <-closed:
	case <-ctx.Done():
		select {
		case cerr = <-closed:
		case <-time.After(closeGrace):
			cerr = ctx.Err()
		}
	}
	if err == nil {
		err = cerr
	}
	return err
}

// Drain starts a graceful shutdown as a load balancer sees it: /_status fails
// with 503 so the health check removes this instance from rotation, and each
// connection is closed after its current response so clients reconnect through
// the load balancer, while requests keep being served. Call Stop once the load
// balancer has had time to notice (a few health-check intervals).
func (s *Server) Drain() {
	s.api.Drain()
	if s.httpSrv != nil {
		s.httpSrv.SetKeepAlivesEnabled(false)
	}
}

// URL is the base URL the server is listening on (valid after Start).
func (s *Server) URL() string { return s.url }

// AdminKey returns the PEM-encoded private key the admin user was bootstrapped
// with. Sign requests with this key (and AdminName) to act as the
// administrator, as long as AdminKeyCurrent says it still can: the server
// holds only the private key it generated, so once the admin replaces, deletes
// or lets that key expire through the keys API, this key no longer
// authenticates and the server has no private half of the new one to hand out.
func (s *Server) AdminKey() []byte { return s.adminKey }

// AdminKeyCurrent reports whether AdminKey is still one of the admin user's
// unexpired keys, so that it authenticates as the admin (and, with no WebUIKey
// configured, signs web-UI requests).
func (s *Server) AdminKeyCurrent() bool {
	held, err := s.holdsKey(s.store.Global(), "users", s.opts.AdminName, s.adminPub)
	return err == nil && held
}

// holdsKey reports whether pub is one of the named actor's unexpired keys.
func (s *Server) holdsKey(org *store.Org, collection, name string, pub *rsa.PublicKey) (bool, error) {
	pubs, _, _, ok, err := s.parseActorRecord(org, collection, name)
	if err != nil || !ok {
		return false, err
	}
	for _, p := range pubs {
		if p.Equal(pub) {
			return true, nil
		}
	}
	return false, nil
}

// dropRetiredValidatorKeys forgets, for each planned org that existed before
// this startup, a stored validator key its validator no longer holds: one
// rotated away, or one of an org since deleted and created again over the API
// by a version that did not delete the key with the org.
func (s *Server) dropRetiredValidatorKeys(plans []orgPlan) error {
	for _, p := range plans {
		if p.create || p.priv == nil {
			continue
		}
		org, ok, err := s.store.Org(p.name)
		if err != nil {
			return err
		}
		held := false
		if ok {
			if held, err = s.holdsKey(org, "clients", p.name+"-validator", &p.priv.PublicKey); err != nil {
				return err
			}
		}
		if !held {
			delete(s.validatorKeys, p.name)
		}
	}
	return nil
}

// AdminName returns the bootstrap admin user name.
func (s *Server) AdminName() string { return s.opts.AdminName }

// BootstrapWarning says why the configured bootstrap user (BootstrapUser) was
// not made an admin at startup: a user of that name exists that the bootstrap
// did not create. It is empty when the user was created or granted as usual.
func (s *Server) BootstrapWarning() string { return s.bootstrapWarning }

// ValidatorKey returns the PEM-encoded private key for an organization's
// "<org>-validator" client. It is nil if the server did not create the org at
// a bootstrap, or if the validator no longer held the key when it started.
// This is the key chef-client uses to register new nodes.
func (s *Server) ValidatorKey(org string) []byte { return s.validatorKeys[org] }

// StatsCredentials returns the HTTP Basic user and password GET /_stats
// accepts, including a password generated because none was configured.
func (s *Server) StatsCredentials() (user, password string) {
	return s.opts.StatsUser, s.opts.StatsPassword
}

// Store exposes the underlying store for programmatic seeding and inspection.
func (s *Server) Store() *store.Store { return s.store }

// Metrics returns the server's instrument registry, so an embedding program can
// gather the same numbers /_stats serves.
func (s *Server) Metrics() *metrics.Registry { return s.api.Metrics() }

// readHeaderTimeout bounds how long a client may take to send its request
// headers (the Slowloris defence for the header phase; Options.BodyTimeout,
// applied per request by limitBody, covers the body). Real chef-client and
// knife send headers immediately. There is no ReadTimeout or WriteTimeout:
// they would cap whole bodies and responses and cut off large cookbook
// transfers on slow links. Options.SendTimeout ends only the responses nobody
// is reading.
var readHeaderTimeout = 10 * time.Second

// maxHeaderBytes bounds a request's line and headers together; net/http
// answers 431 past it. A signed request's headers take a few KB, and the rest
// leaves room for a long search query in the URL. Without it net/http reads
// up to 1 MB per request from clients that have not authenticated.
const maxHeaderBytes = 64 << 10

// idleTimeout closes keep-alive connections that sit unused, so idle sockets
// cannot accumulate either. Clients reconnect transparently.
var idleTimeout = 2 * time.Minute
