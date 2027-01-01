// Package sqlite is the durable connector.Backend backed by SQLite via the pure-Go
// modernc.org/sqlite driver (no cgo). Object bodies and blob contents are stored
// opaquely, so the schema is invariant to Chef object shapes and a single static
// binary can persist all server state to a file.
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
	driver "modernc.org/sqlite"
)

// A migration is a single, ordered, forward-only schema change. The migrations
// list is APPEND-ONLY: once a version ships, its up func is a historical fact that
// some database has already run, so it must never be edited — fix mistakes by
// adding a new migration. up runs inside a transaction; it may issue DDL and/or
// rewrite data.
type migration struct {
	version int
	name    string
	up      func(q querier) error
	// usableBy is the schema version of the oldest server that can go on using
	// the database after this migration, so that one which only adds something
	// does not stop a rollback. Zero means none older. It is never below
	// ownedVersion: an older server does not check who owns the database.
	usableBy int
}

// ownedVersion is the first schema version whose servers own the database they
// use, and that records what usableBy says.
const ownedVersion = 3

// migrations is the ordered, append-only schema history. To evolve the schema,
// append a new entry with the next version; never edit or reorder existing ones.
var migrations = []migration{
	{
		version: 1,
		name:    "initial schema",
		up: func(q querier) error {
			_, err := q.Exec(`
CREATE TABLE objects (
  org TEXT NOT NULL, collection TEXT NOT NULL, key TEXT NOT NULL,
  body BLOB NOT NULL, PRIMARY KEY (org, collection, key));
CREATE TABLE blobs (
  org TEXT NOT NULL, checksum TEXT NOT NULL, content BLOB NOT NULL,
  PRIMARY KEY (org, checksum));
CREATE TABLE orgs (name TEXT PRIMARY KEY);`)
			return err
		},
	},
	{
		version: 2,
		name:    "object times and last actor",
		up: func(q querier) error {
			// Nullable: rows from before this migration have no known times, and
			// get none invented (connector.Meta reads NULL as unknown). Times are UTC
			// Unix nanoseconds.
			_, err := q.Exec(`
ALTER TABLE objects ADD COLUMN created_at INTEGER;
ALTER TABLE objects ADD COLUMN updated_at INTEGER;
ALTER TABLE objects ADD COLUMN updated_by TEXT;`)
			return err
		},
	},
	{
		version: ownedVersion,
		name:    "store owner",
		up: func(q querier) error {
			_, err := q.Exec(`
CREATE TABLE store_owner (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  token TEXT NOT NULL, holder TEXT NOT NULL, since INTEGER NOT NULL);
CREATE TABLE schema_usable_by (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  version INTEGER NOT NULL, as_of INTEGER NOT NULL);`)
			return err
		},
	},
}

// querier is the subset of *sql.DB / *sql.Tx the data methods use, so the same
// method bodies run either directly or inside a transaction.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRow(query string, args ...any) *sql.Row
	Exec(query string, args ...any) (sql.Result, error)
}

// Backend is a SQLite-backed connector.Backend. Writes route through q (the writer
// *sql.DB, or a *sql.Tx inside Tx); reads route through rq (the reader pool, or
// the same *sql.Tx inside Tx so a transaction observes its own writes). db is
// the writer pool, retained for Begin/Close; rdb is the reader pool (equal to db
// for :memory:, where a second handle would be a distinct database).
//
// The objects table carries the per-node check-in traffic (a GET then a PUT on
// every client run), and the pure-Go driver recompiles a SQL string on every
// Exec/QueryRow. The stObj* fields hold *sql.Stmt prepared once against the
// pools, so that hot path reuses an already-compiled statement instead of
// reparsing per call. They are nil inside a Tx (the Tx struct literal leaves
// them unset): a pool-bound statement would run outside the transaction, so the
// data methods fall back to raw SQL on the tx connection when the stmt is nil.
type Backend struct {
	db  *sql.DB
	rdb *sql.DB
	q   querier
	rq  querier

	stObjGet *sql.Stmt // reader pool: SELECT one object body

	stOwned   *sql.Stmt // writer pool: ownership check of every write transaction
	stHasOrg  *sql.Stmt // reader pool: org-existence probe (run on every request)
	stBlobGet *sql.Stmt // reader pool: SELECT one blob body
	stBlobHas *sql.Stmt // reader pool: blob-existence probe (cookbook upload)

	// cw, when non-nil, batches writes through a single coalescing committer
	// (WithGroupCommit). It is set only on the top-level Backend; the Tx view and
	// the coalescer's own per-batch view leave it nil, so writes made through
	// those run directly on their transaction connection.
	cw *coalescer

	own *owner // set only on the top-level Backend

	logger *slog.Logger // set only on the top-level Backend
}

// Option configures an optional Backend behavior at Open time.
type Option func(*config)

// config holds the resolved Open options.
type config struct {
	groupCommit bool
	logger      *slog.Logger
	noLock      bool // set by tests: behave as where file locks do not work
}

// WithGroupCommit enables the coalescing writer: instead of committing every
// write in its own transaction, concurrently-pending writes are batched into a
// single shared transaction and committed once. Under fleet write load this
// amortizes the per-commit WAL syscalls and roughly doubles write throughput; it
// adds a small latency cost to a write that finds no batch to join (a single
// serialized client), so it is opt-in and off by default. The commit contract is
// preserved: a write call does not return until its batch has committed, so a
// following read observes it.
func WithGroupCommit() Option {
	return func(c *config) { c.groupCommit = true }
}

// WithLogger sets where writes that SQLite fails are logged. The default is
// nowhere.
func WithLogger(l *slog.Logger) Option {
	return func(c *config) { c.logger = l }
}

// Open opens (creating if needed) a SQLite database at path and applies migrations.
// path is a file path; ":memory:" yields an ephemeral database (mainly for tests).
func Open(path string, opts ...Option) (*Backend, error) {
	cfg := config{logger: slog.New(slog.DiscardHandler)}
	for _, o := range opts {
		o(&cfg)
	}
	if err := securePath(path); err != nil {
		return nil, err
	}
	// Owned before anything is changed or read.
	file, err := databaseFile(path)
	if err != nil {
		return nil, err
	}
	var lockFile *os.File
	if file != "" && !cfg.noLock {
		if lockFile, err = lock(path, file); err != nil {
			return nil, err
		}
	}
	own := &owner{file: file, lock: lockFile, lost: make(chan struct{}), closed: make(chan struct{})}
	db, err := sql.Open("sqlite", dsnWithPragmas(path))
	if err != nil {
		if lockFile != nil {
			_ = lockFile.Close() // already failing; a close error adds nothing
		}
		return nil, err
	}
	// SQLite (even in WAL) admits exactly one writer at a time. With Go's default
	// unbounded pool, concurrent writers each grab a connection, collide on the
	// write lock, and busy-wait via usleep until busy_timeout — burning CPU and
	// thrashing the scheduler under fleet check-in load. Capping the writer pool to
	// a single connection turns that into a cheap in-process queue: writes serialize
	// on Go's connection mutex instead of spinning inside SQLite.
	db.SetMaxOpenConns(1)
	b := &Backend{db: db, q: db, rdb: db, rq: db, own: own, logger: cfg.logger}

	// WAL admits many readers concurrently with the single writer. Capping the
	// writer pool to one connection is right for writes, but forcing reads through
	// it too discards that concurrency: a dashboard scan then queues behind every
	// in-flight check-in. Give reads their own pool on the same file (query_only so
	// it never takes the write lock) so they run against the last committed
	// snapshot without blocking — or being blocked by — writers. A :memory: path is
	// per-connection, so a second handle would be a distinct empty database; there
	// reads must share the writer pool (memory-backed SQLite is test-only anyway).
	if !isMemory(path) {
		rdb, err := sql.Open("sqlite", dsnWithPragmas(path)+"&_pragma=query_only=true")
		if err != nil {
			_ = b.Close() // already failing; a close error adds nothing
			return nil, err
		}
		readers := max(4, runtime.NumCPU())
		rdb.SetMaxOpenConns(readers)
		rdb.SetMaxIdleConns(readers)
		b.rdb = rdb
		b.rq = rdb
	}

	if err := b.migrate(); err != nil {
		_ = b.Close() // already failing; a close error adds nothing
		return nil, err
	}
	if err := b.takeOwnership(path); err != nil {
		_ = b.Close() // already failing; a close error adds nothing
		return nil, err
	}
	if err := b.prepare(); err != nil {
		_ = b.Close() // already failing; a close error adds nothing
		return nil, err
	}
	if cfg.groupCommit {
		b.cw = newCoalescer(b)
	}
	if !isMemory(path) {
		go b.watchOwner()
	}
	return b, nil
}

// A writeJob is one queued write awaiting the coalescer. apply performs the
// write against a Backend bound to the shared batch transaction (so it reuses
// the ordinary tx-fallback code path); done receives the write's result once the
// batch the job rode commits.
type writeJob struct {
	op    string    // the name of the write, for the log
	at    time.Time // when it was submitted
	apply func(tb *Backend) error
	done  chan error
}

// coalescer serializes all writes through one goroutine that batches whatever is
// queued into a single transaction and commits once, amortizing the per-commit
// WAL syscalls across the batch. A write does not return until its batch has
// committed, preserving the read-after-write contract.
type coalescer struct {
	b    *Backend       // owns db/rdb; used to build per-batch tx views
	ch   chan *writeJob // submitted writes awaiting a batch
	done chan struct{}  // closed when the loop has drained and exited
	// mu is held shared to submit and exclusively to close ch, so a write that
	// outlives the server's shutdown finds closed set, not a closed channel.
	mu     sync.RWMutex
	closed bool
	// once guards the shutdown, so closing a Backend twice is a no-op rather
	// than a panic on an already-closed channel. Shutdown paths overlap in
	// practice — a deferred stop alongside an explicit one — and crashing the
	// process is a much worse outcome than doing nothing.
	once sync.Once
}

var errClosed = errors.New("sqlite: store is closed")

func newCoalescer(b *Backend) *coalescer {
	c := &coalescer{b: b, ch: make(chan *writeJob, 1024), done: make(chan struct{})}
	go c.loop()
	return c
}

// submit enqueues apply and blocks until its batch commits, returning the write's
// result (including the commit error, if the batch failed to commit).
func (c *coalescer) submit(op string, apply func(tb *Backend) error) error {
	j := &writeJob{op: op, at: time.Now(), apply: apply, done: make(chan error, 1)}
	c.mu.RLock()
	if c.closed {
		c.mu.RUnlock()
		c.b.logFailed(failedWrite{op: op, err: errClosed})
		return connector.NotApplied(errClosed)
	}
	c.ch <- j
	c.mu.RUnlock()
	return <-j.done
}

// loop is the single writer goroutine. It blocks for the next job, then greedily
// (and non-blockingly) drains everything already queued into one batch — so the
// batch is size 1 under no load and grows naturally under load, never waiting to
// accumulate and thus never adding latency to grow a batch.
func (c *coalescer) loop() {
	defer close(c.done)
	var batch []*writeJob
	for first := range c.ch {
		batch = append(batch[:0], first)
		for drained := false; !drained; {
			select {
			case j, open := <-c.ch:
				if !open {
					drained = true // closing: finish what was queued
					break
				}
				batch = append(batch, j)
			default:
				drained = true
			}
		}
		c.runBatch(batch)
	}
}

// txView builds a Backend bound to tx: cw and the prepared statements are nil, so
// every write method run against it takes its ordinary in-transaction path (raw
// SQL on tx), exactly like Backend.Tx.
func (c *coalescer) txView(tx *sql.Tx) *Backend {
	return &Backend{db: c.b.db, rdb: c.b.rdb, q: tx, rq: tx}
}

// runBatch applies every job in one transaction and commits once. ErrConflict,
// ErrNotFound and ErrOrgNotFound are normal write results (the row's statement
// succeeded as a no-op; see noOp), so they do not abort the batch. Any other apply error drops the
// whole batch to isolated single-job retries so one bad write cannot fail its innocent neighbors and
// each job still gets its true result. A failed commit fails every job instead: it may have landed, and
// a job run again would answer for the second run (a delete would find nothing to delete).
func (c *coalescer) runBatch(batch []*writeJob) {
	tx, err := c.b.begin(context.Background())
	began := time.Now()
	failed := func(err error) {
		c.b.logFailed(failedWrite{op: opsOf(batch), err: err, waited: began.Sub(batch[0].at), took: time.Since(began), batch: len(batch)})
	}
	if err != nil {
		failed(err)
		c.fail(batch, err)
		return
	}
	tb := c.txView(tx)
	results := make([]error, len(batch))
	for i, j := range batch {
		results[i] = j.apply(tb)
		if results[i] != nil && !noOp(results[i]) {
			tx.Rollback()
			c.runIsolated(batch)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		failed(err)
		c.fail(batch, err)
		return
	}
	for i, j := range batch {
		j.done <- results[i] // nil or a no-op's error, now committed
	}
}

// runIsolated re-runs each job in its own transaction, used when a job in a
// batch failed before the batch was committed. Re-running an apply is safe: the failed batch was
// rolled back, so each job starts from the last committed state, and apply
// overwrites any result it captures.
func (c *coalescer) runIsolated(batch []*writeJob) {
	for _, j := range batch {
		tx, err := c.b.begin(context.Background())
		began := time.Now()
		failed := func(err error) {
			c.b.logFailed(failedWrite{op: j.op, err: err, waited: began.Sub(j.at), took: time.Since(began), batch: len(batch)})
		}
		if err != nil {
			failed(err)
			j.done <- err
			continue
		}
		err = j.apply(c.txView(tx))
		if err != nil && !noOp(err) {
			tx.Rollback()
			failed(err)
			j.done <- connector.NotApplied(err)
			continue
		}
		if cerr := tx.Commit(); cerr != nil {
			failed(cerr)
			j.done <- cerr
		} else {
			j.done <- err
		}
	}
}

// noOp reports whether err is a write result whose statement changed nothing
// and succeeded: a Create that found the key, an Update that did not, or a write
// into a missing org.
func noOp(err error) bool {
	return errors.Is(err, connector.ErrConflict) || errors.Is(err, connector.ErrNotFound) ||
		errors.Is(err, connector.ErrOrgNotFound)
}

// fail reports err to every job in batch (used when a batch transaction cannot
// begin or fails to commit).
func (c *coalescer) fail(batch []*writeJob, err error) {
	for _, j := range batch {
		j.done <- err
	}
}

// close stops the writer goroutine and waits for it to drain. A write
// submitted after it is refused.
func (c *coalescer) close() {
	c.once.Do(func() {
		c.mu.Lock()
		c.closed = true
		close(c.ch)
		c.mu.Unlock()
		<-c.done
	})
}

// SQL for the objects-table hot path, shared by the prepared statements and the
// raw fallback used inside a transaction.
const (
	sqlObjGet = `SELECT body FROM objects WHERE org=? AND collection=? AND key=?`
	// A write stores a row only into the global space ('') or an org that
	// exists, checked in the same statement, so a request that found an org
	// before it was deleted cannot leave rows behind under the name (?1 is
	// the org in every statement using it). An update keeps created_at: only
	// a new row takes the stamp as its creation.
	sqlOrgExists  = ` WHERE ?1='' OR EXISTS (SELECT 1 FROM orgs WHERE name=?1)`
	sqlObjPut     = `INSERT INTO objects(org,collection,key,body,created_at,updated_at,updated_by) SELECT ?1,?2,?3,?4,?5,?6,?7` + sqlOrgExists + ` ON CONFLICT(org,collection,key) DO UPDATE SET body=excluded.body, updated_at=excluded.updated_at, updated_by=excluded.updated_by`
	sqlObjCreate  = `INSERT INTO objects(org,collection,key,body,created_at,updated_at,updated_by) SELECT ?1,?2,?3,?4,?5,?6,?7` + sqlOrgExists + ` ON CONFLICT(org,collection,key) DO NOTHING`
	sqlObjUpdate  = `UPDATE objects SET body=?, updated_at=?, updated_by=? WHERE org=? AND collection=? AND key=?`
	sqlObjMeta    = `SELECT created_at, updated_at, updated_by FROM objects WHERE org=? AND collection=? AND key=?`
	sqlObjSetMeta = `UPDATE objects SET created_at=?, updated_at=?, updated_by=? WHERE org=? AND collection=? AND key=?`
	// One statement, so of several deletes racing for a row exactly one gets
	// its body back.
	sqlObjDelete = `DELETE FROM objects WHERE org=? AND collection=? AND key=? RETURNING body`

	sqlHasOrg     = `SELECT 1 FROM orgs WHERE name=?`
	sqlBlobGet    = `SELECT content FROM blobs WHERE org=? AND checksum=?`
	sqlBlobHas    = `SELECT 1 FROM blobs WHERE org=? AND checksum=?`
	sqlBlobPut    = `INSERT INTO blobs(org,checksum,content) SELECT ?1,?2,?3` + sqlOrgExists + ` ON CONFLICT(org,checksum) DO UPDATE SET content=excluded.content`
	sqlBlobDelete = `DELETE FROM blobs WHERE org=? AND checksum=?`
)

// prepare compiles the objects-table hot-path statements once, after migration.
// Reads bind to the reader pool, writes to the writer pool; database/sql lazily
// (re)prepares each statement per pooled connection and caches it, so every
// connection reuses a compiled plan. Must run after migrate (the objects table
// must exist) and only on a top-level Backend (never inside a Tx).
func (b *Backend) prepare() error {
	var err error
	if b.stObjGet, err = b.rdb.Prepare(sqlObjGet); err != nil {
		return err
	}
	if b.stOwned, err = b.db.Prepare(sqlOwned); err != nil {
		return err
	}
	if b.stHasOrg, err = b.rdb.Prepare(sqlHasOrg); err != nil {
		return err
	}
	if b.stBlobGet, err = b.rdb.Prepare(sqlBlobGet); err != nil {
		return err
	}
	if b.stBlobHas, err = b.rdb.Prepare(sqlBlobHas); err != nil {
		return err
	}
	return nil
}

// queryRow runs a single-row read through the prepared statement st when set,
// else as raw SQL on rq (the path taken inside a Tx, where st is nil so the read
// uses the transaction's own connection).
func (b *Backend) queryRow(st *sql.Stmt, query string, args ...any) *sql.Row {
	if st != nil {
		return st.QueryRow(args...)
	}
	return b.rq.QueryRow(query, args...)
}

// coalesce runs the write fn in a transaction that checks ownership: one the
// group-commit coalescer shares between the writes that are waiting (when
// enabled on this Backend), the one b is already bound to, or one of its own. fn
// may run more than once if a job in its batch fails and the rest are retried,
// so it must be safe to repeat: every write method here is (it only issues SQL
// and overwrites any captured result).
// op names the write in the log.
func (b *Backend) coalesce(op string, fn func(tb *Backend) error) error {
	if b.cw != nil {
		return b.cw.submit(op, fn)
	}
	return b.atomically(op, fn)
}

// Connector describes the SQLite store.
var Connector = connector.Connector{
	Name:    "sqlite",
	Summary: "in a file on this host",
	Durable: true,
	Local:   true,
	Options: []connector.OptionSpec{
		{Name: "path", Required: true, Public: true, Doc: "database file, created if missing; --db is short for it"},
		{Name: "group_commit", Type: connector.Bool, Default: "true", Public: true, Doc: "batch concurrent writes into shared commits: much higher write throughput and far better tail latency under fleet load, at a few microseconds more for a lone write"},
	},
	Open: func(_ context.Context, o connector.Options) (connector.Backend, error) {
		opts := []Option{WithLogger(o.Logger())}
		if o.Bool("group_commit") {
			opts = append(opts, WithGroupCommit())
		}
		b, err := Open(o.String("path"), opts...)
		if err != nil {
			return nil, err // not a nil *Backend in a non-nil interface
		}
		return b, nil
	},
	Status: func(ctx context.Context, o connector.Options) (connector.Status, error) {
		return status(ctx, o.String("path"))
	},
}

// isMemory reports whether path designates an in-memory database, whose pages
// live only within a single connection and so cannot be shared by a second pool.
func isMemory(path string) bool {
	return strings.Contains(path, ":memory:") || strings.Contains(path, "mode=memory")
}

// dsnWithPragmas appends connection pragmas to path as modernc _pragma query
// params. Unlike a one-shot db.Exec("PRAGMA ..."), these run on EVERY pooled
// connection, so busy_timeout actually applies pool-wide — without it concurrent
// writers get SQLITE_BUSY instead of waiting. WAL allows concurrent readers
// alongside the single writer; journal_mode is persisted in the file header but
// set here too so a fresh database starts in WAL immediately.
func dsnWithPragmas(path string) string {
	q := url.Values{}
	q.Add("_pragma", "busy_timeout=5000")
	q.Add("_pragma", "journal_mode=WAL")
	q.Add("_pragma", "foreign_keys=1")
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	return path + sep + q.Encode()
}

// migrate brings the database up to the latest schema version by applying every
// pending migration. It is forward-only and safe to run on every Open.
func (b *Backend) migrate() error { return applyMigrations(b.db, migrations) }

// Version returns the database's current schema version (0 if unmigrated).
func (b *Backend) Version() (int, error) { return schemaVersion(b.db) }

// schemaVersion reads the highest applied migration version, or 0 if none.
func schemaVersion(db *sql.DB) (int, error) {
	var v int
	err := db.QueryRow(`SELECT COALESCE(MAX(version),0) FROM schema_migrations`).Scan(&v)
	return v, err
}

// applyMigrations runs every migration in migs whose version exceeds the
// database's recorded version, in order, each inside its own transaction
// (recording the version on success so a migration applies exactly once). A
// database recorded at a higher version than migs knows about is rejected rather
// than run against an unknown schema (forward-only; no silent downgrade). Taking
// migs as a parameter lets tests drive the engine with synthetic migration sets.
func applyMigrations(db *sql.DB, migs []migration) error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY)`); err != nil {
		return fmt.Errorf("schema_migrations: %w", err)
	}
	current, err := schemaVersion(db)
	if err != nil {
		return err
	}
	last := 0
	if len(migs) > 0 {
		last = migs[len(migs)-1].version
	}
	if current > last {
		var usableBy int
		// Believed only if the newest migration vouched for it.
		if err := db.QueryRow(`SELECT version FROM schema_usable_by WHERE as_of=?`, current).Scan(&usableBy); err == nil && usableBy <= last {
			return nil
		}
		return fmt.Errorf("database schema is version %d but this cinc-server-ng only knows up to %d; upgrade the binary", current, last)
	}
	for _, m := range migs {
		if m.version <= current {
			continue
		}
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		if err := m.up(tx); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %d (%s): %w", m.version, m.name, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_migrations(version) VALUES (?)`, m.version); err != nil {
			tx.Rollback()
			return fmt.Errorf("record migration %d: %w", m.version, err)
		}
		if m.version >= ownedVersion {
			usableBy := m.usableBy
			if usableBy == 0 {
				usableBy = m.version
			}
			// Never lowered: an earlier migration's demand still stands.
			if _, err := tx.Exec(`INSERT INTO schema_usable_by(id,version,as_of) VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET version=max(version,excluded.version), as_of=excluded.as_of`, max(usableBy, ownedVersion), m.version); err != nil {
				tx.Rollback()
				return fmt.Errorf("record migration %d: %w", m.version, err)
			}
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

func (b *Backend) Get(ctx context.Context, org, coll, key string) ([]byte, bool, error) {
	var body []byte
	err := b.queryRow(b.stObjGet, sqlObjGet, org, coll, key).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return body, true, nil
}

func (b *Backend) Put(ctx context.Context, org, coll, key string, val []byte, st connector.Stamp) error {
	at, by := nanos(st.At), text(st.By)
	return b.coalesce("put", func(tb *Backend) error {
		res, err := tb.q.Exec(sqlObjPut, org, coll, key, val, at, at, by)
		return orgWritten(res, err)
	})
}

// orgWritten turns the result of an upsert guarded by sqlOrgExists into
// ErrOrgNotFound when it stored nothing, which only a missing org causes.
func orgWritten(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return connector.ErrOrgNotFound
	}
	return nil
}

func (b *Backend) Create(ctx context.Context, org, coll, key string, val []byte, st connector.Stamp) error {
	at, by := nanos(st.At), text(st.By)
	return b.coalesce("create", func(tb *Backend) error {
		res, err := tb.q.Exec(sqlObjCreate, org, coll, key, val, at, at, by)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			// Nothing stored: the key exists, or the org does not.
			if ok, err := tb.writable(org); err != nil {
				return err
			} else if !ok {
				return connector.ErrOrgNotFound
			}
			return connector.ErrConflict
		}
		return nil
	})
}

// CreateAll is one job for the coalescer, so with group commit it costs a
// batch no more commits than a single write does. The create comes first: a
// conflict (or a missing org) is found before anything is stored, as a batch
// needs of a job it does not roll back for (see noOp).
func (b *Backend) CreateAll(ctx context.Context, org string, writes []connector.Write, st connector.Stamp) error {
	return b.coalesce("create_all", func(tb *Backend) error {
		return tb.atomically("create_all", func(tb *Backend) error {
			if err := tb.Create(ctx, org, writes[0].Collection, writes[0].Key, writes[0].Value, st); err != nil {
				return err
			}
			for _, w := range writes[1:] {
				if err := tb.Put(ctx, org, w.Collection, w.Key, w.Value, st); err != nil {
					return err
				}
			}
			return nil
		})
	})
}

func (b *Backend) Update(ctx context.Context, org, coll, key string, val []byte, st connector.Stamp) error {
	at, by := nanos(st.At), text(st.By)
	return b.coalesce("update", func(tb *Backend) error {
		res, err := tb.q.Exec(sqlObjUpdate, val, at, by, org, coll, key)
		return objectWritten(res, err)
	})
}

// objectWritten turns the result of an UPDATE of one object into ErrNotFound
// when there was none.
func objectWritten(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return connector.ErrNotFound
	}
	return nil
}

// writable reports whether org is the global space or an org that exists, read
// on the write connection (or transaction) so it sees what the write just saw.
func (b *Backend) writable(org string) (bool, error) {
	if org == "" {
		return true, nil
	}
	var one int
	err := b.q.QueryRow(sqlHasOrg, org).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func (b *Backend) Meta(ctx context.Context, org, coll, key string) (connector.Meta, bool, error) {
	var created, updated sql.NullInt64
	var by sql.NullString
	err := b.rq.QueryRow(sqlObjMeta, org, coll, key).Scan(&created, &updated, &by)
	if errors.Is(err, sql.ErrNoRows) {
		return connector.Meta{}, false, nil
	}
	if err != nil {
		return connector.Meta{}, false, err
	}
	return connector.Meta{CreatedAt: fromNanos(created), UpdatedAt: fromNanos(updated), UpdatedBy: by.String}, true, nil
}

func (b *Backend) SetMeta(ctx context.Context, org, coll, key string, m connector.Meta) error {
	return b.coalesce("set_meta", func(tb *Backend) error {
		res, err := tb.q.Exec(sqlObjSetMeta, nanos(m.CreatedAt), nanos(m.UpdatedAt), text(m.UpdatedBy), org, coll, key)
		return objectWritten(res, err)
	})
}

// nanos stores t as UTC Unix nanoseconds, and the zero time (unknown) as NULL.
func nanos(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UnixNano()
}

func fromNanos(n sql.NullInt64) time.Time {
	if !n.Valid {
		return time.Time{}
	}
	return time.Unix(0, n.Int64).UTC()
}

// text stores an empty actor as NULL.
func text(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (b *Backend) Delete(ctx context.Context, org, coll, key string) ([]byte, bool, error) {
	var old []byte
	var existed bool
	err := b.coalesce("delete", func(tb *Backend) error {
		old, existed = nil, false
		var body []byte
		err := tb.q.QueryRow(sqlObjDelete, org, coll, key).Scan(&body)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		old, existed = body, true
		return nil
	})
	return old, existed, err
}

func (b *Backend) Keys(ctx context.Context, org, coll string) ([]string, error) {
	rows, err := b.rq.QueryContext(ctx,
		`SELECT key FROM objects WHERE org=? AND collection=? ORDER BY key`, org, coll)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

func (b *Backend) Range(ctx context.Context, org, coll string, fn func(key string, raw []byte) bool) error {
	rows, err := b.rq.QueryContext(ctx,
		`SELECT key, body FROM objects WHERE org=? AND collection=? ORDER BY key`, org, coll)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		var body []byte
		if err := rows.Scan(&k, &body); err != nil {
			return err
		}
		if !fn(k, body) {
			return nil
		}
	}
	return rows.Err()
}

func (b *Backend) Collections(ctx context.Context, org string) ([]string, error) {
	rows, err := b.rq.QueryContext(ctx,
		`SELECT DISTINCT collection FROM objects WHERE org=? ORDER BY collection`, org)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var colls []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		colls = append(colls, c)
	}
	return colls, rows.Err()
}

func (b *Backend) PutBlob(ctx context.Context, org, checksum string, data []byte) error {
	return b.coalesce("put_blob", func(tb *Backend) error {
		return orgWritten(tb.q.Exec(sqlBlobPut, org, checksum, data))
	})
}

func (b *Backend) Blob(ctx context.Context, org, checksum string) ([]byte, bool, error) {
	var content []byte
	err := b.queryRow(b.stBlobGet, sqlBlobGet, org, checksum).Scan(&content)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return content, true, nil
}

func (b *Backend) HasBlob(ctx context.Context, org, checksum string) (bool, error) {
	var one int
	err := b.queryRow(b.stBlobHas, sqlBlobHas, org, checksum).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func (b *Backend) DeleteBlob(ctx context.Context, org, checksum string) error {
	return b.coalesce("delete_blob", func(tb *Backend) error {
		_, err := tb.q.Exec(sqlBlobDelete, org, checksum)
		return err
	})
}

// CreateOrg records the org and, in the same transaction, discards any rows
// held under its name, so the new org starts empty.
func (b *Backend) CreateOrg(ctx context.Context, name string) error {
	return b.coalesce("create_org", func(tb *Backend) error {
		return tb.atomically("create_org", func(tb *Backend) error {
			res, err := tb.q.Exec(`INSERT INTO orgs(name) VALUES(?) ON CONFLICT(name) DO NOTHING`, name)
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			if n == 0 {
				return connector.ErrConflict
			}
			return tb.dropRows(name)
		})
	})
}

// atomically runs fn in a transaction: the one b is already bound to, or a
// new one on the writer pool.
func (b *Backend) atomically(op string, fn func(tb *Backend) error) error {
	if _, pool := b.q.(*sql.DB); !pool {
		return fn(b)
	}
	return b.transact(context.Background(), op, func(tx connector.Tx) error { return fn(tx.(*Backend)) })
}

// dropRows deletes every object and blob held under org.
func (b *Backend) dropRows(org string) error {
	if _, err := b.q.Exec(`DELETE FROM objects WHERE org=?`, org); err != nil {
		return err
	}
	_, err := b.q.Exec(`DELETE FROM blobs WHERE org=?`, org)
	return err
}

func (b *Backend) DeleteOrg(ctx context.Context, name string) (bool, error) {
	var existed bool
	err := b.coalesce("delete_org", func(tb *Backend) error {
		return tb.atomically("delete_org", func(tb *Backend) error {
			res, err := tb.q.Exec(`DELETE FROM orgs WHERE name=?`, name)
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			existed = n > 0
			if !existed {
				return nil
			}
			return tb.dropRows(name)
		})
	})
	return existed, err
}

func (b *Backend) ListOrgs(ctx context.Context) ([]string, error) {
	rows, err := b.rq.QueryContext(ctx, `SELECT name FROM orgs ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		names = append(names, n)
	}
	return names, rows.Err()
}

func (b *Backend) HasOrg(ctx context.Context, name string) (bool, error) {
	var one int
	err := b.queryRow(b.stHasOrg, sqlHasOrg, name).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// Tx runs fn inside a single SQL transaction: returning nil commits, returning a
// non-nil error rolls back and propagates it. The Backend passed to fn routes its
// queries through the transaction, so it observes its own writes and nothing is
// visible to other connections until commit.
func (b *Backend) Tx(ctx context.Context, fn func(tx connector.Tx) error) error {
	return b.transact(ctx, "transaction", fn)
}

// transact is Tx for the write op.
func (b *Backend) transact(ctx context.Context, op string, fn func(tx connector.Tx) error) error {
	asked := time.Now()
	sqlTx, err := b.begin(ctx)
	began := time.Now()
	failed := func(err error) {
		b.logFailed(failedWrite{op: op, err: err, waited: began.Sub(asked), took: time.Since(began)})
	}
	if err != nil {
		failed(err)
		return err
	}
	// For an fn that panics, too: the writer pool's one connection would
	// otherwise never come back, and every write would wait for it. After a
	// commit this does nothing.
	defer sqlTx.Rollback()
	// Inside the transaction both reads and writes use the tx connection so it
	// observes its own uncommitted writes (the reader pool would only see the last
	// committed snapshot).
	if err := fn(&Backend{db: b.db, rdb: b.rdb, q: sqlTx, rq: sqlTx}); err != nil {
		// Any other error is the caller's way to call the transaction off.
		if _, ok := errors.AsType[*driver.Error](err); ok {
			failed(err)
		}
		return err
	}
	if err := sqlTx.Commit(); err != nil {
		failed(err)
		return err
	}
	return nil
}

// failedWrite is a write, or a batch of them, that SQLite did not carry out.
type failedWrite struct {
	op  string
	err error
	// waited is the time until the write had the one connection that writes,
	// and took the time after that, in which SQLite may wait for a lock that
	// another process holds.
	waited, took time.Duration
	batch        int // how many writes shared the commit; 0 without group commit
}

// logFailed logs f, here where its timing and batch are known, unless its error
// is one that the server expects. The error that says another process owns the
// database is one of those: losing the store is reported through Lost.
func (b *Backend) logFailed(f failedWrite) {
	if noOp(f.err) || errors.Is(f.err, connector.ErrRetry) || errors.Is(f.err, connector.ErrNotOwner) ||
		errors.Is(f.err, context.Canceled) {
		return
	}
	attrs := []any{"operation", f.op, "error", f.err,
		"waited_ms", float64(f.waited.Microseconds()) / 1000, "took_ms", float64(f.took.Microseconds()) / 1000}
	if f.batch > 0 {
		attrs = append(attrs, "batch", f.batch)
	}
	b.logger.Error("sqlite write failed", attrs...)
}

// opsOf names the distinct writes in batch.
func opsOf(batch []*writeJob) string {
	var ops []string
	for _, j := range batch {
		if !slices.Contains(ops, j.op) {
			ops = append(ops, j.op)
		}
	}
	return strings.Join(ops, ",")
}

// Ping implements connector.Backend: the writer pool must reach the database, and a
// reader must read the database header (PRAGMA schema_version), so a closed
// backend or an unreadable file fails the check.
func (b *Backend) Ping(ctx context.Context) error {
	if err := b.db.PingContext(ctx); err != nil {
		return err
	}
	var v int
	return b.rdb.QueryRowContext(ctx, "PRAGMA schema_version").Scan(&v)
}

func (b *Backend) Close() error {
	if !b.own.end() {
		return nil
	}
	// Stop the coalescing writer first so no batch is mid-commit on the writer
	// pool when we close it (and so its goroutine exits).
	if b.cw != nil {
		b.cw.close()
	}
	// Let go of the database, unless it has another owner by now. The lock says
	// so too, but not where locks do not work.
	_, _ = b.db.Exec(`DELETE FROM store_owner WHERE token=?`, b.own.token) // the next owner replaces it anyway
	// db.Close releases statements prepared against the pool, but close them
	// explicitly first for orderly teardown (and to release reader-pool
	// statements before that pool closes below). Each is nil-safe to close.
	for _, st := range []*sql.Stmt{
		b.stOwned, b.stObjGet, b.stHasOrg, b.stBlobGet, b.stBlobHas,
	} {
		if st != nil {
			_ = st.Close() // db.Close releases these anyway; its error is the one returned
		}
	}
	err := b.db.Close()
	if b.rdb != nil && b.rdb != b.db {
		if rerr := b.rdb.Close(); err == nil {
			err = rerr
		}
	}
	// Last, so that the next owner finds everything this one wrote.
	if b.own.lock != nil {
		if lerr := b.own.lock.Close(); err == nil {
			err = lerr
		}
	}
	return err
}
