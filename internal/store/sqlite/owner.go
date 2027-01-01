package sqlite

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
)

// Ownership.
//
// The server keeps indexes in memory, so two of them on one database would each
// act on what the other has changed since. A Backend therefore owns its
// database, in two ways, because neither is enough alone:
//
//   - It holds a lock on a file beside the database, which the kernel releases if
//     the process dies. That is what refuses a second server.
//   - Its random token is in the database, and every write checks it in the
//     transaction that makes the write. File locks do not work on some network
//     filesystems; there, a second server takes the database over, and the
//     first one's writes fail from then on instead of mixing with its.
type owner struct {
	token string
	file  string   // the database, by the one name it has here; "" in memory
	lock  *os.File // nil for an in-memory database, or where locks do not work

	mu     sync.Mutex
	over   bool // lost or closed
	lost   chan struct{}
	closed chan struct{}
}

// ownerCheckEvery is how often an idle server looks whether it still owns the
// database. A write finds out by itself.
const ownerCheckEvery = 2 * time.Second

// lostFiles has the databases without a lock that this process has lost to
// another. It must not take one back while the other may be using it, or the two
// would take it from each other in turn forever.
var lostFiles sync.Map

const (
	sqlOwned     = `SELECT 1 FROM store_owner WHERE token=?`
	sqlTakeOwner = `INSERT INTO store_owner(id,token,holder,since) VALUES(1,?,?,?) ON CONFLICT(id) DO UPDATE SET token=excluded.token, holder=excluded.holder, since=excluded.since`
)

// databaseFile returns the file of the database at path, or "" for one in
// memory. A database reached by two names, a symlink being one of them, has one
// file, and so one lock.
func databaseFile(path string) (string, error) {
	if isMemory(path) {
		return "", nil
	}
	file, _ := fileName(path)
	real, err := filepath.EvalSymlinks(file)
	if errors.Is(err, fs.ErrNotExist) {
		return file, nil
	}
	if err != nil {
		return "", fmt.Errorf("resolve database path: %w", err)
	}
	return filepath.Abs(real)
}

// lock takes the lock file beside the database at path, whose file is given,
// and returns an OwnedError if another process has it.
func lock(path, file string) (*os.File, error) {
	// Never deleted, not even on Close: a process that is about to lock it has
	// it open already, and would then hold a lock nobody else sees.
	f, err := createLockFile(file+".lock", file)
	if err != nil {
		return nil, fmt.Errorf("open the database's lock file: %w", err)
	}
	switch err := tryLock(f); {
	case err == nil:
		return f, nil
	case errors.Is(err, errLocked):
		_ = f.Close() // nothing was written
		return nil, &connector.OwnedError{Holder: holder(path)}
	case errors.Is(err, errors.ErrUnsupported):
		_ = f.Close() // nothing was written
		return nil, nil
	default:
		_ = f.Close() // nothing was written
		return nil, fmt.Errorf("lock %s: %w", f.Name(), err)
	}
}

// holder describes the owner on record in the database at path.
func holder(path string) string {
	const unknown = "it does not say who it is"
	db, err := sql.Open("sqlite", dsnWithPragmas(path)+"&_pragma=query_only=true")
	if err != nil {
		return unknown
	}
	defer func() { _ = db.Close() }() // only read from
	var who string
	var since int64
	if db.QueryRow(`SELECT holder, since FROM store_owner`).Scan(&who, &since) != nil {
		return unknown
	}
	return fmt.Sprintf("%s, since %s", who, time.Unix(0, since).UTC().Format(time.RFC3339))
}

// takeOwnership records this process as the owner of the database at path. The
// lock is held already, if there is one.
func (b *Backend) takeOwnership(path string) error {
	if _, lost := lostFiles.Load(b.own.file); lost && b.own.lock == nil {
		var one int
		switch err := b.db.QueryRow(`SELECT 1 FROM store_owner`).Scan(&one); {
		case err == nil:
			return &connector.OwnedError{Holder: holder(path)}
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
		lostFiles.Delete(b.own.file) // the other let go of it
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return err
	}
	host, err := os.Hostname()
	if err != nil {
		host = "unknown host"
	}
	b.own.token = hex.EncodeToString(raw[:])
	_, err = b.db.Exec(sqlTakeOwner, b.own.token, fmt.Sprintf("process %d on %s", os.Getpid(), host), time.Now().UnixNano())
	return err
}

// watchOwner notices a takeover while there are no writes to notice it.
func (b *Backend) watchOwner() {
	tick := time.NewTicker(ownerCheckEvery)
	defer tick.Stop()
	for {
		select {
		case <-b.own.closed:
			return
		case <-b.own.lost:
			return
		case <-tick.C:
			var one int
			// Any other error says nothing about who owns the database.
			if err := b.rdb.QueryRow(sqlOwned, b.own.token).Scan(&one); errors.Is(err, sql.ErrNoRows) {
				b.own.lose()
			}
		}
	}
}

func (o *owner) lose() {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.over {
		o.over = true
		if o.lock == nil {
			lostFiles.Store(o.file, true)
		}
		close(o.lost)
	}
}

// end marks a closed backend, reporting whether it was the first to.
func (o *owner) end() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	select {
	case <-o.closed:
		return false
	default:
	}
	o.over = true
	close(o.closed)
	return true
}

// Held implements connector.Backend.
func (b *Backend) Held() bool {
	b.own.mu.Lock()
	defer b.own.mu.Unlock()
	return !b.own.over
}

// Lost implements connector.Backend.
func (b *Backend) Lost() <-chan struct{} { return b.own.lost }

// begin starts a write transaction, which it refuses with ErrNotOwner if the
// database has another owner. Should one take over before the commit, SQLite
// fails the transaction's first write, since what it read has changed.
func (b *Backend) begin(ctx context.Context) (*sql.Tx, error) {
	tx, err := b.db.BeginTx(context.WithoutCancel(ctx), nil)
	if err != nil {
		return nil, connector.NotApplied(err)
	}
	var one int
	err = tx.Stmt(b.stOwned).QueryRow(b.own.token).Scan(&one)
	if err == nil {
		return tx, nil
	}
	_ = tx.Rollback() // nothing was written
	if errors.Is(err, sql.ErrNoRows) {
		b.own.lose()
		return nil, connector.ErrNotOwner
	}
	return nil, connector.NotApplied(err)
}

// status describes the database at path, changing nothing.
func status(ctx context.Context, path string) (connector.Status, error) {
	st := connector.Status{KnownSchema: migrations[len(migrations)-1].version}
	file, err := databaseFile(path)
	if err != nil {
		return st, err
	}
	if file == "" {
		return st, errors.New("a database in memory has no status")
	}
	if _, err := os.Stat(file); err != nil {
		return st, fmt.Errorf("no database: %w", err)
	}
	name, _ := fileName(path)
	if err := checkLinks(name); err != nil {
		return st, err
	}
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	db, err := sql.Open("sqlite", path+sep+"_pragma=busy_timeout(5000)&_pragma=query_only(true)")
	if err != nil {
		return st, err
	}
	defer func() { _ = db.Close() }() // only read from
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version),0) FROM schema_migrations`).Scan(&st.Schema); err != nil {
		return st, fmt.Errorf("not a cinc-server-ng database: %w", err)
	}
	if _, err := os.Stat(file + ".lock"); errors.Is(err, fs.ErrNotExist) {
		return st, nil // never opened by a version that owns it
	}
	f, err := openLockFile(file + ".lock")
	if err != nil {
		return st, err
	}
	defer func() { _ = f.Close() }() // releases the lock, if this got it
	switch err := tryLock(f); {
	case errors.Is(err, errLocked):
		st.InUse, st.Holder = true, holder(path)
	case errors.Is(err, errors.ErrUnsupported):
		// The owner on record is there until it closes the database.
		var one int
		st.InUse = db.QueryRowContext(ctx, `SELECT 1 FROM store_owner`).Scan(&one) == nil
		st.Holder = holder(path)
	case err != nil:
		return st, err
	}
	return st, nil
}
