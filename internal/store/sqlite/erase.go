package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
)

// TxErasing implements connector.Eraser: what fn overwrites is zeroed in its
// page. The setting costs every write that frees a page, so it is only on for
// this one. It belongs to the connection, of which the writer pool has just one.
func (b *Backend) TxErasing(ctx context.Context, fn func(tx connector.Tx) error) error {
	if _, err := b.db.ExecContext(ctx, "PRAGMA secure_delete=ON"); err != nil {
		return connector.NotApplied(err)
	}
	defer func() { _, _ = b.db.Exec("PRAGMA secure_delete=OFF") }() // left on, it is only slower
	return b.Tx(ctx, fn)
}

// Erase implements connector.Eraser. VACUUM rewrites the database without its
// free pages, and the checkpoint empties the WAL, which holds copies of pages as
// they were.
//
// VACUUM cannot run in a transaction, so it cannot check ownership in its own, as
// other writes do. It is safe all the same: it holds SQLite's write lock and
// copies what is committed, so even a database taken over since the check keeps
// what its new owner wrote.
func (b *Backend) Erase(ctx context.Context) (err error) {
	if b.own.file == "" {
		return nil
	}
	tx, err := b.begin(ctx)
	if err != nil {
		return err
	}
	_ = tx.Rollback() // only to check ownership

	conn, err := b.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := conn.Close(); err == nil {
			err = cerr
		}
	}()
	// The temporary copy goes beside the database: there is room, or there
	// would be none for the WAL either, it is as private, and a container may
	// have nowhere else to write. The setting is the process's.
	dir := strings.ReplaceAll(filepath.Dir(b.own.file), "'", "''")
	if _, err := conn.ExecContext(ctx, "PRAGMA temp_store_directory='"+dir+"'"); err != nil {
		return fmt.Errorf("vacuum: %w", err)
	}
	_, err = conn.ExecContext(ctx, "VACUUM")
	_, _ = conn.ExecContext(context.WithoutCancel(ctx), "PRAGMA temp_store_directory=''") // the error to report is VACUUM's
	if err != nil {
		return fmt.Errorf("vacuum: %w", err)
	}
	return truncateWAL(ctx, conn)
}

// truncateWAL moves everything in the WAL into the database and empties it.
func truncateWAL(ctx context.Context, conn *sql.Conn) error {
	var busy, frames, moved int
	if err := conn.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &frames, &moved); err != nil {
		return fmt.Errorf("checkpoint: %w", err)
	}
	if busy != 0 {
		return errors.New("checkpoint: another process is reading the database")
	}
	return nil
}
