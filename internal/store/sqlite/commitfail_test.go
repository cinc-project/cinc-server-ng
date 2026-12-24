package sqlite

import (
	"context"
	"path/filepath"
	"testing"
)

// A commit that failed may have landed, so its batch must not run again: a
// delete run twice finds nothing the second time, and would report that there
// was nothing to delete. Every write in it fails, for the store to read back.
func TestFailedCommitIsNotReplayed(t *testing.T) {
	b, err := Open(filepath.Join(t.TempDir(), "x.db"), WithGroupCommit())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	// A deferred constraint is checked by COMMIT, which makes one fail.
	if _, err := b.db.Exec(`
CREATE TABLE parent (id INTEGER PRIMARY KEY);
CREATE TABLE child (id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED);`); err != nil {
		t.Fatal(err)
	}
	var bad, neighbor int
	jobs := []*writeJob{
		{done: make(chan error, 1), apply: func(tb *Backend) error {
			bad++
			_, err := tb.q.Exec(`INSERT INTO child VALUES (1)`)
			return err
		}},
		{done: make(chan error, 1), apply: func(tb *Backend) error {
			neighbor++
			_, err := tb.q.Exec(`INSERT INTO parent VALUES (2)`)
			return err
		}},
	}
	b.cw.runBatch(jobs)
	for i, j := range jobs {
		if err := <-j.done; err == nil {
			t.Errorf("job %d succeeded though its commit failed", i)
		}
	}
	if bad != 1 || neighbor != 1 {
		t.Errorf("jobs ran %d and %d times, want once each", bad, neighbor)
	}
	if err := b.CreateOrg(context.Background(), "acme"); err != nil {
		t.Errorf("write after a failed commit: %v", err)
	}
}
