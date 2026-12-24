package sqlite_test

import (
	"context"
	"path/filepath"
	"sync"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
	"github.com/cinc-project/cinc-server-ng/internal/store/sqlite"
)

// Work that outlives a bounded shutdown finds the store closed. It gets an
// error, not a panic that takes the process down mid-exit.
func TestWriteAfterCloseIsAnError(t *testing.T) {
	b, err := sqlite.Open(filepath.Join(t.TempDir(), "x.db"), sqlite.WithGroupCommit())
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 200 {
				if b.Put(context.Background(), "", "users", "a", []byte("x"), store.Stamp{}) != nil {
					return
				}
			}
		})
	}
	_ = b.Close()
	wg.Wait()
	if err := b.Put(context.Background(), "", "users", "a", []byte("x"), store.Stamp{}); err == nil {
		t.Fatal("Put after Close succeeded")
	}
}
