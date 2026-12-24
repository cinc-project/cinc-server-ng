package api

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
	"github.com/cinc-project/cinc-server-ng/internal/store/backendtest"
	"github.com/cinc-project/cinc-server-ng/internal/store/sqlite"
)

var errFault = errors.New("injected fault")

// faultyBackend fails the writes fail picks, in and out of transactions, so a
// test can see what a request leaves behind when the store fails partway.
type faultyBackend struct {
	store.Backend
	fail *func(op, coll, key string) bool
}

func newFaultyBackend(b store.Backend) *faultyBackend {
	return &faultyBackend{Backend: b, fail: new(func(op, coll, key string) bool)}
}

func (f *faultyBackend) fails(op, coll, key string) bool {
	return *f.fail != nil && (*f.fail)(op, coll, key)
}

func (f *faultyBackend) Put(ctx context.Context, org, coll, key string, val []byte, st store.Stamp) error {
	if f.fails("put", coll, key) {
		return errFault
	}
	return f.Backend.Put(ctx, org, coll, key, val, st)
}

func (f *faultyBackend) DeleteOrg(ctx context.Context, name string) (bool, error) {
	if f.fails("deleteorg", "", name) {
		return false, errFault
	}
	return f.Backend.DeleteOrg(ctx, name)
}

func (f *faultyBackend) Tx(ctx context.Context, fn func(tx store.Tx) error) error {
	return f.Backend.Tx(ctx, func(tx store.Tx) error {
		return fn(&faultyBackend{Backend: backendtest.AsBackend(tx), fail: f.fail})
	})
}

// eachRawBackend runs fn against a fresh memory and a fresh SQLite backend.
func eachRawBackend(t *testing.T, fn func(t *testing.T, b store.Backend)) {
	t.Run("memory", func(t *testing.T) { fn(t, store.NewMemoryBackend()) })
	for name, opts := range map[string][]sqlite.Option{
		"sqlite":              nil,
		"sqlite-group-commit": {sqlite.WithGroupCommit()},
	} {
		t.Run(name, func(t *testing.T) {
			b, err := sqlite.Open(filepath.Join(t.TempDir(), "x.db"), opts...)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = b.Close() })
			fn(t, b)
		})
	}
}
