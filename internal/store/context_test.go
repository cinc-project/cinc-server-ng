package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/store"
	"github.com/cinc-project/cinc-server-ng/internal/store/backendtest"
)

// ctxBackend records the context each Put gets.
type ctxBackend struct {
	store.Backend
	put *context.Context
}

func (b ctxBackend) Put(ctx context.Context, org, coll, key string, val []byte, st store.Stamp) error {
	*b.put = ctx
	return b.Backend.Put(ctx, org, coll, key, val, st)
}

func (b ctxBackend) Tx(ctx context.Context, fn func(tx store.Tx) error) error {
	return b.Backend.Tx(ctx, func(tx store.Tx) error { return fn(ctxBackend{backendtest.AsBackend(tx), b.put}) })
}

// A write is bounded by the store's limit and a transaction's writes by the
// transaction's, whatever became of the client that asked for them.
func TestWriteLimits(t *testing.T) {
	var got context.Context
	s := store.NewWithBackend(ctxBackend{store.NewMemoryBackend(), &got})
	s.SetLimits(store.Limits{Write: time.Minute, Tx: time.Hour})
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	within := func(what string, limit time.Duration) {
		t.Helper()
		end, ok := got.Deadline()
		if !ok || time.Until(end) > limit || time.Until(end) < limit/2 {
			t.Errorf("%s: deadline in %v (set: %v), want about %v", what, time.Until(end), ok, limit)
		}
	}
	if err := s.Global().WithContext(gone).Put("c", "k", nil); err != nil {
		t.Fatal(err)
	}
	within("a write", time.Minute)
	if err := s.WithContext(gone).Tx(func(tx *store.Store) error {
		if err := tx.Global().Put("c", "k", nil); err != nil {
			return err
		}
		within("a transaction's write", time.Hour)
		return tx.WithContext(gone).Global().WithContext(gone).Put("c", "k", nil)
	}); err != nil {
		t.Fatal(err)
	}
	within("a transaction's write under another context", time.Hour)
	if got.Err() == nil {
		t.Error("the transaction's context outlives it")
	}
}
