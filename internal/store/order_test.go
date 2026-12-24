package store_test

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
	"github.com/cinc-project/cinc-server-ng/internal/store/sqlite"
)

// stallingBackend holds the write armed for after it has committed and before
// it returns: the moment in which another write can commit, and be reported,
// first. A transaction is held after its commit.
type stallingBackend struct {
	store.Backend
	mu      sync.Mutex
	armed   string // the op to hold: "put", "delete", "tx" or "deleteorg"
	reached chan struct{}
	release chan struct{}
}

func (s *stallingBackend) arm(op string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.armed, s.reached, s.release = op, make(chan struct{}), make(chan struct{})
}

func (s *stallingBackend) stall(op string) {
	s.mu.Lock()
	hit := s.armed == op
	if hit {
		s.armed = ""
	}
	reached, release := s.reached, s.release
	s.mu.Unlock()
	if hit {
		close(reached)
		<-release
	}
}

func (s *stallingBackend) Put(ctx context.Context, org, coll, key string, val []byte, st store.Stamp) error {
	defer s.stall("put")
	return s.Backend.Put(ctx, org, coll, key, val, st)
}

func (s *stallingBackend) Update(ctx context.Context, org, coll, key string, val []byte, st store.Stamp) error {
	defer s.stall("update")
	return s.Backend.Update(ctx, org, coll, key, val, st)
}

func (s *stallingBackend) Delete(ctx context.Context, org, coll, key string) ([]byte, bool, error) {
	defer s.stall("delete")
	return s.Backend.Delete(ctx, org, coll, key)
}

func (s *stallingBackend) DeleteOrg(ctx context.Context, name string) (bool, error) {
	defer s.stall("deleteorg")
	return s.Backend.DeleteOrg(ctx, name)
}

func (s *stallingBackend) Tx(ctx context.Context, fn func(tx store.Tx) error) error {
	defer s.stall("tx")
	return s.Backend.Tx(ctx, fn)
}

func stallingBackends(t *testing.T, fn func(t *testing.T, b *stallingBackend, st *store.Store)) {
	run := func(name string, open func(t *testing.T) store.Backend) {
		t.Run(name, func(t *testing.T) {
			b := &stallingBackend{Backend: open(t)}
			fn(t, b, store.NewWithBackend(b))
		})
	}
	run("memory", func(*testing.T) store.Backend { return store.NewMemoryBackend() })
	run("sqlite", func(t *testing.T) store.Backend {
		b, err := sqlite.Open(filepath.Join(t.TempDir(), "x.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = b.Close() })
		return b
	})
}

// mirror is the simplest derived index: the last value reported per key, all
// of an org's dropped with it.
type mirror struct {
	mu sync.Mutex
	m  map[string]string
}

func (m *mirror) observe(ev store.Event) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case ev.Reset:
		m.m = map[string]string{}
	case ev.Deleted:
		delete(m.m, ev.Key)
	default:
		m.m[ev.Key] = string(ev.Value)
	}
}

func (m *mirror) agrees(t *testing.T, org *store.Org, key string) {
	t.Helper()
	raw, ok, err := org.Get("nodes", key)
	if err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	got, have := m.m[key]
	if have != ok || got != string(raw) {
		t.Errorf("index holds %q (%v), the store %q (%v)", got, have, raw, ok)
	}
}

// Two writes of one key can be reported in the other order than they
// committed, each running its observers on its own goroutine. An observer that
// applies what it is told must still end up with what the store holds.
func TestWatchEndsOnTheStoredValue(t *testing.T) {
	put := func(v string) func(*store.Store, *store.Org) error {
		return func(_ *store.Store, o *store.Org) error { return o.Put("nodes", "web", []byte(v)) }
	}
	update := func(v string) func(*store.Store, *store.Org) error {
		return func(_ *store.Store, o *store.Org) error { return o.Update("nodes", "web", []byte(v)) }
	}
	del := func(_ *store.Store, o *store.Org) error {
		_, _, err := o.Delete("nodes", "web")
		return err
	}
	inTx := func(fn func(*store.Store, *store.Org) error) func(*store.Store, *store.Org) error {
		return func(st *store.Store, _ *store.Org) error {
			return st.Tx(func(tx *store.Store) error {
				org, _, err := tx.Org("acme")
				if err != nil {
					return err
				}
				return fn(tx, org)
			})
		}
	}
	for _, tc := range []struct {
		name, hold    string
		first, second func(*store.Store, *store.Org) error
	}{
		{"put then put", "put", put("1"), put("2")},
		{"put then delete", "put", put("1"), del},
		{"delete then put", "delete", del, put("2")},
		{"update then update", "update", update("1"), update("2")},
		{"update then delete", "update", update("1"), del},
		{"put then tx", "put", put("1"), inTx(put("2"))},
		{"tx then put", "tx", inTx(put("1")), put("2")},
		{"tx then delete", "tx", inTx(put("1")), del},
		{"tx deleting then put", "tx", inTx(del), put("2")},
		{"put then org re-created", "put", put("1"), func(st *store.Store, _ *store.Org) error {
			if _, err := st.DeleteOrg("acme"); err != nil {
				return err
			}
			_, err := st.CreateOrg("acme")
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stallingBackends(t, func(t *testing.T, b *stallingBackend, st *store.Store) {
				org, err := st.CreateOrg("acme")
				if err != nil {
					t.Fatal(err)
				}
				idx := &mirror{m: map[string]string{}}
				st.Watch(idx.observe)
				if err := org.Put("nodes", "web", []byte("0")); err != nil {
					t.Fatal(err)
				}

				b.arm(tc.hold)
				first := make(chan error, 1)
				go func() { first <- tc.first(st, org) }()
				<-b.reached // committed, not reported
				if err := tc.second(st, org); err != nil {
					t.Error(err)
				}
				close(b.release)
				if err := <-first; err != nil {
					t.Error(err)
				}
				idx.agrees(t, org, "web")
			})
		})
	}
}

// The same under load, with nothing held: whatever the interleaving, the
// observer ends on what is stored.
func TestWatchEndsOnTheStoredValueUnderLoad(t *testing.T) {
	gateBackends(t, func(t *testing.T, st *store.Store) {
		org, err := st.CreateOrg("acme")
		if err != nil {
			t.Fatal(err)
		}
		idx := &mirror{m: map[string]string{}}
		st.Watch(idx.observe)
		for round := range 100 {
			var wg sync.WaitGroup
			for w := range 8 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					var err error
					switch w % 4 {
					case 0:
						_, _, err = org.Delete("nodes", "web")
					case 1:
						// ErrConflict is this transaction losing the race.
						_ = st.Tx(func(tx *store.Store) error {
							o, _, err := tx.Org("acme")
							if err != nil {
								return err
							}
							return o.Put("nodes", "web", fmt.Appendf(nil, "%d-%d", round, w))
						})
					default:
						err = org.Put("nodes", "web", fmt.Appendf(nil, "%d-%d", round, w))
					}
					if err != nil {
						t.Error(err)
					}
				}()
			}
			wg.Wait()
			idx.agrees(t, org, "web")
			if t.Failed() {
				t.Fatalf("round %d", round)
			}
		}
	})
}

func BenchmarkPut(b *testing.B) {
	st := store.New()
	org, err := st.CreateOrg("acme")
	if err != nil {
		b.Fatal(err)
	}
	st.Watch(func(store.Event) {})
	val := []byte(`{"name":"web"}`)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for i := 0; pb.Next(); i++ {
			if err := org.Put("nodes", "web", val); err != nil {
				b.Error(err)
			}
		}
	})
}

func BenchmarkPutSerial(b *testing.B) {
	st := store.New()
	org, err := st.CreateOrg("acme")
	if err != nil {
		b.Fatal(err)
	}
	st.Watch(func(store.Event) {})
	val := []byte(`{"name":"web"}`)
	b.ReportAllocs()
	for b.Loop() {
		if err := org.Put("nodes", "web", val); err != nil {
			b.Error(err)
		}
	}
}
