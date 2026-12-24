package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

var errLost = errors.New("connection lost")

// lossyBackend makes writes whose outcome the caller cannot know: while lost
// is set each reaches the backend, or does not if dropped is also set, and
// then fails. Reads fail while unreadable is set.
type lossyBackend struct {
	store.Backend
	lost, dropped, unreadable bool
}

func (l *lossyBackend) write(fn func() error) error {
	if !l.lost {
		return fn()
	}
	if !l.dropped {
		if err := fn(); err != nil {
			return err
		}
	}
	return errLost
}

func (l *lossyBackend) Put(ctx context.Context, org, coll, key string, val []byte, st store.Stamp) error {
	return l.write(func() error { return l.Backend.Put(ctx, org, coll, key, val, st) })
}

func (l *lossyBackend) Create(ctx context.Context, org, coll, key string, val []byte, st store.Stamp) error {
	return l.write(func() error { return l.Backend.Create(ctx, org, coll, key, val, st) })
}

func (l *lossyBackend) CreateAll(ctx context.Context, org string, writes []store.Write, st store.Stamp) error {
	return l.write(func() error { return l.Backend.CreateAll(ctx, org, writes, st) })
}

func (l *lossyBackend) Update(ctx context.Context, org, coll, key string, val []byte, st store.Stamp) error {
	return l.write(func() error { return l.Backend.Update(ctx, org, coll, key, val, st) })
}

func (l *lossyBackend) Delete(ctx context.Context, org, coll, key string) (old []byte, existed bool, err error) {
	err = l.write(func() error {
		var err error
		old, existed, err = l.Backend.Delete(ctx, org, coll, key)
		return err
	})
	if err != nil {
		return nil, false, err
	}
	return old, existed, nil
}

func (l *lossyBackend) CreateOrg(ctx context.Context, name string) error {
	return l.write(func() error { return l.Backend.CreateOrg(ctx, name) })
}

func (l *lossyBackend) DeleteOrg(ctx context.Context, name string) (existed bool, err error) {
	err = l.write(func() error {
		var err error
		existed, err = l.Backend.DeleteOrg(ctx, name)
		return err
	})
	return existed && err == nil, err
}

// Tx loses the commit. A dropped one is rolled back by the backend.
func (l *lossyBackend) Tx(ctx context.Context, fn func(tx store.Tx) error) error {
	if !l.lost {
		return l.Backend.Tx(ctx, fn)
	}
	err := l.Backend.Tx(ctx, func(tx store.Tx) error {
		if err := fn(tx); err != nil {
			return err
		}
		if l.dropped {
			return errLost
		}
		return nil
	})
	if err != nil {
		return err
	}
	return errLost
}

func (l *lossyBackend) Get(ctx context.Context, org, coll, key string) ([]byte, bool, error) {
	if l.unreadable {
		return nil, false, errLost
	}
	return l.Backend.Get(ctx, org, coll, key)
}

func lossyBackends(t *testing.T, fn func(t *testing.T, b *lossyBackend, st *store.Store)) {
	stallingBackends(t, func(t *testing.T, b *stallingBackend, _ *store.Store) {
		l := &lossyBackend{Backend: b.Backend}
		fn(t, l, store.NewWithBackend(l))
	})
}

// unknownWrites are the ways to write nodes/web, which holds "0" beforehand
// unless fresh is set.
var unknownWrites = []struct {
	name  string
	fresh bool
	write func(*store.Store, *store.Org) error
}{
	{"put", false, func(_ *store.Store, o *store.Org) error { return o.Put("nodes", "web", []byte("1")) }},
	{"create", true, func(_ *store.Store, o *store.Org) error { return o.Create("nodes", "web", []byte("1")) }},
	{"create with", true, func(_ *store.Store, o *store.Org) error {
		return o.CreateWith(store.Write{Collection: "clients", Key: "web", Value: []byte("1")},
			store.Write{Collection: "nodes", Key: "web", Value: []byte("1")})
	}},
	{"update", false, func(_ *store.Store, o *store.Org) error { return o.Update("nodes", "web", []byte("1")) }},
	{"delete", false, func(_ *store.Store, o *store.Org) error {
		_, _, err := o.Delete("nodes", "web")
		return err
	}},
	{"tx", false, func(st *store.Store, _ *store.Org) error {
		return st.Tx(func(tx *store.Store) error {
			o, _, err := tx.Org("acme")
			if err != nil {
				return err
			}
			if err := o.Put("nodes", "web", []byte("1")); err != nil {
				return err
			}
			_, _, err = o.Delete("nodes", "web")
			return err
		})
	}},
}

// A write that fails may have been stored all the same: a commit whose answer
// was lost. An index must end up with what the store holds either way.
func TestWatchFollowsAFailedWrite(t *testing.T) {
	for _, tc := range unknownWrites {
		for _, dropped := range []bool{false, true} {
			name := tc.name + "/stored"
			if dropped {
				name = tc.name + "/not stored"
			}
			t.Run(name, func(t *testing.T) {
				lossyBackends(t, func(t *testing.T, b *lossyBackend, st *store.Store) {
					org, err := st.CreateOrg("acme")
					if err != nil {
						t.Fatal(err)
					}
					idx := &mirror{m: map[string]string{}}
					st.Watch(func(ev store.Event) {
						if ev.Collection != "clients" {
							idx.observe(ev)
						}
					})
					if !tc.fresh {
						if err := org.Put("nodes", "web", []byte("0")); err != nil {
							t.Fatal(err)
						}
					}
					b.lost, b.dropped = true, dropped
					if err := tc.write(st, org); !errors.Is(err, errLost) {
						t.Fatalf("write = %v, want the backend's error", err)
					}
					b.lost = false
					idx.agrees(t, org, "web")
				})
			})
		}
	}
}

// When the store cannot say what a failed write left, the org's indexes are
// reset rather than left as they are.
func TestWatchResetsWhenAFailedWriteCannotBeRead(t *testing.T) {
	for _, tc := range unknownWrites {
		t.Run(tc.name, func(t *testing.T) {
			lossyBackends(t, func(t *testing.T, b *lossyBackend, st *store.Store) {
				org, err := st.CreateOrg("acme")
				if err != nil {
					t.Fatal(err)
				}
				if !tc.fresh {
					if err := org.Put("nodes", "web", []byte("0")); err != nil {
						t.Fatal(err)
					}
				}
				var rec recorder
				st.Watch(rec.observe)
				b.lost, b.unreadable = true, true
				if err := tc.write(st, org); !errors.Is(err, errLost) {
					t.Fatalf("write = %v, want the backend's error", err)
				}
				got := rec.snapshot()
				if len(got) == 0 {
					t.Fatal("nothing reported, want a reset")
				}
				for _, ev := range got {
					if !ev.Reset || ev.Org != "acme" {
						t.Errorf("reported %+v, want only a reset of acme", ev)
					}
				}
			})
		})
	}
}

func TestWatchResetsAfterAFailedOrgChange(t *testing.T) {
	for _, tc := range []struct {
		name   string
		exists bool
		change func(*store.Store) error
	}{
		{"create", false, func(st *store.Store) error { _, err := st.CreateOrg("acme"); return err }},
		{"delete", true, func(st *store.Store) error { _, err := st.DeleteOrg("acme"); return err }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lossyBackends(t, func(t *testing.T, b *lossyBackend, st *store.Store) {
				if tc.exists {
					if _, err := st.CreateOrg("acme"); err != nil {
						t.Fatal(err)
					}
				}
				var rec recorder
				st.Watch(rec.observe)
				b.lost = true
				if err := tc.change(st); !errors.Is(err, errLost) {
					t.Fatalf("change = %v, want the backend's error", err)
				}
				if got := rec.snapshot(); len(got) != 1 || !got[0].Reset || got[0].Org != "acme" {
					t.Errorf("reported %+v, want one reset of acme", got)
				}
			})
		})
	}
}

// A refused write is known to have stored nothing, so it reports nothing.
func TestWatchIgnoresRefusedWrites(t *testing.T) {
	lossyBackends(t, func(t *testing.T, _ *lossyBackend, st *store.Store) {
		org, err := st.CreateOrg("acme")
		if err != nil {
			t.Fatal(err)
		}
		gone, err := st.CreateOrg("gone")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.DeleteOrg("gone"); err != nil {
			t.Fatal(err)
		}
		var rec recorder
		st.Watch(rec.observe)
		if err := org.Update("nodes", "ghost", []byte("1")); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("Update = %v, want ErrNotFound", err)
		}
		if err := gone.Put("nodes", "web", []byte("1")); !errors.Is(err, store.ErrOrgNotFound) {
			t.Errorf("Put = %v, want ErrOrgNotFound", err)
		}
		if _, err := st.CreateOrg("acme"); !errors.Is(err, store.ErrConflict) {
			t.Errorf("CreateOrg = %v, want ErrConflict", err)
		}
		if got := rec.snapshot(); len(got) != 0 {
			t.Errorf("refused writes reported %+v, want nothing", got)
		}
	})
}

// The group index trusts the generation, so a group write that may have landed
// must advance it.
func TestGroupsGenerationAdvancesOnAFailedWrite(t *testing.T) {
	lossyBackends(t, func(t *testing.T, b *lossyBackend, st *store.Store) {
		org, err := st.CreateOrg("acme")
		if err != nil {
			t.Fatal(err)
		}
		before := org.GroupsGeneration()
		b.lost = true
		if err := org.Put("groups", "admins", []byte(`{}`)); !errors.Is(err, errLost) {
			t.Fatalf("Put = %v, want the backend's error", err)
		}
		if org.GroupsGeneration() == before {
			t.Error("generation unchanged after a groups write that was stored but failed")
		}
	})
}
