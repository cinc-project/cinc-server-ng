package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// A transaction that loses a race runs again on what the winner stored, so its
// caller never sees the race, and above all does not take it for a name that
// is already in use.
func TestTxRetriesALostRace(t *testing.T) {
	st := store.New()
	org, err := st.CreateOrg("acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := org.Put("groups", "ops", []byte("a")); err != nil {
		t.Fatal(err)
	}
	var events []string
	st.Watch(func(ev store.Event) { events = append(events, ev.Key+"="+string(ev.Value)) })

	runs := 0
	err = st.Tx(func(tx *store.Store) error {
		runs++
		o, _, err := tx.Org("acme")
		if err != nil {
			return err
		}
		v, _, err := o.Get("groups", "ops")
		if err != nil {
			return err
		}
		if err := o.Put("groups", "tried", v); err != nil {
			return err
		}
		if runs == 1 {
			// Outside the transaction: another writer gets in first.
			if err := org.Put("groups", "ops", []byte("b")); err != nil {
				return err
			}
		}
		return o.Put("groups", "ops", append(v, '!'))
	})
	if err != nil {
		t.Fatalf("Tx = %v, want the retry to succeed", err)
	}
	if v, _, _ := org.Get("groups", "ops"); string(v) != "b!" {
		t.Errorf("stored %q, want b!", v)
	}
	want := []string{"ops=b", "tried=b", "ops=b!"}
	if len(events) != len(want) {
		t.Fatalf("events = %q, want %q: a failed attempt must report nothing", events, want)
	}
	for i := range want {
		if events[i] != want[i] {
			t.Errorf("event %d = %q, want %q", i, events[i], want[i])
		}
	}
}

// One that keeps losing gives up with ErrRetry, not ErrConflict.
func TestTxGivesUpWithErrRetry(t *testing.T) {
	st := store.New()
	runs := 0
	err := st.Tx(func(tx *store.Store) error {
		runs++
		if _, _, err := tx.Global().Get("users", "alice"); err != nil {
			return err
		}
		if err := st.Global().Put("users", "alice", []byte{byte(runs)}); err != nil {
			return err
		}
		return tx.Global().Put("users", "alice", []byte("tx"))
	})
	if !errors.Is(err, store.ErrRetry) || errors.Is(err, store.ErrConflict) {
		t.Fatalf("Tx = %v, want ErrRetry", err)
	}
	if runs < 2 || runs > 20 {
		t.Errorf("ran %d times, want a few", runs)
	}
}

// A name another writer creates first is a conflict once the retry sees it.
func TestTxCreateRaceIsAConflict(t *testing.T) {
	st := store.New()
	runs := 0
	err := st.Tx(func(tx *store.Store) error {
		runs++
		if err := tx.Global().Create("users", "alice", []byte("tx")); err != nil {
			return err
		}
		return st.Global().Create("users", "alice", []byte("other"))
	})
	if !errors.Is(err, store.ErrConflict) || runs != 2 {
		t.Fatalf("Tx = %v after %d runs, want ErrConflict after 2", err, runs)
	}
}

type notApplied struct{ store.Backend }

func (notApplied) Put(context.Context, string, string, string, []byte, store.Stamp) error {
	return store.NotApplied(errors.New("disk full"))
}

// A write its backend vouches was not stored is not reported to the indexes.
func TestNotAppliedReportsNothing(t *testing.T) {
	st := store.NewWithBackend(notApplied{store.NewMemoryBackend()})
	st.Watch(func(ev store.Event) { t.Errorf("reported %+v", ev) })
	err := st.Global().Put("users", "alice", []byte("x"))
	if !errors.Is(err, store.ErrNotApplied) || err.Error() != "disk full" {
		t.Fatalf("Put = %v, want the cause, marked ErrNotApplied", err)
	}
}
