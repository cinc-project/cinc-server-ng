package backendtest

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/store"
	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
)

// runStore tests what the server's store makes of a backend. newStore returns
// one holding the orgs acme, beta and other.
func runStore(t *testing.T, newStore func(t *testing.T) *store.Store) {
	t.Run("SortOrder", func(t *testing.T) { testSortOrder(t, newStore(t)) })
	t.Run("KeyLimit", func(t *testing.T) { testKeyLimit(t, newStore(t)) })
	t.Run("Events", func(t *testing.T) { testEvents(t, newStore(t)) })
	t.Run("CanceledContext", func(t *testing.T) { testCanceledContext(t, newStore(t)) })
	t.Run("ExclusiveIn", func(t *testing.T) { testExclusiveIn(t, newStore(t)) })
	t.Run("BlobViewShared", func(t *testing.T) { testBlobViewShared(t, newStore(t)) })
	t.Run("BlobViewColdStart", func(t *testing.T) { testBlobViewColdStart(t, newStore(t)) })
	t.Run("BlobViewFollowsWrites", func(t *testing.T) { testBlobViewFollowsWrites(t, newStore(t)) })
}

// testSortOrder asserts listings are in byte order whatever a database's
// collation would make of the names.
func testSortOrder(t *testing.T, s *store.Store) {
	names := []string{"Zebra", "apple", "Banana", "10", "2", "apple2", "_under", "\u00c4hen"}
	acme := org(s, "acme")
	for _, n := range names {
		if err := acme.Put("nodes", n, []byte(`{}`)); err != nil {
			t.Fatal(err)
		}
		if err := acme.Put(n, "x", []byte(`{}`)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CreateOrg(n); err != nil {
			t.Fatal(err)
		}
	}
	want := func(what string, got []string, err error, more ...string) {
		t.Helper()
		w := append(slices.Clone(names), more...)
		slices.Sort(w)
		if err != nil || !slices.Equal(got, w) {
			t.Errorf("%s = %q (%v), want %q", what, got, err, w)
		}
	}
	keys, err := acme.Keys("nodes")
	want("Keys", keys, err)
	colls, err := acme.Collections()
	want("Collections", colls, err, "nodes")
	orgs, err := s.ListOrgs()
	want("ListOrgs", orgs, err, "acme", "beta", "other")
}

// testKeyLimit asserts the longest key the server creates can be stored, and a
// longer one is refused before it gets to the backend.
func testKeyLimit(t *testing.T, s *store.Store) {
	acme := org(s, "acme")
	fits := strings.Repeat("k", store.MaxKeyBytes-len("acme")-len("nodes"))
	if err := acme.Create("nodes", fits, []byte("1")); err != nil {
		t.Errorf("Create of the longest key = %v", err)
	}
	if got, ok, err := acme.Get("nodes", fits); err != nil || !ok || string(got) != "1" {
		t.Errorf("Get of the longest key = %q, %v, %v", got, ok, err)
	}
	long := fits + "k"
	first := store.Write{Collection: "nodes", Key: "web", Value: []byte("1")}
	for what, err := range map[string]error{
		"Create":     acme.Create("nodes", long, []byte("1")),
		"Put":        acme.Put("nodes", long, []byte("1")),
		"CreateWith": acme.CreateWith(first, store.Write{Collection: "nodes", Key: long, Value: []byte("1")}),
	} {
		if !errors.Is(err, store.ErrKeyTooLong) {
			t.Errorf("%s of a longer key = %v, want ErrKeyTooLong", what, err)
		}
	}
	if keys, _ := acme.Keys("nodes"); len(keys) != 1 {
		t.Errorf("%d keys stored, want 1", len(keys))
	}
}

// testEvents asserts observers hear of what was committed and nothing else.
func testEvents(t *testing.T, s *store.Store) {
	var got []string
	s.Watch(func(ev store.Event) {
		got = append(got, fmt.Sprintf("%s/%s=%s,%v", ev.Collection, ev.Key, ev.Value, ev.Deleted))
	})
	acme := org(s, "acme")
	if err := acme.Create("nodes", "a", []byte("1")); err != nil {
		t.Fatal(err)
	}
	if err := acme.Create("nodes", "a", []byte("2")); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("second Create = %v", err)
	}
	boom := errors.New("boom")
	for _, end := range []error{boom, nil} {
		if err := s.Tx(func(tx *store.Store) error {
			if err := org(tx, "acme").Put("nodes", "b", []byte("3")); err != nil {
				return err
			}
			if _, _, err := org(tx, "acme").Delete("nodes", "a"); err != nil {
				return err
			}
			return end
		}); !errors.Is(err, end) {
			t.Fatalf("Tx = %v, want %v", err, end)
		}
	}
	if want := "[nodes/a=1,false nodes/b=3,false nodes/a=,true]"; fmt.Sprint(got) != want {
		t.Errorf("events = %v, want %v", got, want)
	}
}

// testCanceledContext asserts a client that hangs up does not abandon a write.
func testCanceledContext(t *testing.T, s *store.Store) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	gone := org(s, "acme").WithContext(ctx)
	if err := gone.Create("nodes", "a", []byte("1")); err != nil {
		t.Errorf("Create = %v", err)
	}
	if err := gone.PutBlob("c", []byte("1")); err != nil {
		t.Errorf("PutBlob = %v", err)
	}
	if err := s.WithContext(ctx).Tx(func(tx *store.Store) error {
		o := org(tx, "acme")
		if _, _, err := o.Get("nodes", "a"); err != nil {
			return err
		}
		return o.Put("nodes", "b", []byte("1"))
	}); err != nil {
		t.Errorf("Tx = %v", err)
	}
	if keys, err := org(s, "acme").Keys("nodes"); err != nil || len(keys) != 2 {
		t.Errorf("Keys = %v (%v), want a and b", keys, err)
	}
}

// testExclusiveIn asserts TxExclusiveIn holds off its org's writes and other
// transactions until it ends, and runs with all writes observed.
func testExclusiveIn(t *testing.T, s *store.Store) {
	order := make(chan string, 8)
	started := make(chan struct{})
	finished := make(chan struct{})
	var once sync.Once // the transaction may run again
	err := s.TxExclusiveIn("acme", func(tx *store.Store) error {
		once.Do(func() {
			go func() {
				defer close(finished)
				close(started)
				if err := org(s, "acme").Put("nodes", "a", []byte("other")); err != nil {
					t.Error(err)
				}
				order <- "write"
			}()
		})
		<-started
		time.Sleep(50 * time.Millisecond)
		order <- "exclusive"
		return org(tx, "acme").Put("nodes", "a", []byte("mine"))
	})
	if err != nil {
		t.Fatal(err)
	}
	<-finished
	if first := <-order; first != "exclusive" {
		t.Errorf("%s came first", first)
	}
	if got, _, _ := org(s, "acme").Get("nodes", "a"); string(got) != "other" {
		t.Errorf("stored %q: the later write was lost", got)
	}
}

// AsBackend dresses a transaction as a Backend, for a test's decorator that
// embeds one to override some writes and wants the same type inside Tx. The
// methods a transaction does not have panic.
func AsBackend(tx store.Tx) store.Backend { return txBackend{Objects: tx, Orgs: tx} }

type txBackend struct {
	connector.Objects
	connector.Orgs
	rest
}

// rest has the methods of Backend that Tx lacks.
type rest interface {
	connector.Blobs
	Tx(ctx context.Context, fn func(tx store.Tx) error) error
	Ping(ctx context.Context) error
	Held() bool
	Lost() <-chan struct{}
	Close() error
}
