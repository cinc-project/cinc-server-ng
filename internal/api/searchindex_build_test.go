package api

import (
	"fmt"
	"maps"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/store"
	"github.com/cinc-project/cinc-server-ng/internal/store/sqlite"
)

// Building an index reads and flattens a whole collection. A chef-client
// saving its node meanwhile must not wait for that, and its write must be in
// the index once it is built.
func TestSearchIndexBuildDoesNotBlockWrites(t *testing.T) {
	backends := map[string]func(t *testing.T) *store.Store{
		"memory": func(*testing.T) *store.Store { return store.New() },
		"sqlite": func(t *testing.T) *store.Store {
			b, err := sqlite.Open(t.TempDir() + "/x.db")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { b.Close() })
			return store.NewWithBackend(b)
		},
	}
	for name, open := range backends {
		t.Run(name, func(t *testing.T) {
			st := open(t)
			org, err := st.CreateOrg("acme")
			if err != nil {
				t.Fatal(err)
			}
			wide := wideNode(256 << 10)
			const nodes = 20
			for i := range nodes {
				if err := org.Put("nodes", fmt.Sprintf("node%03d", i), wide); err != nil {
					t.Fatal(err)
				}
			}
			a := New(st)

			var built atomic.Bool
			done := make(chan error, 1)
			go func() {
				_, err := a.searchIdx.get(org, "nodes", true)
				built.Store(true)
				done <- err
			}()
			for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Microsecond) {
				a.searchIdx.mu.RLock()
				started := len(a.searchIdx.m) == 1
				a.searchIdx.mu.RUnlock()
				if started {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("build did not start")
				}
			}

			// An object the build may or may not have read yet, changed twice,
			// one created, one deleted, and one created and deleted.
			for i, env := range []string{"old", "new"} {
				for _, n := range []string{"node000", fmt.Sprintf("node%03d", nodes-1), "created"} {
					if err := org.Put("nodes", n, []byte(`{"name":"`+n+`","chef_environment":"`+env+`"}`)); err != nil {
						t.Fatal(i, err)
					}
				}
			}
			for _, n := range []string{"node001", "created2"} {
				if n == "created2" {
					if err := org.Put("nodes", n, []byte(`{"name":"created2","chef_environment":"new"}`)); err != nil {
						t.Fatal(err)
					}
				}
				if _, _, err := org.Delete("nodes", n); err != nil {
					t.Fatal(err)
				}
			}
			if built.Load() {
				t.Error("writes waited for the index to be built")
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}

			ci, err := a.searchIdx.get(org, "nodes", true)
			if err != nil {
				t.Fatal(err)
			}
			view := postingsView{ctx: t.Context(), c: ci}
			want := []string{"created", "node000", fmt.Sprintf("node%03d", nodes-1)}
			if got := slices.Sorted(maps.Keys(view.Exact("chef_environment", "new"))); !slices.Equal(got, want) {
				t.Errorf("environment new holds %v, want %v", got, want)
			}
			if got := view.Exact("chef_environment", "old"); len(got) != 0 {
				t.Errorf("environment old holds %v, want nothing", got)
			}
			if got := len(view.All()); got != nodes {
				t.Errorf("index holds %d nodes, want %d", got, nodes)
			}
			// And the index follows writes again.
			if err := org.Put("nodes", "after", []byte(`{"name":"after","chef_environment":"later"}`)); err != nil {
				t.Fatal(err)
			}
			if got := view.Exact("chef_environment", "later"); len(got) != 1 {
				t.Errorf("a write after the build matched %v", got)
			}
		})
	}
}
