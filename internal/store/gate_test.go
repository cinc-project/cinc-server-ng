package store_test

import (
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/store"
	"github.com/cinc-project/cinc-server-ng/internal/store/sqlite"
)

func gateBackends(t *testing.T, fn func(t *testing.T, st *store.Store)) {
	t.Run("memory", func(t *testing.T) { fn(t, store.New()) })
	t.Run("sqlite", func(t *testing.T) {
		be, err := sqlite.Open(filepath.Join(t.TempDir(), "x.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = be.Close() })
		fn(t, store.NewWithBackend(be))
	})
}

// TxExclusive starts only once every committed write has been reported to
// the observers, and no write commits while it runs.
func TestTxExclusiveOrdersAgainstWrites(t *testing.T) {
	gateBackends(t, func(t *testing.T, st *store.Store) {
		org, err := st.CreateOrg("acme")
		if err != nil {
			t.Fatal(err)
		}
		landed, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		var observed sync.Map
		st.Watch(func(ev store.Event) {
			if ev.Key == "first" {
				once.Do(func() {
					close(landed)
					<-release
				})
			}
			observed.Store(ev.Key, true)
		})

		go func() { _ = org.Put("things", "first", []byte(`{}`)) }()
		<-landed // committed, not yet observed

		ran := make(chan struct{})
		go func() {
			_ = st.TxExclusive(func(tx *store.Store) error {
				if _, ok := observed.Load("first"); !ok {
					t.Error("TxExclusive ran before an earlier write was observed")
				}
				close(ran)
				// A write issued now must not commit before this returns.
				wrote := make(chan struct{})
				go func() {
					_ = org.Put("things", "second", []byte(`{}`))
					close(wrote)
				}()
				select {
				case <-wrote:
					t.Error("a write committed inside TxExclusive")
				case <-time.After(100 * time.Millisecond):
				}
				return nil
			})
		}()
		select {
		case <-ran:
			t.Fatal("TxExclusive ran while a committed write was unobserved")
		case <-time.After(100 * time.Millisecond):
		}
		close(release)
		<-ran
		for range 100 {
			if _, ok := observed.Load("second"); ok {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Error("the write held off by TxExclusive never landed")
	})
}
