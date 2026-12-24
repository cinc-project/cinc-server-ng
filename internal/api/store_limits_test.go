package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// A name that is too long to store is the client's error, whatever kind of
// object it names, and leaves nothing behind.
func TestNameTooLong(t *testing.T) {
	for what, c := range map[string]struct{ path, body, get string }{
		"node":     {"nodes", `{"name":"NAME"}`, "nodes/NAME"},
		"role":     {"roles", `{"name":"NAME"}`, "roles/NAME"},
		"client":   {"clients", `{"name":"NAME","create_key":true}`, "clients/NAME"},
		"group":    {"groups", `{"groupname":"NAME"}`, "groups/NAME"},
		"data bag": {"data", `{"name":"NAME"}`, "data/NAME"},
		"env":      {"environments", `{"name":"NAME"}`, "environments/NAME"},
	} {
		t.Run(what, func(t *testing.T) {
			// Around the limit, where the object's own key may still fit and
			// one derived from its name not.
			for n := store.MaxKeyBytes - 60; n <= store.MaxKeyBytes+4; n += 4 {
				srv, _ := newTestAPI(t)
				base := srv.URL + "/organizations/acme/"
				name := strings.Repeat("a", n)
				resp, body := do(t, "POST", base+c.path, strings.ReplaceAll(c.body, "NAME", name))
				got, _ := do(t, "GET", base+strings.ReplaceAll(c.get, "NAME", name), "")
				switch resp.StatusCode {
				case http.StatusCreated:
					if got.StatusCode != http.StatusOK {
						t.Errorf("%d bytes: created, then GET = %d", n, got.StatusCode)
					}
				case http.StatusBadRequest:
					if !strings.Contains(body, nameTooLongMessage) {
						t.Errorf("%d bytes: 400 %s", n, body)
					}
					if got.StatusCode != http.StatusNotFound {
						t.Errorf("%d bytes: refused, then GET = %d", n, got.StatusCode)
					}
				default:
					t.Errorf("%d bytes: POST = %d %s", n, resp.StatusCode, body)
				}
				if n > store.MaxKeyBytes && resp.StatusCode != http.StatusBadRequest {
					t.Errorf("%d bytes: POST = %d, want 400", n, resp.StatusCode)
				}
			}
		})
	}
}

// Anyone may ask for /_status, so asking often must not load the store.
func TestStatusFloodPingsOnce(t *testing.T) {
	var pings atomic.Int32
	st := store.NewWithBackend(pingBackend{store.NewMemoryBackend(), func(context.Context) error {
		pings.Add(1)
		return nil
	}})
	srv := httptest.NewServer(New(st).Handler())
	defer srv.Close()
	begin := time.Now()
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			resp, err := http.Get(srv.URL + "/_status")
			if err != nil {
				t.Error(err)
				return
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Errorf("status = %d", resp.StatusCode)
			}
		})
	}
	wg.Wait()
	if most := int32(time.Since(begin)/pingEvery) + 1; pings.Load() > most {
		t.Errorf("%d pings for 50 requests, want at most %d", pings.Load(), most)
	}
}

// getFails blocks reads of nodes until release is closed, then fails them.
type getFails struct {
	store.Backend
	reading, release chan struct{}
	once             *sync.Once
}

func (b getFails) Get(ctx context.Context, org, coll, key string) ([]byte, bool, error) {
	if coll != "nodes" {
		return b.Backend.Get(ctx, org, coll, key)
	}
	b.once.Do(func() { close(b.reading) })
	<-b.release
	return nil, false, errors.New("connection lost")
}

// A search that waits for another's index build must fail with it, not search
// the part that was built.
func TestSearchWaitingOnFailedBuild(t *testing.T) {
	mem := store.NewMemoryBackend()
	b := getFails{mem, make(chan struct{}), make(chan struct{}), new(sync.Once)}
	st := store.NewWithBackend(b)
	org, err := st.CreateOrg("acme")
	if err != nil {
		t.Fatal(err)
	}
	a := New(st)
	if err := org.Put("nodes", "web", []byte(`{"name":"web"}`)); err != nil {
		t.Fatal(err)
	}
	errs := make(chan error, 2)
	get := func() { _, err := a.searchIdx.get(org, "nodes", true); errs <- err }
	go get()
	<-b.reading
	go get()
	time.Sleep(20 * time.Millisecond)
	close(b.release)
	for range 2 {
		if err := <-errs; err == nil {
			t.Error("a failed build gave an index")
		}
	}
}
