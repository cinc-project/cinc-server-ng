package api

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/store"
	"github.com/cinc-project/cinc-server-ng/internal/store/sqlite"
)

// testClock is a settable clock for the sandbox sweep tests.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// sweepBackends opens an "acme" store on each backend: the sweep reads and
// deletes blobs, which the two store differently.
var sweepBackends = map[string]func(t *testing.T) *store.Store{
	"memory": func(t *testing.T) *store.Store { return store.New() },
	"sqlite": func(t *testing.T) *store.Store {
		be, err := sqlite.Open(filepath.Join(t.TempDir(), "sweep.db"))
		if err != nil {
			t.Fatal(err)
		}
		st := store.NewWithBackend(be)
		t.Cleanup(func() { st.Close() })
		return st
	},
}

func newSweepAPI(t *testing.T, st *store.Store) (*API, string, *testClock) {
	t.Helper()
	if _, err := st.CreateOrg("acme"); err != nil {
		t.Fatal(err)
	}
	clock := &testClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	a := New(st, WithClock(clock.now))
	srv := httptest.NewServer(a.Handler())
	t.Cleanup(srv.Close)
	return a, srv.URL + "/organizations/acme", clock
}

// openSandbox announces sums and returns the sandbox id.
func openSandbox(t *testing.T, base string, sums ...string) string {
	t.Helper()
	parts := make([]string, len(sums))
	for i, s := range sums {
		parts[i] = `"` + s + `":null`
	}
	resp, body := doAt(t, "2", "POST", base+"/sandboxes", `{"checksums":{`+strings.Join(parts, ",")+`}}`)
	if resp.StatusCode != 201 {
		t.Fatalf("create sandbox = %d: %s", resp.StatusCode, body)
	}
	var sb struct {
		SandboxID string `json:"sandbox_id"`
	}
	if err := json.Unmarshal([]byte(body), &sb); err != nil {
		t.Fatal(err)
	}
	return sb.SandboxID
}

func commitStatus(t *testing.T, base, id string) int {
	t.Helper()
	resp, _ := doAt(t, "2", "PUT", base+"/sandboxes/"+id, `{"is_completed":true}`)
	return resp.StatusCode
}

// A file uploaded through a sandbox that no manifest came to reference is
// removed once the sandbox expires, committed or not; a referenced one stays.
func TestSandboxSweepCollectsUnreferencedUploads(t *testing.T) {
	for name, open := range sweepBackends {
		t.Run(name, func(t *testing.T) {
			a, base, clock := newSweepAPI(t, open(t))

			used, unused := md5hex("used file"), md5hex("committed, never used")
			committed := openSandbox(t, base, used, unused)
			uploadBlob(t, base, "used file")
			uploadBlob(t, base, "committed, never used")
			if got := commitStatus(t, base, committed); got != 200 {
				t.Fatalf("commit = %d", got)
			}
			if resp, b := doAt(t, "2", "PUT", base+"/cookbooks/web/1.0.0", manifest("web", "1.0.0", used)); resp.StatusCode != 201 {
				t.Fatalf("put cookbook = %d: %s", resp.StatusCode, b)
			}
			abandoned := md5hex("uploaded, never committed")
			pending := openSandbox(t, base, abandoned)
			uploadBlob(t, base, "uploaded, never committed")

			// Within the TTL a sweep keeps everything.
			clock.advance(sandboxTTL - time.Minute)
			if err := a.SweepSandboxes(); err != nil {
				t.Fatal(err)
			}
			for _, sum := range []string{used, unused, abandoned} {
				if got := fileStatus(t, base, sum); got != 200 {
					t.Fatalf("before expiry: file %s = %d, want 200", sum, got)
				}
			}

			clock.advance(2 * time.Minute)
			if err := a.SweepSandboxes(); err != nil {
				t.Fatal(err)
			}
			if got := fileStatus(t, base, used); got != 200 {
				t.Fatalf("referenced file = %d, want 200", got)
			}
			for _, sum := range []string{unused, abandoned} {
				if got := fileStatus(t, base, sum); got != 404 {
					t.Fatalf("unreferenced file %s = %d, want 404", sum, got)
				}
			}
			if got := commitStatus(t, base, pending); got != 404 {
				t.Fatalf("commit of an expired sandbox = %d, want 404", got)
			}
		})
	}
}

// A file announced by a sandbox that is still open survives the expiry of an
// older sandbox that announced it too: the newer one told its client the file
// needs no upload.
func TestSandboxSweepKeepsFilesOfOpenSandboxes(t *testing.T) {
	for name, open := range sweepBackends {
		t.Run(name, func(t *testing.T) {
			a, base, clock := newSweepAPI(t, open(t))

			shared := md5hex("shared")
			openSandbox(t, base, shared)
			uploadBlob(t, base, "shared")

			clock.advance(sandboxTTL - 10*time.Minute)
			other := md5hex("other")
			newer := openSandbox(t, base, shared, other)
			uploadBlob(t, base, "other")

			clock.advance(20 * time.Minute) // the first sandbox has expired
			if err := a.SweepSandboxes(); err != nil {
				t.Fatal(err)
			}
			if got := fileStatus(t, base, shared); got != 200 {
				t.Fatalf("file of an open sandbox = %d, want 200", got)
			}
			if got := commitStatus(t, base, newer); got != 200 {
				t.Fatalf("commit of the open sandbox = %d, want 200", got)
			}
		})
	}
}

// Committing restarts the clock: a sandbox committed just before it would have
// expired keeps its files for the manifest that follows.
func TestSandboxSweepCountsFromCommit(t *testing.T) {
	for name, open := range sweepBackends {
		t.Run(name, func(t *testing.T) {
			a, base, clock := newSweepAPI(t, open(t))

			sum := md5hex("late commit")
			id := openSandbox(t, base, sum)
			uploadBlob(t, base, "late commit")
			clock.advance(sandboxTTL - time.Minute)
			if got := commitStatus(t, base, id); got != 200 {
				t.Fatalf("commit = %d", got)
			}
			clock.advance(2 * time.Minute)
			if err := a.SweepSandboxes(); err != nil {
				t.Fatal(err)
			}
			if resp, b := doAt(t, "2", "PUT", base+"/cookbooks/late/1.0.0", manifest("late", "1.0.0", sum)); resp.StatusCode != 201 {
				t.Fatalf("put cookbook after a late commit = %d: %s", resp.StatusCode, b)
			}
		})
	}
}

// A sandbox stored without a timestamp (committed by an older version, which
// dropped it) counts as expired, so what it left unreferenced is reclaimed.
func TestSandboxSweepReclaimsUntimedSandboxes(t *testing.T) {
	st := store.New()
	a, base, _ := newSweepAPI(t, st)
	sum := uploadBlob(t, base, "left over")
	org, _, _ := st.Org("acme")
	if err := org.Put("sandboxes", "old", []byte(`{"guid":"old","name":"old","checksums":["`+sum+`"],"is_completed":true}`)); err != nil {
		t.Fatal(err)
	}
	if err := a.SweepSandboxes(); err != nil {
		t.Fatal(err)
	}
	if got := fileStatus(t, base, sum); got != 404 {
		t.Fatalf("file of an untimed sandbox = %d, want 404", got)
	}
	if _, ok, _ := org.Get("sandboxes", "old"); ok {
		t.Fatal("untimed sandbox kept")
	}
}
