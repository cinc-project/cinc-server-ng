package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

const turnQuery = "/organizations/acme/search/node?q=chef_environment:pro*"

// turnAPI returns an API over a few nodes with every slot for a long search
// taken; free gives one back.
func turnAPI(t *testing.T) (a *API, org *store.Org, free func()) {
	t.Helper()
	st := store.New()
	org, err := st.CreateOrg("acme")
	if err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		id := fmt.Sprintf("node%d", i)
		if err := org.Put("nodes", id, []byte(`{"name":"`+id+`","chef_environment":"prod"}`)); err != nil {
			t.Fatal(err)
		}
	}
	a = New(st)
	for range cap(a.searchIdx.long.slots) {
		a.searchIdx.long.slots <- struct{}{}
	}
	return a, org, func() { <-a.searchIdx.long.slots }
}

// However many long queries are running, one that takes no time is answered:
// the searches of ordinary chef-client runs do not queue behind them.
func TestShortSearchNeedsNoTurn(t *testing.T) {
	a, _, _ := turnAPI(t)
	a.searchIdx.long.after = time.Hour // "short", however slow the machine
	if rec := serve(a.Handler(), "GET", turnQuery, ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"total":5`) {
		t.Fatalf("search = %d %s", rec.Code, rec.Body)
	}
}

// A long query waits for a slot no longer than a query may run at all.
func TestLongSearchTurnTimesOut(t *testing.T) {
	a, _, _ := turnAPI(t)
	a.searchIdx.long.after = 0
	a.searchTimeout = 50 * time.Millisecond
	rec := serve(a.Handler(), "GET", turnQuery, "")
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "search took too long to evaluate") {
		t.Fatalf("search = %d %s, want the 503 of a search out of time", rec.Code, rec.Body)
	}
	if n := len(a.searchIdx.long.slots); n != cap(a.searchIdx.long.slots) {
		t.Errorf("%d of %d slots are taken; the search gave back one it never had", n, cap(a.searchIdx.long.slots))
	}
}

// Nor longer than its client stays.
func TestLongSearchTurnEndsWithClient(t *testing.T) {
	a, _, _ := turnAPI(t)
	a.searchIdx.long.after = 0
	a.searchTimeout = time.Hour
	h := a.Handler()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(ctx, "GET", turnQuery, nil))
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the search went on waiting after its client left")
	}
}

// slotWatcher is a client reading its response, which may be slowly.
type slotWatcher struct {
	*httptest.ResponseRecorder
	slots chan struct{}
	held  int // the most slots taken while anything was written
}

func (w *slotWatcher) Write(b []byte) (int, error) {
	w.held = max(w.held, len(w.slots))
	return w.ResponseRecorder.Write(b)
}

// A waiting query holds up neither writes nor the first build of another
// index, runs once a slot is free, and gives the slot back before its response
// is written.
func TestLongSearchWaitsForTurn(t *testing.T) {
	a, org, free := turnAPI(t)
	a.searchIdx.long.after = 0
	a.searchTimeout = time.Hour
	slots := a.searchIdx.long.slots
	if err := org.Put("roles", "base", []byte(`{"name":"base"}`)); err != nil {
		t.Fatal(err)
	}
	h := a.Handler()
	w := &slotWatcher{ResponseRecorder: httptest.NewRecorder(), slots: slots}
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeHTTP(w, httptest.NewRequest("GET", turnQuery, nil))
	}()

	if err := org.Put("nodes", "late", []byte(`{"name":"late","chef_environment":"dev"}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := a.searchIdx.get(org, "roles", false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
		t.Fatalf("a long search ran without a slot: %d %s", w.Code, w.Body)
	case <-time.After(50 * time.Millisecond):
	}

	for range cap(slots) {
		free()
	}
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the search did not run once a slot was free")
	}
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"total":5`) {
		t.Fatalf("search = %d %s", w.Code, w.Body)
	}
	if w.held != 0 || len(slots) != 0 {
		t.Errorf("the search held a slot while its response was written (%d) or after it (%d)", w.held, len(slots))
	}
}
