package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/store"
	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
)

func getAny(t *testing.T, url string) (int, string) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(body)
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%s: not in time", what)
		}
	}
}

func startRunner(t *testing.T, opts Options, run RunnerOptions) *Runner {
	t.Helper()
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	r, err := NewRunner(opts, run)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := r.Stop(ctx); err != nil {
			t.Errorf("Stop: %v", err)
		}
	})
	return r
}

// A second server on one database answers as a standby, and takes over with
// what the first one left when that one stops.
func TestStandbyTakesOver(t *testing.T) {
	opts := Options{Orgs: []string{"acme"}, DisableAuth: true, Storage: "sqlite",
		StorageOpts: map[string]string{"path": filepath.Join(t.TempDir(), "x.db")}}
	first := startServer(t, opts)
	if _, err := New(opts); err == nil || !strings.Contains(err.Error(), "another process is using this store: process ") {
		t.Fatalf("a second New = %v, want it to name the owner", err)
	}
	standby := startRunner(t, opts, RunnerOptions{StorageWait: WaitForever})
	eventually(t, "standby", func() bool { return standby.State() == stateStandby })
	if code, body := getAny(t, standby.URL()+"/_status"); code != 503 || body != `{"status":"standby"}`+"\n" {
		t.Errorf("/_status = %d %s", code, body)
	}
	if code, _ := getAny(t, standby.URL()+"/_live"); code != 200 {
		t.Errorf("/_live = %d, want 200", code)
	}
	if code, body := getAny(t, standby.URL()+"/organizations/acme/nodes"); code != 503 || !strings.HasPrefix(body, `{"error":[`) {
		t.Errorf("a request = %d %s", code, body)
	}
	if code, body := getAny(t, standby.URL()+"/_stats?format=text"); code != 200 || !strings.Contains(body, "cinc_server_ng_serving 0") {
		t.Errorf("/_stats = %d %s", code, body)
	}
	org, _, err := first.Store().Org("acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := org.Put("nodes", "web01", []byte(`{"name":"web01"}`)); err != nil {
		t.Fatal(err)
	}
	if err := first.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	eventually(t, "takeover", func() bool { return standby.State() == "serving" })
	if code, body := getAny(t, standby.URL()+"/organizations/acme/nodes/web01"); code != 200 {
		t.Errorf("after the takeover = %d %s", code, body)
	}
}

func TestRunnerGivesUp(t *testing.T) {
	opts := Options{Storage: "sqlite", StorageOpts: map[string]string{"path": filepath.Join(t.TempDir(), "x.db")}}
	startServer(t, opts)
	r := startRunner(t, opts, RunnerOptions{StorageWait: 400 * time.Millisecond})
	select {
	case err := <-r.Failed():
		var owned *connector.OwnedError
		if !errors.As(err, &owned) {
			t.Errorf("err = %v, want an OwnedError", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("still waiting")
	}
	// What waiting cannot cure is reported at once.
	r = startRunner(t, Options{Storage: "sqlite", StorageOpts: map[string]string{"path": t.TempDir()}}, RunnerOptions{StorageWait: WaitForever})
	select {
	case <-r.Failed():
	case <-time.After(20 * time.Second):
		t.Fatal("waiting for a directory to become a database")
	}
}

// losable is a store that a test can take away.
type losable struct {
	store.Backend
	held atomic.Bool
	lost chan struct{}
}

func newLosable(b store.Backend) *losable {
	l := &losable{Backend: b, lost: make(chan struct{})}
	l.held.Store(true)
	return l
}

func (l *losable) Held() bool            { return l.held.Load() }
func (l *losable) Lost() <-chan struct{} { return l.lost }

// While it is unsure of its store a server answers nothing from memory, and
// goes on as before once it is sure again.
func TestSuspendedWhileNotHeld(t *testing.T) {
	b := newLosable(store.NewMemoryBackend())
	srv := startServer(t, Options{Orgs: []string{"acme"}, DisableAuth: true, Backend: b})
	for _, c := range []struct {
		held bool
		code int
	}{{true, 200}, {false, 503}, {true, 200}} {
		b.held.Store(c.held)
		for _, path := range []string{"/organizations/acme/nodes", "/_status"} {
			if code, body := getAny(t, srv.URL()+path); code != c.code {
				t.Errorf("held=%v: %s = %d %s, want %d", c.held, path, code, body, c.code)
			}
		}
		if code, _ := getAny(t, srv.URL()+"/_live"); code != 200 {
			t.Errorf("held=%v: /_live = %d", c.held, code)
		}
	}
}

// losesOnGet loses the store while a request reads a node.
type losesOnGet struct{ *losable }

func (l losesOnGet) Get(ctx context.Context, org, coll, key string) ([]byte, bool, error) {
	v, ok, err := l.Backend.Get(ctx, org, coll, key)
	if coll == "nodes" {
		l.held.Store(false)
	}
	return v, ok, err
}

// An answer that was read while the store was held is not given once it is not.
func TestAnswerWithheldIfLostMeanwhile(t *testing.T) {
	b := losesOnGet{newLosable(store.NewMemoryBackend())}
	srv := startServer(t, Options{Orgs: []string{"acme"}, DisableAuth: true, Backend: b})
	org, _, err := srv.Store().Org("acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := org.Put("nodes", "web01", []byte(`{"name":"web01","secret":"s"}`)); err != nil {
		t.Fatal(err)
	}
	b.held.Store(true) // pre-warming read a node
	if code, body := getAny(t, srv.URL()+"/organizations/acme/nodes/web01"); code != 503 || strings.Contains(body, "secret") {
		t.Errorf("= %d %s, want a bare 503", code, body)
	}
}

// A Runner that loses its store starts over in place: same address, new state.
func TestRunnerRestartsInPlace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.db")
	ready := make(chan *Server, 4)
	r := startRunner(t, Options{Orgs: []string{"acme"}, DisableAuth: true, Storage: "sqlite", StorageOpts: map[string]string{"path": path}},
		RunnerOptions{Ready: func(s *Server) error { ready <- s; return nil }})
	old := <-ready
	eventually(t, "serving", func() bool { return r.State() == "serving" })
	seizeSQLite(t, path)
	fresh := <-ready
	if fresh == old {
		t.Fatal("the same server goes on")
	}
	eventually(t, "serving again", func() bool { return r.State() == "serving" })
	if code, body := getAny(t, r.URL()+"/organizations/acme/nodes"); code != 200 {
		t.Errorf("after the restart = %d %s", code, body)
	}
	if _, body := getAny(t, r.URL()+"/_stats?format=text"); !strings.Contains(body, "cinc_server_ng_store_losses_total 1") ||
		!strings.Contains(body, "cinc_server_ng_serving 1") || !strings.Contains(body, "cinc_server_ng_store_held 1") {
		t.Errorf("/_stats = %s", body)
	}
	if u, p := old.StatsCredentials(); true {
		if nu, np := fresh.StatsCredentials(); nu != u || np != p {
			t.Error("the restart changed the stats password")
		}
	}
}

func TestRunnerReadyError(t *testing.T) {
	boom := errors.New("boom")
	r := startRunner(t, Options{}, RunnerOptions{Ready: func(*Server) error { return boom }})
	if err := <-r.Failed(); !errors.Is(err, boom) {
		t.Errorf("err = %v", err)
	}
}

func TestRunnerStopWhileWaiting(t *testing.T) {
	opts := Options{Storage: "sqlite", StorageOpts: map[string]string{"path": filepath.Join(t.TempDir(), "x.db")}}
	startServer(t, opts)
	r := startRunner(t, opts, RunnerOptions{StorageWait: WaitForever})
	eventually(t, "standby", func() bool { return r.State() == stateStandby })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := r.Stop(ctx); err != nil {
		t.Errorf("Stop = %v", err)
	}
}

// A standby's /_stats takes the same password as a serving one's.
func TestStandbyStatsNeedPassword(t *testing.T) {
	opts := Options{Storage: "sqlite", StatsPassword: "hunter2", StorageOpts: map[string]string{"path": filepath.Join(t.TempDir(), "x.db")}}
	startServer(t, opts)
	r := startRunner(t, opts, RunnerOptions{StorageWait: WaitForever})
	if code, _ := getAny(t, r.URL()+"/_stats"); code != 401 {
		t.Errorf("without a password = %d, want 401", code)
	}
}

// A waiting server gives a slow body no longer than a serving one does, or
// clients that send none could take all of its connections.
func TestStandbyBodyDeadline(t *testing.T) {
	opts := Options{Storage: "sqlite", BodyTimeout: 300 * time.Millisecond,
		StorageOpts: map[string]string{"path": filepath.Join(t.TempDir(), "x.db")}}
	startServer(t, opts)
	r := startRunner(t, opts, RunnerOptions{StorageWait: WaitForever})
	for _, path := range []string{"/organizations/acme/nodes", "/_status", "/_live", "/_stats"} {
		req, err := http.NewRequest("POST", r.URL()+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := net.Dial("tcp", req.URL.Host)
		if err != nil {
			t.Fatal(err)
		}
		sendHead(t, conn, req, 200)
		if !serverHangsUp(conn, 3*time.Second) {
			t.Errorf("%s: the connection is still open long after BodyTimeout", path)
		}
		_ = conn.Close()
	}
}
