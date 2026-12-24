package server

import (
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/store"
	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
)

// The deprecated fields keep meaning what they did, and cannot contradict
// StorageOpts unnoticed.
func TestStorageOpts(t *testing.T) {
	path := func(p string, more ...string) map[string]string {
		m := map[string]string{"path": p}
		for i := 0; i < len(more); i += 2 {
			m[more[i]] = more[i+1]
		}
		return m
	}
	for name, c := range map[string]struct {
		opts      Options
		want, err string
	}{
		"options":            {opts: Options{StorageOpts: path("a.db")}, want: "path=a.db group_commit=true"},
		"deprecated":         {opts: Options{DB: "a.db"}, want: "path=a.db group_commit=false"},
		"deprecated, on":     {opts: Options{DB: "a.db", SQLiteGroupCommit: true}, want: "path=a.db group_commit=true"},
		"both, the same":     {opts: Options{DB: "a.db", StorageOpts: path("a.db")}, want: "path=a.db group_commit=true"},
		"two files":          {opts: Options{DB: "a.db", StorageOpts: path("b.db")}, err: "different files"},
		"group commit twice": {opts: Options{SQLiteGroupCommit: true, StorageOpts: path("a.db", "group_commit", "false")}, err: "disagree"},
		"no path":            {opts: Options{}, err: `requires the option "path"`},
		"unknown":            {opts: Options{StorageOpts: path("a.db", "pool", "3")}, err: `no option "pool"`},
	} {
		c.opts.Storage = "sqlite"
		_, o, err := c.opts.storage()
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s: err = %v, want one with %q", name, err, c.err)
			}
			continue
		}
		if err != nil || o.Describe() != c.want {
			t.Errorf("%s: %q (%v), want %q", name, o.Describe(), err, c.want)
		}
	}
	if _, err := New(Options{Storage: "postgres"}); err == nil || !strings.Contains(err.Error(), `"memory" or "sqlite"`) {
		t.Errorf("unknown storage: %v", err)
	}
}

// A connector that says nothing of itself is taken to be on a network, where a
// write can stall.
func TestStoreLimits(t *testing.T) {
	if l := storeLimits(connector.Connector{}); l.Write == 0 || l.Tx == 0 {
		t.Errorf("no limits by default: %+v", l)
	}
	if l := storeLimits(connector.Connector{Local: true}); l != (store.Limits{}) {
		t.Errorf("a local store is limited: %+v", l)
	}
	if l := storeLimits(connector.Connector{WriteTimeout: time.Second}); l.Write != time.Second {
		t.Errorf("the connector's own limit is ignored: %+v", l)
	}
}

func TestUnknownOutcomeIsLogged(t *testing.T) {
	var log syncBuffer
	b := &lossyBackend{Backend: store.NewMemoryBackend(), coll: "nodes"}
	srv := startServer(t, Options{Orgs: []string{"acme"}, Backend: b, Logger: slog.New(slog.NewTextHandler(&log, nil))})
	org, _, err := srv.Store().Org("acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := org.Put("nodes", "web01", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	b.lost = true
	if _, _, err := org.Delete("nodes", "web01"); err == nil {
		t.Fatal("Delete succeeded")
	}
	b.lost = false
	if got := log.String(); !strings.Contains(got, "key=web01") || !strings.Contains(got, "org=acme") {
		t.Errorf("log = %q", got)
	}
}
