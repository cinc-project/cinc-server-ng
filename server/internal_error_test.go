package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// brokenBackend fails every read of the collection broken names.
type brokenBackend struct {
	store.Backend
	broken atomic.Pointer[string]
}

const secretCause = "open /var/lib/secret/chef.db: disk I/O error"

func (b *brokenBackend) Get(ctx context.Context, org, coll, key string) ([]byte, bool, error) {
	if c := b.broken.Load(); c != nil && *c == coll {
		return nil, false, errors.New(secretCause)
	}
	return b.Backend.Get(ctx, org, coll, key)
}

// A failure of the server's own answers with erchef's generic text; the cause,
// which can describe the host, is for the log.
func TestInternalErrorsAreLoggedNotSent(t *testing.T) {
	var log bytes.Buffer
	be := &brokenBackend{Backend: store.NewMemoryBackend()}
	srv := startServer(t, Options{Orgs: []string{"acme"}, Backend: be,
		Logger: slog.New(slog.NewTextHandler(&log, nil))})
	req := signed(t, srv, "GET", srv.URL()+"/organizations/acme/nodes/web1", "")
	for _, coll := range []string{"nodes", "users"} { // the handler, then authentication
		log.Reset()
		be.broken.Store(&coll)
		resp, err := http.DefaultClient.Do(req.Clone(t.Context()))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusInternalServerError || strings.TrimSpace(string(body)) != `{"error":["internal service error"]}` {
			t.Errorf("%s: %d %s", coll, resp.StatusCode, body)
		}
		if got := log.String(); !strings.Contains(got, secretCause) || !strings.Contains(got, "/organizations/acme/nodes/web1") {
			t.Errorf("%s: log = %q, want the cause and the path", coll, got)
		}
	}
	be.broken.Store(nil)
}
