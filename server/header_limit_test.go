package server

import (
	"bytes"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// Anyone can make a request that fails to authenticate, so one must not be
// able to write much to the log, nor send headers without limit.
func TestAuthFailureLogIsBounded(t *testing.T) {
	var mu sync.Mutex
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&lockedWriter{mu: &mu, w: &buf}, nil))
	srv := startServer(t, Options{Orgs: []string{"acme"}, Logger: logger})
	garbage, _ := newKeyPair(t)
	logged := func() string {
		mu.Lock()
		defer mu.Unlock()
		out := buf.String()
		buf.Reset()
		return out
	}

	name := strings.Repeat("é", 10_000)
	path := "/organizations/acme/nodes/" + strings.Repeat("n", 20_000)
	mustStatus(t, signedAs(t, name, garbage, "GET", srv.URL()+path, ""), http.StatusUnauthorized)
	out := logged()
	if len(out) > 1500 || !strings.Contains(out, strings.Repeat("é", 50)) || !strings.Contains(out, "did not") && !strings.Contains(out, "no such actor") {
		t.Errorf("a failed request logged %d bytes: %.300s", len(out), out)
	}
	if strings.Contains(out, "\uFFFD") || strings.Contains(out, `\x`) {
		t.Errorf("name cut inside a character: %.600s", out)
	}

	// A name of ordinary length is logged whole.
	mustStatus(t, signedAs(t, "web01.example.test", garbage, "GET", srv.URL()+"/users", ""), http.StatusUnauthorized)
	if out := logged(); !strings.Contains(out, "actor=web01.example.test ") {
		t.Errorf("log = %s, want the whole name", out)
	}

	// Headers past the limit are refused before anything reads them. (Not far
	// past it: the client must finish sending to see the answer.)
	mustStatus(t, signedAs(t, strings.Repeat("a", maxHeaderBytes+16<<10), garbage, "GET", srv.URL()+"/users", ""),
		http.StatusRequestHeaderFieldsTooLarge)
	if out := logged(); out != "" {
		t.Errorf("a request with oversized headers was logged: %.300s", out)
	}
}
