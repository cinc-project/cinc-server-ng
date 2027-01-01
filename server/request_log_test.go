package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// logLines collects a server's log as JSON lines.
type logLines struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logLines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logLines) logger() *slog.Logger { return slog.New(slog.NewJSONHandler(l, nil)) }

// take returns the lines logged since the last call.
func (l *logLines) take(t *testing.T) []map[string]any {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []map[string]any
	for line := range strings.Lines(l.buf.String()) {
		m := map[string]any{}
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		out = append(out, m)
	}
	l.buf.Reset()
	return out
}

// do sends req and returns the status, body and request ID of the answer.
func doLogged(t *testing.T, req *http.Request) (int, string, string) {
	t.Helper()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(body), resp.Header.Get("X-Request-Id")
}

func TestServerErrorsAreLoggedOnceFromEveryLayer(t *testing.T) {
	var log logLines
	be := &brokenBackend{Backend: store.NewMemoryBackend()}
	srv := startServer(t, Options{Orgs: []string{"acme"}, Backend: be, Logger: log.logger(), EnforceACL: true})
	key := []byte(createUser(t, srv, `{"name":"mallory"}`))
	log.take(t)
	url := srv.URL() + "/organizations/acme/nodes/web1"
	for _, c := range []struct {
		layer, broken string
		req           *http.Request
		actor         any
	}{
		{"handler", "nodes", signed(t, srv, "GET", url, ""), "pivotal"},
		{"authorization", "association_users", signedAs(t, "mallory", key, "GET", url, ""), "mallory"},
		{"authentication", "users", signed(t, srv, "GET", url, ""), nil},
	} {
		be.broken.Store(&c.broken)
		c.req.Header.Set("X-Request-Id", "id-"+c.layer)
		code, _, id := doLogged(t, c.req)
		lines := log.take(t)
		if code != 500 || id != "id-"+c.layer || len(lines) != 1 {
			t.Errorf("%s: %d, request ID %q, lines %v; want a 500, its ID and one line", c.layer, code, id, lines)
			continue
		}
		l := lines[0]
		if l["level"] != "ERROR" || l["method"] != "GET" || l["path"] != "/organizations/acme/nodes/web1" ||
			l["status"] != 500.0 || l["request_id"] != id || l["error"] != secretCause || l["actor"] != c.actor ||
			l["route"] != "GET /organizations/{org}/nodes/{name}" {
			t.Errorf("%s: line = %v", c.layer, l)
		}
		if _, ok := l["duration_ms"].(float64); !ok {
			t.Errorf("%s: no duration: %v", c.layer, l)
		}
	}
	be.broken.Store(nil)
	f := gatherStats(t, srv)["cinc_server_ng_http_server_errors_total"]
	if got := value(t, f, "GET /organizations/{org}/nodes/{name}"); got != 3 {
		t.Errorf("server errors of the route = %v, want 3", got)
	}
}

// unheldBackend can be told that it is no longer sure of its store.
type unheldBackend struct {
	store.Backend
	lost   atomic.Bool
	during atomic.Bool // lose it when a node is read
}

func (b *unheldBackend) Held() bool { return !b.lost.Load() }

func (b *unheldBackend) Get(ctx context.Context, org, coll, key string) ([]byte, bool, error) {
	if coll == "nodes" && b.during.Load() {
		b.lost.Store(true)
	}
	return b.Backend.Get(ctx, org, coll, key)
}

func TestRequestIDSurvivesAWithheldAnswer(t *testing.T) {
	var log logLines
	be := &unheldBackend{Backend: store.NewMemoryBackend()}
	srv := startServer(t, Options{Orgs: []string{"acme"}, Backend: be, Logger: log.logger()})
	for _, method := range []string{"GET", "PUT"} { // a PUT's answer is buffered
		be.lost.Store(false)
		be.during.Store(true)
		req := signed(t, srv, method, srv.URL()+"/organizations/acme/nodes/web1", `{"name":"web1"}`)
		req.Header.Set("X-Request-Id", "mine")
		code, body, id := doLogged(t, req)
		if code != http.StatusServiceUnavailable || id != "mine" {
			t.Errorf("%s: %d %s, request ID %q", method, code, body, id)
		}
	}
	if lines := log.take(t); len(lines) != 1 || lines[0]["status"] != 503.0 || lines[0]["request_id"] != "mine" {
		t.Errorf("lines = %v, want the first 503 alone", lines)
	}
}

func TestFailedAuthenticationNamesTheRequest(t *testing.T) {
	var log logLines
	srv := startServer(t, Options{Logger: log.logger()})
	req := signedAs(t, "nobody", srv.AdminKey(), "GET", srv.URL()+"/organizations/acme/nodes", "")
	code, _, id := doLogged(t, req)
	lines := log.take(t)
	if code != http.StatusUnauthorized || id == "" || len(lines) != 1 || lines[0]["request_id"] != id {
		t.Errorf("%d, request ID %q, lines %v", code, id, lines)
	}
}

// What net/http has to say goes to the same log, each message on one line.
func TestHTTPServerLogsThroughTheLogger(t *testing.T) {
	var log logLines
	opts := Options{Addr: "127.0.0.1:0", Logger: log.logger()}
	srv, _, url, err := listen(&opts, nil, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		panic("outside\nevery layer")
	}), make(chan error, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	conn, err := net.Dial("tcp", strings.TrimPrefix(url, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	_, _ = io.ReadAll(conn) // until the server closes it
	var lines []map[string]any
	eventually(t, "the panic's line", func() bool { lines = append(lines, log.take(t)...); return len(lines) > 0 })
	if s, _ := lines[0]["error"].(string); lines[0]["level"] != "WARN" || !strings.Contains(s, "every layer") {
		t.Errorf("line = %v", lines[0])
	}
}

// A Runner that waits for its store answers 503 without a Server.
func TestRunnerLogsWhatItRefuses(t *testing.T) {
	var log logLines
	r, err := NewRunner(Options{Logger: log.logger()}, RunnerOptions{})
	if err != nil {
		t.Fatal(err)
	}
	r.url = "http://x"
	srv, _, url, err := listen(&r.opts, nil, r, r.failed)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	for range 3 {
		req, _ := http.NewRequest("GET", url+"/organizations/acme/nodes", nil)
		if code, _, id := doLogged(t, req); code != http.StatusServiceUnavailable || id == "" {
			t.Errorf("%d, request ID %q", code, id)
		}
	}
	if lines := log.take(t); len(lines) != 1 || !strings.Contains(lines[0]["error"].(string), stateStarting) {
		t.Errorf("lines = %v, want one that says why", lines)
	}
}
