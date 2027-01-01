package api

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// serveLogged sends one request through a RequestLog around h and returns the
// answer and the lines logged, which are JSON.
func serveLogged(t *testing.T, l *RequestLog, r *http.Request, h http.HandlerFunc) (*httptest.ResponseRecorder, []map[string]any) {
	t.Helper()
	var log bytes.Buffer
	l.Logger = slog.New(slog.NewJSONHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	rec := httptest.NewRecorder()
	l.Wrap(h).ServeHTTP(rec, r)
	var lines []map[string]any
	for line := range strings.Lines(log.String()) {
		m := map[string]any{}
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		lines = append(lines, m)
	}
	return rec, lines
}

func TestRequestIDAcceptedOnlyIfSafe(t *testing.T) {
	for id, keep := range map[string]bool{
		"3f2b9c1e-6f0e-4c39-9a53-0d2f7c1b8a11": true,
		"g2gCZAANbm9ub2RlQG5vaG9zdAAAAAAA+/==": true, // erchef's own form
		strings.Repeat("a", maxRequestID):      true,
		strings.Repeat("a", maxRequestID+1):    false,
		"":                                     false,
		"a b":                                  false,
		"a\tb":                                 false,
		`a"b`:                                  false,
		"a\x1b[31m":                            false,
		"é":                                    false,
	} {
		r := httptest.NewRequest("GET", "/x", nil)
		r.Header["X-Request-Id"] = []string{id}
		rec, _ := serveLogged(t, &RequestLog{}, r, func(http.ResponseWriter, *http.Request) {})
		got := rec.Header().Get("X-Request-Id")
		if (got == id) != keep || got == "" || !safeRequestID(got) {
			t.Errorf("request ID %q answered with %q; kept should be %v", id, got, keep)
		}
	}
}

func TestPanicAnswersJSONAndLogsOnce(t *testing.T) {
	r := httptest.NewRequest("PUT", "/organizations/acme/nodes/web1?X=secret", nil)
	rec, lines := serveLogged(t, &RequestLog{}, r, func(w http.ResponseWriter, r *http.Request) {
		bufferWrites(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "http://elsewhere/")
			writeJSON(w, http.StatusCreated, map[string]any{"never": "sent"})
			panic("boom\nlevel=ERROR msg=forged")
		})).ServeHTTP(w, r)
	})
	if rec.Code != http.StatusInternalServerError || strings.TrimSpace(rec.Body.String()) != `{"error":["internal service error"]}` {
		t.Errorf("answer = %d %s", rec.Code, rec.Body)
	}
	if rec.Header().Get("Location") != "" || rec.Header().Get("X-Request-Id") == "" {
		t.Errorf("headers = %v, want the request ID and nothing of the answer withheld", rec.Header())
	}
	if len(lines) != 1 {
		t.Fatalf("logged %d lines, want 1: %v", len(lines), lines)
	}
	l := lines[0]
	if l["level"] != "ERROR" || l["status"] != 500.0 || l["request_id"] != rec.Header().Get("X-Request-Id") ||
		!strings.Contains(l["error"].(string), "boom") || !strings.Contains(l["stack"].(string), "TestPanicAnswersJSON") {
		t.Errorf("line = %v", l)
	}
}

// An answer already under way cannot be replaced, so the connection is cut:
// ending it normally would pass a truncated answer off as whole.
func TestPanicAfterTheAnswerStartedCutsTheConnection(t *testing.T) {
	var log bytes.Buffer
	l := &RequestLog{Logger: slog.New(slog.NewTextHandler(&log, nil))}
	srv := httptest.NewServer(l.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_ = http.NewResponseController(w).Flush()
		panic("boom")
	})))
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err == nil {
		_, err = bytes.NewBuffer(nil).ReadFrom(resp.Body)
		resp.Body.Close()
	}
	if err == nil {
		t.Error("the truncated answer looked complete")
	}
	srv.Close() // waits for the handler
	if got := log.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "boom") {
		t.Errorf("log = %q, want one line with the panic", got)
	}
}

func TestErrAbortHandlerKeepsItsMeaning(t *testing.T) {
	defer func() {
		if p := recover(); p != http.ErrAbortHandler {
			t.Errorf("recovered %v, want http.ErrAbortHandler passed on", p)
		}
	}()
	_, _ = serveLogged(t, &RequestLog{}, httptest.NewRequest("GET", "/x", nil), func(http.ResponseWriter, *http.Request) {
		panic(http.ErrAbortHandler)
	})
}

// A fleet that is answered 503 until the store is back, and the health checks
// that go on meanwhile, must not fill the log.
func TestNotReadyIsLoggedOnceAMinute(t *testing.T) {
	l := &RequestLog{}
	var levels []string
	for range 5 {
		_, lines := serveLogged(t, l, httptest.NewRequest("GET", "/organizations/acme/nodes", nil), func(w http.ResponseWriter, r *http.Request) {
			WriteUnavailable(w, r, "suspended")
		})
		if len(lines) != 1 || !strings.Contains(lines[0]["error"].(string), "suspended") {
			t.Fatalf("lines = %v", lines)
		}
		levels = append(levels, lines[0]["level"].(string))
	}
	if got := strings.Join(levels, " "); got != "WARN DEBUG DEBUG DEBUG DEBUG" {
		t.Errorf("levels = %s", got)
	}
}

func TestAbandonedRequestIsNotAnError(t *testing.T) {
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	for method, want := range map[string]string{"GET": "DEBUG", "PUT": "ERROR"} {
		_, lines := serveLogged(t, &RequestLog{}, httptest.NewRequestWithContext(gone, method, "/x", nil), func(w http.ResponseWriter, _ *http.Request) {
			writeError(w, http.StatusInternalServerError, "disk I/O error")
		})
		// A write goes on without its client, so its failure is real.
		if len(lines) != 1 || lines[0]["level"] != want {
			t.Errorf("%s: %v, want one line at %s", method, lines, want)
		}
	}
}

func TestAccessLog(t *testing.T) {
	r := httptest.NewRequest("GET", "/organizations/acme/file_store/abc?signature=SECRET", nil)
	r.Header.Set("X-Remote-Request-Id", "run-1")
	r.Header.Set("Authorization", "Basic SECRET")
	ok := func(w http.ResponseWriter, _ *http.Request) {
		LogActor(w, Actor{Name: "web1", IsClient: true})
		writeJSON(w, http.StatusOK, "x")
	}
	if _, lines := serveLogged(t, &RequestLog{}, r, ok); len(lines) != 0 {
		t.Errorf("logged without --access-log: %v", lines)
	}
	_, lines := serveLogged(t, &RequestLog{Access: true}, r, ok)
	if len(lines) != 1 {
		t.Fatalf("lines = %v, want one", lines)
	}
	l := lines[0]
	for k, want := range map[string]any{"level": "INFO", "msg": "request", "method": "GET", "status": 200.0,
		"path": "/organizations/acme/file_store/abc", "actor": "web1", "actor_type": "client", "remote_request_id": "run-1"} {
		if l[k] != want {
			t.Errorf("%s = %v, want %v", k, l[k], want)
		}
	}
	if all, _ := json.Marshal(l); strings.Contains(string(all), "SECRET") {
		t.Errorf("a secret was logged: %s", all)
	}
	// A failure is its request's access line, not a second one.
	_, lines = serveLogged(t, &RequestLog{Access: true}, r, func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusInternalServerError, "cause")
	})
	if len(lines) != 1 || lines[0]["level"] != "ERROR" {
		t.Errorf("lines = %v, want one error", lines)
	}
}

// Whatever the client chose is bounded, and stays on the one line.
func TestLoggedValuesAreClipped(t *testing.T) {
	var log bytes.Buffer
	l := &RequestLog{Logger: slog.New(slog.NewTextHandler(&log, nil))}
	r := httptest.NewRequest("GET", "/"+strings.Repeat("a", 5000)+"%0Alevel=ERROR", nil)
	r.URL.Path = "/\nlevel=ERROR" + r.URL.Path
	l.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		LogActor(w, Actor{Name: strings.Repeat("n", 5000) + "\n"})
		writeError(w, http.StatusInternalServerError, strings.Repeat("e", 50000)+"\n")
	})).ServeHTTP(httptest.NewRecorder(), r)
	if got := log.String(); strings.Count(got, "\n") != 1 || len(got) > 4096 {
		t.Errorf("%d bytes on %d lines", len(got), strings.Count(got, "\n"))
	}
}
