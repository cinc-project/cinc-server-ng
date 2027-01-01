package api

import (
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// RequestIDHeader names a request, in the request and in its answer. It is the
// header erchef reads its own request ID from.
const RequestIDHeader = "X-Request-Id"

// remoteRequestIDHeader is where chef-client puts the ID of its run, the same
// one on every request of the run.
const remoteRequestIDHeader = "X-Remote-Request-Id"

// RequestLog logs requests: one line for each that fails with a 5xx and, with
// Access, one for every other. It also gives each request its ID, and answers
// for a handler that panics.
type RequestLog struct {
	// Logger defaults to slog.Default().
	Logger *slog.Logger
	Access bool

	// route names the route of a request; nil if there is no router.
	route func(*http.Request) string
	// done is told of each request served; route is set for a 5xx only.
	done func(status int, took time.Duration, route string)
	// warned is when a refusal by a server that is not ready was last logged as
	// a warning, in Unix nanoseconds.
	warned atomic.Int64
}

// WithAccessLog has Instrument log every request, not only those that fail.
func WithAccessLog(on bool) Option {
	return func(a *API) { a.accessLog = on }
}

// causeWriter is the outermost response writer. It carries what the layers
// below learn about a request to the line that is logged when it is over. They
// find it with causeWriterOf, so every writer between has an Unwrap method.
type causeWriter struct {
	http.ResponseWriter
	id     string
	status int
	actor  Actor
	cause  string
	// notReady is set if the server refuses every request for now.
	notReady bool
	stack    []byte // of a panic
}

func (w *causeWriter) WriteHeader(code int) {
	if w.status == 0 && code >= 200 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *causeWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// Unwrap lets the standard library reach the underlying writer for interfaces
// this wrapper does not implement (flushing, hijacking).
func (w *causeWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// causeWriterOf returns the causeWriter that w writes to, or nil.
func causeWriterOf(w http.ResponseWriter) *causeWriter {
	for {
		switch t := w.(type) {
		case *causeWriter:
			return t
		case interface{ Unwrap() http.ResponseWriter }:
			w = t.Unwrap()
		default:
			return nil
		}
	}
}

// LogActor records who made the request w answers, for the log.
func LogActor(w http.ResponseWriter, actor Actor) {
	if cw := causeWriterOf(w); cw != nil {
		cw.actor = actor
	}
}

// RequestID returns the ID of the request w answers, for lines logged while it
// is served.
func RequestID(w http.ResponseWriter) string {
	if cw := causeWriterOf(w); cw != nil {
		return cw.id
	}
	return ""
}

// Wrap logs the requests next serves. Inside another RequestLog it does nothing.
func (l *RequestLog) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if causeWriterOf(w) != nil {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		cw := &causeWriter{ResponseWriter: w, id: requestID(r)}
		w.Header().Set(RequestIDHeader, cw.id)
		whole := cw.serve(next, r)
		l.finish(cw, r, time.Since(start))
		if !whole {
			// net/http cuts the connection, and logs nothing more.
			panic(http.ErrAbortHandler)
		}
	})
}

// serve runs next. If it panics, the client gets a 500, as long as nothing has
// been sent: an answer that bufferWrites holds has not been. Otherwise serve
// returns false, for the answer under way cannot be completed.
func (w *causeWriter) serve(next http.Handler, r *http.Request) (whole bool) {
	defer func() {
		p := recover()
		if p == nil {
			return
		}
		if p == http.ErrAbortHandler {
			panic(p)
		}
		w.stack = debug.Stack()
		cause := fmt.Sprint("panic: ", p)
		if w.status != 0 {
			noteCause(w, cause)
			return
		}
		clear(w.Header()) // it describes the answer that was not sent
		w.Header().Set(RequestIDHeader, w.id)
		WriteInternalError(w, cause)
		whole = true
	}()
	next.ServeHTTP(w, r)
	return true
}

// notReadyEvery is how often a server that is not ready says so in the log
// at a level that is shown by default.
const notReadyEvery = time.Minute

// finish counts a request that is over, and logs it if it is to be logged.
func (l *RequestLog) finish(w *causeWriter, r *http.Request, took time.Duration) {
	status := w.status
	if status == 0 {
		status = http.StatusOK // what net/http answers for a silent handler
	}
	failed := status >= 500 || w.stack != nil
	var route string
	if failed && l.route != nil {
		route = l.route(r)
	}
	if l.done != nil {
		counted := status
		if failed {
			counted = max(status, http.StatusInternalServerError)
		}
		l.done(counted, took, route)
	}
	if !failed && !l.Access {
		return
	}

	level, msg := slog.LevelInfo, "request"
	if failed {
		level, msg = l.failureLevel(w, r), "request failed"
		if w.stack == nil {
			msg = strings.ToLower(http.StatusText(status))
		}
		if l.Access {
			level = max(level, slog.LevelInfo) // it is the request's access line too
		}
	}
	logger := l.Logger
	if logger == nil {
		logger = slog.Default()
	}
	ctx := context.WithoutCancel(r.Context())
	if !logger.Enabled(ctx, level) {
		return
	}
	// The path goes without its query, which for a cookbook file holds the
	// signature that grants access to it.
	attrs := make([]slog.Attr, 0, 12)
	attrs = append(attrs, slog.String("method", ClipForLog(r.Method)), slog.String("path", ClipForLog(r.URL.Path)),
		slog.Int("status", status))
	if w.cause != "" {
		attrs = append(attrs, slog.String("error", clip(w.cause, maxLoggedCause)))
	}
	attrs = append(attrs, slog.Float64("duration_ms", float64(took.Microseconds())/1000))
	if w.actor.Name != "" {
		kind := "user"
		if w.actor.IsClient {
			kind = "client"
		}
		attrs = append(attrs, slog.String("actor", ClipForLog(w.actor.Name)), slog.String("actor_type", kind))
	} else if name := r.Header.Get("X-Ops-Userid"); name != "" {
		attrs = append(attrs, slog.String("claimed_actor", ClipForLog(name)))
	}
	if route != "" {
		attrs = append(attrs, slog.String("route", route))
	}
	attrs = append(attrs, slog.String("request_id", w.id))
	if id := r.Header.Get(remoteRequestIDHeader); safeRequestID(id) {
		attrs = append(attrs, slog.String("remote_request_id", id))
	}
	if w.stack != nil {
		attrs = append(attrs, slog.String("stack", string(w.stack)))
	}
	logger.LogAttrs(ctx, level, msg, attrs...)
}

// failureLevel decides how much a failed request matters.
func (l *RequestLog) failureLevel(w *causeWriter, r *http.Request) slog.Level {
	switch {
	case w.stack != nil:
		return slog.LevelError
	case w.notReady:
		// Every client of a fleet is refused, again and again, and health checks
		// fail, for one reason, which one line in a while is enough to say.
		now, last := time.Now().UnixNano(), l.warned.Load()
		if (last == 0 || now-last >= int64(notReadyEvery)) && l.warned.CompareAndSwap(last, now) {
			return slog.LevelWarn
		}
		return slog.LevelDebug
	case r.Context().Err() != nil && (w.status == http.StatusServiceUnavailable || !mutatingMethod(r.Method)):
		// The client has gone, and its reads were abandoned (storeContext). A
		// write goes on without it, so a failure of one is the server's own.
		return slog.LevelDebug
	case w.status == http.StatusInternalServerError:
		return slog.LevelError
	}
	return slog.LevelWarn
}

// maxRequestID is the longest request ID accepted from a client.
const maxRequestID = 128

// requestID returns the ID the client, or a proxy, gave the request, or a new one.
func requestID(r *http.Request) string {
	if id := r.Header.Get(RequestIDHeader); safeRequestID(id) {
		return id
	}
	// Unique is enough: nothing relies on an ID being hard to guess.
	var raw [16]byte
	hi, lo := rand.Uint64(), rand.Uint64()
	for i := range 8 {
		raw[i], raw[8+i] = byte(hi>>(8*i)), byte(lo>>(8*i))
	}
	var text [32]byte
	hex.Encode(text[:], raw[:])
	return string(text[:])
}

// safeRequestID reports whether id can be sent back and logged as it is. The
// characters allowed are those of UUIDs, base64 (erchef's own IDs) and the
// usual separators.
func safeRequestID(id string) bool {
	if id == "" || len(id) > maxRequestID {
		return false
	}
	for i := range len(id) {
		switch c := id[i]; {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case strings.IndexByte("-_.:+/=", c) >= 0:
		default:
			return false
		}
	}
	return true
}

const (
	// maxLoggedValue is how many bytes of a value the caller chose go in the log.
	maxLoggedValue = 256
	// maxLoggedCause is the same for the cause of a failure, which can quote one.
	maxLoggedCause = 1024
)

// ClipForLog shortens s, which the caller chose, for the log. A request that
// fails to authenticate costs its sender nothing, so what it puts in the log is
// bounded.
func ClipForLog(s string) string { return clip(s, maxLoggedValue) }

// clip shortens s to n bytes, at a character boundary.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "..."
}
