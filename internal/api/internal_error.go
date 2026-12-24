package api

import (
	"log/slog"
	"net/http"
)

// internalErrorMessage is erchef's whole answer to a failure of its own
// (oc_chef_wm_base:create_500_response). The cause, which can name files,
// tables and hosts, goes to the log only.
const internalErrorMessage = "internal service error"

// WithLogger sets where the cause of an internal server error is logged. The
// default is slog.Default().
func WithLogger(l *slog.Logger) Option {
	return func(a *API) { a.logger = l }
}

// causeWriter is the response writer handlers get. It carries the request to
// writeError, which logs the cause of a 500 rather than sending it.
type causeWriter struct {
	http.ResponseWriter
	logger *slog.Logger
	r      *http.Request
}

// Unwrap lets the standard library reach the underlying writer for interfaces
// this wrapper does not implement (flushing, hijacking).
func (w *causeWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// withCauseLogging hands next a writer through which writeError logs.
func (a *API) withCauseLogging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		logger := a.log()
		next.ServeHTTP(&causeWriter{ResponseWriter: w, logger: logger, r: r}, r)
	})
}

// logCause logs why the request w answers failed with a 500. A request whose
// client has gone fails because it was abandoned, which is not worth a line.
func logCause(w http.ResponseWriter, causes []string) {
	cw, ok := w.(*causeWriter)
	if !ok {
		slog.Error("internal server error", "error", causes)
		return
	}
	if cw.r.Context().Err() != nil {
		return
	}
	cw.logger.Error("internal server error", "method", cw.r.Method, "path", cw.r.URL.Path, "error", causes)
}

// log returns the logger, or the default one if none was given.
func (a *API) log() *slog.Logger {
	if a.logger == nil {
		return slog.Default()
	}
	return a.logger
}
