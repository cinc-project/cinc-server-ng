package api

import (
	"log/slog"
	"net/http"
	"strings"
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

// WriteInternalError answers 500, keeping the cause for the request's log line.
func WriteInternalError(w http.ResponseWriter, causes ...string) {
	noteCause(w, causes...)
	writeJSON(w, http.StatusInternalServerError, map[string]any{"error": []string{internalErrorMessage}})
}

// noteCause keeps why the request w answers failed, for the one line its
// RequestLog writes once the request is over.
func noteCause(w http.ResponseWriter, causes ...string) {
	cause := strings.Join(causes, "; ")
	cw := causeWriterOf(w)
	if cw == nil { // a handler called on its own
		slog.Error("internal server error", "error", ClipForLog(cause))
		return
	}
	if cw.cause != "" {
		// The store was lost while the answer, itself a failure, was made.
		cause = cw.cause + "; " + cause
	}
	cw.cause = cause
}

// noteNotReady is noteCause for a server that refuses every request for now,
// or fails its health check, which is not worth a line for each.
func noteNotReady(w http.ResponseWriter, cause string) {
	if cw := causeWriterOf(w); cw != nil {
		cw.notReady = cw.cause == ""
		noteCause(w, cause)
	}
}

// log returns the logger, or the default one if none was given.
func (a *API) log() *slog.Logger {
	if a.logger == nil {
		return slog.Default()
	}
	return a.logger
}
