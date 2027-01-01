package api

import (
	"bytes"
	"net/http"
)

// bufferWrites holds the answer to a request that changes state until its
// handler has returned, and only then sends it.
//
// Many such handlers answer while they hold a lock that other writes in the
// org, or on the server, wait for (policyWrites, membership, actors, blobRefs).
// Sending can take as long as the client likes: one that stops reading fills
// the connection's buffers, and is cut off only after minutes, or never if it
// takes a little now and then (Options.SendTimeout in the server package). Sent
// under the lock, one such answer would stop every other write for as long.
//
// An answer to a write is about as large as its request, or a solved run list,
// which is encoded in memory anyway. A read holds no such lock and is sent as
// it is written; so is a partial search, which is a read made with a POST and
// can be large.
func bufferWrites(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !mutatingMethod(r.Method) || openWriteReason(r.Method, r.URL.EscapedPath()) == partialSearchReason {
			next.ServeHTTP(w, r)
			return
		}
		bw := &bufferedWriter{ResponseWriter: w}
		next.ServeHTTP(bw, r)
		bw.send()
	})
}

type bufferedWriter struct {
	http.ResponseWriter // whose Header is written to directly
	status              int
	body                bytes.Buffer
}

// Unwrap lets http.ResponseController reach the connection.
func (w *bufferedWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *bufferedWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *bufferedWriter) Write(p []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	return w.body.Write(p)
}

func (w *bufferedWriter) send() {
	if w.status == 0 {
		return // nothing was written: net/http answers 200, as it would have
	}
	w.ResponseWriter.WriteHeader(w.status)
	_, _ = w.ResponseWriter.Write(w.body.Bytes())
}
