package server

import (
	"net/http"

	"github.com/cinc-project/cinc-server-ng/internal/api"
)

// stateSuspended is the state of a server that cannot be sure it still owns its
// store.
const stateSuspended = "suspended"

// whileHeld answers 503 while the server cannot be sure that it owns its store:
// answers come partly from memory, and another server may have changed what they
// rest on, such as who is in a group. It looks when a request arrives, and again
// before the response starts, since the store may be lost in between.
func (s *Server) whileHeld(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == api.LivePath || r.URL.Path == statsPath {
			next.ServeHTTP(w, r)
			return
		}
		if !s.store.Held() {
			api.WriteUnavailable(w, r, stateSuspended)
			return
		}
		hw := &heldWriter{ResponseWriter: w, r: r, held: s.store.Held}
		next.ServeHTTP(hw, r)
		if !hw.started {
			hw.WriteHeader(http.StatusOK) // as net/http would, unchecked
		}
	})
}

// heldWriter replaces a response by a 503 if the store is no longer held when
// the response starts.
type heldWriter struct {
	http.ResponseWriter
	r       *http.Request
	held    func() bool
	started bool
	refused bool
}

func (w *heldWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *heldWriter) WriteHeader(status int) {
	if w.refused {
		return
	}
	if !w.started && status >= 200 {
		w.started = true
		if !w.held() {
			w.refused = true
			h := w.Header()
			for name := range h {
				if name != api.RequestIDHeader {
					h.Del(name) // they describe the response withheld
				}
			}
			api.WriteUnavailable(w.ResponseWriter, w.r, stateSuspended)
			return
		}
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *heldWriter) Write(p []byte) (int, error) {
	if !w.started {
		w.WriteHeader(http.StatusOK)
	}
	if w.refused {
		return len(p), nil
	}
	return w.ResponseWriter.Write(p)
}
