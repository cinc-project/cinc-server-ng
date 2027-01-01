package server

import (
	"context"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/api"
)

// prewarmTimeout bounds the whole pre-warm, which Start waits for. The
// requests normally take a few milliseconds; past this, a cold first request
// is the lesser cost.
const prewarmTimeout = 2 * time.Second

// prewarmClient returns the client for the server's requests to its own
// listener. Its transport names no proxy: the default one follows HTTP_PROXY,
// which exempts loopback addresses but not the "[::]" a server listening on
// every address has for a URL, and startup would hang on the proxy.
func (s *Server) prewarmClient() *http.Client {
	tr := &http.Transport{}
	if s.certs != nil {
		tr.TLSClientConfig = s.certs.selfClientConfig()
	}
	return &http.Client{Transport: tr}
}

// prewarm sends a handful of synthetic requests to the freshly started listener
// so the first real client request does not pay the one-time cost of warming the
// whole serving path: accepting a connection, the per-connection read/write
// buffers, route matching, the middleware chain, the JSON encode/decode paths,
// the list-response buffer pool, and growing the GC heap. The cost is paid once
// at startup (where it overlaps nothing the client waits on) instead of on a
// client's first request.
//
// The warm-up requests are intentionally unsigned: the cold cost lives in the
// connection-setup path (accepting the connection, the per-connection buffers,
// reading the request, the middleware chain, and JSON error encoding), all of
// which run before authentication rejects an unsigned request. Skipping the
// signatures keeps startup cheap (no RSA work) while still warming the path that
// matters. None of the requests mutate the store. It returns how many requests
// completed, so a caller can tell the warm-up actually reached the handlers.
func (s *Server) prewarm() int {
	org := "_prewarm_" // names no org; the unsigned requests stop before the lookup
	if len(s.opts.Orgs) > 0 {
		org = s.opts.Orgs[0]
	}
	base := s.url + "/organizations/" + org
	reqs := []struct{ method, path, body string }{
		{"GET", base + "/nodes", ""},                        // list path + response buffer pool
		{"GET", base + "/nodes/_prewarm_", ""},              // object lookup miss + error JSON
		{"GET", base + "/search/node?q=name:_prewarm_", ""}, // search parse + scan
		{"POST", base + "/nodes", "{}"},                     // body decode, then 400 (no name): no persist
	}

	ctx, cancel := context.WithTimeout(context.Background(), prewarmTimeout)
	defer cancel()
	client := s.prewarmClient()
	defer client.CloseIdleConnections()
	done := 0
	for range 2 { // a second pass benefits from the heap the first pass grew
		for _, rq := range reqs {
			req, err := http.NewRequestWithContext(ctx, rq.method, rq.path, strings.NewReader(rq.body))
			if err != nil {
				continue
			}
			req.Header.Set("X-Ops-Server-API-Version", "1")
			req.Header.Set(api.RequestIDHeader, "prewarm") // to tell them apart in an access log
			if rq.body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			resp, err := client.Do(req)
			if err != nil {
				continue
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			done++
		}
	}
	return done
}
