package server

import (
	"bytes"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// A client that sends a write and never reads the answer must not hold the
// locks its handler took: with no limit on how long a response may take, it
// would hold up every other write in the org for as long as it liked.
func TestUnreadResponseDoesNotHoldUpOtherWrites(t *testing.T) {
	srv := startServer(t, Options{Orgs: []string{"acme"}, EnforceACL: true})
	acme := srv.URL() + "/organizations/acme"
	mallory := associateUser(t, srv, "mallory")
	push := func(rev, pad string) string {
		return `{"revision_id":"` + rev + `","name":"web","run_list":["recipe[a::b]"],"cookbook_locks":{},"pad":"` + pad + `"}`
	}

	// The connection's buffers absorb part of an answer, so several requests
	// are left unread rather than one.
	body := push("r1", strings.Repeat("x", 1900000))
	for range 4 {
		req := signedAs(t, "mallory", mallory, http.MethodPut, acme+"/policy_groups/dev/policies/web", body)
		var wire bytes.Buffer
		if err := req.Write(&wire); err != nil {
			t.Fatal(err)
		}
		conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL(), "http://"))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.(*net.TCPConn).SetReadBuffer(4096)
		if _, err := conn.Write(wire.Bytes()); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(500 * time.Millisecond) // for the handlers to reach their answers

	done := make(chan int, 1)
	req := signed(t, srv, http.MethodPut, acme+"/policy_groups/prod/policies/web", push("r2", ""))
	go func() {
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			done <- 0
			return
		}
		resp.Body.Close()
		done <- resp.StatusCode
	}()
	select {
	case code := <-done:
		if code != http.StatusOK {
			t.Fatalf("policy push = %d, want 200", code)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("a policy push waits on a client that is not reading its answer")
	}
}
