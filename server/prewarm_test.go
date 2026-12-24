package server

import (
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"
)

// The pre-warm talks to the server's own listener. A proxy configured for the
// process's other traffic must not be asked to carry it, and nothing it talks
// to may hold up startup for long.
func TestPrewarmClientIsDirectAndBounded(t *testing.T) {
	s := startServer(t, Options{Orgs: []string{"acme"}})
	client := s.prewarmClient()
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport = %T, want its own *http.Transport", client.Transport)
	}
	if tr.Proxy != nil {
		t.Error("pre-warm transport honours a proxy")
	}

	// A listener that accepts and never answers.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	u := url.URL{Scheme: "http", Host: ln.Addr().String()}
	s.url = u.String()
	start := time.Now()
	if n := s.prewarm(); n != 0 {
		t.Errorf("%d warm-up requests completed against a silent listener", n)
	}
	if d := time.Since(start); d > 2*prewarmTimeout {
		t.Errorf("pre-warm took %v against a silent listener, want about %v", d, prewarmTimeout)
	}
}

// TestNewDoesNotPersistPrewarmState ensures the startup pre-warm only issues
// read-only or validation-failing requests: a freshly built server must contain
// exactly its bootstrap state and none of the synthetic warm-up objects.
func TestNewDoesNotPersistPrewarmState(t *testing.T) {
	for _, auth := range []bool{false, true} {
		s := startServer(t, Options{Orgs: []string{"acme"}, DisableAuth: !auth})
		org, ok, err := s.Store().Org("acme")
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			t.Fatal("org acme missing")
		}
		nodes, err := org.Keys("nodes")
		if err != nil {
			t.Fatal(err)
		}
		if len(nodes) != 0 {
			t.Fatalf("auth=%v: pre-warm persisted nodes: %v", auth, nodes)
		}
		clients, err := org.Keys("clients")
		if err != nil {
			t.Fatal(err)
		}
		if len(clients) != 1 || clients[0] != "acme-validator" {
			t.Fatalf("auth=%v: unexpected clients after pre-warm: %v", auth, clients)
		}
	}
}
