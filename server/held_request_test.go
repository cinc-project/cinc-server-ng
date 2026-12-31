package server

import (
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/api"
	"github.com/cinc-project/cinc-server-ng/internal/auth"
)

// heldRequest is a signed request whose headers and first byte the server has,
// and the rest of whose body it is waiting for.
type heldRequest struct {
	body string
	w    *io.PipeWriter
	done chan int
}

func holdRequest(t *testing.T, req *http.Request, body string) *heldRequest {
	t.Helper()
	pr, pw := io.Pipe()
	req.Body, req.GetBody, req.ContentLength = pr, nil, int64(len(body))
	h := &heldRequest{body: body, w: pw, done: make(chan int, 1)}
	go func() {
		// Its own connection: a shared one could be waiting on this request.
		tr := &http.Transport{}
		defer tr.CloseIdleConnections()
		resp, err := (&http.Client{Transport: tr}).Do(req)
		if err != nil {
			h.done <- 0
			return
		}
		resp.Body.Close()
		h.done <- resp.StatusCode
	}()
	if _, err := io.WriteString(pw, body[:1]); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond) // for the server to reach the body
	return h
}

// finish sends the rest of the body and returns the status answered.
func (h *heldRequest) finish() int {
	_, _ = io.WriteString(h.w, h.body[1:])
	h.w.Close()
	return <-h.done
}

func newKeyBody(name, pub string) string {
	b, _ := json.Marshal(map[string]string{"name": name, "public_key": pub, "expiration_date": "infinity"})
	return string(b)
}

// A request is only as good as its key is when it has arrived whole. Its
// sender decides how long that takes, so one held back must not outlive the
// revocation of the key that signed it.
func TestHeldRequestDoesNotSurviveKeyRevocation(t *testing.T) {
	srv := startServer(t, Options{Orgs: []string{"acme"}, EnforceACL: true})
	good := createUserKey(t, srv, "alice")
	stolen, stolenPub := newKeyPair(t)
	planted, plantedPub := newKeyPair(t)
	self, keys := srv.URL()+"/users/alice", srv.URL()+"/users/alice/keys"
	mustStatus(t, signedAs(t, "alice", good, "POST", keys, newKeyBody("laptop", stolenPub)), 201)

	body := newKeyBody("planted", plantedPub)
	held := holdRequest(t, signedAs(t, "alice", stolen, "POST", keys, body), body)
	mustStatus(t, signedAs(t, "alice", good, "DELETE", keys+"/laptop", ""), 200)
	mustStatus(t, signedAs(t, "alice", stolen, "GET", self, ""), 401) // baseline
	if code := held.finish(); code != 401 {
		t.Errorf("request held through the revocation = %d, want 401", code)
	}
	mustStatus(t, signedAs(t, "alice", planted, "GET", self, ""), 401)
}

func TestHeldRequestDoesNotSurviveDemotion(t *testing.T) {
	srv := startServer(t, Options{Orgs: []string{"acme"}, EnforceACL: true})
	bob := createUserKey(t, srv, "bob")
	self := srv.URL() + "/users/bob"
	promote, demote := validUserBody(t, `{"name":"bob","admin":true}`), validUserBody(t, `{"name":"bob","admin":false}`)
	mustStatus(t, signed(t, srv, "PUT", self, promote), 200)
	mustStatus(t, signedAs(t, "bob", bob, "GET", srv.URL()+"/users", ""), 200)

	held := holdRequest(t, signedAs(t, "bob", bob, "PUT", self, promote), promote)
	mustStatus(t, signed(t, srv, "PUT", self, demote), 200)
	mustStatus(t, signedAs(t, "bob", bob, "GET", srv.URL()+"/users", ""), 403) // baseline
	held.finish()
	if code := statusOf(t, signedAs(t, "bob", bob, "GET", srv.URL()+"/users", "")); code != 403 {
		t.Errorf("GET /users after finishing the held request = %d, want 403: it made its sender a superuser again", code)
	}
}

func TestHeldRequestDoesNotReachARecreatedClient(t *testing.T) {
	srv := startServer(t, Options{Orgs: []string{"acme"}, EnforceACL: true})
	acme := srv.URL() + "/organizations/acme"
	self := acme + "/clients/web1"
	old := createClientAndKey(t, srv, acme, "web1")
	planted, plantedPub := newKeyPair(t)

	body := newKeyBody("planted", plantedPub)
	held := holdRequest(t, signedAs(t, "web1", old, "POST", self+"/keys", body), body)
	mustStatus(t, signed(t, srv, "DELETE", self, ""), 200)
	createClientAndKey(t, srv, acme, "web1")
	mustStatus(t, signedAs(t, "web1", old, "GET", self, ""), 401) // baseline
	if code := held.finish(); code != 401 {
		t.Errorf("request held through the delete = %d, want 401", code)
	}
	mustStatus(t, signedAs(t, "web1", planted, "GET", self, ""), 401)
}

// The check a handler makes after slow work (api.WithSignerCheck) goes by the
// key itself: one replaced under the same name is another key.
func TestCurrentActorFollowsTheKeyNotItsName(t *testing.T) {
	srv := startServer(t, Options{Orgs: []string{"acme"}, EnforceACL: true})
	alice := createUserKey(t, srv, "alice")
	priv, err := auth.ParsePrivateKey(alice)
	if err != nil {
		t.Fatal(err)
	}
	actor := api.Actor{Name: "alice", KeyName: "default"}
	check := func(what string, wantActor, wantKey bool) {
		t.Helper()
		c, err := srv.currentActor("/users/alice", actor)
		if err != nil {
			t.Fatal(err)
		}
		if (c != nil) != wantActor || c != nil && holds(c.pubs, &priv.PublicKey) != wantKey {
			t.Errorf("%s: current actor %v, want one: %v, holding the key: %v", what, c, wantActor, wantKey)
		}
	}
	check("before", true, true)
	_, pub := newKeyPair(t)
	mustStatus(t, signedAs(t, "alice", alice, "POST", srv.URL()+"/users/alice/keys", newKeyBody("other", pub)), 201)
	mustStatus(t, signed(t, srv, "PUT", srv.URL()+"/users/alice/keys/default", newKeyBody("default", newPublicKey(t))), 200)
	check("default key replaced", true, false)

	actor.IsGlobalAdmin = true
	check("no longer a superuser", false, false)
	actor.IsGlobalAdmin = false
	mustStatus(t, signed(t, srv, "DELETE", srv.URL()+"/users/alice", ""), 200)
	check("deleted", false, false)
}

func newPublicKey(t *testing.T) string {
	t.Helper()
	_, pub := newKeyPair(t)
	return pub
}
