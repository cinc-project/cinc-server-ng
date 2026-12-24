package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// onRead calls fn before its first byte is read.
type onRead struct {
	io.Reader
	fn func()
}

func (o *onRead) Read(p []byte) (int, error) {
	if o.fn != nil {
		o.fn()
		o.fn = nil
	}
	return o.Reader.Read(p)
}

// A request allowed because its client was flagged validator stays a
// validator's to the end. An admin clearing the flag meanwhile (here once the
// request is allowed, as its body is read) must not let it make a validator or
// be granted the client it registers.
func TestValidatorFlagClearedDuringRegistration(t *testing.T) {
	st := store.New()
	if _, err := CreateOrganization(st, "acme", "acme"); err != nil {
		t.Fatal(err)
	}
	org, _, err := st.Org("acme")
	if err != nil {
		t.Fatal(err)
	}
	h := New(st, WithACLEnforcement(true)).Handler()
	validator := Actor{Name: "acme-validator", IsClient: true}
	register := func(body string) int {
		t.Helper()
		setFlag := func(flag string) {
			if err := org.Put("clients", validator.Name, []byte(`{"name":"acme-validator","validator":`+flag+`}`)); err != nil {
				t.Error(err)
			}
		}
		setFlag("true")
		r := httptest.NewRequest("POST", "/organizations/acme/clients",
			&onRead{strings.NewReader(body), func() { setFlag("false") }})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r.WithContext(WithActor(r.Context(), validator)))
		return rec.Code
	}

	if code := register(`{"name":"evil","validator":true}`); code != http.StatusForbidden {
		t.Errorf("creating a validator = %d, want 403", code)
	}
	if code := register(`{"name":"web01"}`); code != http.StatusCreated {
		t.Fatalf("registering a client = %d, want 201", code)
	}
	allowed, err := actorAllowed(org, validator, "clients", "web01", "update")
	if err != nil {
		t.Fatal(err)
	}
	if allowed {
		t.Error("the validator may update the client it registered")
	}
}
