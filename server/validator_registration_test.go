package server

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

func clientsContainerCreators(t *testing.T, st *store.Store) []string {
	t.Helper()
	org, _, err := st.Org("acme")
	if err != nil {
		t.Fatal(err)
	}
	raw, ok, err := org.Get("acls", "containers/clients")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		return nil
	}
	var acl struct{ Create struct{ Clients []string } }
	if err := json.Unmarshal(raw, &acl); err != nil {
		t.Fatal(err)
	}
	return acl.Create.Clients
}

// The validator flag alone lets a client register clients, as in erchef
// (oc_chef_wm_base:create_in_container): setting it gives the right and
// clearing it takes it away, for any client.
func TestValidatorFlagDecidesWhoRegistersClients(t *testing.T) {
	srv := startServer(t, Options{Orgs: []string{"acme"}, EnforceACL: true})
	acme := srv.URL() + "/organizations/acme"
	key := createClientAndKey(t, srv, acme, "ci")
	register := func(name string) *http.Request {
		return signedAs(t, "ci", key, "POST", acme+"/clients", `{"name":"`+name+`","create_key":true}`)
	}

	// Baseline: an ordinary client may not, nor make itself able to.
	mustStatus(t, register("web01"), http.StatusForbidden)
	mustStatus(t, signedAs(t, "ci", key, "PUT", acme+"/clients/ci", `{"name":"ci","validator":true}`), http.StatusOK)
	mustStatus(t, register("web01"), http.StatusForbidden)

	mustStatus(t, signed(t, srv, "PUT", acme+"/clients/ci", `{"name":"ci","validator":true}`), http.StatusOK)
	mustStatus(t, register("web01"), http.StatusCreated)
	assertClientACLActors(t, srv, acme+"/clients/web01/_acl?detail=granular", "web01")
	// It is the right to create a client and no more.
	mustStatus(t, signedAs(t, "ci", key, "POST", acme+"/clients", `{"name":"evil","validator":true}`), http.StatusForbidden)
	mustStatus(t, signedAs(t, "ci", key, "GET", acme+"/clients", ""), http.StatusForbidden)
	mustStatus(t, signedAs(t, "ci", key, "POST", acme+"/roles", `{"name":"r"}`), http.StatusForbidden)
	mustStatus(t, signedAs(t, "ci", key, "DELETE", acme+"/clients/web01", ""), http.StatusForbidden)

	mustStatus(t, signed(t, srv, "PUT", acme+"/clients/ci", `{"name":"ci","validator":false}`), http.StatusOK)
	mustStatus(t, register("web02"), http.StatusForbidden)
}

// A user sharing a validator's name is another actor and gains nothing by it.
func TestValidatorFlagIsNotTheSameNamedUsers(t *testing.T) {
	srv := startServer(t, Options{Orgs: []string{"acme"}, EnforceACL: true})
	acme := srv.URL() + "/organizations/acme"
	mustStatus(t, signed(t, srv, "POST", acme+"/clients", `{"name":"ci","validator":true}`), http.StatusCreated)
	user := createUserKey(t, srv, "ci")
	mustStatus(t, signed(t, srv, "POST", acme+"/users", `{"username":"ci"}`), http.StatusCreated)
	mustStatus(t, signedAs(t, "ci", user, "POST", acme+"/clients", `{"name":"web01"}`), http.StatusForbidden)
}

// A validator is one of its own org only.
func TestValidatorRegistersInItsOwnOrgOnly(t *testing.T) {
	srv := startServer(t, Options{Orgs: []string{"acme", "other"}, EnforceACL: true})
	req := signedAs(t, "acme-validator", srv.ValidatorKey("acme"), "POST", srv.URL()+"/organizations/other/clients", `{"name":"web01"}`)
	mustStatus(t, req, http.StatusUnauthorized)
}

// The org's own validator is no exception, and the clients container's ACL
// does not name it (erchef keeps it out).
func TestClearingOrgValidatorFlagStopsRegistration(t *testing.T) {
	srv := startServer(t, Options{Orgs: []string{"acme"}, EnforceACL: true})
	acme := srv.URL() + "/organizations/acme"
	vkey := srv.ValidatorKey("acme")

	createClientAndKey(t, srv, acme, "web01") // as the validator
	if got := clientsContainerCreators(t, srv.Store()); len(got) != 0 {
		t.Errorf("clients container grants create to %v, want no client", got)
	}
	mustStatus(t, signed(t, srv, "PUT", acme+"/clients/acme-validator", `{"name":"acme-validator","validator":false}`), http.StatusOK)
	mustStatus(t, signedAs(t, "acme-validator", vkey, "POST", acme+"/clients", `{"name":"web02"}`), http.StatusForbidden)
}

// Versions before this put the org's validator on the clients container's ACL,
// where it outlives the flag. Startup takes it off, once: an admin who puts it
// there afterwards meant to.
func TestValidatorTakenOffClientsContainerOnce(t *testing.T) {
	opts := Options{Orgs: []string{"acme"}, Storage: "sqlite", DB: filepath.Join(t.TempDir(), "x.db"), EnforceACL: true}
	var logged bytes.Buffer
	opts.Logger = slog.New(slog.NewTextHandler(&logged, nil))
	start := func() *Server {
		t.Helper()
		logged.Reset()
		srv, err := New(opts)
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.Start(); err != nil {
			t.Fatal(err)
		}
		return srv
	}
	const byAdmin = `{"create":{"actors":["acme-validator","robot"],"groups":["admins"]}}`

	srv := start()
	acme := srv.URL() + "/organizations/acme"
	mustStatus(t, signed(t, srv, "POST", acme+"/clients", `{"name":"robot"}`), http.StatusCreated)
	mustStatus(t, signed(t, srv, "POST", acme+"/clients", `{"name":"flagged","validator":true}`), http.StatusCreated)
	mustStatus(t, signed(t, srv, "PUT", acme+"/containers/clients/_acl/create", byAdmin), http.StatusOK)
	org, _, err := srv.Store().Org("acme")
	if err != nil {
		t.Fatal(err)
	}
	// As an older version left it: the entry, and no note of the upgrade.
	if _, _, err := org.Delete("upgrades", "validator_create"); err != nil {
		t.Fatal(err)
	}
	stopServer(t, srv)

	srv = start()
	acme = srv.URL() + "/organizations/acme"
	if got := clientsContainerCreators(t, srv.Store()); !slices.Equal(got, []string{"robot"}) {
		t.Errorf("clients container grants create to %v after the upgrade, want [robot]", got)
	}
	createClientAndKey(t, srv, acme, "web01") // the validator still registers
	// Before 0.23.1 a client could flag itself, so an admin is told whose flag
	// has come to mean something.
	stopServer(t, srv)
	if got := logged.String(); !strings.Contains(got, "clients=[flagged]") {
		t.Errorf("startup did not name the client that may now register others:\n%s", got)
	}

	srv = start()
	acme = srv.URL() + "/organizations/acme"
	mustStatus(t, signed(t, srv, "PUT", acme+"/containers/clients/_acl/create", byAdmin), http.StatusOK)
	stopServer(t, srv)

	srv = start()
	defer stopServer(t, srv)
	if got := clientsContainerCreators(t, srv.Store()); !slices.Contains(got, "acme-validator") {
		t.Errorf("clients container grants create to %v, want the admin's entry kept", got)
	}
	if got := logged.String(); strings.Contains(got, "clients=[") {
		t.Errorf("warned again after the upgrade:\n%s", got)
	}
}
