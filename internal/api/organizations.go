package api

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/cinc-project/cinc-server-ng/internal/auth"
	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// orgsColl is the global collection holding organization metadata
// ({name, full_name, guid}).
const orgsColl = "organizations"

// orgNameRE is erchef's org name rule (oc_chef_organization ORG_NAME_REGEX):
// a lowercase letter or digit, then up to 254 lowercase letters, digits, '_'
// or '-'.
var orgNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,254}$`)

// validOrgFullName reports whether s matches erchef's org full_name rule,
// ^\S.{0,1022}$: a non-space first character, then up to 1022 more on one
// line. It is spelled out because Go's regexp caps a repeat count at 1000.
// Like erchef (whose regex is compiled without unicode), it counts bytes.
func validOrgFullName(s string) bool {
	if s == "" || len(s) > 1023 {
		return false
	}
	switch s[0] {
	case ' ', '\t', '\n', '\v', '\f', '\r':
		return false
	}
	return !strings.Contains(s[1:], "\n")
}

// ValidateOrganization returns why POST /organizations would refuse an
// organization of these names, or "".
func ValidateOrganization(name, fullName string) string {
	if !orgNameRE.MatchString(name) {
		return "it must be lowercase letters, digits, '_' and '-', starting with a letter or digit"
	}
	if !validOrgFullName(fullName) {
		return "its full name must be one line of up to 1023 bytes that does not start with a space"
	}
	return ""
}

func (a *API) registerOrganizationRoutes(mux *recordingMux) {
	mux.HandleFunc("GET /organizations", a.listOrganizations)
	mux.HandleFunc("POST /organizations", a.createOrganization)
	mux.HandleFunc("GET /organizations/{org}", a.getOrganization)
	mux.HandleFunc("PUT /organizations/{org}", a.putOrganization)
	mux.HandleFunc("DELETE /organizations/{org}", a.deleteOrganization)
}

// CreateOrganization provisions a new organization with a freshly generated
// validator key. See CreateOrganizationWithKey; this is the convenience form
// used by the POST handler, where one key is generated on demand.
func CreateOrganization(st *store.Store, name, fullName string) ([]byte, error) {
	key, err := auth.GenerateKey()
	if err != nil {
		return nil, err
	}
	return CreateOrganizationWithKey(st, name, fullName, key)
}

// CreateOrganizationWithKey provisions a new organization using the provided
// validator key: it creates the org in the store, seeds the _default
// environment, registers org metadata, and creates the "<name>-validator"
// client. It returns the validator's PEM-encoded private key, which Chef returns
// exactly once at creation time. Taking the key as a parameter lets the server
// bootstrap generate all of its keys in parallel (the slow part) and then seed
// the store serially. This helper is shared by the POST handler and bootstrap.
func CreateOrganizationWithKey(st *store.Store, name, fullName string, key *rsa.PrivateKey) ([]byte, error) {
	return createOrganization(st, name, fullName, key, "", "", false)
}

// ServerKeysCollection is a private global collection holding the PEM-encoded
// private keys the server bootstrapped (the admin's and, under
// ValidatorKeyName, each configured org's validator's). It is not exposed by
// any API route, so a durable backend can keep stable credentials across
// restarts. Real Chef Infra Server never stores private keys; cinc-server-ng
// is a test server that already keeps secrets (e.g. passwords) in its store,
// and persisting these keys is what makes a restarted SQLite-backed server
// keep working with existing clients.
const ServerKeysCollection = "server_keys"

// PutSuperuser stores the superuser name with pub as its only key: any other
// key it held, by whatever name, stops working.
func PutSuperuser(tx *store.Store, name string, pub *rsa.PublicKey) error {
	pubPEM, err := auth.EncodePublicKeyPEM(pub)
	if err != nil {
		return err
	}
	global := tx.Global()
	if err := deleteActorKeys(global, "users", name); err != nil {
		return err
	}
	return global.Put("users", name, []byte(fmt.Sprintf(`{"username":%q,"admin":true,"public_key":%q}`, name, string(pubPEM))))
}

// ValidatorKeyName names the ServerKeysCollection entry for org's validator
// key. It is stored with the org (BootstrapOrganization) and deleted with it.
func ValidatorKeyName(org string) string { return "validator:" + org }

// BootstrapOrganization is CreateOrganizationWithKey for an org the server is
// configured with: the validator's private key is also kept in the store (see
// ServerKeysCollection), in the transaction that creates the org, so that
// neither is ever there without the other.
func BootstrapOrganization(st *store.Store, name string, key *rsa.PrivateKey) ([]byte, error) {
	return createOrganization(st, name, name, key, "", "", true)
}

// createOrganization is CreateOrganizationWithKey, recording actor (see
// store.Meta) as the one who created the org and everything provisioned with it.
// A non-empty member names a global user who joins the org, and its users and
// admins groups, in the same transaction (see joinOrgAsAdmin). keepKey stores
// the validator's private key, as BootstrapOrganization says.
func createOrganization(st *store.Store, name, fullName string, key *rsa.PrivateKey, actor, member string, keepKey bool) ([]byte, error) {
	guid, err := randomGUID()
	if err != nil {
		return nil, err
	}
	pubPEM, err := auth.EncodePublicKeyPEM(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	meta := map[string]any{"name": name, "full_name": fullName, "guid": guid}
	validator := name + "-validator"
	clientDoc := fmt.Sprintf(`{"name":%q,"clientname":%q,"validator":true,"public_key":%q}`,
		validator, validator, string(pubPEM))
	// The containers, default groups and organization fall back to erchef's org
	// policy (fallbackACL) and need no stored ACL. The validator's flag is what
	// lets it register clients.
	privPEM := auth.EncodePrivateKeyPEM(key)

	// Provision the org atomically: a failure partway through (more likely on a
	// durable backend) must not leave a half-created organization behind.
	if err := st.Tx(func(tx *store.Store) error {
		org, err := tx.CreateOrg(name)
		if err != nil {
			return err
		}
		org = org.As(actor)
		if err := SeedOrg(org); err != nil {
			return err
		}
		if err := tx.Global().As(actor).Put(orgsColl, name, mustEncode(meta)); err != nil {
			return err
		}
		if err := org.Put("clients", validator, []byte(clientDoc)); err != nil {
			return err
		}
		if keepKey {
			if err := tx.Global().Put(ServerKeysCollection, ValidatorKeyName(name), privPEM); err != nil {
				return err
			}
		}
		if member != "" {
			return joinOrgAsAdmin(org, member)
		}
		return nil
	}); err != nil {
		return nil, err
	}

	return privPEM, nil
}

func randomGUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func (a *API) listOrganizations(w http.ResponseWriter, r *http.Request) {
	out := map[string]string{}
	names, err := a.global(r).Keys(orgsColl)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, name := range names {
		out[name] = requestBaseURL(r) + "/organizations/" + name
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) createOrganization(w http.ResponseWriter, r *http.Request) {
	var obj map[string]any
	if err := json.NewDecoder(r.Body).Decode(&obj); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	name, _ := obj["name"].(string)
	if name == "" {
		writeError(w, http.StatusBadRequest, "Field 'name' missing")
		return
	}
	if !orgNameRE.MatchString(name) {
		writeError(w, http.StatusBadRequest, "Field 'name' invalid")
		return
	}
	rawFullName, ok := obj["full_name"]
	if !ok {
		writeError(w, http.StatusBadRequest, "Field 'full_name' missing")
		return
	}
	fullName, _ := rawFullName.(string)
	if !validOrgFullName(fullName) {
		writeError(w, http.StatusBadRequest, "Field 'full_name' invalid")
		return
	}

	key, err := a.newKey(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !a.signerCurrent(w, r) {
		return
	}
	// A user other than the superuser got here as a server-admin (see
	// classifyRequest). It holds nothing in the new org, and could not join it
	// afterwards: direct association is the superuser's and an invitation
	// needs an org admin. So it joins as an admin while the org is provisioned.
	// The superuser is left out, as erchef leaves out pivotal.
	member := ""
	if actor, ok := actorFromContext(r.Context()); ok && !actor.IsGlobalAdmin && !actor.IsClient {
		member = actor.Name
		// Held from here through the membership rows, so a concurrent delete of
		// the user cannot slip in between (see groupmembers.go).
		unlock := a.membership.RLock(name)
		defer unlock()
		if _, ok, err := a.global(r).Get("users", member); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		} else if !ok {
			writeError(w, http.StatusForbidden, "missing create permission")
			return
		}
	}
	priv, err := createOrganization(a.store, name, fullName, key, actorID(r), member, false)
	if errors.Is(err, store.ErrConflict) {
		writeStringError(w, http.StatusConflict, "Organization already exists")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"clientname":  name + "-validator",
		"private_key": string(priv),
		"uri":         requestBaseURL(r) + "/organizations/" + name,
	})
}

func (a *API) getOrganization(w http.ResponseWriter, r *http.Request) {
	if orgMissingWhenAuthorized(r, r.PathValue("org")) {
		writeError(w, http.StatusNotFound, "Cannot find org "+r.PathValue("org"))
		return
	}
	raw, ok, err := a.global(r).Get(orgsColl, r.PathValue("org"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "Cannot find org "+r.PathValue("org"))
		return
	}
	writeRaw(w, http.StatusOK, raw)
}

func (a *API) putOrganization(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("org")
	if orgMissingWhenAuthorized(r, name) {
		writeError(w, http.StatusNotFound, "Cannot find org "+name)
		return
	}
	raw, ok, err := a.global(r).Get(orgsColl, name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "Cannot find org "+name)
		return
	}
	var meta map[string]any
	if err := json.Unmarshal(raw, &meta); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	var update map[string]any
	if err := json.NewDecoder(r.Body).Decode(&update); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	// erchef requires a PUT's name to equal the existing org's name and its
	// full_name to follow the create rule. Both are optional here, so a
	// body that only changes full_name keeps working.
	if n, ok := update["name"]; ok && n != name {
		writeError(w, http.StatusBadRequest, "Field 'name' invalid")
		return
	}
	if fn, ok := update["full_name"]; ok {
		s, _ := fn.(string)
		if !validOrgFullName(s) {
			writeError(w, http.StatusBadRequest, "Field 'full_name' invalid")
			return
		}
		meta["full_name"] = s
	}
	encoded := mustEncode(meta)
	if err := a.global(r).As(actorID(r)).Put(orgsColl, name, encoded); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeRaw(w, http.StatusOK, encoded)
}

func (a *API) deleteOrganization(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("org")
	if orgMissingWhenAuthorized(r, name) {
		writeError(w, http.StatusNotFound, "Cannot find org "+name)
		return
	}
	var raw []byte
	var hadMeta, existed bool
	// The metadata, the contents and the stored validator key go together: a
	// delete that fails partway must leave an org that can be deleted again.
	// Exclusive, so a concurrent PUT of the org cannot make it fail.
	err := a.store.TxExclusive(func(tx *store.Store) (err error) {
		if raw, hadMeta, err = tx.Global().Delete(orgsColl, name); err != nil {
			return err
		}
		if _, _, err = tx.Global().Delete(ServerKeysCollection, ValidatorKeyName(name)); err != nil {
			return err
		}
		existed, err = tx.DeleteOrg(name)
		return err
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !hadMeta && !existed {
		writeError(w, http.StatusNotFound, "Cannot find org "+name)
		return
	}
	if !hadMeta {
		// What a delete that failed partway left in an earlier version.
		raw = mustEncode(map[string]any{"name": name, "full_name": name})
	}
	writeRaw(w, http.StatusOK, raw)
}
