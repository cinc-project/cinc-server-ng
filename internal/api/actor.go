package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"sync"

	"github.com/cinc-project/cinc-server-ng/internal/auth"
	"github.com/cinc-project/cinc-server-ng/internal/chefjson"
	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// scopeFunc resolves the store space an actor collection lives in. Clients are
// org-scoped; users are global.
type scopeFunc func(w http.ResponseWriter, r *http.Request) *store.Org

// registerActorRoutes wires CRUD for an "actor" collection (clients or users).
// Actors are JSON objects carrying a public_key. On creation the server
// generates an RSA key pair, returning the private key exactly once, when the
// caller supplies no public key and either asks for one with create_key or
// speaks API v0; from API v1 on, an actor created with neither has no key.
func (a *API) registerActorRoutes(mux *recordingMux, prefix, segment string, scope scopeFunc) {
	base := prefix + segment
	mux.HandleFunc("GET "+base, a.scopedList(segment, scope))
	mux.HandleFunc("POST "+base, a.createActor(segment, scope))
	mux.HandleFunc("GET "+base+"/{name}", a.scopedGet(segment, scope))
	mux.HandleFunc("PUT "+base+"/{name}", a.scopedPut(segment, scope))
	mux.HandleFunc("DELETE "+base+"/{name}", a.scopedDelete(segment, scope))
}

func (a *API) createActor(segment string, scope scopeFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org := scope(w, r)
		if org == nil {
			return
		}
		var obj map[string]any
		if err := json.NewDecoder(r.Body).Decode(&obj); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		dropCaseVariants(obj, keyField)
		name, _ := obj["name"].(string)
		if segment == "clients" {
			if _, named := obj["name"]; !named && obj["clientname"] == nil {
				writeError(w, http.StatusBadRequest, "Field 'name' missing")
				return
			}
			var msg string
			if name, msg = clientDestinationName(obj, ""); msg == "" {
				msg = validateClientFields(obj, requestAPIVersion(r) >= 1)
			}
			if msg != "" {
				writeError(w, http.StatusBadRequest, msg)
				return
			}
		} else if name == "" {
			// users may use "username" as the identity field
			name, _ = obj["username"].(string)
		}
		if name == "" {
			writeError(w, http.StatusBadRequest, "Field 'name' missing")
			return
		}
		email := "" // a user's address
		if segment == "users" {
			if msg := validateUser(obj, nil, true); msg != "" {
				writeError(w, http.StatusBadRequest, msg)
				return
			}
			lowerEmail(obj)
			dropRequestedPrivilege(r, obj)
			email = str(obj["email"])
		}
		if pub := bodyPublicKey(obj); pub != "" && !validPublicKey(pub) {
			writeError(w, http.StatusBadRequest, invalidPublicKeyMessage)
			return
		}
		if a.refuseSameNameKey(w, segment, name, bodyPublicKey(obj)) {
			return
		}
		// From API v1 on, a new actor gets a key only when the request asks for
		// one: create_key generates a pair, a public_key is stored as given, and
		// with neither the actor is created with no key at all, as erchef does
		// (oc_chef_wm_key_base:create_object({undefined, undefined}, ...)). API
		// v0 predates create_key and always generates a key when none is given.
		v1 := requestAPIVersion(r) >= 1
		createKey := obj["create_key"] == true
		if v1 {
			if msg := createKeyFieldsError(obj, createKey); msg != "" {
				writeError(w, http.StatusBadRequest, msg)
				return
			}
		}
		// The flag is a request, never part of the actor.
		delete(obj, "create_key")

		// erchef refuses a validator's request to create another validator
		// (oc_chef_wm_base:create_in_container), after the body is validated.
		if a.enforceACL && segment == "clients" && obj["validator"] == true {
			if actor, ok := actorFromContext(r.Context()); ok && actor.IsClient {
				validator, err := isValidatorClient(org, actor.Name)
				if err != nil {
					writeError(w, http.StatusInternalServerError, err.Error())
					return
				}
				if validator || actor.asValidator {
					writeError(w, http.StatusForbidden, "missing create permission")
					return
				}
			}
		}

		resp := map[string]any{
			"uri": objectURL(r, orgSegment(r), segment, name),
		}

		// A caller-supplied public key may arrive at the top level or nested
		// under "chef_key" (the key-management shape knife/cinc send). Accept
		// either; only generate a pair when no public key is provided and, from
		// API v1 on, create_key asks for one.
		pub := bodyPublicKey(obj)
		if pub != "" {
			obj["public_key"] = pub
		} else if !v1 || createKey {
			// Generating the pair is the expensive part, so a name or email
			// address already taken is refused first, with the answer the
			// create would give. The create checks again: this only spares
			// the work.
			_, taken, err := org.View(segment, name)
			if err == nil && !taken {
				taken, err = a.emailTaken(email, name)
			}
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			} else if taken {
				writeCreateConflict(w, segment)
				return
			}
			key, err := a.newKey(r.Context())
			if err != nil {
				writeError(w, http.StatusInternalServerError, "key generation failed")
				return
			}
			pubPEM, err := auth.EncodePublicKeyPEM(&key.PublicKey)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "key encoding failed")
				return
			}
			obj["public_key"] = string(pubPEM)
			// Modern Chef returns the generated key nested under "chef_key"
			// (the key-management shape), which is what knife and cinc read.
			resp["chef_key"] = map[string]any{
				"name":            "default",
				"public_key":      string(pubPEM),
				"expiration_date": "infinity",
				"private_key":     string(auth.EncodePrivateKeyPEM(key)),
			}
			if !v1 {
				resp["private_key"] = string(auth.EncodePrivateKeyPEM(key))
			}
		}
		// At v0 erchef returns the keys at the top level instead, where
		// chef-client's registration, which pins v0, reads them: a generated
		// private key, and for a client the public key, generated or not
		// (finalize_create_body in chef_wm_clients and oc_chef_wm_users).
		// chef_key is an addition there.
		if !v1 && segment == "clients" {
			resp["public_key"] = obj["public_key"]
		}
		// The private key is never persisted; the public key lives top-level on
		// the stored actor, and a password is kept out-of-band (for
		// authenticate_user). Strip the transient/nested fields.
		delete(obj, "chef_key")
		delete(obj, "private_key")
		// Only a user logs in with a password. A client's is dropped unhashed.
		var password []byte
		if pw, ok := obj["password"].(string); ok && segment == "users" {
			var err error
			if password, err = a.hashPassword(r.Context(), pw); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			delete(obj, "password")
		} else if ok {
			delete(obj, "password")
		}

		raw := mustEncode(obj)
		// Shared, from creating the actor through its membership row, so a
		// concurrent delete of the actor cannot run in between and leave the
		// row behind (see groupmembers.go).
		unlock := a.membership.RLock(org.Name())
		defer unlock()
		if !a.stillAllowed(w, r) {
			return
		}
		release, taken, err := a.claimEmail(email, name)
		defer release()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		} else if taken {
			writeCreateConflict(w, segment)
			return
		}
		// Keys authenticate by actor name, so key rows left under this name
		// with no actor (by an older version, or a state directory) would
		// pass to the new actor. Deleting an actor removes its keys, and a
		// key write needs its actor to exist, so while this lock is held no
		// new leftover can appear: one found now is all there is.
		leftoverKeys, err := org.Keys(keysColl(segment, name))
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		// The actor's ACL and, for a client, its group row are stored with
		// it: were one missing, the name would be taken by a client that can
		// do nothing, whose private key was never returned.
		with, err := a.actorGrants(r, org, segment, name, obj["validator"] == true)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		actor := store.Write{Collection: segment, Key: name, Value: raw}
		if password == nil && segment != "users" && len(leftoverKeys) == 0 {
			// The common case (every client registration).
			err = org.CreateWith(actor, with...)
		} else {
			// A user's password is stored, and leftover keys dropped, in the
			// create's transaction: a create refused because the actor exists
			// must not replace that actor's password or take its keys. A user
			// created without a password (externally authenticated) clears
			// any row left under its name, which would otherwise let a former
			// holder of the name log in as it.
			err = a.store.Tx(func(tx *store.Store) error {
				scoped, err := txScope(tx, org)
				if err != nil {
					return err
				}
				if err := scoped.As(actorID(r)).CreateWith(actor, with...); err != nil {
					return err
				}
				if err := deleteActorKeys(scoped, segment, name); err != nil {
					return err
				}
				if password == nil {
					if segment != "users" {
						return nil
					}
					_, _, err := scoped.Delete(PasswordsCollection, name)
					return err
				}
				return scoped.Put(PasswordsCollection, name, password)
			})
		}
		if errors.Is(err, store.ErrConflict) {
			writeCreateConflict(w, segment)
			return
		} else if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, resp)
	}
}

// actorGrants returns what is stored with a new actor under enforcement: its
// ACL, as grantCreator writes it for other objects, and, for a client, its row
// in the org's "clients" group, which it joins (as Chef does) so it can
// register and manage its own node. Validators stay outside the group: they
// may only create clients.
func (a *API) actorGrants(r *http.Request, org *store.Org, segment, name string, validator bool) ([]store.Write, error) {
	if !a.enforceACL {
		return nil, nil
	}
	var out []store.Write
	if creator, ok := actorFromContext(r.Context()); ok {
		acl, err := creatorACL(org, segment, name, creator)
		if err != nil {
			return nil, err
		}
		out = append(out, acl)
	}
	if segment == "clients" && !validator {
		out = append(out, memberRow("clients", memberClients, name))
	}
	return out, nil
}

// erchef's messages for chef_key_base:validate_public_key_fields, as
// chef_wm_malformed renders them (the trailing space is erchef's).
const (
	createAndPubkeyMessage       = "You must specify either create_key or public_key, but not both"
	keyManagementMessage         = "Since Server API v1, all keys must be updated via the keys endpoint. "
	privateKeyFieldNotSupportMsg = "Please use create_key: true instead of private_key: true"
)

// createKeyFieldsError validates the key fields of an API v1+ actor create
// body as chef_key_base:validate_public_key_fields(opt, _, _, create) does:
// the v0 private_key flag is refused, and so is asking for a generated key
// while supplying one. It returns "" when the body is acceptable.
func createKeyFieldsError(obj map[string]any, createKey bool) string {
	if _, ok := obj["private_key"]; ok {
		return privateKeyFieldNotSupportMsg
	}
	if createKey && bodyPublicKey(obj) != "" {
		return createAndPubkeyMessage
	}
	return ""
}

// updateKeyFieldsError validates an API v1+ actor update body as
// chef_key_base:validate_public_key_fields(_, _, _, update) does: from v1 on
// an actor's keys change only through its keys endpoint, so any key field is
// refused, whatever its value. It returns "" when the body is acceptable.
func updateKeyFieldsError(obj map[string]any) string {
	if _, ok := obj["private_key"]; ok {
		return privateKeyFieldNotSupportMsg
	}
	for _, field := range []string{"create_key", "public_key"} {
		if _, ok := obj[field]; ok {
			return keyManagementMessage
		}
	}
	return ""
}

// orgSegment returns the org path value, or "" for global (user) routes.
func orgSegment(r *http.Request) string {
	return r.PathValue("org")
}

// bodyPublicKey reads an actor's public key from a request body, accepting it
// at the top level or nested under "chef_key" (the key-management shape knife
// and cinc send). It returns "" when neither carries one.
func bodyPublicKey(obj map[string]any) string {
	if pub, _ := obj["public_key"].(string); pub != "" {
		return pub
	}
	if ck, ok := obj["chef_key"].(map[string]any); ok {
		if pub, _ := ck["public_key"].(string); pub != "" {
			return pub
		}
	}
	return ""
}

// storedPublicKey returns the public key already stored for an actor, or "" if
// the actor does not exist or carries no key.
func storedPublicKey(org *store.Org, segment, name string) (string, error) {
	raw, ok, err := org.Get(segment, name)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", nil
	}
	var prev map[string]any
	if json.Unmarshal(raw, &prev) != nil {
		return "", nil
	}
	pub, _ := prev["public_key"].(string)
	return pub, nil
}

// adminField is the global-user flag the authentication layer reads back to
// decide whether an actor is the superuser (see server/auth.go). It lives in the
// same document as a user's profile fields, which a user may edit for itself.
const adminField = "admin"

// preservePrivilege keeps a user update from setting its own superuser flag.
//
// classifyRequest lets a user act on its own global record, because maintaining
// your own profile is self-service. But the record it edits is also where the
// authentication layer looks up "admin" to decide whether the actor bypasses
// every ACL, so an unfiltered update turns that self-service into a one-request
// path from any authenticated user to full control of the server.
//
// The flag is therefore server-controlled on update: the stored value is carried
// forward unless the caller is already the superuser, who may still grant and
// revoke it. With no authenticated actor the endpoint stays open, matching the
// permissive default the rest of the package uses. Only global users carry the
// flag — an org client's "admin" is not read by anything — so clients are left
// alone.
func preservePrivilege(r *http.Request, org *store.Org, segment, name string, obj map[string]any) error {
	if segment != "users" {
		return nil
	}
	// A member named like the flag in another case is not the flag; drop it,
	// so nothing that reads the record loosely can take it for one.
	dropCaseVariants(obj, adminField)
	actor, ok := actorFromContext(r.Context())
	if !ok || actor.IsGlobalAdmin {
		return nil
	}
	stored, err := storedField(org, segment, name, adminField)
	if err != nil {
		return err
	}
	if stored == nil {
		delete(obj, adminField)
		return nil
	}
	obj[adminField] = stored
	return nil
}

// validatorField is a client's validator flag (see isValidatorClient).
const validatorField = "validator"

// preserveValidatorFlag keeps a client update from changing the client's
// validator flag unless the caller is an org admin or the superuser.
//
// An update that omits the flag keeps the stored one, as erchef's
// chef_client:set_values_from_current_client does. erchef lets anyone with
// update on a client set the flag, and every client holds update on itself,
// so there a client may clear or set its own. Here that is refused: under
// enforcement the stored value is carried forward for anyone outside the org's
// admins group, who may still set and clear it as on erchef. The flag is the
// right to register clients, so were it the client's to change, any node could
// give itself that. Without enforcement
// or an authenticated actor every caller may change it, as every caller may
// change everything else.
func (a *API) preserveValidatorFlag(r *http.Request, org *store.Org, name string, obj map[string]any) error {
	// Read as isValidatorClient reads it, so the value carried forward is the
	// one the flag checks see.
	var stored any
	raw, ok, err := org.Get("clients", name)
	if err != nil {
		return err
	}
	if ok {
		if doc, err := chefjson.DecodeObject(raw); err == nil {
			stored = doc[validatorField]
		}
	}
	if _, ok := obj[validatorField]; !ok {
		if stored != nil {
			obj[validatorField] = stored
		}
		return nil
	}
	if !a.enforceACL {
		return nil
	}
	actor, ok := actorFromContext(r.Context())
	if !ok || actor.IsGlobalAdmin {
		return nil
	}
	groups, err := a.actorGroups(org, actor)
	if err != nil {
		return err
	}
	if groups["admins"] {
		return nil
	}
	if stored == nil {
		delete(obj, validatorField)
		return nil
	}
	obj[validatorField] = stored
	return nil
}

// storedField returns one field of an actor's stored record, or nil when the
// actor or the field is absent.
func storedField(org *store.Org, segment, name, field string) (any, error) {
	raw, ok, err := org.Get(segment, name)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, nil
	}
	// Exact names, first member wins: the reading the authentication layer
	// gives the same record (server/auth.go).
	prev, err := chefjson.DecodeObject(raw)
	if err != nil {
		return nil, nil
	}
	return prev[field], nil
}

// keyField is the member of an actor record that holds its default public key,
// which the authentication layer reads back to verify the actor's requests.
const keyField = "public_key"

// dropCaseVariants removes every member of obj whose name equals field apart
// from case. The record's own field is read by its exact name, as erchef reads
// it, so a variant is inert; it is dropped from request bodies anyway, so a
// security field can never be stored under a name a case-insensitive reader
// would take for it.
func dropCaseVariants(obj map[string]any, field string) {
	for k := range obj {
		if k != field && strings.EqualFold(k, field) {
			delete(obj, k)
		}
	}
}

func (a *API) scopedList(segment string, scope scopeFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org := scope(w, r)
		if org == nil {
			return
		}

		// Chef Infra Server supports exact-match filtering of the actor list by
		// query parameter (notably GET /users?email=, which ignores case, and
		// ?external_authentication_uid=). When a recognized filter is present,
		// only actors whose stored field matches are returned; an unrecognized
		// value yields an empty map rather than an error.
		filters := map[string]string{}
		for _, field := range []string{"email", "external_authentication_uid"} {
			if v := r.URL.Query().Get(field); v != "" {
				filters[field] = v
			}
		}

		out := map[string]string{}
		var keys []string
		var err error
		if email := filters["email"]; email != "" && segment == "users" {
			keys, err = a.emails.holders(org, email)
			delete(filters, "email")
		} else {
			keys, err = org.Keys(segment)
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		for _, name := range keys {
			match, err := actorMatchesFilters(org, segment, name, filters)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			if !match {
				continue
			}
			out[name] = objectURL(r, orgSegment(r), segment, name)
		}
		writeJSON(w, http.StatusOK, out)
	}
}

// actorMatchesFilters reports whether the stored actor document satisfies every
// supplied exact-match filter. With no filters it always matches; a missing or
// unparseable record matches nothing.
func actorMatchesFilters(org *store.Org, segment, name string, filters map[string]string) (bool, error) {
	if len(filters) == 0 {
		return true, nil
	}
	raw, ok, err := org.Get(segment, name)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, nil
	}
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil {
		return false, nil
	}
	for field, want := range filters {
		if got, _ := doc[field].(string); got != want {
			return false, nil
		}
	}
	return true, nil
}

func (a *API) scopedGet(segment string, scope scopeFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org := scope(w, r)
		if org == nil {
			return
		}
		raw, ok, err := viewObject(r, org, segment, r.PathValue("name"))
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !ok {
			writeError(w, http.StatusNotFound, notFoundMessage(segment, r.PathValue("name")))
			return
		}
		writeRaw(w, http.StatusOK, enveloped(segment, orgSegment(r), actorView(r, raw)))
	}
}

// actorView is an actor document as the request's API version shows it. From
// v1 an actor's keys are read only through its keys endpoint: erchef's
// chef_client:assemble_client_ejson and chef_user:assemble_user_ejson add
// public_key only at v0. Leaving it out also keeps an edit that sends a read
// back (knife client/user edit) from being refused as a key change.
func actorView(r *http.Request, raw []byte) []byte {
	if requestAPIVersion(r) < 1 {
		return raw
	}
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil {
		return raw
	}
	if _, ok := doc["public_key"]; !ok {
		return raw
	}
	delete(doc, "public_key")
	return mustEncode(doc)
}

func (a *API) scopedPut(segment string, scope scopeFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org := scope(w, r)
		if org == nil {
			return
		}
		name := r.PathValue("name")
		if !exists(w, r, org, segment, name, notFoundMessage(segment, name)) {
			return
		}
		var obj map[string]any
		if err := json.NewDecoder(r.Body).Decode(&obj); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		if obj == nil { // a body of null
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		dropCaseVariants(obj, keyField)
		if requestAPIVersion(r) >= 1 {
			if msg := updateKeyFieldsError(obj); msg != "" {
				writeError(w, http.StatusBadRequest, msg)
				return
			}
			// erchef reads only a top-level public_key, which is refused
			// above; a nested one is not a key change at v1 either.
			delete(obj, "chef_key")
		} else if pub := bodyPublicKey(obj); pub != "" && !validPublicKey(pub) {
			// At v0 the body may replace the default key, which is checked
			// as on create (chef_key_base:validate_public_key_fields).
			writeError(w, http.StatusBadRequest, invalidPublicKeyMessage)
			return
		}
		// create_key is a request, never part of the actor.
		delete(obj, "create_key")
		// newName is the name the body gives the actor; a different one from
		// the path renames it (see rename.go).
		newName := name
		if segment == "clients" {
			dest, msg := clientDestinationName(obj, name)
			if msg == "" {
				msg = validateClientFields(obj, requestAPIVersion(r) >= 1)
			}
			if msg != "" {
				writeError(w, http.StatusBadRequest, msg)
				return
			}
			newName = dest
		}
		// At API v0, "private_key": true asks the server to regenerate the
		// actor's default key and return the new private key: what `knife
		// client reregister` and `knife user reregister` send (they pin v0).
		// The request was already authorized as an update of this actor.
		regenerate := obj["private_key"] == true && requestAPIVersion(r) == 0
		delete(obj, "private_key")
		var regenerated, privateKey string
		if regenerate {
			var err error
			if regenerated, privateKey, err = a.generateKeyPair(r.Context()); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
		// Hashing takes a while too. Only a user logs in with a password, so a
		// client's is dropped below without being hashed, and a user's password
		// that validateUser refuses below for its length is not worth it.
		var password []byte
		if pw, ok := obj["password"].(string); ok && segment == "users" && len(pw) >= minPasswordLen {
			var err error
			if password, err = a.hashPassword(r.Context(), pw); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
		// What is read from the stored record from here on is written back
		// with it, so it is read under the actor's lock: a key deleted or a
		// superuser flag cleared meanwhile must not come back.
		defer a.actors.Lock(org.Name(), segment, name)()
		if !a.stillAllowed(w, r) {
			return
		}
		// A user update is validated like erchef's, then merged into the stored
		// record rather than replacing it: a field the body omits keeps its
		// value, and only an explicit null removes one.
		newEmail := "" // an address the update gives a user
		if segment == "users" {
			stored, err := storedRecord(org, segment, name)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			if msg := validateUser(obj, stored, false); msg != "" {
				writeError(w, http.StatusBadRequest, msg)
				return
			}
			if a.enforceACL && changesExternalAuth(obj, stored) {
				if actor, ok := actorFromContext(r.Context()); ok && !actor.IsGlobalAdmin {
					writeError(w, http.StatusForbidden, "missing update permission")
					return
				}
			}
			// erchef's chef_user:username_from_ejson: "name", then
			// "username". An update that gives neither keeps the name.
			if n, ok := userNameField(obj); ok {
				newName, _ = n.(string)
			}
			lowerEmail(obj)
			obj = mergeUser(stored, obj)
			obj["username"] = newName
			// An address the user holds already is not checked: a store
			// written before addresses were unique may hold it twice, and
			// its users must still be able to update themselves.
			if e := str(obj["email"]); e != strings.ToLower(str(stored["email"])) {
				newEmail = e
			}
		}
		// Stored apart from the record, as a hash (see PasswordsCollection). The
		// record, which GET returns, never holds one, hashed or not.
		delete(obj, "password")
		rename := newName != name
		// Deliberately unlike erchef, which refers to the validator by authz
		// id: here code finds it by the name "<org>-validator", to match it with
		// its stored key at startup and in the ACL upgrades (acl_policy.go).
		if rename && segment == "clients" && name == org.Name()+"-validator" {
			writeError(w, http.StatusBadRequest, "Cannot rename the validator client '"+name+"'")
			return
		}
		if rename {
			if _, ok, err := org.Get(segment, newName); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			} else if ok {
				writeRenameConflict(w, segment, newName)
				return
			}
		}
		// A PUT that omits the public key must not silently drop the actor's
		// existing key — that would break its authentication. Carry the stored
		// key forward (key changes go through the keys API, not a bare update),
		// normalizing a nested chef_key to the top-level field either way.
		pub := bodyPublicKey(obj)
		if regenerate {
			pub = regenerated
		} else if a.refuseSameNameKey(w, segment, newName, pub) || refuseLargeKey(w, org, segment, name, defaultKeyName, pub) {
			return
		}
		// A rename takes the actor's keys to the new name, where they must
		// not be another same-named actor's (see samename_keys.go).
		if rename {
			held, err := actorKeyPEMs(org, segment, name)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			if a.refuseSameNameKey(w, segment, newName, held...) {
				return
			}
		}
		// rotateDefault: the body's key replaces the default key, which may be
		// a row the keys API stored rather than the actor's own public_key. It
		// is written with the record, below.
		rotateDefault := false
		switch {
		case rename && segment == "clients":
			// A renamed client keeps a default key only when this update
			// gives it one (see rename.go); the move drops a stored default
			// row.
		case pub != "":
			rotateDefault = true
		default:
			stored, err := storedPublicKey(org, segment, name)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			pub = stored
		}
		delete(obj, "chef_key")
		delete(obj, "public_key")
		if pub != "" {
			obj["public_key"] = pub
		}
		if err := preservePrivilege(r, org, segment, name, obj); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if segment == "clients" {
			if err := a.preserveValidatorFlag(r, org, name, obj); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
		status := http.StatusOK
		var raw []byte
		if rename {
			// The move rewrites group membership, so it is ordered against
			// revocations like any membership write (see groupmembers.go).
			// Released before the answer is made, or by a panic.
			unlock := sync.OnceFunc(a.membership.Lock(org.Name()))
			defer unlock()
			// Recheck under the lock: a racing rename onto the same name
			// passed the check above too, and the loser should be refused
			// here rather than by a failed transaction.
			_, taken, err := org.Get(segment, newName)
			held := false
			if err == nil {
				_, held, err = org.Get(segment, name)
			}
			release := func() {}
			if err == nil && !taken {
				release, taken, err = a.claimEmail(newEmail, name)
				release = sync.OnceFunc(release)
				defer release()
			}
			switch {
			case err != nil:
			case !held:
				// Deleted since its record was read: moving what was read
				// would bring the actor back, key and all.
				err = store.ErrNotFound
			case taken:
				err = store.ErrConflict
			case segment == "users":
				if rotateDefault {
					// Before the move, which takes the row along.
					if err = setStoredDefaultPublicKey(org, segment, name, pub); err != nil {
						break
					}
				}
				// The password is stored under the new name, in the move.
				raw = mustEncode(obj)
				err = a.renameUser(r, name, newName, raw, password)
			default:
				raw = mustEncode(obj)
				err = a.renameClient(r, org, name, newName, raw)
			}
			release()
			unlock()
			if errors.Is(err, store.ErrConflict) {
				writeRenameConflict(w, segment, newName)
				return
			} else if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, notFoundMessage(segment, name))
				return
			} else if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			status = renamedLocation(w, objectURL(r, orgSegment(r), segment, newName))
		} else {
			raw = mustEncode(obj)
			// The record and its password are written together, so an
			// update that fails changes neither.
			write := func() error { return org.Put(segment, name, raw) }
			if password != nil {
				write = func() error {
					return a.store.Tx(func(tx *store.Store) error {
						scoped, err := txScope(tx, org)
						if err != nil {
							return err
						}
						if err := scoped.As(actorID(r)).Put(segment, name, raw); err != nil {
							return err
						}
						return scoped.Put(PasswordsCollection, name, password)
					})
				}
			}
			// Shared, from rechecking that the actor exists through the
			// writes, so a delete of the actor landing since the check at the
			// top (a regenerated key takes a while) is not undone by
			// re-creating its record.
			unlock := a.membership.RLock(org.Name())
			ok, err := func() (bool, error) {
				defer unlock()
				if _, ok, err := org.Get(segment, name); err != nil || !ok {
					return ok, err
				}
				release, taken, err := a.claimEmail(newEmail, name)
				defer release()
				if err != nil {
					return true, err
				} else if taken {
					return true, errEmailTaken
				}
				if rotateDefault {
					if err := setStoredDefaultPublicKey(org, segment, name, pub); err != nil {
						return true, err
					}
				}
				return true, write()
			}()
			if errors.Is(err, errEmailTaken) {
				writeRenameConflict(w, segment, name)
				return
			} else if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			} else if !ok {
				writeError(w, http.StatusNotFound, notFoundMessage(segment, name))
				return
			}
		}
		if segment == "users" {
			// erchef answers a user update with the user's URI, plus a
			// generated private key, and not the user
			// (oc_chef_wm_named_user:finalize_update_body, kept for
			// opscode-account's clients). Clients echo the object.
			resp := map[string]any{"uri": objectURL(r, orgSegment(r), segment, newName)}
			if privateKey != "" {
				resp["private_key"] = privateKey
			}
			writeJSON(w, status, resp)
			return
		}
		if privateKey != "" {
			// The private key is returned once and never stored.
			obj["private_key"] = privateKey
			writeJSON(w, status, obj)
			return
		}
		writeRaw(w, status, actorView(r, raw))
	}
}

// writeCreateConflict is the 409 for creating an actor that exists or, for a
// user, one whose email address another user holds; erchef does not say which
// (oc_chef_wm_users:conflict_message).
func writeCreateConflict(w http.ResponseWriter, segment string) {
	if segment == "users" {
		writeError(w, http.StatusConflict, "Username or email address already in use.")
		return
	}
	writeError(w, http.StatusConflict, conflictMessage(segment))
}

// writeRenameConflict is erchef's 409 for an update that renames an actor onto
// a taken name, or gives a user another user's email address (chef_wm_named_client and oc_chef_wm_named_user
// conflict_message).
func writeRenameConflict(w http.ResponseWriter, segment, name string) {
	if segment == "users" {
		writeError(w, http.StatusConflict, "User '"+name+"' already exists")
		return
	}
	writeError(w, http.StatusConflict, conflictMessage(segment))
}

// clientDestinationName is the name a client update gives the client, as
// erchef's chef_client:destination_name reads it: "name", or "clientname",
// which must agree when both are given, or else the path's name. It sets the
// fields obj carries to it, and returns the 400 message when the body is
// refused.
func clientDestinationName(obj map[string]any, pathName string) (string, string) {
	n, hasName := obj["name"]
	cn, hasClientName := obj["clientname"]
	var dest any
	switch {
	case hasName && hasClientName && !reflect.DeepEqual(n, cn): // != panics on two arrays
		return "", "name and clientname must match"
	case hasName:
		dest = n
	case hasClientName:
		dest = cn
	default:
		dest = pathName
	}
	s, ok := dest.(string)
	if !ok || !clientNameRE.MatchString(s) {
		return "", invalidClientNameMessage(fmt.Sprint(dest))
	}
	obj["name"] = s
	if hasClientName {
		obj["clientname"] = s
	}
	return s, ""
}

// validateClientFields checks the types of a client body's optional fields, as
// chef_client:client_spec does on create and update, and returns the 400
// message for the first that is wrong. v1 is an API version of 1 or later.
func validateClientFields(obj map[string]any, v1 bool) string {
	if v, ok := obj["public_key"]; ok && v1 && !isString(v) {
		return "Field 'public_key' invalid"
	}
	bools := []string{validatorField}
	if !v1 {
		bools = append(bools, "private_key")
	}
	for _, field := range bools {
		if v, ok := obj[field]; ok {
			if _, isBool := v.(bool); !isBool {
				return "Field '" + field + "' invalid"
			}
		}
	}
	return ""
}

func (a *API) scopedDelete(segment string, scope scopeFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org := scope(w, r)
		if org == nil {
			return
		}
		name := r.PathValue("name")
		// A revocation: held from the group cleanup through deleting the
		// record, so no group write or new membership row can name the actor
		// in between (see groupmembers.go).
		unlock := a.membership.Lock(org.Name())
		defer unlock()
		if !a.stillAllowed(w, r) {
			return
		}
		if _, ok, err := org.Get(segment, name); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		} else if !ok {
			writeError(w, http.StatusNotFound, notFoundMessage(segment, name))
			return
		}
		// Everything that names the actor goes before the actor itself. ACLs,
		// groups, keys, memberships and invitations name it by bare name, so
		// anything left behind would be inherited by the next actor created
		// under that name, as it is not on Chef, where they name an authz id
		// and are deleted with it (ON DELETE CASCADE). Cleared first, a failure
		// part-way leaves an actor that still exists, with less than it had,
		// whose delete can simply be retried.
		var cleanup []func() error
		switch segment {
		case "users":
			// Its org memberships, group memberships, pending invitations,
			// every ACL entry naming it, and its server-admins membership.
			// Its password goes too, or the next user given the name without
			// one of its own would accept it.
			cleanup = append(cleanup,
				func() error { return a.removeUserFromOrgs(name) },
				func() error { return dropServerAdmin(a.global(r), name) },
				func() error {
					_, _, err := a.global(r).Delete(PasswordsCollection, name)
					return err
				})
		case "clients":
			// Registration put it in the org's "clients" group, and ACLs may
			// name it. Only its client entries go: a user of the same name is
			// another actor and keeps its grants.
			cleanup = append(cleanup,
				func() error { return removeFromACLs(org, "clients", name) },
				func() error { return voidInvitationsFrom(org, true, name) },
				func() error { return a.removeActorFromAllGroups(org, memberClients, name) })
		}
		cleanup = append(cleanup,
			func() error { return deleteACL(org, segment, name) },
			func() error { return deleteActorKeys(org, segment, name) })
		for _, step := range cleanup {
			if err := step(); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
		raw, ok, err := org.Delete(segment, name)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !ok {
			writeError(w, http.StatusNotFound, notFoundMessage(segment, name))
			return
		}
		writeRaw(w, http.StatusOK, enveloped(segment, orgSegment(r), actorView(r, raw)))
	}
}

// removeUserFromOrgs drops a deleted global user from every organization: its
// membership, every group that names it (document and incremental rows), any
// invitation pending for it, and every ACL entry naming it, there and in the
// global scope where users' own ACLs live. (Dissociating a
// user from one org keeps its ACL entries, as Chef does: the actor still
// exists, and is the same actor if it is invited back. Under enforcement the
// org membership gate, as in erchef, is what keeps those entries from granting
// anything meanwhile; see org_membership_gate.go.)
func (a *API) removeUserFromOrgs(user string) error {
	// Users' own ACLs live in the global scope and can name other users.
	if err := removeFromACLs(a.store.Global(), "users", user); err != nil {
		return err
	}
	orgs, err := a.store.ListOrgs()
	if err != nil {
		return err
	}
	for _, name := range orgs {
		org, ok, err := a.store.Org(name)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if _, _, err := org.Delete(assocColl, user); err != nil {
			return err
		}
		if _, _, err := org.Delete(assocReqColl, inviteID(user, name)); err != nil {
			return err
		}
		if err := voidInvitationsFrom(org, false, user); err != nil {
			return err
		}
		if err := a.removeActorFromAllGroups(org, memberUsers, user); err != nil {
			return err
		}
		if err := removeFromACLs(org, "users", user); err != nil {
			return err
		}
	}
	return nil
}

// mustEncode marshals v to canonical JSON without HTML escaping.
func mustEncode(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return bytes.TrimRight(buf.Bytes(), "\n")
}
