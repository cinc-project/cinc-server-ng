package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/cinc-project/cinc-server-ng/internal/chefjson"
	"github.com/cinc-project/cinc-server-ng/internal/store"
	"github.com/cinc-project/cinc-server-ng/internal/store/sealed"
)

// authenticate_user validates a user's password. Passwords are stored
// out-of-band (never in the user object or its API responses) in the
// "passwords" collection of the actor's scope, keyed by name, as salted PBKDF2
// hashes (password.go). They are only ever verified, never returned.

// PasswordsCollection is the store collection holding actor password hashes,
// out-of-band from the actor record, as a real Chef Infra Server keeps them.
// authenticate_user reads it.
const PasswordsCollection = "passwords"

// StashPassword moves a "password" field out of an actor object into the
// out-of-band password store as a hash, so it is neither persisted in nor
// returned with the actor record. It reports whether a password was present.
func StashPassword(org *store.Org, name string, obj map[string]any) (bool, error) {
	h, err := takePassword(obj)
	if err != nil || h == nil {
		return false, err
	}
	if err := org.Put(PasswordsCollection, name, h); err != nil {
		return false, err
	}
	return true, nil
}

// takePassword removes a "password" field from an actor object and returns its
// hash, or nil when the object carries none. The caller stores the hash, in
// the same write as the actor record, so a write that is refused (such as a
// create naming an actor that exists) leaves the stored password alone.
func takePassword(obj map[string]any) ([]byte, error) {
	pw, ok := obj["password"].(string)
	if !ok {
		return nil, nil
	}
	h, err := HashPassword(pw)
	if err != nil {
		return nil, err
	}
	delete(obj, "password")
	return h, nil
}

func (a *API) registerAuthenticateRoutes(mux *recordingMux) {
	mux.HandleFunc("POST /authenticate_user", a.authenticateUser)
}

// malformedAuthentication is erchef's 400 for a body without both fields.
const malformedAuthentication = "invalid user authentication request"

// authenticationFailed is erchef's 401, the same whether the user exists.
const authenticationFailed = "Failed to authenticate: Username and password incorrect"

func (a *API) authenticateUser(w http.ResponseWriter, r *http.Request) {
	// The body is judged before the caller, as in erchef.
	var decoded any
	if err := json.NewDecoder(r.Body).Decode(&decoded); errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, malformedAuthentication)
		return
	} else if err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	// The identity is "username"; unlike erchef, "name" will do for it.
	body, _ := decoded.(map[string]any)
	field, _ := userNameField(body)
	name, password := str(field), str(body["password"])
	if name == "" || password == "" {
		writeError(w, http.StatusBadRequest, malformedAuthentication)
		return
	}

	// Only the superuser may verify a user's credentials, or a console,
	// whose requests the webui key signs on a user's behalf. With no actor in
	// context (authentication disabled, or the API-layer tests) the endpoint
	// stays open, matching the permissive default the rest of the package
	// uses.
	//
	// Nobody may log in as the platform superuser, which authenticates by key.
	// Both refusals read the same, so neither says which names are special.
	actor, ok := actorFromContext(r.Context())
	if ok && !actor.IsGlobalAdmin && !actor.ViaWebUI || a.superuser != "" && name == a.superuser {
		writeError(w, http.StatusForbidden, "missing create permission")
		return
	}

	global := a.global(r)
	userRaw, ok, err := global.Get("users", name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// An unknown user, or one without a password, still pays for a hash
	// (rejectPassword), so the time a refusal takes does not reveal which
	// usernames exist. erchef answers those at once; this deliberately does not.
	if !ok {
		rejectPassword(password)
		writeError(w, http.StatusUnauthorized, authenticationFailed)
		return
	}
	stored, ok, err := global.Get(PasswordsCollection, name)
	if errors.Is(err, sealed.ErrUnreadable) {
		// Only this user is out, until their password is set again.
		a.log().Error("a user cannot log in", "user", ClipForLog(name), "error", err, "request_id", RequestID(w))
		ok, err = false, nil
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		rejectPassword(password)
		writeError(w, http.StatusUnauthorized, authenticationFailed)
		return
	}
	if !VerifyPassword(stored, password) {
		writeError(w, http.StatusUnauthorized, authenticationFailed)
		return
	}

	record, err := chefjson.DecodeObject(userRaw)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "linked",
		"user":   authenticatedUser(name, record),
	})
}

// userProfileFields are the optional members of erchef's user document
// (chef_user's JSON_SERIALIZABLE).
var userProfileFields = []string{
	"display_name", "first_name", "last_name", "middle_name",
	"city", "country", "twitter_account", "image_file_name",
}

// authenticatedUser is the user as authenticate_user returns it: the profile
// erchef keeps (chef_user:assemble_user_ejson, less public_key), and nothing
// else the stored record holds, such as the superuser flag. A user without an
// email address has an empty one.
func authenticatedUser(name string, record map[string]any) map[string]any {
	user := map[string]any{"username": name, "email": str(record["email"])}
	for _, field := range userProfileFields {
		if v, ok := record[field]; ok {
			user[field] = v
		}
	}
	return user
}
