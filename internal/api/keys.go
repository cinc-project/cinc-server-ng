package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/auth"
	"github.com/cinc-project/cinc-server-ng/internal/chefjson"
	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// Key management implements Chef's v1 key API for actors (clients and users).
// Named keys live in a per-actor collection ("<segment>_keys:<actor>") within
// the actor's scope (org for clients, global for users). A key POST names its
// expiration_date and either a public_key or "create_key": true, as erchef
// requires; with create_key the server generates the pair and returns the
// private key once.
//
// The "default" key is the stored "default" row when there is one, and is
// otherwise synthesized from the actor record's public_key (which is where
// actor creation puts it). Writes through the keys API keep the actor's
// public_key in step with the default key, so the two never disagree about
// which key material is the default.
//
// Every key the keys API lists authenticates its actor until it expires, as in
// Chef Infra Server: SigningKeys is the single definition of that set, shared by
// the key list and the authentication layer.

const defaultKeyName = "default"

// infinity is the expiration_date of a key that never expires.
const infinity = "infinity"

// keyExpired reports whether a key with this expiration_date has expired at
// now. "infinity" (or no date at all, which is how a key POSTed without one is
// treated) never expires; a date that does not parse counts as expired, so a
// malformed key can never authenticate.
func keyExpired(expiration string, now time.Time) bool {
	if expiration == "" || expiration == infinity {
		return false
	}
	at, err := time.Parse(time.RFC3339, expiration)
	if err != nil {
		return true
	}
	return !at.After(now)
}

// storedKey is the shape of a row in an actor's keys collection.
type storedKey struct {
	PublicKey      string `json:"public_key"`
	ExpirationDate string `json:"expiration_date"`
}

// SigningKey is a key an actor may sign with: its name and its public half
// (PEM).
type SigningKey struct{ Name, PublicKey string }

// SigningKeys returns the public keys that authenticate the named actor
// at now: every key the keys API lists for it, minus the expired ones.
// actorPublicKey is the public_key on the actor's record, which is the default
// key unless a stored "default" row takes its place.
//
// A key longer than auth.MaxPublicKeyPEM, which an older version may have
// stored, is left out, since this is read for requests nobody has yet signed;
// oversized names those.
func SigningKeys(org *store.Org, segment, name, actorPublicKey string, now time.Time) (keys []SigningKey, oversized []string, err error) {
	add := func(keyName, pub string) {
		if len(pub) > auth.MaxPublicKeyPEM {
			oversized = append(oversized, keyName)
			return
		}
		keys = append(keys, SigningKey{keyName, pub})
	}
	storedDefault := false
	err = org.Range(keysColl(segment, name), func(keyName string, raw []byte) bool {
		if keyName == defaultKeyName {
			storedDefault = true
		}
		// Judged undecoded, as decoding is most of the cost. Escaping makes a
		// key at most six times as long.
		if len(raw) > 8*auth.MaxPublicKeyPEM {
			oversized = append(oversized, keyName)
			return true
		}
		// Exact names, as parseActorRecord reads the actor record: a
		// struct-tag decode would match them in any case.
		row, err := chefjson.DecodeObject(raw)
		if err != nil {
			return true
		}
		pub, _ := row["public_key"].(string)
		expiration, isString := row["expiration_date"].(string)
		if _, present := row["expiration_date"]; present && !isString {
			return true
		}
		if pub == "" || keyExpired(expiration, now) {
			return true
		}
		add(keyName, pub)
		return true
	})
	if err != nil {
		return nil, nil, err
	}
	if !storedDefault && actorPublicKey != "" {
		add(defaultKeyName, actorPublicKey)
	}
	return keys, oversized, nil
}

// setActorPublicKey records pub as the actor's public_key (the default key's
// material), or removes the field when pub is empty.
func setActorPublicKey(org *store.Org, segment, name string, actor map[string]any, pub string) error {
	if pub == "" {
		delete(actor, "public_key")
	} else {
		actor["public_key"] = pub
	}
	return org.Put(segment, name, mustEncode(actor))
}

// setStoredDefaultPublicKey points a stored "default" key row at pub, so an
// actor update that carries a new public_key rotates the default key even after
// the keys API has stored it as a row. It does nothing when there is no row.
func setStoredDefaultPublicKey(org *store.Org, segment, name, pub string) error {
	coll := keysColl(segment, name)
	raw, ok, err := org.Get(coll, defaultKeyName)
	if err != nil || !ok {
		return err
	}
	var row map[string]any
	if err := json.Unmarshal(raw, &row); err != nil {
		return err
	}
	row["public_key"] = pub
	return org.Put(coll, defaultKeyName, mustEncode(row))
}

// deleteActorKeys removes every key an actor holds. A deleted actor's keys must
// not outlive it: they authenticate by actor name, so a later actor registered
// under the same name would otherwise inherit them.
func deleteActorKeys(org *store.Org, segment, name string) error {
	coll := keysColl(segment, name)
	names, err := org.Keys(coll)
	if err != nil {
		return err
	}
	for _, kn := range names {
		if _, _, err := org.Delete(coll, kn); err != nil {
			return err
		}
	}
	return nil
}

func (a *API) registerKeyRoutes(mux *recordingMux, prefix, segment string, scope scopeFunc) {
	base := prefix + segment + "/{name}/keys"
	mux.HandleFunc("GET "+base, a.listKeys(segment, scope))
	mux.HandleFunc("POST "+base, a.addKey(segment, scope))
	mux.HandleFunc("GET "+base+"/{key}", a.getKey(segment, scope))
	mux.HandleFunc("PUT "+base+"/{key}", a.putKey(segment, scope))
	mux.HandleFunc("DELETE "+base+"/{key}", a.deleteKey(segment, scope))
}

// registerOrgUserKeyRoutes wires a user's keys as an org sees them. erchef
// serves them there to read only (oc_chef_wm_keys:allowed_methods), and who may
// is the org's to say (classifyOrgKeyRead); a user's keys change at /users.
func (a *API) registerOrgUserKeyRoutes(mux *recordingMux) {
	scope := func(w http.ResponseWriter, r *http.Request) *store.Org {
		if a.org(w, r) == nil {
			return nil
		}
		return a.global(r)
	}
	const base = "/organizations/{org}/users/{name}/keys"
	mux.HandleFunc("GET "+base, a.listKeys("users", scope))
	mux.HandleFunc("GET "+base+"/{key}", a.getKey("users", scope))
}

func keysColl(segment, actor string) string { return segment + "_keys:" + actor }

func keysBaseURL(r *http.Request, segment, actor string) string {
	return objectURL(r, orgSegment(r), segment, actor) + "/keys"
}

// keyURL is the URL of one of an actor's keys, for the Location header of a
// rename. The caller passes the actor and key names already path-escaped
// (url.PathEscape) and the org is escaped here, so each can only ever fill its
// own segment under the actor's keys on this server: none can supply a host,
// climb to a parent path, or split the header. Escaping at the call site keeps
// the request-derived names visibly sanitized where the header is set.
func keyURL(r *http.Request, segment, escapedActor, escapedKey string) string {
	return objectURL(r, url.PathEscape(orgSegment(r)), segment, escapedActor) + "/keys/" + escapedKey
}

// loadActor fetches the actor object, writing a 404 if it does not exist.
func loadActor(w http.ResponseWriter, org *store.Org, segment, name string) (map[string]any, bool) {
	raw, ok, err := org.Get(segment, name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return nil, false
	}
	if !ok {
		writeError(w, http.StatusNotFound, notFoundMessage(segment, name))
		return nil, false
	}
	var obj map[string]any
	if json.Unmarshal(raw, &obj) != nil {
		return nil, false
	}
	return obj, true
}

func (a *API) listKeys(segment string, scope scopeFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org := scope(w, r)
		if org == nil {
			return
		}
		name := r.PathValue("name")
		actor, ok := loadActor(w, org, segment, name)
		if !ok {
			return
		}

		coll := keysColl(segment, name)
		base := keysBaseURL(r, segment, name)
		// An actor with no keys (created at API v1 without create_key) lists
		// as [], not null.
		out := []map[string]any{}
		_, storedDefault, err := org.Get(coll, defaultKeyName)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		// The synthetic default key reflects the actor's public_key.
		if !storedDefault {
			if pk, _ := actor["public_key"].(string); pk != "" {
				out = append(out, keyListItem(base, defaultKeyName, false))
			}
		}
		kns, err := org.Keys(coll)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		now := a.now()
		for _, kn := range kns {
			raw, ok, err := org.Get(coll, kn)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			if !ok {
				continue
			}
			var k storedKey
			_ = json.Unmarshal(raw, &k)
			out = append(out, keyListItem(base, kn, keyExpired(k.ExpirationDate, now)))
		}
		writeJSON(w, http.StatusOK, out)
	}
}

func keyListItem(base, name string, expired bool) map[string]any {
	return map[string]any{"name": name, "uri": base + "/" + name, "expired": expired}
}

func (a *API) getKey(segment string, scope scopeFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org := scope(w, r)
		if org == nil {
			return
		}
		name, keyName := r.PathValue("name"), r.PathValue("key")
		actor, ok := loadActor(w, org, segment, name)
		if !ok {
			return
		}
		coll := keysColl(segment, name)
		raw, ok, err := org.Get(coll, keyName)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if ok {
			writeRaw(w, http.StatusOK, raw)
			return
		}
		if keyName == defaultKeyName {
			if pk, _ := actor["public_key"].(string); pk != "" {
				writeJSON(w, http.StatusOK, keyObject(defaultKeyName, pk))
				return
			}
		}
		writeError(w, http.StatusNotFound, "Cannot find key "+keyName)
	}
}

// keyObject is erchef's single-key body (chef_key:ejson_from_key): name,
// public_key and expiration_date. "expired" belongs only to the key list.
func keyObject(name, publicKey string) map[string]any {
	return map[string]any{
		"name":            name,
		"public_key":      publicKey,
		"expiration_date": "infinity",
	}
}

// maxActorKeys is how many keys the keys API lets one actor hold. A request is
// checked against each key of the actor it names before anything shows that it
// is genuine, so an actor with thousands would let anyone at all spend the
// server's CPU with junk signed in its name. erchef has no limit, but tries
// them all in the same way; no client comes near this one. An actor that
// already holds more keeps them, and they all still work.
const maxActorKeys = 100

var tooManyKeysMessage = fmt.Sprintf("An actor may hold at most %d keys. Delete one that is no longer used first.", maxActorKeys)

// refuseKeyCount writes the 403 and returns true if the actor may not be given
// another key row. The caller holds the actor's lock.
func refuseKeyCount(w http.ResponseWriter, org *store.Org, segment, name string) bool {
	held, err := org.Keys(keysColl(segment, name))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return true
	}
	if len(held) < maxActorKeys {
		return false
	}
	writeError(w, http.StatusForbidden, tooManyKeysMessage)
	return true
}

// An actor may hold maxLargeKeys keys of more than largeKeyBits. Checking a
// signature against a key of the longest kind allowed takes milliseconds, so a
// hundred of those would still cost most of a second for each junk request.
const (
	largeKeyBits = 4096
	maxLargeKeys = 10
)

var tooManyLargeKeysMessage = fmt.Sprintf("An actor may hold at most %d keys of more than %d bits. Delete one that is no longer used first, or use a shorter key.", maxLargeKeys, largeKeyBits)

func isLargeKey(pub string) bool {
	key, err := auth.ParsePublicKey([]byte(pub))
	return err == nil && key.N.BitLen() > largeKeyBits
}

// refuseLargeKey writes the 403 and returns true if pub, to be stored as the
// actor's key keyName, is one large key too many. The caller holds the actor's
// lock.
func refuseLargeKey(w http.ResponseWriter, org *store.Org, segment, name, keyName, pub string) bool {
	if !isLargeKey(pub) {
		return false
	}
	others := 0
	if err := org.Range(keysColl(segment, name), func(other string, raw []byte) bool {
		if held, _ := chefjson.String(raw, "public_key"); other != keyName && isLargeKey(held) {
			others++
		}
		return others < maxLargeKeys
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return true
	}
	if others < maxLargeKeys {
		return false
	}
	writeError(w, http.StatusForbidden, tooManyLargeKeysMessage)
	return true
}

func (a *API) addKey(segment string, scope scopeFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org := scope(w, r)
		if org == nil {
			return
		}
		name := r.PathValue("name")
		actor, ok := loadActor(w, org, segment, name)
		if !ok {
			return
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		if msg := validateKeyFields(body, true); msg != "" {
			writeError(w, http.StatusBadRequest, msg)
			return
		}
		keyName, _ := body["name"].(string)
		// The default key made with the actor is a key like any other, so a
		// second "default" conflicts with it even though it has no stored row.
		if keyName == defaultKeyName && str(actor["public_key"]) != "" {
			writeKeyConflict(w, keyName)
			return
		}

		resp := map[string]any{"uri": keysBaseURL(r, segment, name) + "/" + keyName}
		// validateKeyFields leaves exactly one source: a public_key, or a
		// true create_key asking the server for a new pair.
		pub, hasPub := body["public_key"].(string)
		if !hasPub {
			// A key name already taken is refused before the expensive
			// generation, with the answer the create would give. The create
			// checks again: this only spares the work.
			if _, exists, err := org.View(keysColl(segment, name), keyName); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			} else if exists {
				writeKeyConflict(w, keyName)
				return
			}
			newPub, priv, err := a.generateKeyPair(r.Context())
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			pub = newPub
			resp["private_key"] = priv
		}

		// The checks above may be stale by now (key generation takes a
		// while), so they are made again where the write is ordered against
		// deleting or renaming the actor.
		defer a.actors.Lock(org.Name(), segment, name)()
		unlock := a.membership.RLock(org.Name())
		defer unlock()
		if !a.stillAllowed(w, r) {
			return
		}
		if actor, ok = loadActor(w, org, segment, name); !ok {
			return
		}
		if keyName == defaultKeyName && str(actor["public_key"]) != "" {
			writeKeyConflict(w, keyName)
			return
		}
		if hasPub && a.refuseSameNameKey(w, segment, name, pub) {
			return
		}

		if refuseKeyCount(w, org, segment, name) || refuseLargeKey(w, org, segment, name, keyName, pub) {
			return
		}

		expiration, _ := body["expiration_date"].(string)
		stored := map[string]any{"name": keyName, "public_key": pub, "expiration_date": expiration}
		if err := org.Create(keysColl(segment, name), keyName, mustEncode(stored)); errors.Is(err, store.ErrConflict) {
			writeKeyConflict(w, keyName)
			return
		} else if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if keyName == defaultKeyName {
			if err := setActorPublicKey(org, segment, name, actor, pub); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
		writeJSON(w, http.StatusCreated, resp)
	}
}

func (a *API) putKey(segment string, scope scopeFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org := scope(w, r)
		if org == nil {
			return
		}
		name, keyName := r.PathValue("name"), r.PathValue("key")
		// The actor is read again for the writes, once they are ordered
		// against its delete below; this read answers a missing one first.
		if _, ok := loadActor(w, org, segment, name); !ok {
			return
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		// As erchef's chef_key:parse_binary_json(_, update): the body must
		// carry at least one key field, and each one it carries is checked.
		if !hasKeyUpdateField(body) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": keyUpdateFieldMissingMessage})
			return
		}
		if msg := validateKeyFields(body, false); msg != "" {
			writeError(w, http.StatusBadRequest, msg)
			return
		}
		if refuseKeyInUse(w, r, segment, name, keyName) {
			return
		}
		// As erchef's chef_key_base:maybe_generate_key_pair: create_key asks the
		// server for a new pair in place of the key's public_key. The flag is a
		// request, never part of the key.
		createKey, _ := body["create_key"].(bool)
		delete(body, "create_key")
		coll := keysColl(segment, name)
		// findKey reads the key being updated, writing the 404 when there is
		// no such key and reporting false when the request is answered.
		findKey := func() (oldRaw []byte, stored, found bool) {
			oldRaw, stored, err := org.Get(coll, keyName)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return nil, false, false
			}
			if !stored && keyName != defaultKeyName {
				writeError(w, http.StatusNotFound, "Cannot find key "+keyName)
				return nil, false, false
			}
			return oldRaw, stored, true
		}
		if _, _, found := findKey(); !found {
			return
		}
		privateKey := ""
		if createKey {
			pub, priv, err := a.generateKeyPair(r.Context())
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			body["public_key"], privateKey = pub, priv
		}

		// The checks above may be stale by now (key generation takes a
		// while), so they are made again where the writes are ordered against
		// deleting or renaming the actor.
		defer a.actors.Lock(org.Name(), segment, name)()
		unlock := a.membership.RLock(org.Name())
		defer unlock()
		if !a.stillAllowed(w, r) {
			return
		}
		actor, ok := loadActor(w, org, segment, name)
		if !ok {
			return
		}
		oldRaw, stored, found := findKey()
		if !found {
			return
		}
		if !createKey && a.refuseSameNameKey(w, segment, name, str(body["public_key"])) {
			return
		}
		limited := str(body["public_key"])
		if !stored {
			// The actor's own key becomes a row, as one added would.
			if refuseKeyCount(w, org, segment, name) {
				return
			}
			if limited == "" {
				limited = str(actor["public_key"])
			}
		}
		if refuseLargeKey(w, org, segment, name, keyName, limited) {
			return
		}

		// Updating the synthetic default key stores it as a row, so it keeps the
		// expiration_date it is given, and rewrites the actor's public_key.
		if keyName == defaultKeyName && !stored {
			pub := str(actor["public_key"])
			if pub == "" {
				writeError(w, http.StatusNotFound, "Cannot find key "+keyName)
				return
			}
			if p := str(body["public_key"]); p != "" {
				pub = p
			}
			expiration := str(body["expiration_date"])
			if expiration == "" {
				expiration = infinity
			}
			raw := mustEncode(map[string]any{"name": defaultKeyName, "public_key": pub, "expiration_date": expiration})
			if err := org.Put(coll, defaultKeyName, raw); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			if err := setActorPublicKey(org, segment, name, actor, pub); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			if privateKey != "" {
				// The private half goes back in the response only; it is never stored.
				resp := map[string]any{"name": defaultKeyName, "public_key": pub, "expiration_date": expiration, "private_key": privateKey}
				writeJSON(w, http.StatusOK, resp)
				return
			}
			writeRaw(w, http.StatusOK, raw)
			return
		}
		var old struct {
			PublicKey      string `json:"public_key"`
			ExpirationDate string `json:"expiration_date"`
		}
		if err := json.Unmarshal(oldRaw, &old); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		// As erchef's chef_key:update_from_ejson: each field comes from the body
		// when it is there and keeps its stored value when it is not, and a
		// "name" in the body renames the key.
		newName := keyName
		if n := str(body["name"]); n != "" {
			newName = n
		}
		// validateKeyFields has checked the name already; the rename puts it in
		// the Location header, so check it again where it is used.
		if !validKeyName(newName) {
			writeError(w, http.StatusBadRequest, "Field 'name' invalid")
			return
		}
		key := map[string]any{"name": newName, "public_key": old.PublicKey, "expiration_date": old.ExpirationDate}
		for _, field := range []string{"public_key", "expiration_date"} {
			if v := str(body[field]); v != "" {
				key[field] = v
			}
		}
		raw := mustEncode(key)
		respond := func(status int) {
			if privateKey == "" {
				writeRaw(w, status, raw)
				return
			}
			// The private half goes back in the response only; it is never stored.
			key["private_key"] = privateKey
			writeJSON(w, status, key)
		}
		if newName == keyName {
			if err := org.Put(coll, keyName, raw); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			// The actor's public_key mirrors the default key.
			if keyName == defaultKeyName {
				if err := setActorPublicKey(org, segment, name, actor, str(key["public_key"])); err != nil {
					writeError(w, http.StatusInternalServerError, err.Error())
					return
				}
			}
			respond(http.StatusOK)
			return
		}

		// A rename may not take a name another key already answers to,
		// including the default key made with the actor.
		if newName == defaultKeyName && str(actor["public_key"]) != "" {
			writeKeyConflict(w, newName)
			return
		}
		if err := org.Create(coll, newName, raw); errors.Is(err, store.ErrConflict) {
			writeKeyConflict(w, newName)
			return
		} else if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if _, _, err := org.Delete(coll, keyName); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		// The actor's public_key mirrors the default key, so renaming the
		// default away clears it (as deleting it does) rather than leaving it to
		// resurface as a synthetic default that still authenticates, and
		// renaming a key onto "default" makes it the actor's key.
		switch {
		case keyName == defaultKeyName:
			if err := setActorPublicKey(org, segment, name, actor, ""); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
		case newName == defaultKeyName:
			if err := setActorPublicKey(org, segment, name, actor, str(key["public_key"])); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
		w.Header().Set("Location", keyURL(r, segment, url.PathEscape(name), url.PathEscape(newName)))
		respond(http.StatusCreated)
	}
}

// refuseKeyInUse writes erchef's 403 and returns true when the request, a
// change to the key keyName of the actor name, was signed with that very key:
// an actor may not take away the key it is using, the superuser included
// (oc_chef_wm_named_key:auth_info).
//
// On a web-UI request, signed with the webui key, erchef takes the first of the
// user's keys it happens to read for the one in use. Here none is, unless the
// webui key is the admin's and the request is the admin's own (see
// Actor.KeyName).
func refuseKeyInUse(w http.ResponseWriter, r *http.Request, segment, name, keyName string) bool {
	actor, ok := actorFromContext(r.Context())
	if !ok || actor.KeyName == "" || actor.KeyName != keyName ||
		actor.Name != name || actor.IsClient != (segment == "clients") {
		return false
	}
	writeStringError(w, http.StatusForbidden,
		"The key '"+keyName+"' was used to authenticate this request and cannot be modified or deleted.")
	return true
}

// generateKeyPair makes a new RSA key pair, returning the public half and the
// private half as PEM.
func (a *API) generateKeyPair(ctx context.Context) (pub, priv string, err error) {
	key, err := a.newKey(ctx)
	if err != nil {
		return "", "", errors.New("key generation failed")
	}
	pubPEM, err := auth.EncodePublicKeyPEM(&key.PublicKey)
	if err != nil {
		return "", "", errors.New("key encoding failed")
	}
	return string(pubPEM), string(auth.EncodePrivateKeyPEM(key)), nil
}

func (a *API) deleteKey(segment string, scope scopeFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org := scope(w, r)
		if org == nil {
			return
		}
		name, keyName := r.PathValue("name"), r.PathValue("key")
		if refuseKeyInUse(w, r, segment, name, keyName) {
			return
		}
		// Shared, from the existence check through the writes, so a delete
		// of the actor cannot land in between and have its record re-created.
		defer a.actors.Lock(org.Name(), segment, name)()
		unlock := a.membership.RLock(org.Name())
		defer unlock()
		if !a.stillAllowed(w, r) {
			return
		}
		actor, ok := loadActor(w, org, segment, name)
		if !ok {
			return
		}
		coll := keysColl(segment, name)
		raw, ok, err := org.Delete(coll, keyName)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if ok {
			// The actor's public_key mirrors the default key, so it goes too.
			if keyName == defaultKeyName && str(actor["public_key"]) != "" {
				if err := setActorPublicKey(org, segment, name, actor, ""); err != nil {
					writeError(w, http.StatusInternalServerError, err.Error())
					return
				}
			}
			writeRaw(w, http.StatusOK, raw)
			return
		}
		// Deleting the synthetic default key clears the actor's public_key.
		if keyName == defaultKeyName {
			if pk, _ := actor["public_key"].(string); pk != "" {
				delete(actor, "public_key")
				if err := org.Put(segment, name, mustEncode(actor)); err != nil {
					writeError(w, http.StatusInternalServerError, err.Error())
					return
				}
				writeJSON(w, http.StatusOK, keyObject(defaultKeyName, pk))
				return
			}
		}
		writeError(w, http.StatusNotFound, "Cannot find key "+keyName)
	}
}

func str(v any) string { s, _ := v.(string); return s }

// writeKeyConflict is erchef's 409 for a key name the actor already has
// (oc_chef_wm_keys:conflict_message).
func writeKeyConflict(w http.ResponseWriter, key string) {
	writeStringError(w, http.StatusConflict, "a key with the name '"+key+"' already exists for this actor.")
}
