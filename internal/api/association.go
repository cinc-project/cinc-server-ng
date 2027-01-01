package api

import (
	"encoding/json"
	"net/http"
	"slices"

	"github.com/cinc-project/cinc-server-ng/internal/chefjson"
	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// User↔organization association. A global user is associated with an org by
// recording their username in the org's "association_users" collection.

// AssociationUsersCollection holds the usernames associated with an org (org
// membership). Only the key matters; the value is a small record.
const AssociationUsersCollection = "association_users"

const assocColl = AssociationUsersCollection

func (a *API) registerAssociationRoutes(mux *recordingMux) {
	mux.HandleFunc("GET /organizations/{org}/users", a.listOrgUsers)
	mux.HandleFunc("POST /organizations/{org}/users", a.associateUser)
	mux.HandleFunc("GET /organizations/{org}/users/{user}", a.getOrgUser)
	mux.HandleFunc("DELETE /organizations/{org}/users/{user}", a.disassociateUser)
	mux.HandleFunc("GET /users/{user}/organizations", a.listUserOrgs)
}

// orgViewAllowed reports whether the request's actor may view this org's
// membership. With no actor (auth disabled / API-layer) everything is allowed;
// the bootstrap superuser always may; otherwise the actor must currently be a
// member of the org. Under ACL enforcement the request has already passed the
// org's read ACL (classifyOrgMembership), which may name a client; this covers
// authentication without enforcement.
func (a *API) orgViewAllowed(w http.ResponseWriter, r *http.Request, org *store.Org) bool {
	actor, ok := actorFromContext(r.Context())
	if !ok || actor.IsGlobalAdmin || a.enforceACL {
		return true
	}
	// Membership is a user's: a client of the same name as a member is not one.
	if actor.IsClient {
		writeError(w, http.StatusForbidden, "You are not a member of this organization.")
		return false
	}
	_, ok, err := org.Get(assocColl, actor.Name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return false
	}
	if ok {
		return true
	}
	writeError(w, http.StatusForbidden, "You are not a member of this organization.")
	return false
}

func (a *API) listOrgUsers(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	if !a.orgViewAllowed(w, r, org) {
		return
	}
	out := make([]map[string]any, 0)
	keys, err := org.Keys(assocColl)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, username := range keys {
		out = append(out, map[string]any{"user": map[string]any{"username": username}})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) associateUser(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	username, _ := body["username"].(string)
	if username == "" {
		username, _ = body["user"].(string)
	}
	if username == "" {
		writeError(w, http.StatusBadRequest, "Field 'username' missing")
		return
	}
	// Shared, from the existence check through the membership row, so a
	// concurrent delete of the user cannot run in between and leave the row
	// behind (see groupmembers.go).
	unlock := a.membership.RLock(org.Name())
	defer unlock()
	if !a.stillAllowed(w, r) {
		return
	}
	// The user must exist globally before it can be associated.
	if _, ok, err := a.global(r).Get("users", username); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	} else if !ok {
		writeError(w, http.StatusNotFound, "Cannot find user "+username)
		return
	}
	// Associating a user who is already a member is a conflict.
	if _, ok, err := org.Get(assocColl, username); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	} else if ok {
		writeStringError(w, http.StatusConflict, "The association already exists.")
		return
	}
	if err := org.Put(assocColl, username, mustEncode(map[string]any{"username": username})); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Associating a user makes them an org member, so they join the org's
	// "users" group — the same membership invite-acceptance grants (see
	// respondInvite). Without this, a directly-associated user would lack the
	// group-based permissions the default ACLs grant once enforcement is on.
	if err := addUserToOrgGroup(org, "users", username); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"uri": requestBaseURL(r) + "/organizations/" + org.Name() + "/users/" + username,
	})
}

func (a *API) getOrgUser(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	if !a.orgViewAllowed(w, r, org) {
		return
	}
	user := r.PathValue("user")
	if _, ok, err := org.Get(assocColl, user); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	} else if !ok {
		writeError(w, http.StatusNotFound, "Cannot find user "+user+" in organization "+org.Name())
		return
	}
	// Return the global user record (without its out-of-band password).
	if raw, ok, err := a.global(r).Get("users", user); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	} else if ok {
		actor, signed := actorFromContext(r.Context())
		if a.enforceACL && signed && !actor.IsGlobalAdmin && (actor.IsClient || actor.Name != user) {
			raw = withoutPrivateUserFields(raw)
		}
		writeRaw(w, http.StatusOK, raw)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"username": user})
}

// privateUserFields are the members of a stored user that erchef does not show
// another member of its org: whether it is a superuser, and how it signs in
// elsewhere.
var privateUserFields = []string{adminField, "external_authentication_uid", "recovery_authentication_enabled"}

// withoutPrivateUserFields returns a stored user less privateUserFields.
func withoutPrivateUserFields(raw []byte) []byte {
	tree, err := chefjson.Parse(raw)
	obj, ok := tree.(*chefjson.Object)
	if err != nil || !ok {
		return []byte("{}")
	}
	obj.Members = slices.DeleteFunc(obj.Members, func(m chefjson.Member) bool {
		return slices.Contains(privateUserFields, m.Name)
	})
	return chefjson.Marshal(tree)
}

func (a *API) disassociateUser(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	user := r.PathValue("user")
	// A revocation (see groupmembers.go).
	unlock := a.membership.Lock(org.Name())
	defer unlock()
	if !a.stillAllowed(w, r) {
		return
	}
	if _, ok, err := org.Get(assocColl, user); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	} else if !ok {
		writeError(w, http.StatusNotFound, "Cannot find user "+user+" in organization "+org.Name())
		return
	}
	// Chef refuses to drop an admin from the org: they have to leave the admins
	// group first. knife's `org user remove` matches this message to offer
	// --force, which does exactly that. Membership is resolved transitively, as
	// Chef's authz does, so an admin by way of a nested group is refused too.
	groups, err := a.actorGroups(org, Actor{Name: user})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if groups["admins"] {
		writeStringError(w, http.StatusForbidden, "Please remove "+user+
			" from this organization's admins group before removing him or her from the organization.")
		return
	}
	// An invitation still pending for the user (one sent before a superuser
	// associated it directly) goes first: accepting it later would bring back
	// the user just removed. Removed before the association, a failure
	// part-way leaves a member that the delete can simply retry.
	if _, _, err := org.Delete(assocReqColl, inviteID(user, org.Name())); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if _, _, err := org.Delete(assocColl, user); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Association added the user to the org's "users" group, which the default
	// ACL grants CRUD on the org's objects. The membership gate refuses the user
	// while it is out of the org, but leaving the groups behind would hand every
	// permission they carry back the moment the user is invited again.
	if err := a.removeActorFromAllGroups(org, memberUsers, user); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"username": user})
}

func (a *API) listUserOrgs(w http.ResponseWriter, r *http.Request) {
	user := r.PathValue("user")
	out := make([]map[string]any, 0)
	orgs, err := a.store.ListOrgs()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, name := range orgs {
		org, ok, err := a.store.Org(name)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !ok {
			continue
		}
		if _, ok, err := org.Get(assocColl, user); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		} else if ok {
			out = append(out, map[string]any{
				"organization": map[string]any{"name": name, "full_name": name},
			})
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// joinOrgAsAdmin makes the global user a member of org and adds it to the org's
// users and admins groups, as an association followed by an admin's group edit
// would. Each write is idempotent. The caller has checked the user exists and,
// while requests may be running, holds API.membership shared.
func joinOrgAsAdmin(org *store.Org, user string) error {
	if err := org.Put(assocColl, user, mustEncode(map[string]any{"username": user})); err != nil {
		return err
	}
	for _, g := range []string{"users", "admins"} {
		if err := addUserToOrgGroup(org, g, user); err != nil {
			return err
		}
	}
	return nil
}
