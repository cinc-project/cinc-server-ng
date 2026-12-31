package api

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// Association requests are the invite flow: an org admin invites a global user,
// and the user accepts or rejects. Pending invites live in each org's
// "association_requests" collection keyed by a deterministic id; accepting an
// invite associates the user (see association.go).

const assocReqColl = "association_requests"

func inviteID(user, org string) string { return user + "-" + org }

// writeStringError writes an error body as a JSON object with a string "error"
// field — the shape Chef Infra Server uses for the association / invitation
// endpoints, distinct from the {"error":[...]} array used elsewhere.
func writeStringError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (a *API) registerAssociationRequestRoutes(mux *recordingMux) {
	mux.HandleFunc("GET /organizations/{org}/association_requests", a.listOrgInvites)
	mux.HandleFunc("POST /organizations/{org}/association_requests", a.createInvite)
	mux.HandleFunc("DELETE /organizations/{org}/association_requests/{id}", a.rescindInvite)

	mux.HandleFunc("GET /users/{user}/association_requests", a.listUserInvites)
	mux.HandleFunc("GET /users/{user}/association_requests/count", a.countUserInvites)
	mux.HandleFunc("PUT /users/{user}/association_requests/{id}", a.respondInvite)
}

func (a *API) listOrgInvites(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	// A pending invitation names who the org is recruiting.
	if !a.orgViewAllowed(w, r, org) {
		return
	}
	out := make([]map[string]any, 0)
	keys, err := org.Keys(assocReqColl)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, id := range keys {
		raw, _, err := org.Get(assocReqColl, id)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		var inv map[string]any
		if err := json.Unmarshal(raw, &inv); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		out = append(out, map[string]any{"id": id, "username": inv["username"]})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) createInvite(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	user, _ := body["user"].(string)
	if user == "" {
		user, _ = body["username"].(string)
	}
	if user == "" {
		writeError(w, http.StatusBadRequest, "Field 'user' missing")
		return
	}
	// Shared, from finding the user (and the inviter, still able to sign)
	// through storing the invitation, so that a concurrent delete of either,
	// which deals with its invitations, cannot run in between and leave this
	// one for the next user of the name (see groupmembers.go).
	unlock := a.membership.RLock(org.Name())
	defer unlock()
	if !a.signerCurrent(w, r) {
		return
	}
	if _, ok, err := a.global(r).Get("users", user); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	} else if !ok {
		writeError(w, http.StatusNotFound, "Cannot find user "+user)
		return
	}
	if _, ok, err := org.Get(assocColl, user); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	} else if ok {
		writeStringError(w, http.StatusConflict, "The association already exists.")
		return
	}
	id := inviteID(user, org.Name())
	if _, ok, err := org.Get(assocReqColl, id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	} else if ok {
		writeStringError(w, http.StatusConflict, "The invite already exists.")
		return
	}
	// Record who issued the invite so acceptance can verify they still have the
	// authority to do so. A client of the same name as a user is another
	// actor, so a client inviter is recorded as one.
	inv := map[string]any{"id": id, "username": user, "orgname": org.Name(), "inviter": ""}
	if actor, ok := actorFromContext(r.Context()); ok {
		inv["inviter"] = actor.Name
		if actor.IsClient {
			inv["inviter_client"] = true
		}
	}
	if err := org.Put(assocReqColl, id, mustEncode(inv)); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"uri":               requestBaseURL(r) + "/organizations/" + org.Name() + "/association_requests/" + id,
		"id":                id,
		"organization_user": map[string]any{"username": user},
	})
}

func (a *API) rescindInvite(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	raw, ok, err := org.Delete(assocReqColl, r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeStringError(w, http.StatusNotFound, "Cannot find association request: "+r.PathValue("id"))
		return
	}
	writeRaw(w, http.StatusOK, raw)
}

// invitationSelfAllowed reports whether the request's actor may read a user's
// invitations. A user's pending invitations say which organizations are
// courting them, which is theirs to see (and the superuser's), not any
// authenticated caller's. With no actor the endpoint stays open, matching the
// permissive default the rest of the package uses.
func (a *API) invitationSelfAllowed(w http.ResponseWriter, r *http.Request, user string) bool {
	actor, ok := actorFromContext(r.Context())
	if !ok || actor.IsGlobalAdmin || (!actor.IsClient && actor.Name == user) {
		return true
	}
	writeStringError(w, http.StatusForbidden, "You are not allowed to take this action.")
	return false
}

func (a *API) listUserInvites(w http.ResponseWriter, r *http.Request) {
	if !a.invitationSelfAllowed(w, r, r.PathValue("user")) {
		return
	}
	invites, err := a.userInvites(r.PathValue("user"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, invites)
}

func (a *API) countUserInvites(w http.ResponseWriter, r *http.Request) {
	if !a.invitationSelfAllowed(w, r, r.PathValue("user")) {
		return
	}
	invites, err := a.userInvites(r.PathValue("user"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": len(invites)})
}

// userInvites collects the pending invites for a user across all organizations.
func (a *API) userInvites(user string) ([]map[string]any, error) {
	out := make([]map[string]any, 0)
	orgs, err := a.store.ListOrgs()
	if err != nil {
		return nil, err
	}
	for _, name := range orgs {
		org, ok, err := a.store.Org(name)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		_, ok, err = org.Get(assocReqColl, inviteID(user, name))
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, map[string]any{"id": inviteID(user, name), "orgname": name})
		}
	}
	return out, nil
}

// respondInvite accepts or rejects an invitation. Only the invited user may
// respond. Accepting associates the user with the org and adds them to its
// "users" group; either response consumes the invite.
//
// So does an accept that is refused, as in erchef (oc_chef_wm_named_user
// from_json): because the user is already in the org (409), or because whoever
// issued the invite has since lost the authority to (403). Kept, the dead
// invite would also stand in the way of a new one.
func (a *API) respondInvite(w http.ResponseWriter, r *http.Request) {
	user, id := r.PathValue("user"), r.PathValue("id")

	// Only the invitee may respond to their own invitation, or the superuser on
	// their behalf (knife org user add does exactly that); any other third
	// party, an org admin included, is forbidden. With no actor the endpoint
	// stays open.
	if actor, ok := actorFromContext(r.Context()); ok && (actor.IsClient || actor.Name != user) && !actor.IsGlobalAdmin {
		writeStringError(w, http.StatusForbidden, "You are not allowed to take this action.")
		return
	}

	// Shared, from finding the invitation through the membership row, so a
	// concurrent delete of the user (which drops its invitations) cannot run
	// in between and leave the row behind (see groupmembers.go). The org's
	// own lock is taken once the invitation names it.
	unlock := a.membership.RLock("")
	defer unlock()
	org, ok, err := a.findInvite(user, id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeStringError(w, http.StatusNotFound, "Cannot find association request: "+id)
		return
	}
	unlockOrg := a.membership.RLockOrg(org.Name())
	defer unlockOrg()
	org = org.As(actorID(r))
	var body struct {
		Response string `json:"response"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if body.Response != "accept" && body.Response != "reject" {
		writeError(w, http.StatusBadRequest, "Param response must be either 'accept' or 'reject'")
		return
	}

	// refuse answers an accept that can never succeed, deleting the invite.
	refuse := func(status int, msg string) {
		if _, _, err := org.Delete(assocReqColl, id); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeStringError(w, status, msg)
	}
	const alreadyMember = "The association already exists."
	if body.Response == "accept" {
		// erchef creates the association first, so this is checked before
		// the inviter's authority.
		if _, ok, err := org.Get(assocColl, user); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		} else if ok {
			refuse(http.StatusConflict, alreadyMember)
			return
		}
		var inv struct {
			Inviter       string `json:"inviter"`
			InviterClient bool   `json:"inviter_client"`
			// Set when the inviter is deleted (voidInvitationsFrom).
			InviterDeleted bool `json:"inviter_deleted"`
		}
		if raw, ok, err := org.Get(assocReqColl, id); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		} else if ok {
			if err := json.Unmarshal(raw, &inv); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
		authorized, err := a.inviterAuthorized(org, inv.Inviter, inv.InviterClient)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !authorized || inv.InviterDeleted {
			refuse(http.StatusForbidden, "This invitation is no longer valid. Please notify an administrator and request to be re-invited to the organization.")
			return
		}
	}

	// Deleting the invite claims it: of two answers, or an answer and a
	// rescind, only one finds it.
	if _, ok, err := org.Delete(assocReqColl, id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	} else if !ok {
		writeStringError(w, http.StatusNotFound, "Cannot find association request: "+id)
		return
	}
	if body.Response == "accept" {
		err := org.Create(assocColl, user, mustEncode(map[string]any{"username": user}))
		if errors.Is(err, store.ErrConflict) {
			writeStringError(w, http.StatusConflict, alreadyMember)
			return
		} else if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if err := addUserToOrgGroup(org, "users", user); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"organization": map[string]any{"name": org.Name()},
	})
}

// inviterAuthorized reports whether the recorded inviter may still bring a
// user into the org. erchef creates the new member's own group as the inviter
// (oc_chef_associations:provision_associated_user), so what counts is create
// on the groups container, checked as for any request: directly, or through a
// group, nested ones included. By default that is the admins group's.
//
// Sending an invitation takes update on the organization instead. An inviter
// who has since lost that but keeps create on the groups container still
// counts, as in erchef; an admin can rescind the invitation.
//
// A global superuser always may. Anyone else must still exist and, for a
// user, still be associated with the org: a name left in an ACL or group
// grants an ex-member nothing here (see orgMembershipGate). An empty inviter
// (created without an authenticated actor) is treated as authorized. A client
// inviter is judged as a client; it never stands in for a user of its name.
func (a *API) inviterAuthorized(org *store.Org, inviter string, client bool) (bool, error) {
	if inviter == "" {
		return true, nil
	}
	if client {
		if _, ok, err := org.Get("clients", inviter); err != nil || !ok {
			return false, err
		}
	} else {
		if _, ok, err := a.store.Global().Get("users", inviter); err != nil || !ok {
			return false, err
		}
		if admin, err := isSuperuser(a.store.Global(), inviter); err != nil || admin {
			return admin, err
		}
		if _, ok, err := org.Get(assocColl, inviter); err != nil || !ok {
			return false, err
		}
	}
	return a.actorAllowed(org, Actor{Name: inviter, IsClient: client}, "containers", "groups", "create")
}

// addUserToOrgGroup adds user to the named org group's user list (creating the
// group if absent), so authorization membership reflects the new member.
func addUserToOrgGroup(org *store.Org, group, user string) error {
	return addMember(org, group, memberUsers, user)
}

// AddUserToOrgGroup adds a global user to an org group, mirroring what
// associateUser does when a user joins via the API. The state loader uses it to
// reproduce that membership for users declared in members.json, which it writes
// straight into the store rather than through the association handler.
func AddUserToOrgGroup(org *store.Org, group, user string) error {
	return addUserToOrgGroup(org, group, user)
}

// findInvite locates the org holding the given invitation id for the user.
func (a *API) findInvite(user, id string) (*store.Org, bool, error) {
	orgs, err := a.store.ListOrgs()
	if err != nil {
		return nil, false, err
	}
	for _, name := range orgs {
		org, ok, err := a.store.Org(name)
		if err != nil {
			return nil, false, err
		}
		if !ok {
			continue
		}
		raw, ok, err := org.Get(assocReqColl, id)
		if err != nil {
			return nil, false, err
		}
		if ok {
			var inv struct {
				Username string `json:"username"`
			}
			if err := json.Unmarshal(raw, &inv); err != nil {
				return nil, false, err
			}
			if inv.Username == user {
				return org, true, nil
			}
		}
	}
	return nil, false, nil
}
