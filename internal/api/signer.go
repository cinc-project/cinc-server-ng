package api

import (
	"context"
	"net/http"
)

// signerCheckKey carries the check of a request's signer on its context.
type signerCheckKey struct{}

// WithSignerCheck returns a copy of ctx carrying current, which reports whether
// the actor that signed the request still holds the key it signed with (and,
// for a superuser, still is one). The authentication layer sets it with
// WithActor.
func WithSignerCheck(ctx context.Context, current func() (bool, error)) context.Context {
	return context.WithValue(ctx, signerCheckKey{}, current)
}

// stillAllowed decides again whether the request may go ahead, from what is
// stored now, and answers it if not: 401 if its signer may no longer sign, and
// otherwise what authorize answers.
//
// Both were decided when the request arrived, and it may have waited since, for
// its turn to generate a key or for a lock. The client decides how long, by how
// much it queues. Without this, requests queued by an admin or a server-admin
// would still hand out keys, or put it back in the group it was removed from,
// after it was demoted; and those of an org since deleted would act on the next
// one of its name. A handler calls it once its slow work is done and it holds
// the lock that orders its write.
//
// It also settles whether a write that creates its object where there is none
// (authzCheck.createIn) takes create on the container or update on the object,
// since another request may have created or deleted the object meanwhile.
func (a *API) stillAllowed(w http.ResponseWriter, r *http.Request) bool {
	return a.signerCurrent(w, r) && a.stillAuthorized(w, r)
}

func (a *API) stillAuthorized(w http.ResponseWriter, r *http.Request) bool {
	// One let in as a validator stays one (Actor.asValidator): its signer check
	// covers a validator, or an org, deleted meanwhile.
	if actor, ok := actorFromContext(r.Context()); !a.enforceACL || !ok || actor.asValidator {
		return true
	}
	was, _ := r.Context().Value(orgResolutionContextKey).(orgResolution)
	// The org is looked up again, and the body has been read.
	again := r.WithContext(context.WithValue(r.Context(), orgResolutionContextKey, orgResolution{}))
	again.Body = nil
	again, ok := a.authorize(w, again)
	if !ok {
		return false
	}
	if was.org != nil && orgMissingWhenAuthorized(again, was.name) {
		writeError(w, http.StatusNotFound, "Cannot find org "+was.name)
		return false
	}
	return true
}

// signerCurrent reports whether the request's signer may still sign, answering
// 401 if not. With no check in the context (authentication disabled, or the API
// used directly) it is always true.
func (a *API) signerCurrent(w http.ResponseWriter, r *http.Request) bool {
	current, ok := signerCheck(r)
	if !ok {
		return true
	}
	held, err := current()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return false
	}
	if !held {
		actor, _ := actorFromContext(r.Context())
		writeError(w, http.StatusUnauthorized, AuthenticationFailedMessage(actor.Name))
		return false
	}
	return true
}

// signerCheck returns the check WithSignerCheck put on r's context, if any.
func signerCheck(r *http.Request) (current func() (bool, error), ok bool) {
	current, ok = r.Context().Value(signerCheckKey{}).(func() (bool, error))
	return current, ok
}

// AuthenticationFailedMessage is the one answer to every request that could not
// be tied to an actor (see authFailed in the server package).
func AuthenticationFailedMessage(name string) string {
	return "Failed to authenticate as '" + name + "'. Ensure that your node_name and client key are correct."
}
