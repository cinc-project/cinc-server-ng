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

// signerCurrent reports whether the request's signer may still sign, answering
// 401 if not. A handler that hands out or stores a credential calls it once
// its slow work is done and its locks are held: a request can wait a long time
// for its turn to generate a key, longer the more its sender queues, and one
// signed with a key revoked meanwhile must not leave its holder with a new one.
//
// With no check in the context (authentication disabled, or the API used
// directly) it is always true.
func (a *API) signerCurrent(w http.ResponseWriter, r *http.Request) bool {
	current, ok := r.Context().Value(signerCheckKey{}).(func() (bool, error))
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

// AuthenticationFailedMessage is the one answer to every request that could not
// be tied to an actor (see authFailed in the server package).
func AuthenticationFailedMessage(name string) string {
	return "Failed to authenticate as '" + name + "'. Ensure that your node_name and client key are correct."
}
