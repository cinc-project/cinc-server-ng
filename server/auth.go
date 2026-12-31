package server

import (
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cinc-project/cinc-server-ng/internal/api"
	"github.com/cinc-project/cinc-server-ng/internal/auth"
	"github.com/cinc-project/cinc-server-ng/internal/chefjson"
	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// authMiddleware verifies the Mixlib signed-header authentication on every
// request (except unauthenticated system paths) before delegating to next.
func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// System paths (e.g. /_status) are unauthenticated.
		if api.SystemPaths[r.URL.Path] {
			next.ServeHTTP(w, r)
			return
		}

		// /_stats takes HTTP Basic credentials instead of a signature, as
		// Chef Infra Server's nginx demands (see stats_auth.go).
		if r.URL.Path == statsPath {
			if !s.statsAuthorized(r) {
				statsUnauthorized(w)
				return
			}
			next.ServeHTTP(w, r)
			return
		}

		// The cookbook file store is exempt from Mixlib signing: in real Chef
		// the sandbox hands back pre-signed bookshelf URLs that
		// knife/chef-client/cinc-client PUT/GET without signing them. cinc-server-ng
		// reproduces that shape, so authorization rides on the URL — the grant
		// the server issued, scoped to this org, checksum, and operation.
		if org, checksum, ok := fileStoreRequest(r); ok {
			if err := auth.VerifyFileStore(s.fileStoreKey, org, checksum,
				fileStoreOp(r.Method), r.URL.Query(), s.opts.Now()); err != nil {
				unauthorized(w, err.Error())
				return
			}
			next.ServeHTTP(w, r)
			return
		}

		// Everything that can be judged from the headers is judged before the
		// body is read, as erchef's malformed_request does: the signing
		// headers, the clock, and the declared size. A request refused here
		// costs no body read at all.
		parsed, err := auth.Parse(r.Header)
		if err != nil {
			unauthorized(w, err.Error())
			return
		}
		if parsed.Version < s.opts.MinSignVersion {
			s.refuseSignVersion(w, r, parsed)
			return
		}
		if err := s.checkSkew(parsed); err != nil {
			unauthorized(w, err.Error())
			return
		}
		limit := s.bodyLimit(r)
		if limit > 0 && r.ContentLength > limit {
			api.WriteTooLarge(w, "JSON", limit)
			return
		}

		// Management-console impersonation: when a request is sourced from the
		// web UI, its signature is made with the webui key (not the actor's own
		// key) and X-Ops-Userid names the user being acted for. Verify against
		// the webui key and run as that user. This mirrors Chef Infra Server's
		// webui-key mechanism, which a console uses to honor each user's ACLs.
		if strings.EqualFold(r.Header.Get("X-Ops-Request-Source"), "web") {
			// As on the signed path below, the body is read and a signature
			// checked whether or not a user answers to the name: see
			// authFailed for why.
			body, ok := readSignedBody(w, r)
			if !ok {
				return
			}
			// Only once the body is in, as below.
			candidates, err := s.resolveAuth(r.URL.EscapedPath(), parsed.UserID)
			if err != nil {
				s.serverError(w, r, err)
				return
			}
			prepared, err := auth.Prepare(r.Method, wirePath(r.URL), body, parsed, r.Header.Get("X-Ops-Server-API-Version"))
			if err != nil {
				s.authFailed(w, r, parsed.UserID, "web UI signature did not verify against the webui key")
				return
			}
			// erchef's select_user_or_webui_key: web requests are user based,
			// so of a same-named user and client the user is the actor
			// (resolveAuth lists it first). erchef takes whichever requestor
			// comes first, so a name only a client can sign with (no user, or
			// a user with no unexpired key, which erchef's keys_by_name leaves
			// out too) would run as the client. A user can rename itself onto
			// a client's name and drop its keys, so that is refused here, with
			// erchef's answer for a requestor it cannot find, after a
			// stand-in verification whose result is ignored.
			if len(candidates) == 0 || candidates[0].actor.IsClient {
				s.verifyAny(prepared, []*rsa.PublicKey{s.standInKey()})
				s.authFailed(w, r, parsed.UserID, "web UI request names no user that can sign")
				return
			}
			webuiPubs, own, err := s.webuiKeys(candidates[0])
			if err != nil {
				s.serverError(w, r, err)
				return
			}
			if len(webuiPubs) == 0 {
				// No webui key is in force (the admin is no longer the
				// superuser), so nothing verifies; the stand-in keeps the
				// work the same as for any other name.
				s.verifyAny(prepared, []*rsa.PublicKey{s.standInKey()})
				s.authFailed(w, r, parsed.UserID, "no webui key is in force")
				return
			}
			matched := s.match(prepared, webuiPubs)
			if matched < 0 {
				s.authFailed(w, r, parsed.UserID, "web UI signature did not verify against the webui key")
				return
			}
			actor := candidates[0].actor
			actor.ViaWebUI = true
			if own {
				actor.KeyName = candidates[0].keyName(matched)
			}
			s.api.RecordSigning("", actor, parsed.Version)
			path, pub := r.URL.EscapedPath(), webuiPubs[matched]
			r = r.WithContext(api.WithSignerCheck(api.WithActor(r.Context(), actor), func() (bool, error) {
				return s.webUIRequestCurrent(path, actor, pub)
			}))
			next.ServeHTTP(w, r)
			return
		}

		// The body is read, and a signature checked, whether or not anyone
		// answers to the name: see authFailed for why.
		body, ok := readSignedBody(w, r)
		if !ok {
			return
		}
		// Every actor answering to the name, with every key it may sign with
		// (its unexpired keys, as the keys API lists them). The actor is the
		// one whose key verifies the signature, as in erchef's
		// verify_request_signature: a user and a client may share a name, and
		// the key, not the name, says which of them signed.
		//
		// They are read only once the body is in. The client decides how long
		// that takes, up to Options.BodyTimeout, and a request held back must
		// not still count as signed by a key revoked, an actor deleted or a
		// superuser demoted meanwhile: it could give its sender a new key.
		candidates, err := s.resolveAuth(r.URL.EscapedPath(), parsed.UserID)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		// The signing string, body hash included, is built once for the
		// request: an actor may hold any number of keys, and trying another
		// costs only its RSA step, never another pass over the body.
		prepared, err := auth.Prepare(r.Method, wirePath(r.URL), body, parsed, r.Header.Get("X-Ops-Server-API-Version"))
		if err != nil {
			unauthorized(w, err.Error())
			return
		}
		if len(candidates) == 0 {
			// A stand-in verification, so that an unknown name costs about
			// what a known one with a bad signature does. Its result is
			// ignored: nobody answers to the name, whatever key signed.
			s.verifyAny(prepared, []*rsa.PublicKey{s.standInKey()})
			s.authFailed(w, r, parsed.UserID, "no such actor, or it has no unexpired key")
			return
		}
		var actor api.Actor
		var signedWith *rsa.PublicKey
		for _, c := range candidates {
			// Chef Infra Server tries each of the requestor's unexpired keys
			// in turn; Match tries each distinct one.
			if i := s.match(prepared, c.pubs); i >= 0 {
				actor, signedWith = c.actor, c.pubs[i]
				actor.KeyName = c.keyName(i)
				break
			}
		}
		if signedWith == nil {
			s.authFailed(w, r, parsed.UserID, "signature did not verify against any of the actor's keys")
			return
		}

		s.api.RecordSigning(orgFromPath(r.URL.EscapedPath()), actor, parsed.Version)

		// Carry the verified actor for the authorization layer (a no-op unless
		// EnforceACL is set).
		path := r.URL.EscapedPath()
		r = r.WithContext(api.WithSignerCheck(api.WithActor(r.Context(), actor), func() (bool, error) {
			c, err := s.currentActor(path, actor)
			return c != nil && holds(c.pubs, signedWith), err
		}))
		next.ServeHTTP(w, r)
	})
}

// currentActor reads actor again, the user or client it is, with the keys it
// may sign with now. It returns nil if the actor can no longer sign, or is no
// longer the superuser it was.
func (s *Server) currentActor(path string, actor api.Actor) (*authCandidate, error) {
	candidates, err := s.resolveAuth(path, actor.Name)
	if err != nil {
		return nil, err
	}
	for _, c := range candidates {
		if c.actor.IsClient == actor.IsClient && (c.actor.IsGlobalAdmin || !actor.IsGlobalAdmin) {
			return &c, nil
		}
	}
	return nil, nil
}

// webUIRequestCurrent reports whether a web-UI request run as actor and signed
// with pub would still be accepted.
func (s *Server) webUIRequestCurrent(path string, actor api.Actor, pub *rsa.PublicKey) (bool, error) {
	c, err := s.currentActor(path, actor)
	if err != nil || c == nil {
		return false, err
	}
	pubs, _, err := s.webuiKeys(*c)
	return holds(pubs, pub), err
}

// holds reports whether pub is one of pubs, by value: a key replaced under the
// same name is another key.
func holds(pubs []*rsa.PublicKey, pub *rsa.PublicKey) bool {
	return slices.ContainsFunc(pubs, func(p *rsa.PublicKey) bool { return p.Equal(pub) })
}

// refuseSignVersion answers a request signed with a version of the protocol
// older than Options.MinSignVersion. It is judged from the headers alone, so
// the answer can say what is wrong without telling which names exist; the name
// in the log is only what the caller claimed.
func (s *Server) refuseSignVersion(w http.ResponseWriter, r *http.Request, parsed *auth.Parsed) {
	s.opts.Logger.Info("signing version refused",
		"claimed_actor", clipForLog(parsed.UserID), "path", clipForLog(r.URL.Path),
		"version", parsed.Version, "minimum", s.opts.MinSignVersion)
	unauthorized(w, fmt.Sprintf("This server does not accept requests signed with version %s of the signing protocol, only %s or later. "+
		"Add this line to client.rb, or to config.rb for knife: authentication_protocol_version '1.3'",
		parsed.Version, s.opts.MinSignVersion))
}

// verifyAny reports whether the prepared request's signature verifies
// against any of pubs.
func (s *Server) verifyAny(prepared *auth.Prepared, pubs []*rsa.PublicKey) bool {
	return s.match(prepared, pubs) >= 0
}

// match returns the index in pubs of the key the prepared request's signature
// verifies against, or -1.
func (s *Server) match(prepared *auth.Prepared, pubs []*rsa.PublicKey) int {
	if s.onVerify != nil {
		s.onVerify()
	}
	return prepared.Match(pubs)
}

// wirePath returns the request path exactly as the client sent it, percent
// escapes included, which is what a Mixlib client signs and what erchef
// verifies. url.URL keeps the received path verbatim in RawPath whenever it
// differs from the default encoding of Path; when RawPath is empty, that
// default encoding is exactly what was received. The decoded u.Path must
// never be verified: many encodings share one decoded path, and the client
// signed only the one it sent.
func wirePath(u *url.URL) string {
	if u.RawPath != "" {
		return u.RawPath
	}
	return u.EscapedPath()
}

// authCandidate is an actor a request may be signed by, with its keys.
type authCandidate struct {
	pubs  []*rsa.PublicKey
	names []string // of the keys in pubs
	actor api.Actor
}

// keyName is the name of the key at index i of c.pubs. The actor may hold that
// key under other names too; the first in order is taken, so the answer does
// not depend on the order the store lists them in.
func (c authCandidate) keyName(i int) string {
	name := c.names[i]
	for j, pub := range c.pubs {
		if c.names[j] < name && pub.Equal(c.pubs[i]) {
			name = c.names[j]
		}
	}
	return name
}

// resolveAuth returns every actor answering to name on this path, each with
// the keys it may sign with: the global user, then (when the request targets
// an org) the org's client of that name. That is erchef's order
// (chef_sql:fetch_actors_by_name sorts users before clients), and it matters
// when one key verifies for both: a client registered with a user's public
// key, which anyone may read, must not capture that user's requests. The actor
// records whether it is an org client and whether a global user is an admin
// (Chef's pivotal superuser, which bypasses ACLs).
//
// A client is looked up first so that the common case, a node signing as its
// client with no user of its name, reads one record as it always has: the
// user is skipped only when s.users says no user has the name.
func (s *Server) resolveAuth(path, name string) ([]authCandidate, error) {
	if len(name) > store.MaxKeyBytes {
		return nil, nil // no actor can have it, so do not trouble the store
	}
	var client *authCandidate
	if org := orgFromPath(path); org != "" {
		o, found, err := s.store.Org(org)
		if err != nil {
			return nil, err
		}
		if found {
			pubs, names, _, ok, err := s.parseActorRecord(o, "clients", name)
			if err != nil {
				return nil, err
			}
			if ok {
				client = &authCandidate{pubs, names, api.Actor{Name: name, IsClient: true}}
			}
		}
	}
	var out []authCandidate
	if client == nil || s.users.has(name) {
		pubs, names, admin, ok, err := s.parseActorRecord(s.store.Global(), "users", name)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, authCandidate{pubs, names, api.Actor{Name: name, IsGlobalAdmin: admin}})
		}
	}
	if client != nil {
		out = append(out, *client)
	}
	return out, nil
}

// webuiKeys returns the keys a web-UI request (X-Ops-Request-Source: web) may
// be signed with. A configured WebUIKey is the only one. Without it, the webui
// key is the bootstrap admin's: every key the admin user may sign with now
// (its unexpired keys, as resolveAuth reads them), and none once the user no
// longer carries the superuser flag. Reading them per request, rather than
// fixing the bootstrap key at startup, is what makes a key the admin rotates
// away, deletes or lets expire stop impersonating users, and lets a console
// moved to the admin's new key keep working. A request made as the admin
// itself reuses the keys already read for it, which own reports: the keys
// returned are then actor.pubs.
func (s *Server) webuiKeys(actor authCandidate) (pubs []*rsa.PublicKey, own bool, err error) {
	if s.webuiPub != nil {
		return []*rsa.PublicKey{s.webuiPub}, false, nil
	}
	if !actor.actor.IsClient && actor.actor.Name == s.opts.AdminName {
		if !actor.actor.IsGlobalAdmin {
			return nil, false, nil
		}
		return actor.pubs, true, nil
	}
	pubs, _, admin, ok, err := s.parseActorRecord(s.store.Global(), "users", s.opts.AdminName)
	if err != nil || !ok || !admin {
		return nil, false, err
	}
	return pubs, false, nil
}

// standInKey is the key an unknown actor's signature is checked against, for
// timing only (see authFailed): the configured webui key, else the admin's
// bootstrap key.
func (s *Server) standInKey() *rsa.PublicKey {
	if s.webuiPub != nil {
		return s.webuiPub
	}
	return s.adminPub
}

// parseWebUIKey accepts a PEM-encoded RSA public or private key and returns the
// public key used to verify web-sourced (management-console) requests.
func parseWebUIKey(pemBytes []byte) (*rsa.PublicKey, error) {
	if pub, err := auth.ParsePublicKey(pemBytes); err == nil {
		return pub, nil
	}
	priv, err := auth.ParsePrivateKey(pemBytes)
	if err != nil {
		return nil, err
	}
	return &priv.PublicKey, nil
}

// parseActorRecord reads an actor record from a store collection and returns
// the RSA public keys it may currently sign with (api.SigningKeys: its
// unexpired keys, parsed through the server's key cache to avoid re-parsing
// PEM/x509 on every request), the keys' names, and its admin flag. ok is false when the actor
// does not exist or has no usable key. The record is read copy-free since it
// is only unmarshalled here.
func (s *Server) parseActorRecord(org *store.Org, collection, name string) (pubs []*rsa.PublicKey, names []string, admin, ok bool, err error) {
	raw, found, err := org.View(collection, name)
	if err != nil {
		return nil, nil, false, false, err
	}
	if !found {
		return nil, nil, false, false, nil
	}
	// Read each member by its exact name, never by struct-tag decoding:
	// encoding/json matches names case-insensitively, so a record holding
	// "Admin" or "PUBLIC_KEY" (ordinary profile data an actor may write into
	// its own record) would otherwise be read as the superuser flag or a key.
	rec, err := chefjson.DecodeObject(raw)
	if err != nil {
		return nil, nil, false, false, nil
	}
	publicKey, _ := rec["public_key"].(string)
	admin = rec["admin"] == true
	keys, err := api.SigningKeys(org, collection, name, publicKey, s.opts.Now())
	if err != nil {
		return nil, nil, false, false, err
	}
	for _, k := range keys {
		if key, err := s.keyCache.Parse(k.PublicKey); err == nil {
			pubs, names = append(pubs, key), append(names, k.Name)
		}
	}
	if len(pubs) == 0 {
		return nil, nil, false, false, nil
	}
	return pubs, names, admin, true, nil
}

// checkSkew rejects timestamps outside the allowed clock-skew window, with
// erchef's text (chef_wm_malformed, bad_clock), by which chef-client tells its
// user the clock is wrong. It is judged from the headers alone, for any name.
func (s *Server) checkSkew(parsed *auth.Parsed) error {
	ts, err := time.Parse(time.RFC3339, parsed.Timestamp)
	if err != nil {
		return skewError{"invalid X-Ops-Timestamp"}
	}
	delta := math.Abs(s.opts.Now().Sub(ts).Seconds())
	if delta > float64(s.opts.SkewSeconds) {
		return skewError{"Failed to authenticate as " + parsed.UserID + ". Synchronize the clock on your host."}
	}
	return nil
}

type skewError struct{ msg string }

func (e skewError) Error() string { return e.msg }

// authFailed refuses a request whose signature could not be tied to an actor.
//
// Every such failure answers with one message, erchef's for a requestor it
// cannot find, whether the name is unknown, names an actor whose keys have all
// expired, names a client on a web-UI request, or names a real actor whose key
// did not verify. erchef says "Invalid signature for user or client" in the
// last case, which tells anyone who can reach the server, without any
// credential, which user and client names exist. cinc-server-ng deliberately
// differs from erchef here (differential/known.go). The message echoes only
// the name the caller sent; the specific reason goes to the server's log.
//
// Timing: an unknown name still has its body read and one signature checked
// (against the webui key, standing in), so it does about the work of a known
// name with one key. The same holds on the web-UI path for a name no user
// holds (or only a client does). What remains is small: the store reads differ, and a
// known actor with several keys has each of them tried.
func (s *Server) authFailed(w http.ResponseWriter, r *http.Request, name, reason string) {
	s.opts.Logger.Info("authentication failed",
		"actor", clipForLog(name), "method", clipForLog(r.Method), "path", clipForLog(r.URL.Path), "reason", reason)
	unauthorized(w, api.AuthenticationFailedMessage(name))
}

// maxLoggedValue is how many bytes of a value the caller chose go in the log.
const maxLoggedValue = 256

// clipForLog shortens s to maxLoggedValue bytes, at a character boundary. A
// request that fails to authenticate costs its sender nothing, so what it puts
// in the log is bounded.
func clipForLog(s string) string {
	if len(s) <= maxLoggedValue {
		return s
	}
	n := maxLoggedValue
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "..."
}

func unauthorized(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": []string{msg}})
}

// serverError reports a backend failure (e.g. a store read error during auth
// resolution) as a JSON 500, so a storage fault is never silently treated as an
// authentication failure. The caller is not yet authenticated, and the cause is
// only logged, as the api package does for its own.
func (s *Server) serverError(w http.ResponseWriter, r *http.Request, err error) {
	s.opts.Logger.Error("internal server error", "method", clipForLog(r.Method), "path", clipForLog(r.URL.Path), "error", err)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusInternalServerError)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": []string{"internal service error"}})
}

// readSignedBody reads a signed request's body, which the outer limitBody
// caps, and hands it on buffered. A body that runs past the cap (one sent
// chunked, or longer than it declared) is refused as erchef refuses it.
func readSignedBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := api.ReadBody(r.Body, r.ContentLength)
	if err != nil {
		if tooBig, ok := errors.AsType[*http.MaxBytesError](err); ok {
			api.WriteTooLarge(w, "JSON", tooBig.Limit)
			return nil, false
		}
		unauthorized(w, "could not read request body")
		return nil, false
	}
	r.Body = api.BufferBody(body)
	return body, true
}

// bodyLimit is the most of r's body the server reads: the cookbook file
// store's cap for a file upload, the API cap for everything else. Zero or less
// means no cap. Whether r is a file upload is fileStoreRequest's answer, the
// same one that exempts it from signing, so a request held to the file
// store's cap is always one that must carry a file-store grant.
func (s *Server) bodyLimit(r *http.Request) int64 {
	if _, _, ok := fileStoreRequest(r); ok {
		return s.opts.MaxFileStoreBytes
	}
	return s.opts.MaxBodyBytes
}

// limitBody caps every request body, on every path, at bodyLimit, so that no
// layer (auth, or a handler on an auth-exempt path) can read more than that
// into memory. Reading past the cap fails with *http.MaxBytesError. It also
// puts the body on Options.BodyTimeout's clock, ahead of authentication: an
// API body must arrive whole within it, a file-store upload must not stall
// for longer than it.
func (s *Server) limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _, fileStore := fileStoreRequest(r)
		withBodyDeadline(w, r, s.opts.BodyTimeout, fileStore)
		if limit := s.bodyLimit(r); limit > 0 && r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, limit)
		}
		next.ServeHTTP(w, r)
	})
}

// enforceBodySize refuses, with erchef's 413, a body that authMiddleware has
// not already read: every body when authentication is off, and file-store
// uploads, which carry a pre-signed URL instead of a signature. A body
// declared over the cap is refused unread; any other API body is read here,
// under the cap, so that one running past it is a 413 rather than whatever
// its handler makes of a failed read. A file-store body is left to stream to
// its handler, which reports an overrun itself. The system endpoints and
// /_stats take no body, so one sent to them is never read.
func (s *Server) enforceBodySize(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit := s.bodyLimit(r)
		if limit <= 0 || r.Body == nil || r.Body == http.NoBody || api.IsBuffered(r.Body) ||
			api.SystemPaths[r.URL.Path] || r.URL.Path == statsPath {
			next.ServeHTTP(w, r)
			return
		}
		_, _, fileStore := fileStoreRequest(r)
		if r.ContentLength > limit {
			what := "JSON"
			if fileStore {
				what = "File"
			}
			api.WriteTooLarge(w, what, limit)
			return
		}
		if fileStore {
			next.ServeHTTP(w, r)
			return
		}
		body, err := api.ReadBody(r.Body, r.ContentLength)
		if err != nil {
			if tooBig, ok := errors.AsType[*http.MaxBytesError](err); ok {
				api.WriteTooLarge(w, "JSON", tooBig.Limit)
				return
			}
			writeBadRequest(w, "could not read request body")
			return
		}
		r.Body = api.BufferBody(body)
		next.ServeHTTP(w, r)
	})
}

// writeBadRequest reports a request the server could not take in as a JSON 400.
func writeBadRequest(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": []string{msg}})
}

// fileStoreRequest reports whether r is a cookbook file-store transfer, judged
// from its escaped path as the router routes it. It is the one decision behind
// both the exemption from signing and the body cap: a path that only decodes
// to the file store's shape (file_store%2Fx) is neither exempt nor given the
// file store's cap.
func fileStoreRequest(r *http.Request) (org, checksum string, ok bool) {
	return fileStorePath(r.URL.EscapedPath())
}

// fileStorePath reports whether path addresses the cookbook file store
// (/organizations/{org}/file_store/{checksum}, escaped and split as the router
// splits it), returning the org and checksum a pre-signed grant must cover.
func fileStorePath(path string) (org, checksum string, ok bool) {
	parts := api.PathSegments(path)
	if len(parts) != 4 || parts[0] != "organizations" || parts[2] != "file_store" {
		return "", "", false
	}
	return parts[1], parts[3], true
}

// fileStoreOp names the grant a request needs: an upload grant must not be
// replayable as a download, or the reverse.
func fileStoreOp(method string) string {
	if method == http.MethodPut || method == http.MethodPost {
		return auth.FileStorePut
	}
	return auth.FileStoreGet
}

// orgFromPath extracts the organization name from an escaped
// "/organizations/{org}/..." request path, split as the router splits it, or
// "" if the path is not org-scoped.
func orgFromPath(path string) string {
	parts := api.PathSegments(path)
	if len(parts) < 2 || parts[0] != "organizations" {
		return ""
	}
	return parts[1]
}
