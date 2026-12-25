package api

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// ctxKey is the private type for context keys set by this package.
type ctxKey int

const actorContextKey ctxKey = iota

// WithActor returns a copy of ctx carrying the authenticated actor, for the
// authorization layer to read. The authentication middleware sets this once a
// request's signature verifies.
func WithActor(ctx context.Context, a Actor) context.Context {
	return context.WithValue(ctx, actorContextKey, a)
}

// actorFromContext returns the actor stored in ctx, if any.
func actorFromContext(ctx context.Context) (Actor, bool) {
	a, ok := ctx.Value(actorContextKey).(Actor)
	return a, ok
}

// authzMiddleware enforces object ACLs and group membership on each request. It
// is only installed when enforcement is enabled.
func (a *API) authzMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r, ok := a.authorize(w, r)
		if ok {
			if a.afterAuthorize != nil {
				a.afterAuthorize(r)
			}
			next.ServeHTTP(w, r)
		}
	})
}

// authorize reports whether the request may proceed. When it denies the request
// it writes the response (404 for a missing object, 403 for a permission
// failure) and returns false. The ordering is authentication (already done) →
// existence → authorization, so a missing object reports 404 rather than
// leaking 403 to an actor that also lacks permission.
func (a *API) authorize(w http.ResponseWriter, r *http.Request) (*http.Request, bool) {
	actor, ok := actorFromContext(r.Context())
	if !ok {
		// No actor: an authentication-exempt path (the file store, _status).
		return r, true
	}
	if actor.IsGlobalAdmin {
		return r, true // pivotal-style superuser bypasses ACLs
	}
	// A user outside the org is refused before any ACL is read, on every org
	// route (see org_membership_gate.go).
	r, ok = a.orgMembershipGate(w, r, actor)
	if !ok {
		return r, false
	}
	// A request no route matches gets the router's 404 or 405, as webmachine
	// decides both before is_authorized. Classifying it anyway would run an
	// existence check for a request that is never served and answer 404 or
	// 403 depending on whether the object is there: an oracle for anyone the
	// membership gate (which also lets unrouted requests through) did not
	// stop.
	if !a.routeMatched(r) {
		return r, true
	}
	check, ok := classifyRequest(r.Method, r.URL.EscapedPath())
	if !ok {
		// Nothing classified this request. For a read that means the route
		// carries no ACL restriction; for one that changes state it means
		// nobody decided, and deciding by default in the caller's favour is
		// what produced this file's history.
		if a.refuseUnclassifiedWrite(r) {
			writeError(w, http.StatusForbidden, "missing permission")
			return r, false
		}
		return r, true
	}
	// A user may always act on its own global record (self-service); the global
	// admin already returned above, so anyone else hits the superuser gate.
	if check.allowSelf != "" && !actor.IsClient && actor.Name == check.allowSelf {
		return r, true
	}
	if ok, err := a.serverAdminAllowed(actor, check); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return r, false
	} else if ok {
		return r, true
	}
	if check.superuserOnly {
		writeError(w, http.StatusForbidden, "missing "+check.perm+" permission")
		return r, false
	}
	// Global checks (the user collection and user ACLs) evaluate against the
	// global space; org-scoped checks resolve the org from the path.
	org := a.global(r)
	if !check.global {
		// classifyRequest only succeeds for org-scoped paths, so parts[1] is the org.
		// The membership gate's lookup when it made one, so the gate, this
		// check and the handler all judge one answer (org_resolution.go).
		var err error
		r, org, ok, err = a.lookupOrg(r, PathSegments(r.URL.EscapedPath())[1])
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return r, false
		}
		if !ok {
			// Unknown org: the handler answers 404 from the recorded lookup.
			return r, true
		}
	}
	if check.existColl != "" {
		scope := org
		if check.existGlobal {
			scope = a.global(r)
		}
		raw, ok, err := scope.View(check.existColl, check.existKey)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return r, false
		}
		if !ok {
			if refuseMalformedUpdate(w, r, check.existColl, check.existKey) {
				return r, false
			}
			writeError(w, http.StatusNotFound, check.existMsg)
			return r, false
		}
		// Hand the bytes forward so a read handler need not fetch them again.
		r = withPreread(r, scope.Name(), check.existColl, check.existKey, raw)
	}
	for _, e := range check.alsoExist {
		ok, err := aclObjectExists(org, e.typ, e.name)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return r, false
		}
		if !ok {
			writeError(w, http.StatusNotFound, e.msg)
			return r, false
		}
	}
	if check.aclEndpoint {
		ok, err := aclObjectExists(org, check.aclType, check.aclName)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return r, false
		}
		if !ok {
			writeError(w, http.StatusNotFound, aclNotFoundMessage(check.aclType, check.aclName))
			return r, false
		}
	}
	if check.memberOf != "" {
		groups, err := a.actorGroups(org, actor)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return r, false
		}
		if !groups[check.memberOf] {
			writeError(w, http.StatusForbidden, "Requestor not found to be a member of group "+check.memberOf+
				" which is necessary for "+check.perm+" access for this request.")
			return r, false
		}
		return r, true
	}
	// A validator registers clients by its flag, whatever the clients
	// container's ACL says: erchef makes that one create as the authz superuser
	// (oc_chef_wm_base:create_in_container). createActor refuses it another
	// validator.
	if actor.IsClient && check.aclType == "containers" && check.aclName == "clients" && check.perm == "create" {
		validator, err := isValidatorClient(org, actor.Name)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return r, false
		}
		if validator {
			actor.asValidator = true
			return r.WithContext(WithActor(r.Context(), actor)), true
		}
	}
	for c := check; c != nil; c = c.also {
		typ, name, perm, err := effectivePerm(org, c)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return r, false
		}
		allowed, err := a.actorAllowed(org, actor, typ, name, perm)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return r, false
		}
		if !allowed {
			writeError(w, http.StatusForbidden, "missing "+perm+" permission")
			return r, false
		}
	}
	return r, true
}

// authzCheck describes the authorization a request must pass: holding perm on
// the object identified by aclType/aclName. When existColl is non-empty the
// object's existence is verified first (returning a 404 with existMsg if it is
// missing) so that, per Chef, a missing object reports 404 rather than leaking
// 403 to an actor that lacks permission.
type authzCheck struct {
	aclType, aclName, perm        string
	existColl, existKey, existMsg string
	// existGlobal looks existColl up in the global space, for an org route
	// about a user, rather than in the org.
	existGlobal bool
	// memberOf is erchef's member_of: the request needs its actor to be in
	// this group of the org, directly or through nested groups, and no ACL is
	// consulted. perm names the operation only for the error message.
	memberOf string
	// global evaluates the ACL against the global space (users and their ACLs)
	// rather than an org resolved from the path.
	global bool
	// superuserOnly denies everyone but the global admin (who already bypassed
	// authorization). It gates the global users collection, where perm names
	// the operation only for the error message.
	superuserOnly bool
	// allowSelf names the user permitted to act on its own global record; when
	// it matches the actor the request is allowed before the superuser gate.
	allowSelf string
	// serverAdmins extends the check to members of the global server-admins
	// group (see server_admins.go), unless serverAdminTarget names a
	// superuser: erchef grants the group the users container, not the
	// superuser's own ACL.
	serverAdmins      bool
	serverAdminTarget string
	// aclEndpoint marks a request for the _acl of the aclType/aclName object,
	// which must exist before its ACL is authorized (a 404, not a 403). The
	// object's storage varies by type, so aclObjectExists checks it rather than
	// existColl.
	aclEndpoint bool
	// createIn is erchef's create_in_container: when the aclType/aclName
	// object doesn't exist yet, the request needs create on this container
	// rather than perm on the object. It is how a container's ACL decides who
	// may make a new cookbook, cookbook artifact, policy or policy group.
	createIn string
	// versionKey narrows createIn's existence test to one version, the
	// "<name>/<version>" key in the aclType collection: every new cookbook
	// artifact identifier is a creation, even of a name that has others.
	versionKey string
	// also is a further check the request must pass as well: erchef checks a
	// push to a policy group on both the policy and the group.
	also *authzCheck
	// alsoExist are further objects that must exist, in order, after
	// existColl and before any permission is checked: a missing one is a 404
	// with its msg.
	alsoExist []existence
}

// existence names an object (in aclObjectExists terms) that a request needs,
// and the 404 message to give when it is missing.
type existence struct{ typ, name, msg string }

// effectivePerm is the ACL and permission a check is decided on: the object's,
// or, for a createIn check on an object that doesn't exist yet, create on the
// container.
func effectivePerm(org *store.Org, c *authzCheck) (typ, name, perm string, err error) {
	if c.createIn == "" {
		return c.aclType, c.aclName, c.perm, nil
	}
	var exists bool
	if c.versionKey != "" {
		_, exists, err = org.Get(c.aclType, c.aclName+"/"+c.versionKey)
	} else {
		exists, err = aclObjectExists(org, c.aclType, c.aclName)
	}
	if err != nil || exists {
		return c.aclType, c.aclName, c.perm, err
	}
	return "containers", c.createIn, "create", nil
}

// enforceSegs are the generic object collections whose container ACL governs
// list/create and whose per-object ACL governs item operations.
var enforceSegs = map[string]bool{
	"nodes": true, "roles": true, "environments": true, "clients": true,
	"groups": true, "containers": true, "policies": true, "policy_groups": true,
}

// existenceSegs are the subset of enforceSegs stored one-key-per-object under a
// collection named after the segment, so the middleware can check existence
// (and report Chef's 404) before authorization.
var existenceSegs = map[string]bool{
	"nodes": true, "roles": true, "environments": true,
	"clients": true, "groups": true, "containers": true,
}

// PathSegments splits an escaped request path (r.URL.EscapedPath()) into its
// segments the way http.ServeMux does when it routes: on the escaped "/" only,
// then unescaping each segment (one that isn't valid escaping stays as sent).
// So "/nodes/sec%2Fret" is two segments, the second "sec/ret", exactly the
// {name} the node handler is given. Anything that decides authorization or
// authentication from the path must split it this way: splitting the decoded
// r.URL.Path instead reads that request as "/nodes/sec/ret", a route that
// doesn't exist, and the decision is made about a different request from the
// one that is then served.
func PathSegments(escapedPath string) []string {
	parts := strings.Split(strings.Trim(escapedPath, "/"), "/")
	for i, p := range parts {
		if u, err := url.PathUnescape(p); err == nil {
			parts[i] = u
		}
	}
	return parts
}

// classifyRequest maps a request to the authorization it requires, or reports
// ok=false for requests that carry no ACL restriction (search, the authenticate
// endpoints, file-store transfers, and server-global
// routes), which are allowed through unchanged. path is the escaped request
// path, split as the router splits it (PathSegments).
func classifyRequest(method, path string) (*authzCheck, bool) {
	parts := PathSegments(path)
	if len(parts) >= 1 && parts[0] == "users" {
		return classifyUsers(method, parts[1:])
	}
	// cinc-server-ng's own server administration (/_cinc/...), which has no
	// Chef route to mirror, is the superuser's alone, reads included: the
	// server-admins list names who can manage every account.
	if len(parts) >= 1 && parts[0] == "_cinc" {
		perm, ok := itemPerm(method)
		if !ok {
			perm = "update"
		}
		return &authzCheck{superuserOnly: true, perm: perm}, true
	}
	// Provisioning an organization is a server-level operation: the superuser
	// and, as a cinc-server-ng extension, members of server-admins. On Chef
	// Infra Server only the superuser may; here a server-admin may too, so a
	// human operator can stand up an org without holding pivotal's key (the
	// handler makes such a creator an admin of the org, see
	// createOrganization). Listing every org is held to the same actors: on
	// Chef Infra Server it needs read on the global organizations container,
	// which only the superuser holds, and the list names every tenant on the
	// server. Any user learns its own orgs from /users/{name}/organizations.
	if len(parts) == 1 && parts[0] == "organizations" {
		switch method {
		case http.MethodPost:
			return &authzCheck{superuserOnly: true, perm: "create", serverAdmins: true}, true
		case http.MethodGet, http.MethodHead:
			return &authzCheck{superuserOnly: true, perm: "read", serverAdmins: true}, true
		}
		return nil, false
	}
	if len(parts) < 2 || parts[0] != "organizations" || parts[1] == "" {
		return nil, false // not an org-scoped path
	}
	org, rest := parts[1], parts[2:]
	read := method == http.MethodGet || method == http.MethodHead

	// ACL endpoints (/.../_acl[/{perm}]) require grant on the target object.
	// The org's own ACL is at /organizations/{org}/organizations/_acl, erchef's
	// path.
	if typ, name, ok := aclRouteTarget(rest); ok {
		if typ == "organizations" {
			return &authzCheck{aclType: "organizations", aclName: org, perm: "grant"}, true
		}
		return &authzCheck{aclType: typ, aclName: name, perm: "grant", aclEndpoint: true}, true
	}

	if len(rest) == 0 { // /organizations/{org}
		perm, ok := itemPerm(method)
		if !ok {
			return nil, false
		}
		// Updating or destroying an organization is a server-level operation,
		// like provisioning one: DELETE drops every object and blob the org
		// holds, so not even an org admin (who holds update and delete in the
		// org's ACL) may do it. Reading its metadata stays governed by the
		// org's ACL (erchef's policy, see orgACL), which is what lets a member
		// see the org it belongs to.
		if method == http.MethodPut || method == http.MethodDelete {
			return &authzCheck{superuserOnly: true, perm: perm}, true
		}
		return &authzCheck{aclType: "organizations", aclName: org, perm: perm}, true
	}

	switch seg := rest[0]; {
	case read && (seg == "clients" || seg == "users") && (len(rest) == 3 || len(rest) == 4) && rest[2] == "keys":
		return classifyOrgKeyRead(seg, rest[1]), true
	case seg == "data":
		return classifyDataBag(method, rest, read)
	case seg == "cookbooks" || seg == "cookbook_artifacts":
		return classifyCookbook(method, seg, rest, read)
	case seg == "users" || seg == "association_requests":
		return classifyOrgMembership(method, org, rest)
	case seg == "universe" && len(rest) == 1 && read:
		// chef_wm_universe: read on the cookbooks container.
		return &authzCheck{aclType: "containers", aclName: "cookbooks", perm: "read"}, true
	case seg == "sandboxes":
		return classifySandbox(method, rest)
	case seg == "_cinc" && len(rest) == 2 && rest[1] == "signing" && read:
		// cinc-server-ng's own (listSigning). It names the org's clients and
		// its users, so it takes what GET /clients and GET /users do.
		return &authzCheck{aclType: "containers", aclName: "clients", perm: "read",
			also: &authzCheck{aclType: "organizations", aclName: org, perm: "read"}}, true
	case enforceSegs[seg]:
		return classifyGeneric(method, seg, rest, read)
	}
	return nil, false
}

// aclRouteTarget reports whether rest (the path after /organizations/{org})
// has the shape of a registered ACL route (registerACLRoutes) and, if so, the
// type and name of the object whose ACL it addresses ("organizations" for the
// org's own). "_acl" counts only where those routes put it: anywhere else it
// is an ordinary segment, such as the name of a node, data bag or cookbook
// called "_acl", and the request is classified as the route it matches. A
// type without ACL routes is never an ACL endpoint, so a path segment is
// never looked up as an arbitrary store collection.
func aclRouteTarget(rest []string) (typ, name string, ok bool) {
	if (len(rest) == 2 || len(rest) == 3) && rest[0] == "organizations" && rest[1] == "_acl" {
		return "organizations", "", true
	}
	if (len(rest) == 3 || len(rest) == 4) && rest[2] == "_acl" && slices.Contains(aclObjectTypes, rest[0]) {
		return rest[0], rest[1], true
	}
	return "", "", false
}

// classifySandbox gates the cookbook-upload handshake. The file is stored
// when it is uploaded, before any cookbook write, so the sandbox that issues
// the upload URL must be authorized itself. erchef treats announcing
// (POST /sandboxes, {create_in_container, sandbox} in chef_wm_sandboxes) and
// committing (PUT /sandboxes/<id>, {container, sandbox, create} in
// chef_wm_named_sandbox) as two halves of one operation and checks create on
// the sandboxes container for both. The default container ACL grants that to
// admins and users only, so no client, the validator included, can upload.
func classifySandbox(method string, rest []string) (*authzCheck, bool) {
	if (method == http.MethodPost && len(rest) == 1) || (method == http.MethodPut && len(rest) == 2) {
		return &authzCheck{aclType: "containers", aclName: "sandboxes", perm: "create"}, true
	}
	return nil, false
}

// classifyOrgMembership gates the org-membership routes:
// /organizations/{org}/users[/{user}] and the invitations that lead to them,
// /organizations/{org}/association_requests[/{id}], the way erchef does
// (oc_chef_wm_org_associations, oc_chef_wm_org_invites):
//
//   - Force-associating a user without an invitation is superuser-only. Not
//     even an org admin may do it.
//   - Removing a member, inviting, and rescinding an invitation need update on
//     the organization, which Chef's org policy gives the admins group only
//     (see fallbackACL). A user may always remove themself.
//   - Listing members and invitations, and reading a member, need read on the
//     organization, which the policy gives admins and users. For one member
//     erchef also asks for read on that user, which every member holds through
//     a per-org group it adds to the user's ACL; users' ACLs here govern
//     nothing but themselves, so that is not checked.
//
// Any other write to these paths is held to update on the organization too,
// rather than left unclassified.
func classifyOrgMembership(method, org string, rest []string) (*authzCheck, bool) {
	read := method == http.MethodGet || method == http.MethodHead
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodDelete:
	default:
		return nil, false
	}
	if len(rest) > 2 {
		return nil, false // only a user's keys are nested here, and only to read
	}
	if rest[0] == "users" && len(rest) == 1 && method == http.MethodPost {
		return &authzCheck{superuserOnly: true, perm: "create"}, true
	}
	c := &authzCheck{aclType: "organizations", aclName: org, perm: "update"}
	if read {
		c.perm = "read"
	}
	if rest[0] == "users" && len(rest) == 2 && (read || method == http.MethodDelete) {
		user := rest[1]
		if !read {
			c.allowSelf = user
		}
		// A membership that does not exist is a 404 before it is a 403.
		c.existColl, c.existKey = assocColl, user
		c.existMsg = "Cannot find user " + user + " in organization " + org
	}
	return c, true
}

// classifyOrgKeyRead gates reading the keys of an actor through an org:
// /organizations/{org}/clients/{name}/keys[/{key}] and
// /organizations/{org}/users/{name}/keys[/{key}]. erchef does not consult the
// actor's own ACL for these: the requestor must be in the org's
// public_key_read_access group (oc_chef_wm_keys:auth_info/3), which by default
// nests the users and clients groups, so that anyone in the org may encrypt to
// anyone else in it. It holds for an actor's own keys too. Changing a client's
// keys is update on the client (classifySubResource).
//
// A user is looked up on the whole server, as in erchef, not among the org's
// members.
func classifyOrgKeyRead(segment, name string) *authzCheck {
	return &authzCheck{memberOf: publicKeyReadersGroup, perm: "read",
		existColl: segment, existKey: name, existMsg: notFoundMessage(segment, name),
		existGlobal: segment == "users"}
}

// classifyUsers handles the global /users routes (rest is the path after
// "users"). The collection and operations on a user are superuser-only — though
// a user may act on its own record — while a user's _acl is governed by the
// grant permission on that user object in the global space. User key
// sub-endpoints carry no ACL restriction and fall through to allow-through.
func classifyUsers(method string, rest []string) (*authzCheck, bool) {
	switch len(rest) {
	case 0: // /users
		switch method {
		case http.MethodGet, http.MethodHead:
			return &authzCheck{superuserOnly: true, perm: "read", serverAdmins: true}, true
		case http.MethodPost:
			return &authzCheck{superuserOnly: true, perm: "create", serverAdmins: true}, true
		}
		return nil, false
	case 1: // /users/{name}
		name := rest[0]
		switch method {
		case http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete:
			perm := map[string]string{http.MethodGet: "read", http.MethodHead: "read", http.MethodPut: "update", http.MethodDelete: "delete"}[method]
			return &authzCheck{superuserOnly: true, perm: perm, allowSelf: name,
				serverAdmins: true, serverAdminTarget: name}, true
		}
		return nil, false
	}
	// /users/{name}/_acl[/{perm}] — grant on the user object (global space).
	// A user holds it on itself: bifrost puts a new actor in its own ACL with
	// every permission. That is the self rule here, as for the rest of its
	// record, rather than an entry in the stored ACL, so it needs no upgrade
	// of older stores and an edit to the ACL can't take it away.
	if rest[1] == "_acl" {
		return &authzCheck{global: true, aclType: "users", aclName: rest[0], perm: "grant", aclEndpoint: true, allowSelf: rest[0]}, true
	}
	// /users/{name}/organizations — erchef serves it from the named-user
	// resource with the same check as GET /users/{name}, so which orgs a user
	// belongs to is the user's (and the superuser's) to read.
	if rest[1] == "organizations" && len(rest) == 2 {
		if method != http.MethodGet && method != http.MethodHead {
			return nil, false
		}
		return &authzCheck{superuserOnly: true, perm: "read", allowSelf: rest[0],
			serverAdmins: true, serverAdminTarget: rest[0]}, true
	}
	// /users/{name}/keys[/{key}] — a user's public_key is the credential the
	// auth layer verifies against, so rewriting it is an account takeover.
	// Gated like the user record itself: superuser-only, except that a user may
	// always rotate its own keys.
	if rest[1] == "keys" {
		perm, ok := userKeyPerm(method)
		if !ok {
			return nil, false
		}
		return &authzCheck{superuserOnly: true, perm: perm, allowSelf: rest[0],
			serverAdmins: true, serverAdminTarget: rest[0]}, true
	}
	return nil, false
}

// userKeyPerm names the operation a method performs on a user's key set. The
// permission is only used for the denial message (the check is superuser-only),
// but naming it accurately keeps that message truthful.
func userKeyPerm(method string) (string, bool) {
	if method == http.MethodPost {
		return "create", true
	}
	return itemPerm(method)
}

// classifyGeneric handles the standard object collections (container ACL for
// list/create, object ACL for item operations).
func classifyGeneric(method, seg string, rest []string, read bool) (*authzCheck, bool) {
	switch len(rest) {
	case 1:
		switch {
		case read:
			return &authzCheck{aclType: "containers", aclName: seg, perm: "read"}, true
		case method == http.MethodPost:
			return &authzCheck{aclType: "containers", aclName: seg, perm: "create"}, true
		}
	case 2:
		name := rest[1]
		perm, ok := itemPerm(method)
		if !ok {
			return nil, false
		}
		// A default container holds the ACL every create in the org is
		// checked against, and deleting it drops that ACL. erchef lets anyone
		// with delete on it do so (the org policy gives the users group delete
		// on clients, nodes, cookbooks and more), which breaks the org; here
		// only the superuser may.
		if seg == "containers" && method == http.MethodDelete && slices.Contains(defaultContainers, name) {
			return &authzCheck{superuserOnly: true, perm: perm}, true
		}
		c := &authzCheck{aclType: seg, aclName: name, perm: perm}
		if existenceSegs[seg] {
			c.existColl, c.existKey, c.existMsg = seg, name, notFoundMessage(seg, name)
		}
		return c, true
	}
	return classifySubResource(method, seg, rest)
}

// classifySubResource gates the routes nested under a named object —
// {seg}/{name}/{sub}[/...]. Each collapses onto the parent object's ACL, the
// way classifyCookbook collapses a cookbook's versions onto the cookbook. They
// are enumerated rather than allowed wholesale because each one writes state
// that authentication or fleet convergence depends on:
//
//   - keys: an actor's public_key IS the credential the auth layer verifies
//     against, so writing it is an account takeover.
//   - policies/{name}/revisions: a revision carries the run_list every node in
//     a group converges on.
//   - policy_groups/{group}/policies: the deploy operation that points a group
//     at a revision.
func classifySubResource(method, seg string, rest []string) (*authzCheck, bool) {
	if len(rest) < 3 {
		return nil, false
	}
	if check, ok := classifyEnvRoleRead(method, seg, rest); ok {
		return check, true
	}
	name, sub := rest[1], rest[2]
	read := method == http.MethodGet || method == http.MethodHead

	perm := ""
	switch {
	case sub == "keys":
		// Adding, replacing, or removing a key all mutate the actor.
		perm = "update"
	case seg == "policies" && sub == "revisions":
		perm = "update"
		if method == http.MethodDelete {
			perm = "delete"
		}
	case seg == "policy_groups" && sub == "policies":
		perm = "update"
		if method == http.MethodDelete {
			perm = "delete"
		}
	default:
		return nil, false
	}
	if read { // a client's keys never get here (classifyOrgKeyRead)
		perm = "read"
	}
	check := &authzCheck{aclType: seg, aclName: name, perm: perm}
	switch {
	case seg == "policies" && sub == "revisions" && method == http.MethodPost:
		// The first revision creates the policy
		// (oc_chef_wm_named_policy_revisions).
		check.createIn = "policies"
	case seg == "policy_groups" && sub == "policies" && method == http.MethodPut && len(rest) >= 4:
		// A push may create the group, the policy or both, and is checked on
		// each (oc_chef_wm_policy_group_policy_rev:prereq_object_permission).
		check.createIn = "policy_groups"
		check.also = &authzCheck{aclType: "policies", aclName: rest[3], perm: "update", createIn: "policies"}
	case seg == "policy_groups" && sub == "policies" && len(rest) >= 4:
		// Reading or removing a policy in a group is checked on the policy as
		// well, for the same permission (policy_permissions_objects), so the
		// group's ACL does not open up a revision the policy's ACL withholds.
		check.also = &authzCheck{aclType: "policies", aclName: rest[3], perm: perm}
	}
	return check, true
}

// classifyEnvRoleRead gates the read-only routes nested under an environment
// or a role, each the way the erchef resource serving it does (see
// priv/dispatch.conf for which one that is):
//
//   - environments/{e}/cookbook_versions, the depsolver (chef_wm_depsolver):
//     read on the cookbooks container and on the environment. It answers a
//     POST, which carries the run list. The handler then checks read on
//     every cookbook in the solution (envCookbookVersions).
//   - environments/{e}/cookbooks[/{c}] (chef_wm_environment_cookbooks) and
//     environments/{e}/recipes (chef_wm_environment_recipes): read on the
//     environment. The named cookbook must exist, in any version.
//   - environments/{e}/nodes (chef_wm_nodes): read on the nodes container.
//     The environment's existence is the handler's, after authorization.
//   - environments/{e}/roles/{r} and roles/{r}/environments/{e}
//     (chef_wm_environment_roles), roles/{r}/environments (chef_wm_named_role):
//     read on the role, which must exist, and then so must the environment.
func classifyEnvRoleRead(method, seg string, rest []string) (*authzCheck, bool) {
	read := method == http.MethodGet || method == http.MethodHead
	name, sub := rest[1], rest[2]
	envExist := func(env string) (string, string, string) {
		return "environments", env, "Cannot find environment " + env
	}
	roleCheck := func(role, env string) *authzCheck {
		c := &authzCheck{aclType: "roles", aclName: role, perm: "read",
			existColl: "roles", existKey: role, existMsg: notFoundMessage("roles", role)}
		if env != "" {
			c.alsoExist = []existence{{"environments", env, notFoundMessage("environments", env)}}
		}
		return c
	}
	switch {
	case seg == "environments" && sub == "cookbook_versions" && len(rest) == 3 && method == http.MethodPost:
		c := &authzCheck{aclType: "containers", aclName: "cookbooks", perm: "read",
			also: &authzCheck{aclType: "environments", aclName: name, perm: "read"}}
		c.existColl, c.existKey, c.existMsg = envExist(name)
		return c, true
	case !read:
		return nil, false
	case seg == "environments" && (sub == "cookbooks" && len(rest) <= 4 || sub == "recipes" && len(rest) == 3):
		c := &authzCheck{aclType: "environments", aclName: name, perm: "read"}
		c.existColl, c.existKey, c.existMsg = envExist(name)
		if len(rest) == 4 {
			c.alsoExist = []existence{{"cookbooks", rest[3], "Cannot find a cookbook named " + rest[3]}}
		}
		return c, true
	case seg == "environments" && sub == "nodes" && len(rest) == 3:
		return &authzCheck{aclType: "containers", aclName: "nodes", perm: "read"}, true
	case seg == "environments" && sub == "roles" && len(rest) == 4:
		return roleCheck(rest[3], name), true
	case seg == "roles" && sub == "environments" && len(rest) == 4:
		return roleCheck(name, rest[3]), true
	case seg == "roles" && sub == "environments" && len(rest) == 3:
		return roleCheck(name, ""), true
	}
	return nil, false
}

// classifyCookbook handles cookbooks and cookbook_artifacts, which are
// versioned: the cookbook object's ACL governs all of its versions, and the
// container governs the collection and the _latest/_recipes pseudo-endpoints.
func classifyCookbook(method, seg string, rest []string, read bool) (*authzCheck, bool) {
	switch len(rest) {
	case 1:
		if read {
			return &authzCheck{aclType: "containers", aclName: seg, perm: "read"}, true
		}
	case 2:
		if name := rest[1]; strings.HasPrefix(name, "_") {
			if read {
				return &authzCheck{aclType: "containers", aclName: seg, perm: "read"}, true
			}
		} else if read {
			return &authzCheck{aclType: seg, aclName: name, perm: "read"}, true
		}
	case 3:
		name := rest[1]
		perm, ok := itemPerm(method)
		if !ok {
			return nil, false
		}
		check := &authzCheck{aclType: seg, aclName: name, perm: perm}
		if method == http.MethodPut {
			// Uploading a cookbook nobody has uploaded before, or any new
			// artifact identifier, is a creation (chef_wm_cookbook_version,
			// oc_chef_wm_named_cookbook_artifact_version).
			check.createIn = seg
			if seg == "cookbook_artifacts" {
				check.versionKey = rest[2]
			}
		}
		return check, true
	}
	return nil, false
}

// classifyDataBag handles data bags, whose items share the bag object's ACL.
// The "data" container governs the collection; the bag's existence (not the
// item's) is what the middleware checks before authorizing item operations.
func classifyDataBag(method string, rest []string, read bool) (*authzCheck, bool) {
	switch len(rest) {
	case 1:
		switch {
		case read:
			return &authzCheck{aclType: "containers", aclName: "data", perm: "read"}, true
		case method == http.MethodPost:
			return &authzCheck{aclType: "containers", aclName: "data", perm: "create"}, true
		}
	case 2:
		bag := rest[1]
		perm := map[string]string{http.MethodGet: "read", http.MethodHead: "read", http.MethodPost: "update", http.MethodDelete: "delete"}[method]
		if perm == "" {
			return nil, false
		}
		c := &authzCheck{aclType: "data", aclName: bag, perm: perm}
		c.existColl, c.existKey, c.existMsg = dataBagsColl, bag, dataBagNotFoundMessage(method, bag)
		return c, true
	case 3:
		bag := rest[1]
		perm := map[string]string{http.MethodGet: "read", http.MethodHead: "read", http.MethodPut: "update", http.MethodDelete: "update"}[method]
		if perm == "" {
			return nil, false
		}
		c := &authzCheck{aclType: "data", aclName: bag, perm: perm}
		c.existColl, c.existKey, c.existMsg = dataBagsColl, bag, dataBagItemNotFoundMessage(method, bag, rest[2])
		return c, true
	}
	return nil, false
}

// itemPerm maps an HTTP method to the permission needed on an individual object.
func itemPerm(method string) (string, bool) {
	switch method {
	case http.MethodGet, http.MethodHead:
		return "read", true
	case http.MethodPut:
		return "update", true
	case http.MethodDelete:
		return "delete", true
	}
	return "", false
}

// This file implements optional ACL enforcement. When enabled (the server's
// -enforce-acls flag), requests are checked against the target object's ACL and
// the actor's transitive group membership before reaching the handler. When
// disabled, none of this runs and every authenticated actor is permitted — the
// permissive default that keeps test pipelines friction-free.

// Actor is the authenticated identity a request is authorized against. It is
// populated by the authentication layer and carried in the request context.
type Actor struct {
	Name string
	// IsClient distinguishes an org-scoped client from a global user, which
	// determines whether membership is matched against a group's clients[] or
	// users[] list.
	IsClient bool
	// IsGlobalAdmin marks a global user with admin:true — Chef's "pivotal"
	// superuser, which bypasses ACL checks entirely.
	IsGlobalAdmin bool
	// ViaWebUI marks a request the webui key signed on this actor's behalf
	// (X-Ops-Request-Source: web). The webui is trusted like the superuser for
	// credential checks (authenticate_user), while object operations still run
	// as this actor under its own ACLs.
	ViaWebUI bool
	// asValidator marks a request allowed because its client is a validator
	// (authorize). It stays one to the end, though the flag be cleared
	// meanwhile: it may not create a validator, nor is it granted the client.
	asValidator bool
	// KeyName names the actor's key that signed the request, or is empty when
	// none of its own did (a web-UI request signed with another key). When the
	// actor holds the key under several names it is the first in name order.
	KeyName string
}

// actorAllowed reports whether the actor holds perm on the object identified by
// aclType/aclName, via a direct actor entry or any group it transitively
// belongs to. This is the uncached form: it is the definition the cached path
// must agree with, and what unit tests exercise directly.
func actorAllowed(org *store.Org, actor Actor, aclType, aclName, perm string) (bool, error) {
	return allowedWith(org, actor, aclType, aclName, perm, actorGroups)
}

// actorAllowed is the same check, resolving group membership through the
// cached reverse index rather than rescanning every group.
func (a *API) actorAllowed(org *store.Org, actor Actor, aclType, aclName, perm string) (bool, error) {
	return allowedWith(org, actor, aclType, aclName, perm, a.actorGroups)
}

// allowedWith evaluates an ACL entry, deferring group resolution to groupsOf so
// the cached and uncached forms share one definition. Group membership is only
// resolved when the entry does not already name the actor, which keeps the
// common "creator owns its object" grant free of any group work at all.
func allowedWith(org *store.Org, actor Actor, aclType, aclName, perm string,
	groupsOf func(*store.Org, Actor) (map[string]bool, error)) (bool, error) {
	acl, err := loadACL(org, aclType, aclName)
	if err != nil {
		return false, err
	}
	ace, _ := acl[perm].(map[string]any)
	if ace == nil {
		return false, nil
	}
	// A direct grant to this actor, as the user or client it is, settles it
	// without resolving groups. An untyped "actors" list (a store from before
	// typed entries that UpgradeACLActors has not converted) grants nothing.
	if slices.Contains(aceNamesFor(ace, actor), actor.Name) {
		return true, nil
	}
	if len(anyStrings(ace["groups"])) == 0 {
		return false, nil
	}
	member, err := groupsOf(org, actor)
	if err != nil {
		return false, err
	}
	return aceAllows(ace, actor, member), nil
}

// aceAllows reports whether a single ACL entry grants actor, given the set of
// groups it belongs to. Callers that evaluate many objects against one actor
// (search result filtering) resolve membership once and reuse it here, rather
// than paying actorGroups per object.
func aceAllows(entry any, actor Actor, member map[string]bool) bool {
	ace, _ := entry.(map[string]any)
	if ace == nil {
		return false
	}
	if slices.Contains(aceNamesFor(ace, actor), actor.Name) {
		return true
	}
	for _, g := range anyStrings(ace["groups"]) {
		if member[g] {
			return true
		}
	}
	return false
}

// anyStrings coerces a JSON-decoded array into a []string. It accepts both
// []any (parsed from stored JSON) and []string (the in-memory default ACL
// literals), dropping non-string elements.
func anyStrings(v any) []string {
	switch arr := v.(type) {
	case []string:
		return arr
	case []any:
		out := make([]string, 0, len(arr))
		for _, e := range arr {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}
