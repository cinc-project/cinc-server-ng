package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"

	"github.com/cinc-project/cinc-server-ng/internal/chefjson"
	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// Every object exposes a well-formed five-permission ACL that tooling such as
// `knife acl` can read and write. ACLs are stored per object in the "acls"
// collection keyed by "type/name"; an object with no stored ACL reports a
// sensible permissive default, while the ACL of an object that does not exist is
// a 404, as in erchef. By default these ACLs are structural only — no
// request is denied — but they become enforced when the server is started with
// ACL enforcement enabled (see authz_enforce.go).

var aclPerms = []string{"create", "read", "update", "delete", "grant"}

// aclObjectTypes are the object types Chef exposes ACL endpoints for.
var aclObjectTypes = []string{
	"clients", "containers", "cookbooks", "cookbook_artifacts", "data",
	"environments", "groups", "nodes", "policies", "policy_groups", "roles",
}

func (a *API) registerACLRoutes(mux *recordingMux) {
	for _, typ := range aclObjectTypes {
		base := "/organizations/{org}/" + typ + "/{name}/_acl"
		mux.HandleFunc("GET "+base, a.getACL(typ))
		mux.HandleFunc("GET "+base+"/{perm}", a.getACLPerm(typ))
		mux.HandleFunc("PUT "+base+"/{perm}", a.putACLPerm(typ))
	}
	// The organization's own ACL, at erchef's path. erchef has no shorter
	// /organizations/{org}/_acl form.
	mux.HandleFunc("GET /organizations/{org}/organizations/_acl", a.getOrgACL)
	mux.HandleFunc("GET /organizations/{org}/organizations/_acl/{perm}", a.getOrgACLPerm)
	mux.HandleFunc("PUT /organizations/{org}/organizations/_acl/{perm}", a.putOrgACLPerm)
	// Global user ACLs (not org-scoped); stored in the global object space.
	mux.HandleFunc("GET /users/{name}/_acl", a.getUserACL)
	mux.HandleFunc("GET /users/{name}/_acl/{perm}", a.getUserACLPerm)
	mux.HandleFunc("PUT /users/{name}/_acl/{perm}", a.putUserACLPerm)
}

// aclPutStatus is the status a successful ACL-permission PUT returns. Most
// object types use 200 OK, but policy_groups use 201 Created, matching Chef.
func aclPutStatus(typ string) int {
	if typ == "policy_groups" {
		return http.StatusCreated
	}
	return http.StatusOK
}

func aclKey(typ, name string) string { return typ + "/" + name }

// defaultACL returns the permissive default ACL granted to a fresh object.
func defaultACL() map[string]any {
	perm := func(groups ...string) map[string]any {
		return typedACE(nil, nil, groups)
	}
	return map[string]any{
		"create": perm("admins", "users"),
		"read":   perm("admins", "users", "clients"),
		"update": perm("admins", "users"),
		"delete": perm("admins", "users"),
		"grant":  perm("admins"),
	}
}

// writeCreatorACL seeds a newly created object's per-object ACL the way erchef
// does (oc_chef_authz:create_entity_with_container_acl): its container's ACL as
// it stands now, merged with full control for the creating actor (so a
// chef-client can update the node it just registered) and, for a client, for
// the client itself. A container's ACL is
// what an admin narrows to narrow every object created in it, and erchef's
// clients container gives the users group read and delete only, so a member
// can't take over another client's keys. Users are global and have no org
// container; they keep the object default. It is written only under ACL
// enforcement, so the permissive default stores no extra ACLs. The creator is
// granted as the user or the client it is, never as both.
//
// A validator registering a client is the exception: erchef creates that
// client as the authz superuser (oc_chef_wm_base:create_in_container), so the
// validator holds nothing on it. Granted as creator, anyone with the validator
// key could add a key to every client it registered and act as that node.
func writeCreatorACL(org *store.Org, typ, name string, creator Actor) error {
	w, err := creatorACL(org, typ, name, creator)
	if err != nil {
		return err
	}
	return org.Put(w.Collection, w.Key, w.Value)
}

// creatorACL is the write writeCreatorACL makes, for a caller that stores it
// together with the object.
func creatorACL(org *store.Org, typ, name string, creator Actor) (store.Write, error) {
	acl, err := creationACL(org, typ)
	if err != nil {
		return store.Write{}, err
	}
	kind := "users"
	if creator.IsClient {
		kind = "clients"
	}
	validator := creator.asValidator
	if typ == "clients" && creator.IsClient && !validator {
		if validator, err = isValidatorClient(org, creator.Name); err != nil {
			return store.Write{}, err
		}
	}
	if !validator {
		grantAll(acl, kind, creator.Name)
	}
	// bifrost puts a new actor in its own ACL (create_and_add_permissions), so
	// a client may read its own record and manage its own keys. A user's access
	// to itself is the self rule in classifyUsers.
	if typ == "clients" {
		grantAll(acl, "clients", name)
	}
	return store.Write{Collection: "acls", Key: aclKey(typ, name), Value: mustEncode(acl)}, nil
}

// isValidatorClient reports whether name is a client of org flagged validator,
// which is how erchef recognizes one (#chef_client{validator = true}), whatever
// its name. The flag is the whole of a validator's right to register clients
// (authorize). An update may change it only for an org admin
// (preserveValidatorFlag). As in erchef, whoever holds create on the clients
// container may create a client with it, bar a validator: by default the
// admins, and the validator so made stays one if their create is taken away.
func isValidatorClient(org *store.Org, name string) (bool, error) {
	raw, ok, err := org.Get("clients", name)
	if err != nil || !ok {
		return false, err
	}
	return flaggedValidator(raw), nil
}

// flaggedValidator reports whether a stored client is flagged validator.
func flaggedValidator(raw []byte) bool {
	if !bytes.Contains(raw, []byte(`"`+validatorField+`"`)) {
		return false // most clients, without decoding them
	}
	doc, err := chefjson.DecodeObject(raw)
	return err == nil && doc[validatorField] == true
}

// grantAll adds name, as an actor of kind ("users" or "clients"), to every
// permission of acl.
func grantAll(acl map[string]any, kind, name string) {
	for _, p := range aclPerms {
		ace := acl[p].(map[string]any)
		if names := ace[kind].([]string); !slices.Contains(names, name) {
			ace[kind] = append(names, name)
		}
	}
}

// creationACL is the ACL a new object of type typ starts from before its
// creator is added: a copy of its container's effective ACL, typed as users,
// clients and groups.
func creationACL(org *store.Org, typ string) (map[string]any, error) {
	if typ == "users" {
		return defaultACL(), nil
	}
	container, err := loadACL(org, "containers", typ)
	if err != nil {
		return nil, err
	}
	acl := map[string]any{}
	for _, p := range aclPerms {
		ace, _ := container[p].(map[string]any)
		acl[p] = typedACE(aceStrings(ace["users"]), aceStrings(ace["clients"]), aceStrings(ace["groups"]))
	}
	return acl, nil
}

// aceStrings copies an ACE list, which is a []string in an ACL built here (the
// fallback policy) and a []any in one decoded from the store.
func aceStrings(v any) []string {
	if s, ok := v.([]string); ok {
		return slices.Clone(s)
	}
	return jsonStrings(v)
}

// writeContainerACL stores the ACL an object of type typ takes when it is
// created with no creator to grant (loaded from a chef-repo or state
// directory, or created before per-object ACLs were written): its container's
// ACL and, for a client, the client itself.
func writeContainerACL(org *store.Org, typ, name string) error {
	acl, err := fallbackACL(org, typ, name)
	if err != nil {
		return err
	}
	return org.Put("acls", aclKey(typ, name), mustEncode(acl))
}

// isNewObject reports whether typ/name does not exist yet, so that a write to
// it creates it and must store its creation ACL (grantCreator). A handler that
// can create an object by writing to it (a first cookbook version, a first
// policy revision, a policy push to a new group) asks before the write. It
// reads nothing, and reports false, unless ACLs are enforced.
func (a *API) isNewObject(org *store.Org, typ, name string) (bool, error) {
	if !a.enforceACL {
		return false, nil
	}
	ok, err := aclObjectExists(org, typ, name)
	return !ok, err
}

// grantCreatorIfNew is grantCreator for an object isNewObject found new.
func (a *API) grantCreatorIfNew(r *http.Request, org *store.Org, typ, name string, isNew bool) error {
	if !isNew {
		return nil
	}
	return a.grantCreator(r, org, typ, name)
}

// grantCreator records the creating actor as the owner of a newly created object.
// It is a no-op unless ACL enforcement is on and a verified actor is present, so
// the permissive default writes no per-object ACLs and behaves exactly as before.
// It takes the membership lock.
func (a *API) grantCreator(r *http.Request, org *store.Org, typ, name string) error {
	if !a.enforceACL {
		return nil
	}
	actor, ok := actorFromContext(r.Context())
	if !ok {
		return nil
	}
	// A delete of the creator takes its name out of every ACL. Ordered against
	// it, this cannot put the name back for the next actor given it. Without
	// its own ACL the object has its container's (fallbackACL).
	unlock := a.membership.RLock(org.Name())
	defer unlock()
	if gone, err := a.creatorGone(r, org, actor); err != nil || gone {
		return err
	}
	return writeCreatorACL(org, typ, name, actor)
}

// creatorGone reports whether the actor that made the request has been deleted.
// The caller holds the membership lock. Without a signer check nothing was
// authenticated, and the actor is whoever the caller of the API says.
func (a *API) creatorGone(r *http.Request, org *store.Org, actor Actor) (bool, error) {
	if _, ok := signerCheck(r); !ok {
		return false, nil
	}
	space, coll := a.global(r), "users"
	if actor.IsClient {
		space, coll = org, "clients"
	}
	_, ok, err := space.View(coll, actor.Name)
	return !ok, err
}

// grantContainerCreator stores a new container's ACL: full control for its
// creator and nothing else. erchef's merge_acl_from_container skips containers,
// so a container does not take its parent's ACL, and bifrost's creator grant
// is all it has. Like grantCreator, it writes only under enforcement.
func (a *API) grantContainerCreator(r *http.Request, org *store.Org, name string) error {
	if !a.enforceACL {
		return nil
	}
	actor, ok := actorFromContext(r.Context())
	if !ok {
		return nil
	}
	kind := "users"
	if actor.IsClient {
		kind = "clients"
	}
	unlock := a.membership.RLock(org.Name()) // as in grantCreator
	defer unlock()
	gone, err := a.creatorGone(r, org, actor)
	if err != nil {
		return err
	}
	acl := policyACL()
	if !gone {
		grantAll(acl, kind, actor.Name)
	}
	return org.Put("acls", aclKey("containers", name), mustEncode(acl))
}

// deleteACL removes an object's per-object ACL.
//
// An ACL is keyed by object type and name, and loadACL resolves it by that key
// alone — so one left behind after its object is gone is not inert: it is
// silently applied to the next object created under the same name. Deletion has
// to take the ACL with the object, or a grant made to a contractor on last
// year's "vault" data bag still governs this year's.
//
// Every create path overwrites the ACL through grantCreator, which masks a
// stale one under enforcement; without enforcement nothing does, and a stale
// one would be what enforcement finds once it is turned on.
func deleteACL(org *store.Org, typ, name string) error {
	_, _, err := org.Delete("acls", aclKey(typ, name))
	return err
}

// aclObjectExists reports whether the object an ACL of type typ and name
// belongs to exists. erchef looks the object up before its ACL, so the ACL of a
// missing object is a 404 rather than the default: and a stored one would not be
// inert, since loadACL keys it by type and name alone and it would govern
// whatever is later created under that name.
func aclObjectExists(org *store.Org, typ, name string) (bool, error) {
	switch typ {
	case "organizations":
		return true, nil // the caller has already resolved the org itself
	case "data":
		_, ok, err := org.Get(dataBagsColl, name)
		return ok, err
	case "cookbooks", "cookbook_artifacts":
		return hasVersion(org, typ, name)
	case "policies":
		revs, err := org.Keys(policyRevColl(name))
		return len(revs) > 0, err
	default: // stored one key per object in a collection named for the type
		_, ok, err := org.Get(typ, name)
		return ok, err
	}
}

// aclObjectFound writes a 404 (or a 500 on a store error) and returns false
// unless the object whose ACL is addressed exists.
func aclObjectFound(w http.ResponseWriter, org *store.Org, typ, name string) bool {
	ok, err := aclObjectExists(org, typ, name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return false
	}
	if !ok {
		writeError(w, http.StatusNotFound, aclNotFoundMessage(typ, name))
		return false
	}
	return true
}

func loadACL(org *store.Org, typ, name string) (map[string]any, error) {
	raw, ok, err := org.Get("acls", aclKey(typ, name))
	if err != nil {
		return nil, err
	}
	if ok {
		var m map[string]any
		if json.Unmarshal(raw, &m) == nil {
			return m, nil
		}
	}
	return fallbackACL(org, typ, name)
}

// fallbackACL is the ACL an object with no stored one reports.
//
// An object in one of the org's containers reports the ACL it would have been
// created with, less a creator: its container's ACL as stored now and, for a
// client, the client itself (writeContainerACL). Every create path stores that
// ACL (grantCreator), and the startup upgrade stores it for objects that
// predate this or were loaded from disk (UpgradeObjectACLs), so this is the
// net for a create path that forgets: it fails to the container's ACL, never
// to a grant the container does not make. A global user, which has no
// container, reports defaultACL().
//
// The organization, its containers and its default groups instead report the
// ACL erchef's org creation policy (oc_chef_authz_org_creator) gives them; see
// acl_policy.go. None of them gets an ACL written when it is created here, so
// the policy has to live in the fallback, and it is what keeps authority over
// the org with the admins:
//
//   - The organization. Update on it is what invites, rescinds and removes
//     members. The users group holds read on it and nothing else; the clients
//     group holds nothing.
//   - Groups, and the groups container. Membership is permission: a member
//     who could rewrite admins would hold update on the organization. The
//     users group holds read on the groups container and nothing on the
//     default groups; a group created later takes the container's ACL.
//   - The clients, groups and containers containers, which the clients group
//     cannot read: a node's key is not a way to enumerate the org's actors.
//
// An ACL written for any of them through the _acl endpoints still replaces
// this fallback, as for any object.
func fallbackACL(org *store.Org, typ, name string) (map[string]any, error) {
	switch typ {
	case "organizations":
		return orgACL(), nil
	case "containers":
		return containerACL(name), nil
	case "groups":
		if slices.Contains(defaultGroups, name) {
			return groupACL(name), nil
		}
	case "users":
		return defaultACL(), nil
	}
	if !slices.Contains(aclObjectTypes, typ) {
		return defaultACL(), nil
	}
	acl, err := creationACL(org, typ)
	if err != nil {
		return nil, err
	}
	if typ == "clients" {
		grantAll(acl, "clients", name)
	}
	return acl, nil
}

// The org-scoped object handlers resolve the {org} path value to its store and
// delegate to the scope-based core functions below; the org's own ACL and the
// global user ACLs reuse the same cores against the appropriate scope.

func (a *API) getACL(typ string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if org := a.org(w, r); org != nil {
			writeACLDoc(w, r, org, typ, r.PathValue("name"))
		}
	}
}

func (a *API) getACLPerm(typ string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if org := a.org(w, r); org != nil {
			writeACLPermDoc(w, org, typ, r.PathValue("name"), r.PathValue("perm"))
		}
	}
}

func (a *API) putACLPerm(typ string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if org := a.org(w, r); org != nil {
			a.updateACLPermDoc(w, r, org, org, typ, r.PathValue("name"), r.PathValue("perm"), aclPutStatus(typ))
		}
	}
}

func (a *API) getOrgACL(w http.ResponseWriter, r *http.Request) {
	if org := a.org(w, r); org != nil {
		writeACLDoc(w, r, org, "organizations", r.PathValue("org"))
	}
}

func (a *API) getOrgACLPerm(w http.ResponseWriter, r *http.Request) {
	if org := a.org(w, r); org != nil {
		writeACLPermDoc(w, org, "organizations", r.PathValue("org"), r.PathValue("perm"))
	}
}

func (a *API) putOrgACLPerm(w http.ResponseWriter, r *http.Request) {
	if org := a.org(w, r); org != nil {
		a.updateACLPermDoc(w, r, org, org, "organizations", r.PathValue("org"), r.PathValue("perm"), http.StatusOK)
	}
}

func (a *API) getUserACL(w http.ResponseWriter, r *http.Request) {
	writeACLDoc(w, r, a.global(r), "users", r.PathValue("name"))
}

func (a *API) getUserACLPerm(w http.ResponseWriter, r *http.Request) {
	writeACLPermDoc(w, a.global(r), "users", r.PathValue("name"), r.PathValue("perm"))
}

func (a *API) putUserACLPerm(w http.ResponseWriter, r *http.Request) {
	a.updateACLPermDoc(w, r, a.global(r), nil, "users", r.PathValue("name"), r.PathValue("perm"), http.StatusOK)
}

// writeACLDoc writes the full five-permission ACL for an object, in erchef's
// users/clients split form when the request asks for detail=granular (see
// acl_granular.go).
func writeACLDoc(w http.ResponseWriter, r *http.Request, scope *store.Org, typ, name string) {
	if !aclObjectFound(w, scope, typ, name) {
		return
	}
	acl, err := loadACL(scope, typ, name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	view := mergedACE
	if wantsGranular(r) {
		view = granularACE
	}
	writeJSON(w, http.StatusOK, aclView(acl, view))
}

// writeACLPermDoc writes a single permission's ACE, 404ing on an unknown perm.
func writeACLPermDoc(w http.ResponseWriter, org *store.Org, typ, name, perm string) {
	if !slices.Contains(aclPerms, perm) {
		writeError(w, http.StatusNotFound, "Cannot find ACL permission "+perm)
		return
	}
	if !aclObjectFound(w, org, typ, name) {
		return
	}
	acl, err := loadACL(org, typ, name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	ace, _ := acl[perm].(map[string]any)
	writeJSON(w, http.StatusOK, map[string]any{perm: mergedACE(ace)})
}

// updateACLPermDoc replaces a single permission's ACE and writes it back with
// the given success status (200 for most object types, 201 for policy_groups).
// scope holds the ACL; members is the org the ACE's members resolve in, or nil
// for a global user's ACL (see resolveACE).
func (a *API) updateACLPermDoc(w http.ResponseWriter, r *http.Request, scope, members *store.Org, typ, name, perm string, status int) {
	if !slices.Contains(aclPerms, perm) {
		writeError(w, http.StatusNotFound, "Cannot find ACL permission "+perm)
		return
	}
	if !aclObjectFound(w, scope, typ, name) {
		return
	}
	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	ace, msg := aceFromBody(body, perm)
	if msg == "" {
		msg = splitACEShapeError(ace)
	}
	if msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}

	// The five permissions share one document, so the rest of the write (read
	// it, replace one ACE, store it) is held against other writers of the
	// scope's ACLs: a concurrent PUT of another permission, whose revocation
	// would otherwise be undone, and the delete or rename of a member, which
	// takes its name out of every ACL. Both hold this lock.
	unlock := a.membership.Lock(scope.Name())
	defer unlock()
	if !a.stillAllowed(w, r) {
		return
	}
	if !aclObjectFound(w, scope, typ, name) {
		return
	}

	if members != nil {
		removed, err := removesAdminsFromGrant(r, scope, typ, name, perm, ace)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if removed {
			writeError(w, http.StatusForbidden, "Admin group cannot be removed from the Grant ACE")
			return
		}
	}

	// erchef resolves every member before writing an ACL and refuses the write
	// when one is missing; an ACL here stores names, so keeping an unresolved
	// one would be a latent grant to whatever is later created under it.
	stored, refusal, err := a.resolveACE(members, ace)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if refusal != nil {
		writeError(w, refusal.status, refusal.msgs...)
		return
	}

	acl, err := loadACL(scope, typ, name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	acl[perm] = stored
	if err := scope.Put("acls", aclKey(typ, name), mustEncode(acl)); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, status, map[string]any{perm: mergedACE(stored)})
}

// removesAdminsFromGrant reports whether a write of ace to perm would take
// the admins group off a grant ACE that currently lists it. erchef refuses
// such a write (oc_chef_authz_acl_constraints, run from
// oc_chef_wm_acl_permission:validate_request) for anyone but the superuser, so
// an org admin cannot lock the admins group out of an object. Only the grant
// permission is constrained, and only when admins is there now: a grant ACE
// that never had it (Chef's billing-admins group) stays freely editable.
//
// The check is validation rather than authorization, so it applies whether or
// not ACLs are enforced. A request with no authenticated actor (--no-auth, the
// chef-zero role, which has no such constraint) is exempt, as is the superuser.
// "Currently" is the effective ACL, which for an object with none stored is
// its fallback, as it is for every other reader of the ACL. Global user ACLs
// hold no org groups and are not checked.
func removesAdminsFromGrant(r *http.Request, scope *store.Org, typ, name, perm string, ace map[string]any) (bool, error) {
	if perm != "grant" || slices.Contains(jsonStrings(ace["groups"]), "admins") {
		return false, nil
	}
	actor, ok := actorFromContext(r.Context())
	if !ok || actor.IsGlobalAdmin {
		return false, nil
	}
	acl, err := loadACL(scope, typ, name)
	if err != nil {
		return false, err
	}
	current, _ := acl["grant"].(map[string]any)
	// anyStrings: a fallback ACL is built in memory, so its lists are []string.
	return slices.Contains(anyStrings(current["groups"]), "admins"), nil
}
