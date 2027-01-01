package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/cinc-project/cinc-server-ng/internal/chefjson"
	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// Policyfile storage:
//   - Each policy's revisions live in "policy_revisions:<policy>" keyed by
//     revision_id, holding the full revision document.
//   - Policy groups live in the "policy_groups" collection keyed by group name,
//     each holding {"policies": {"<policy>": {"revision_id": "<rev>"}}}.
const policyGroupsColl = "policy_groups"

func policyRevColl(policy string) string { return "policy_revisions:" + policy }

const policyRevPrefix = "policy_revisions:"

func (a *API) registerPolicyRoutes(mux *recordingMux) {
	o := "/organizations/{org}"
	mux.HandleFunc("GET "+o+"/policies", a.listPolicies)
	mux.HandleFunc("GET "+o+"/policies/{name}", a.getPolicy)
	mux.HandleFunc("DELETE "+o+"/policies/{name}", a.deletePolicy)
	mux.HandleFunc("GET "+o+"/policies/{name}/revisions/{rev}", a.getPolicyRevision)
	mux.HandleFunc("POST "+o+"/policies/{name}/revisions", a.createPolicyRevision)
	mux.HandleFunc("DELETE "+o+"/policies/{name}/revisions/{rev}", a.deletePolicyRevision)

	mux.HandleFunc("GET "+o+"/policy_groups", a.listPolicyGroups)
	mux.HandleFunc("GET "+o+"/policy_groups/{group}", a.getPolicyGroup)
	mux.HandleFunc("DELETE "+o+"/policy_groups/{group}", a.deletePolicyGroup)
	mux.HandleFunc("GET "+o+"/policy_groups/{group}/policies/{policy}", a.getGroupPolicy)
	mux.HandleFunc("PUT "+o+"/policy_groups/{group}/policies/{policy}", a.putGroupPolicy)
	mux.HandleFunc("DELETE "+o+"/policy_groups/{group}/policies/{policy}", a.deleteGroupPolicy)
}

// policyNames returns the names of policies that currently have revisions.
func policyNames(org *store.Org) ([]string, error) {
	var names []string
	colls, err := org.Collections()
	if err != nil {
		return nil, err
	}
	for _, coll := range colls {
		if name, ok := strings.CutPrefix(coll, policyRevPrefix); ok {
			names = append(names, name)
		}
	}
	return names, nil
}

func policyURL(r *http.Request, org, name string) string {
	return requestBaseURL(r) + "/organizations/" + org + "/policies/" + name
}

func (a *API) listPolicies(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	out := map[string]any{}
	names, err := policyNames(org)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, name := range names {
		revs := map[string]any{}
		keys, err := org.Keys(policyRevColl(name))
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		for _, rev := range keys {
			revs[rev] = map[string]any{}
		}
		out[name] = map[string]any{
			"uri":       policyURL(r, org.Name(), name),
			"revisions": revs,
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) getPolicy(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	name := r.PathValue("name")
	revIDs, err := org.Keys(policyRevColl(name))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(revIDs) == 0 {
		writeError(w, http.StatusNotFound, "Cannot find policy "+name)
		return
	}
	revs := map[string]any{}
	for _, rev := range revIDs {
		revs[rev] = map[string]any{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"revisions": revs})
}

func (a *API) deletePolicy(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	unlock := a.policyWrites.Lock(org.Name())
	defer unlock()
	if !a.stillAllowed(w, r) {
		return
	}
	name := r.PathValue("name")
	coll := policyRevColl(name)
	revIDs, err := org.Keys(coll)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(revIDs) == 0 {
		writeError(w, http.StatusNotFound, "Cannot find policy "+name)
		return
	}
	revs := map[string]any{}
	for _, rev := range revIDs {
		revs[rev] = map[string]any{}
		if _, _, err := org.Delete(coll, rev); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	// Every revision is gone, so any group still deploying this policy points at
	// something no node can fetch. The deployment goes with the policy.
	if err := removePolicyFromGroups(org, name, ""); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := deleteACL(org, "policies", name); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revisions": revs})
}

// removePolicyFromGroups drops a policy from every policy group that deploys it,
// or, when rev is not empty, from every group that deploys that revision of it.
// A group naming a revision that no longer exists would advertise a deployment
// that resolves to nothing: listPolicyGroups reports it, and getGroupPolicy 404s
// on the revision after successfully finding the group. erchef gets the same
// result from its association rows cascading on the revision's delete.
func removePolicyFromGroups(org *store.Org, policy, rev string) error {
	names, err := org.Keys(policyGroupsColl)
	if err != nil {
		return err
	}
	for _, group := range names {
		g, ok, err := loadGroup(org, group)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		p, deployed := g.Policies[policy]
		if !deployed || (rev != "" && p.RevisionID != rev) {
			continue
		}
		delete(g.Policies, policy)
		if err := saveGroup(org, group, g); err != nil {
			return err
		}
	}
	return nil
}

func (a *API) getPolicyRevision(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	raw, ok, err := org.Get(policyRevColl(r.PathValue("name")), r.PathValue("rev"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "Cannot find policy revision")
		return
	}
	writeRaw(w, http.StatusOK, raw)
}

func (a *API) createPolicyRevision(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	name := r.PathValue("name")
	raw, revID, err := decodeRevision(r, name)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Taken once the body has been read, which a slow client can draw out.
	unlock := a.policyWrites.Lock(org.Name())
	defer unlock()
	if !a.stillAllowed(w, r) {
		return
	}
	// The first revision creates the policy.
	isNew, err := a.isNewObject(org, "policies", name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := org.Create(policyRevColl(name), revID, raw); errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "Policy revision already exists")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := a.grantCreatorIfNew(r, org, "policies", name, isNew); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeRaw(w, http.StatusCreated, raw)
}

func (a *API) deletePolicyRevision(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	unlock := a.policyWrites.Lock(org.Name())
	defer unlock()
	if !a.stillAllowed(w, r) {
		return
	}
	name, rev := r.PathValue("name"), r.PathValue("rev")
	raw, ok, err := org.Delete(policyRevColl(name), rev)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "Cannot find policy revision")
		return
	}
	if err := removePolicyFromGroups(org, name, rev); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// A policy exists only while it has revisions; with its last one gone, its
	// ACL goes too, or the next policy created under the name would inherit it
	// (as deleteVersionedACL does for a cookbook's last version).
	if revs, err := org.Keys(policyRevColl(name)); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	} else if len(revs) == 0 {
		if err := deleteACL(org, "policies", name); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	writeRaw(w, http.StatusOK, raw)
}

// --- policy groups ---

type policyGroup struct {
	Policies map[string]groupPolicy `json:"policies"`
}

type groupPolicy struct {
	RevisionID string `json:"revision_id"`
}

func loadGroup(org *store.Org, name string) (policyGroup, bool, error) {
	raw, ok, err := org.Get(policyGroupsColl, name)
	if err != nil {
		return policyGroup{}, false, err
	}
	if !ok {
		return policyGroup{}, false, nil
	}
	return decodeGroup(raw), true, nil
}

// decodeGroup reads a stored group document. Only "policies" is kept: a group
// loaded from a chef-repo file may also carry "name" and "uri", which erchef
// never stores.
func decodeGroup(raw []byte) policyGroup {
	var g policyGroup
	_ = json.Unmarshal(raw, &g)
	if g.Policies == nil {
		g.Policies = map[string]groupPolicy{}
	}
	return g
}

// policyGroupBody is erchef's policy group body
// (oc_chef_wm_named_policy_group:build_policy_revisions_json): "uri" is set
// with ej:set_p onto {"policies": ...}, which appends it, so it comes second.
type policyGroupBody struct {
	Policies map[string]groupPolicy `json:"policies"`
	URI      string                 `json:"uri"`
}

func groupBody(r *http.Request, org, name string, g policyGroup) policyGroupBody {
	return policyGroupBody{
		Policies: g.Policies,
		URI:      requestBaseURL(r) + "/organizations/" + org + "/policy_groups/" + name,
	}
}

func saveGroup(org *store.Org, name string, g policyGroup) error {
	return org.Put(policyGroupsColl, name, mustEncode(g))
}

func (a *API) listPolicyGroups(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	out := map[string]any{}
	keys, err := org.Keys(policyGroupsColl)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, name := range keys {
		g, _, err := loadGroup(org, name)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		out[name] = groupBody(r, org.Name(), name, g)
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) getPolicyGroup(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	group := r.PathValue("group")
	g, ok, err := loadGroup(org, group)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "Cannot find policy group "+group)
		return
	}
	writeRaw(w, http.StatusOK, mustEncode(groupBody(r, org.Name(), group, g)))
}

func (a *API) deletePolicyGroup(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	unlock := a.policyWrites.Lock(org.Name())
	defer unlock()
	if !a.stillAllowed(w, r) {
		return
	}
	group := r.PathValue("group")
	raw, ok, err := org.Delete(policyGroupsColl, group)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "Cannot find policy group "+group)
		return
	}
	if err := deleteACL(org, policyGroupsColl, group); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeRaw(w, http.StatusOK, mustEncode(groupBody(r, org.Name(), group, decodeGroup(raw))))
}

func (a *API) getGroupPolicy(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	g, ok, err := loadGroup(org, r.PathValue("group"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "Cannot find policy group "+r.PathValue("group"))
		return
	}
	policy := r.PathValue("policy")
	assoc, ok := g.Policies[policy]
	if !ok {
		writeError(w, http.StatusNotFound, "Policy "+policy+" not in group")
		return
	}
	raw, ok, err := org.Get(policyRevColl(policy), assoc.RevisionID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "Cannot find policy revision")
		return
	}
	writeRaw(w, http.StatusOK, raw)
}

// putGroupPolicy is the deploy operation: it stores the supplied policy
// revision and associates it with the group at that revision.
func (a *API) putGroupPolicy(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	policy := r.PathValue("policy")
	raw, revID, err := decodeRevision(r, policy)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Taken once the body has been read, which a slow client can draw out.
	unlock := a.policyWrites.Lock(org.Name())
	defer unlock()
	if !a.stillAllowed(w, r) {
		return
	}
	// A push may create the policy, the group or both, and each new one takes
	// its container's ACL (oc_chef_wm_policy_group_policy_rev).
	newPolicy, err := a.isNewObject(org, "policies", policy)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	groupName := r.PathValue("group")
	g, ok, err := loadGroup(org, groupName)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// A revision is immutable once stored. Pushing a revision_id that already
	// exists (promoting it to another group) links the group to the stored
	// revision and ignores the body's copy, as erchef's
	// ensure_policy_revision_exists does; overwriting it would change what
	// every other group deploying that revision serves. The response still
	// echoes the request body, as erchef's does.
	if err := org.Create(policyRevColl(policy), revID, raw); err != nil && !errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := a.grantCreatorIfNew(r, org, "policies", policy, newPolicy); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if !ok {
		g = policyGroup{Policies: map[string]groupPolicy{}}
	}
	g.Policies[policy] = groupPolicy{RevisionID: revID}
	if err := saveGroup(org, groupName, g); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := a.grantCreatorIfNew(r, org, policyGroupsColl, groupName, !ok); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeRaw(w, http.StatusOK, raw)
}

func (a *API) deleteGroupPolicy(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	unlock := a.policyWrites.Lock(org.Name())
	defer unlock()
	if !a.stillAllowed(w, r) {
		return
	}
	groupName := r.PathValue("group")
	g, ok, err := loadGroup(org, groupName)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "Cannot find policy group "+groupName)
		return
	}
	policy := r.PathValue("policy")
	assoc, ok := g.Policies[policy]
	if !ok {
		writeError(w, http.StatusNotFound, "Policy "+policy+" not in group")
		return
	}
	raw, _, err := org.Get(policyRevColl(policy), assoc.RevisionID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	delete(g.Policies, policy)
	if err := saveGroup(org, groupName, g); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeRaw(w, http.StatusOK, raw)
}

// decodeRevision reads a policy revision body for the policy named in the
// request path, validates it as erchef does (validatePolicyRevision), and
// returns it in the form erchef stores (chefjson.Normalize) plus its
// "revision_id". The error's text is the
// message to answer 400 with.
func decodeRevision(r *http.Request, policy string) (raw []byte, revID string, err error) {
	raw, err = decodeObjectBody(r)
	if err != nil {
		return nil, "", errors.New("invalid JSON body")
	}
	obj, err := chefjson.DecodeObject(raw)
	if err != nil {
		return nil, "", errors.New("invalid JSON body")
	}
	if msg := validatePolicyRevision(policy, obj); msg != "" {
		return nil, "", errors.New(msg)
	}
	revID = obj["revision_id"].(string)
	return raw, revID, nil
}
