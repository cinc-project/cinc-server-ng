package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"

	"github.com/cinc-project/cinc-server-ng/internal/chefjson"
	"github.com/cinc-project/cinc-server-ng/internal/chefobj"
	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// Environment- and role-scoped sub-endpoints: cookbook filtering by an
// environment's version constraints, the dependency solver, recipe and
// node listings, and per-environment role run lists.

func (a *API) registerEnvironmentSubRoutes(mux *recordingMux) {
	const e = "/organizations/{org}/environments/{env}"
	mux.HandleFunc("GET "+e+"/cookbooks", a.envCookbooks)
	mux.HandleFunc("GET "+e+"/cookbooks/{name}", a.envCookbook)
	mux.HandleFunc("POST "+e+"/cookbook_versions", a.envCookbookVersions)
	mux.HandleFunc("GET "+e+"/recipes", a.envRecipes)
	mux.HandleFunc("GET "+e+"/nodes", a.envNodes)
	mux.HandleFunc("GET "+e+"/roles/{role}", a.roleEnvironment)

	const r = "/organizations/{org}/roles/{role}"
	mux.HandleFunc("GET "+r+"/environments", a.roleEnvironments)
	mux.HandleFunc("GET "+r+"/environments/{env}", a.roleEnvironment)
}

// envExists reports whether an environment exists. The "_default" environment
// is guaranteed by Chef to always exist, even if it was never explicitly stored.
func envExists(org *store.Org, env string) (bool, error) {
	if env == "_default" {
		return true, nil
	}
	_, ok, err := org.Get("environments", env)
	return ok, err
}

// envConstraints returns the environment's cookbook version constraints. The
// bool is false only when the environment does not exist; "_default" always
// exists and carries no constraints unless one was explicitly stored.
func envConstraints(org *store.Org, env string) (map[string]string, bool, error) {
	raw, ok, err := org.Get("environments", env)
	if err != nil {
		return nil, false, err
	}
	if !ok {
		return nil, env == "_default", nil
	}
	var doc struct {
		CookbookVersions map[string]string `json:"cookbook_versions"`
	}
	if err := chefjson.Unmarshal(raw, &doc); err != nil {
		return nil, false, err
	}
	return doc.CookbookVersions, true, nil
}

// filteredCookbookVersions returns cookbook -> versions (newest first) limited
// to versions satisfying the environment's constraint for that cookbook.
func filteredCookbookVersions(org *store.Org, constraints map[string]string) (map[string][]string, error) {
	cv, err := cookbookVersions(org)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for name, versions := range cv {
		allowed := parseConstraint(constraints[name])
		var kept []string
		for _, v := range versions {
			if allowed.ver == nil || allowed.allows(parseVersion(v)) {
				kept = append(kept, v)
			}
		}
		if len(kept) > 0 {
			out[name] = kept
		}
	}
	return out, nil
}

func (a *API) envCookbooks(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	// Every cookbook in an environment defaults to its newest version; one
	// cookbook defaults to all (chef_wm_environment_cookbooks:validate_request).
	// Validated before the environment is looked up, as erchef does.
	limit, ok := numVersions(w, r, 1)
	if !ok {
		return
	}
	constraints, ok, err := envConstraints(org, r.PathValue("env"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "Cannot find environment "+r.PathValue("env"))
		return
	}
	fcv, err := filteredCookbookVersions(org, constraints)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(fcv) == 0 {
		// A cookbook with no version the environment allows is left out, but
		// when that is all of them erchef lists each with none
		// (chef_sql:fetch_environment_filtered_cookbook_versions).
		all, err := cookbookVersions(org)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		for name := range all {
			fcv[name] = nil
		}
	}
	writeJSON(w, http.StatusOK, collectionListBody(r, org, "cookbooks", "version", fcv, limit))
}

func (a *API) envCookbook(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	limit, ok := numVersions(w, r, allVersions)
	if !ok {
		return
	}
	constraints, ok, err := envConstraints(org, r.PathValue("env"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "Cannot find environment "+r.PathValue("env"))
		return
	}
	name := r.PathValue("name")
	all, err := filteredCookbookVersions(org, constraints)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	versions, ok := all[name]
	if !ok {
		// Only an unknown cookbook is a 404. One with no version the
		// environment allows is listed with none.
		if ok, err = hasVersion(org, "cookbooks", name); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		} else if !ok {
			writeError(w, http.StatusNotFound, "Cannot find a cookbook named "+name)
			return
		}
	}
	writeJSON(w, http.StatusOK, collectionListBody(r, org, "cookbooks", "version", map[string][]string{name: versions}, limit))
}

func (a *API) envRecipes(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	constraints, ok, err := envConstraints(org, r.PathValue("env"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "Cannot find environment "+r.PathValue("env"))
		return
	}
	fcv, err := filteredCookbookVersions(org, constraints)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	seen := map[string]bool{}
	var recipes []string
	for name, versions := range fcv {
		raw, ok, err := org.Get("cookbooks", cookbookKey(name, versions[0])) // newest first
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !ok {
			continue
		}
		var m map[string]any
		if json.Unmarshal(raw, &m) != nil {
			continue
		}
		for _, rec := range manifestRecipes(m, name) {
			if !seen[rec] {
				seen[rec] = true
				recipes = append(recipes, rec)
			}
		}
	}
	sort.Strings(recipes)
	writeJSON(w, http.StatusOK, recipes)
}

// nodeEnvironment returns the environment a stored node is in. Naming none, or
// "", is being in _default. ok is false for a node stored with something other
// than a string (before validation refused it, or loaded from disk), which is
// in no environment, rather than an error that would fail the listing for the
// whole org.
func nodeEnvironment(raw []byte) (env string, ok bool, err error) {
	// Nearly every node names one, near the start of a document that is mostly
	// attributes, so read just that before decoding the document to find out
	// why there is no string there.
	env, ok = chefjson.String(raw, "chef_environment")
	if !ok {
		var node struct {
			ChefEnvironment any `json:"chef_environment"`
		}
		if err := chefjson.Unmarshal(raw, &node); err != nil {
			return "", false, err
		}
		if node.ChefEnvironment != nil {
			return "", false, nil
		}
	}
	if env == "" {
		env = "_default"
	}
	return env, true, nil
}

func (a *API) envNodes(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	env := r.PathValue("env")
	exists, err := envExists(org, env)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !exists {
		writeError(w, http.StatusNotFound, "Cannot find environment "+env)
		return
	}
	out := map[string]string{}
	var decodeErr error
	if err := org.Range("nodes", func(name string, raw []byte) bool {
		nodeEnv, ok, err := nodeEnvironment(raw)
		if err != nil {
			decodeErr = err
			return false
		}
		if ok && nodeEnv == env {
			out[name] = objectURL(r, org.Name(), "nodes", name)
		}
		return true
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if decodeErr != nil {
		writeError(w, http.StatusInternalServerError, decodeErr.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// envCookbookVersions is the depsolver: it answers with one version of every
// cookbook the run list needs, the newest that satisfy the environment's
// constraints, the run list's own "@" pins and the cookbooks' constraints on
// each other (see depSolver), or a 412 saying why there is no such set.
func (a *API) envCookbookVersions(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	// The body is judged before the environment is looked up, as in erchef.
	runList, msg := depsolverRunList(r)
	if msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	constraints, ok, err := envConstraints(org, r.PathValue("env"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "Cannot find environment "+r.PathValue("env"))
		return
	}
	all, err := cookbookVersions(org)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	available, err := filteredCookbookVersions(org, constraints)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// erchef first refuses run list cookbooks with no version at all, then
	// (in dep_selector) items no version satisfies under the environment's
	// constraints and the item's own pin, each reported in full.
	items := depsolverRunListItems(runList)
	var missing []string
	for _, it := range items {
		if len(all[it.cookbook]) == 0 {
			missing = append(missing, it.cookbook)
		}
	}
	if len(missing) > 0 {
		writeDepsolverError(w, depsolverNotFound(missing))
		return
	}
	var unmet []string
	// Each pinned cookbook's versions are indexed once: a run list may pin one
	// of many versions in as many ways as fit in a request, and this runs
	// before the solver's clock starts.
	pinnable := map[string]map[string]bool{}
	for _, it := range items {
		met := len(available[it.cookbook]) > 0
		if it.version != "" {
			versions, ok := pinnable[it.cookbook]
			if !ok {
				versions = make(map[string]bool, len(available[it.cookbook]))
				for _, v := range available[it.cookbook] {
					versions[chefobj.CanonicalVersion(v)] = true
				}
				pinnable[it.cookbook] = versions
			}
			met = versions[chefobj.CanonicalVersion(it.version)]
		}
		if !met {
			unmet = append(unmet, it.solutionConstraint())
		}
	}
	if len(unmet) > 0 {
		writeDepsolverError(w, depsolverConstraintsNotMet(unmet))
		return
	}

	manifests, failure, err := a.solveRunList(r.Context(), org, available, items)
	switch {
	case errors.Is(err, errDepsolverTimeout):
		// The timeout message has no unsatisfiable item to name.
		writeDepsolverError(w, map[string]any{
			"message": err.Error(), "non_existent_cookbooks": []string{}, "most_constrained_cookbooks": []string{},
		})
		return
	case errors.Is(err, errCookbookGone):
		writeError(w, http.StatusPreconditionFailed, err.Error())
		return
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	case failure != nil:
		writeDepsolverError(w, failure)
		return
	}
	solved := make(map[string]any, len(manifests))
	for name, raw := range manifests {
		solved[name] = json.RawMessage(a.withFileURLs(minimalManifest(raw), r, org.Name()))
	}
	denied, err := a.unreadableCookbooks(r, org, solved)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(denied) > 0 {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": []any{map[string]any{
			"message":                "Read permission is not granted for one or more cookbooks",
			"unauthorized_cookbooks": denied,
		}}})
		return
	}
	writeJSON(w, http.StatusOK, solved)
}

// unreadableCookbooks returns, sorted, the cookbooks of a solution the
// request's actor may not read. erchef checks every one before answering
// (oc_chef_wm_base:check_cookbook_authz), so a solution can't hand out the
// manifest, and the file URLs in it, of a cookbook the caller couldn't fetch
// directly, even one pulled in only as a dependency.
func (a *API) unreadableCookbooks(r *http.Request, org *store.Org, solved map[string]any) ([]string, error) {
	if !a.enforceACL {
		return nil, nil
	}
	actor, ok := actorFromContext(r.Context())
	if !ok || actor.IsGlobalAdmin {
		return nil, nil
	}
	var denied []string
	for name := range solved {
		allowed, err := a.actorAllowed(org, actor, "cookbooks", name, "read")
		if err != nil {
			return nil, err
		}
		if !allowed {
			denied = append(denied, name)
		}
	}
	sort.Strings(denied)
	return denied, nil
}

// roleEnvironment answers GET /roles/{role}/environments/{env} and
// /environments/{env}/roles/{role}, one resource in erchef
// (chef_wm_environment_roles): the role's run list in that environment.
func (a *API) roleEnvironment(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	role, ok := loadRole(w, org, r.PathValue("role"))
	if !ok {
		return
	}
	env := r.PathValue("env")
	exists, err := envExists(org, env)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !exists {
		writeError(w, http.StatusNotFound, notFoundMessage("environments", env))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"run_list": roleRunList(role, env)})
}

func (a *API) roleEnvironments(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	role, ok := loadRole(w, org, r.PathValue("role"))
	if !ok {
		return
	}
	envs := []string{"_default"}
	if erl, ok := role["env_run_lists"].(map[string]any); ok {
		for name := range erl {
			if name != "_default" {
				envs = append(envs, name)
			}
		}
	}
	sort.Strings(envs)
	writeJSON(w, http.StatusOK, envs)
}

func loadRole(w http.ResponseWriter, org *store.Org, name string) (map[string]any, bool) {
	raw, ok, err := org.Get("roles", name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return nil, false
	}
	if !ok {
		writeError(w, http.StatusNotFound, notFoundMessage("roles", name))
		return nil, false
	}
	role, err := chefjson.DecodeObject(raw)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return nil, false
	}
	return role, true
}

// roleRunList returns the role's run list in env: run_list for _default, and
// for any other its env_run_lists entry. A list the role does not have is nil,
// which answers null: there is no falling back to run_list.
func roleRunList(role map[string]any, env string) any {
	if env == "_default" {
		return role["run_list"]
	}
	envRunLists, _ := role["env_run_lists"].(map[string]any)
	return envRunLists[env]
}

// depsolverItem is one run list item as erchef's depsolver reads it: a
// cookbook name and, for a "name@version" item, the exact version it pins.
type depsolverItem struct {
	cookbook, version string
}

// solutionConstraint is the item as dep_selector prints a SolutionConstraint
// ("(name op version)"), which is how erchef names it in a 412: an unversioned
// item is ">= 0.0.0", a pinned one "= X.Y.Z".
func (it depsolverItem) solutionConstraint() string {
	if it.version == "" {
		return "(" + it.cookbook + " >= 0.0.0)"
	}
	v := it.version
	if strings.Count(v, ".") == 1 {
		v += ".0"
	}
	return "(" + it.cookbook + " = " + v + ")"
}

// depsolverRunList reads the run list to solve from the request, or returns the
// 400 message. A body without one has an empty one, and every item must be one a
// node's run list could hold (chef_depsolver:parse_binary_json).
func depsolverRunList(r *http.Request) (items []string, msg string) {
	const invalidJSON = "invalid JSON body"
	raw, err := decodeObjectBody(r)
	if err != nil {
		return nil, invalidJSON
	}
	doc, err := chefjson.DecodeObject(raw)
	if err != nil {
		return nil, invalidJSON
	}
	runList, ok := doc["run_list"]
	if !ok {
		return nil, ""
	}
	if !validRunList(runList) {
		return nil, "Field 'run_list' is not a valid run list"
	}
	for _, item := range runList.([]any) {
		items = append(items, item.(string)) // validRunList admits only strings
	}
	return items, ""
}

// depsolverRunListItems parses run list items as
// chef_wm_depsolver:cookbooks_for_runlist does: split on "@" for a version,
// then on "::" for the cookbook, and nothing else. A "recipe[apache2]" or
// "role[web]" item is a cookbook literally named that (chef-client expands
// roles and sends bare recipe names). Duplicates are dropped, keeping the
// first, as remove_dups does.
func depsolverRunListItems(runList []string) []depsolverItem {
	var out []depsolverItem
	seen := map[depsolverItem]bool{}
	for _, item := range runList {
		recipe, version, _ := strings.Cut(item, "@")
		name, _, _ := strings.Cut(recipe, "::")
		it := depsolverItem{cookbook: name, version: version}
		if !seen[it] {
			seen[it] = true
			out = append(out, it)
		}
	}
	return out
}

// depsolverFailure is the object erchef puts in a depsolver 412's error list.
type depsolverFailure struct {
	Message                 string   `json:"message"`
	NonExistentCookbooks    []string `json:"non_existent_cookbooks"`
	CookbooksWithNoVersions []string `json:"cookbooks_with_no_versions"`
}

func writeDepsolverError(w http.ResponseWriter, f any) {
	writeJSON(w, http.StatusPreconditionFailed, map[string]any{"error": []any{f}})
}

// depsolverNotFound is chef_wm_depsolver:not_found_message(cookbook_version,
// Names): run list cookbooks with no version at all, in run list order.
func depsolverNotFound(names []string) depsolverFailure {
	msg := "Run list contains invalid items: no such cookbook " + names[0] + "."
	if len(names) > 1 {
		msg = "Run list contains invalid items: no such cookbooks " + strings.Join(names, ", ") + "."
	}
	return depsolverFailure{Message: msg, NonExistentCookbooks: names, CookbooksWithNoVersions: []string{}}
}

// depsolverConstraintsNotMet is chef_wm_depsolver:invalid_constraints_message
// for run list items no version satisfies once the environment's constraints
// and the item's pin apply.
func depsolverConstraintsNotMet(constraints []string) depsolverFailure {
	msg := "Run list contains invalid items: no versions match the constraints on cookbook " + constraints[0] + "."
	if len(constraints) > 1 {
		msg = "Run list contains invalid items: no versions match the constraints on cookbooks " +
			strings.Join(constraints, ", ") + "."
	}
	return depsolverFailure{Message: msg, NonExistentCookbooks: []string{}, CookbooksWithNoVersions: constraints}
}
