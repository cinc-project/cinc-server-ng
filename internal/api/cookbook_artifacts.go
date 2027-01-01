package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"github.com/cinc-project/cinc-server-ng/internal/chefjson"
	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// cookbook_artifacts hold the immutable, content-addressed cookbooks that
// Policyfiles pin to. They mirror cookbooks but are keyed by an opaque
// identifier rather than a version, share the same blob store and manifest
// shape, and have no _latest/_recipes aliases.

func (a *API) registerCookbookArtifactRoutes(mux *recordingMux) {
	const base = "/organizations/{org}/cookbook_artifacts"
	mux.HandleFunc("GET "+base, a.listArtifacts)
	mux.HandleFunc("GET "+base+"/{name}", a.getArtifact)
	mux.HandleFunc("GET "+base+"/{name}/{identifier}", a.getArtifactVersion)
	mux.HandleFunc("PUT "+base+"/{name}/{identifier}", a.putArtifactVersion)
	mux.HandleFunc("DELETE "+base+"/{name}/{identifier}", a.deleteArtifactVersion)
}

// artifactIdentifiers returns name -> identifiers (sorted), since artifact
// identifiers are opaque hashes with no meaningful version ordering.
func artifactIdentifiers(org *store.Org) (map[string][]string, error) {
	out := map[string][]string{}
	keys, err := org.Keys("cookbook_artifacts")
	if err != nil {
		return nil, err
	}
	for _, key := range keys {
		name, ident, ok := strings.Cut(key, "/")
		if !ok {
			continue
		}
		out[name] = append(out[name], ident)
	}
	for _, idents := range out {
		sort.Strings(idents)
	}
	return out, nil
}

func (a *API) listArtifacts(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	idents, err := artifactIdentifiers(org)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, collectionListBody(r, org, "cookbook_artifacts", "identifier", idents, allVersions))
}

func (a *API) getArtifact(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	name := r.PathValue("name")
	all, err := artifactIdentifiers(org)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	idents, ok := all[name]
	if !ok {
		writeError(w, http.StatusNotFound, "Cannot find a cookbook artifact named "+name)
		return
	}
	writeJSON(w, http.StatusOK, collectionListBody(r, org, "cookbook_artifacts", "identifier", map[string][]string{name: idents}, allVersions))
}

func (a *API) getArtifactVersion(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	name, ident := r.PathValue("name"), r.PathValue("identifier")
	raw, ok, err := org.Get("cookbook_artifacts", cookbookKey(name, ident))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "Cannot find a cookbook artifact named "+name+" with identifier "+ident)
		return
	}
	writeRaw(w, http.StatusOK, a.withFileURLs(raw, r, org.Name()))
}

func (a *API) putArtifactVersion(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	name, ident := r.PathValue("name"), r.PathValue("identifier")

	raw, err := decodeManifestBody(r)
	if err != nil {
		writeManifestError(w, err)
		return
	}
	m, err := chefjson.DecodeObject(raw)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if msg := validateArtifact(m, name, ident); msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	if err := checkManifestShape(r, raw); err != nil {
		writeManifestError(w, err)
		return
	}
	// Taken once the body has been read, which a slow client can draw out.
	defer a.versionWrites.Lock(org.Name(), "cookbook_artifacts", name)()
	// Artifacts are content-addressed and immutable: an existing identifier is
	// never overwritten. This answers the usual repeat before its files are
	// checked; Create below settles a race between two uploads.
	if _, existed, err := org.Get("cookbook_artifacts", cookbookKey(name, ident)); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	} else if existed {
		writeArtifactExists(w)
		return
	}
	if !a.stillAllowed(w, r) {
		return
	}
	// The first identifier of a name creates the artifact, whose ACL every
	// later identifier shares (erchef keeps one authz id per name).
	isNew, err := a.isNewObject(org, "cookbook_artifacts", name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !a.withBlobRefs(org, func() bool {
		if !requireBlobs(w, org, m) {
			return false
		}
		err := org.Create("cookbook_artifacts", cookbookKey(name, ident), raw)
		switch {
		case errors.Is(err, store.ErrConflict):
			writeArtifactExists(w)
		case err != nil:
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return err == nil
	}) {
		return
	}
	if err := a.grantCreatorIfNew(r, org, "cookbook_artifacts", name, isNew); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeRaw(w, http.StatusCreated, a.withFileURLs(raw, r, org.Name()))
}

// validateArtifact checks an artifact body the way erchef does
// (oc_chef_cookbook_artifact_version:validation_constraints, then
// oc_chef_wm_named_cookbook_artifact_version:validate_url_param): it has a valid
// name and identifier, and they are the URL's. It returns erchef's message, or
// "" when the body is valid.
func validateArtifact(m map[string]any, urlName, urlIdent string) string {
	fields := []struct {
		name, url string
		re        *regexp.Regexp
	}{
		{"name", urlName, cookbookNameRE},
		{"identifier", urlIdent, policyNameRE}, // chef_regex's policy_identifier
	}
	for _, f := range fields {
		v, ok := m[f.name]
		if !ok {
			return "Field '" + f.name + "' missing"
		}
		if s, isStr := v.(string); !isStr || !f.re.MatchString(s) {
			return "Field '" + f.name + "' invalid"
		}
	}
	for _, f := range fields {
		if s := m[f.name].(string); s != f.url {
			return "Field '" + f.name + "' invalid : " + f.url + " does not match " + s
		}
	}
	return ""
}

// writeArtifactExists answers the 409 for an identifier already uploaded:
// oc_chef_wm_named_cookbook_artifact_version:conflict_message, whose error is a
// string where every other one is a list.
func writeArtifactExists(w http.ResponseWriter) {
	writeJSON(w, http.StatusConflict, map[string]string{"error": "Cookbook artifact already exists"})
}

func (a *API) deleteArtifactVersion(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	name, ident := r.PathValue("name"), r.PathValue("identifier")
	defer a.versionWrites.Lock(org.Name(), "cookbook_artifacts", name)()
	if !a.stillAllowed(w, r) {
		return
	}
	raw, ok, err := org.Delete("cookbook_artifacts", cookbookKey(name, ident))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "Cannot find a cookbook artifact named "+name+" with identifier "+ident)
		return
	}
	if err := deleteVersionedACL(org, "cookbook_artifacts", name); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) == nil {
		if err := a.gcOrphanedBlobs(org, manifestChecksums(m)); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeRaw(w, http.StatusOK, a.withFileURLs(raw, r, org.Name()))
		return
	}
	writeRaw(w, http.StatusOK, raw)
}
