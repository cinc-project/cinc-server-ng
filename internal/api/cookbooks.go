package api

import (
	"bytes"
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/auth"
	"github.com/cinc-project/cinc-server-ng/internal/chefjson"
	"github.com/cinc-project/cinc-server-ng/internal/chefobj"
	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// Cookbook upload in Chef is a three-step flow: a client announces the file
// checksums it has via POST /sandboxes, uploads the missing ones to the file
// store, commits the sandbox, then PUTs a cookbook manifest that references
// those checksums. Files live in an in-memory blob store keyed by hex MD5;
// manifests live in the "cookbooks" collection keyed by "name/version".

func (a *API) registerCookbookRoutes(mux *recordingMux) {
	a.registerFileStoreRoutes(mux)
	a.registerSandboxRoutes(mux)

	const base = "/organizations/{org}/cookbooks"
	mux.HandleFunc("GET "+base, a.listCookbooks)
	mux.HandleFunc("GET "+base+"/_latest", a.cookbooksLatest)
	mux.HandleFunc("GET "+base+"/_recipes", a.cookbookRecipesEndpoint)
	mux.HandleFunc("GET "+base+"/{name}", a.getCookbook)
	mux.HandleFunc("GET "+base+"/{name}/{version}", a.getCookbookVersion)
	mux.HandleFunc("PUT "+base+"/{name}/{version}", a.putCookbookVersion)
	mux.HandleFunc("DELETE "+base+"/{name}/{version}", a.deleteCookbookVersion)

	mux.HandleFunc("GET /organizations/{org}/universe", a.universe)
}

// universe reports every cookbook version with its dependency constraints and
// download location, as consumed by Policyfile/Berkshelf dependency solvers.
func (a *API) universe(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	cv, err := cookbookVersions(org)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := map[string]any{}
	for name, vers := range cv {
		versions := map[string]any{}
		for _, v := range vers {
			raw, ok, err := org.Get("cookbooks", cookbookKey(name, v))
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
			url := cookbookBaseURL(r, org.Name(), name) + "/" + v
			versions[v] = map[string]any{
				"location_type": "chef_server",
				"location_path": url,
				"download_url":  url,
				"dependencies":  manifestDependencies(m),
			}
		}
		out[name] = versions
	}
	writeJSON(w, http.StatusOK, out)
}

// manifestDependencies extracts metadata.dependencies, defaulting to an empty
// object so the universe entry always carries a dependencies map.
func manifestDependencies(m map[string]any) map[string]any {
	if md, ok := m["metadata"].(map[string]any); ok {
		if deps, ok := md["dependencies"].(map[string]any); ok {
			return deps
		}
	}
	return map[string]any{}
}

// --- file store -----------------------------------------------------------

func (a *API) registerFileStoreRoutes(mux *recordingMux) {
	const base = "/organizations/{org}/file_store/{checksum}"
	mux.HandleFunc("PUT "+base, a.putFile)
	mux.HandleFunc("GET "+base, a.getFile)
}

// fileStoreURL builds the URL a client uses to transfer one cookbook file
// body. When the server configured a file-store key, the URL carries a
// pre-signed grant for op that expires — the file store is exempt from Mixlib
// signing (clients use these URLs unsigned, as they would a real Chef server's
// bookshelf URLs), so the URL itself is what authorizes the transfer. With no
// key configured the URL is bare, preserving the package's permissive default.
func (a *API) fileStoreURL(r *http.Request, org, checksum, op string) string {
	url := requestBaseURL(r) + "/organizations/" + org + "/file_store/" + checksum
	if len(a.fileStoreKey) == 0 {
		return url
	}
	exp := time.Now().Add(fileStoreGrantTTL)
	return url + "?" + auth.FileStoreQuery(a.fileStoreKey, org, checksum, op, exp)
}

// fileStoreGrantTTL is how long a pre-signed file-store URL stays valid. It
// must comfortably outlast a chef-client run that fetches every file in a
// cookbook from a manifest read at the start of the run.
const fileStoreGrantTTL = time.Hour

// refuseSignedFileStore refuses a file-store transfer that carries a signed
// actor. The server authorizes the file store by the pre-signed grant in the
// URL and attaches no actor when it does; a request that arrives with one was
// authenticated as an ordinary signed request, so its grant was never checked.
// That can only happen if the auth layer and the router disagreed about the
// path, and the transfer must not go ahead on a signature alone.
func refuseSignedFileStore(w http.ResponseWriter, r *http.Request) bool {
	if _, ok := actorFromContext(r.Context()); !ok {
		return false
	}
	writeError(w, http.StatusUnauthorized, "file store transfers are authorized by the pre-signed URL the server issued")
	return true
}

func (a *API) putFile(w http.ResponseWriter, r *http.Request) {
	if refuseSignedFileStore(w, r) {
		return
	}
	org := a.org(w, r)
	if org == nil {
		return
	}
	checksum := r.PathValue("checksum")
	// The server caps the body (MaxFileStoreBytes); past it the read fails.
	body, err := io.ReadAll(r.Body)
	if err != nil {
		if tooBig, ok := errors.AsType[*http.MaxBytesError](err); ok {
			WriteTooLarge(w, "File", tooBig.Limit)
			return
		}
		writeError(w, http.StatusBadRequest, "could not read request body")
		return
	}
	// MD5 is mandated by the Chef file-store protocol: clients content-address
	// uploads by hex MD5 and pass that checksum in the URL. This verifies the
	// body matches the client-supplied key; it is not a security hash. Changing
	// it would reject every genuine chef-client/knife upload.
	// nosemgrep: go-weak-hash
	sum := md5.Sum(body)
	if hex.EncodeToString(sum[:]) != checksum {
		writeError(w, http.StatusBadRequest, "Checksum of uploaded content does not match "+checksum)
		return
	}
	// A file already stored is kept as it is. MD5 collides, and an upload URL
	// outlives the upload: replacing the file would let whoever made both
	// halves of a collision swap one in under a cookbook that has since been
	// reviewed and frozen, with every client's checksum still matching.
	if has, err := org.HasBlob(checksum); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	} else if has {
		w.WriteHeader(http.StatusOK)
		return
	}
	if err := org.PutBlob(checksum, body); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (a *API) getFile(w http.ResponseWriter, r *http.Request) {
	if refuseSignedFileStore(w, r) {
		return
	}
	org := a.org(w, r)
	if org == nil {
		return
	}
	data, release, ok, err := org.BlobView(r.PathValue("checksum"))
	defer release()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "File not found")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// --- sandboxes ------------------------------------------------------------

func (a *API) registerSandboxRoutes(mux *recordingMux) {
	mux.HandleFunc("POST /organizations/{org}/sandboxes", a.createSandbox)
	mux.HandleFunc("PUT /organizations/{org}/sandboxes/{id}", a.commitSandbox)
}

func (a *API) createSandbox(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "could not read request body")
		return
	}
	sums, msg := sandboxChecksums(body)
	if msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}

	id := newSandboxID()
	out := map[string]any{}
	// A file reported as needing no upload must survive until the sandbox is
	// stored to protect it.
	if !a.withBlobRefs(org, func() bool {
		for _, sum := range sums {
			has, err := org.HasBlob(sum)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return false
			}
			if has {
				out[sum] = map[string]any{"needs_upload": false}
			} else {
				out[sum] = map[string]any{"url": a.fileStoreURL(r, org.Name(), sum, auth.FileStorePut), "needs_upload": true}
			}
		}
		doc := map[string]any{
			"sandbox_id":   id,
			"checksums":    sums,
			"is_completed": false,
			"create_time":  a.now().UTC().Format(time.RFC3339),
		}
		if err := org.Put("sandboxes", id, mustEncode(doc)); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return false
		}
		return true
	}) {
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"sandbox_id": id,
		"uri":        requestBaseURL(r) + "/organizations/" + org.Name() + "/sandboxes/" + id,
		"checksums":  out,
	})
}

// sandboxChecksums returns the sorted checksums a sandbox request announces,
// or the message erchef rejects it with. chef_sandbox:valid_checksum_hash
// wants at least one checksum, each 32 hex digits (either case) mapped to
// null, and chef_wm_malformed renders any failure as the constraint's
// message, "Bad checksums!". Without this, any string became a file-store
// path and an upload grant.
func sandboxChecksums(body []byte) ([]string, string) {
	const bad = "Bad checksums!"
	var req map[string]json.RawMessage
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, "invalid JSON"
	}
	raw, ok := req["checksums"]
	if !ok {
		return nil, "Field 'checksums' missing"
	}
	var entries map[string]json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil || entries == nil || len(entries) == 0 {
		return nil, bad
	}
	sums := make([]string, 0, len(entries))
	for sum, v := range entries {
		if !isMD5Hex(sum) || string(bytes.TrimSpace(v)) != "null" {
			return nil, bad
		}
		sums = append(sums, sum)
	}
	sort.Strings(sums)
	return sums, ""
}

// isMD5Hex is chef_sandbox:is_md5_hex: exactly 32 hex digits.
func isMD5Hex(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

func (a *API) commitSandbox(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	// chef_wm_named_sandbox:validate_request. (Chef Infra Server means to send
	// this message, "complete" included, but has no clause to render it and
	// answers 500.)
	raw, err := decodeObjectBody(r)
	if err != nil && !errors.Is(err, errNotObject) {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if m, _ := chefjson.DecodeObject(raw); m["is_completed"] != true {
		writeError(w, http.StatusBadRequest, `JSON body must contain key '"complete"' with value 'true'.`)
		return
	}
	// From reading the sandbox through storing it committed, a sweep must
	// neither delete it nor the files it checks.
	a.withBlobRefs(org, func() bool { a.commitSandboxLocked(w, r, org); return true })
}

func (a *API) commitSandboxLocked(w http.ResponseWriter, r *http.Request, org *store.Org) {
	id := r.PathValue("id")
	raw, ok, err := org.Get("sandboxes", id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var doc storedSandbox
	if ok {
		if err := json.Unmarshal(raw, &doc); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	// erchef deletes a sandbox when it is committed. Here its record stays, to
	// protect its files until it expires, but it is gone to clients.
	if !ok || doc.IsCompleted {
		writeError(w, http.StatusNotFound, "No such sandbox '"+id+"'.")
		return
	}

	var missing []string
	for _, sum := range doc.Checksums {
		has, err := org.HasBlob(sum)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !has {
			missing = append(missing, sum)
		}
	}
	if len(missing) > 0 {
		writeError(w, http.StatusServiceUnavailable, "Cannot update sandbox "+id+
			": the following checksums have not been uploaded: "+strings.Join(missing, ", "))
		return
	}

	now := a.now().UTC()
	// The stored form keeps when the sandbox was made and committed, which
	// decides when SweepSandboxes may reclaim its files.
	stored := map[string]any{
		"guid":         id,
		"name":         id,
		"checksums":    doc.Checksums,
		"is_completed": true,
		"create_time":  doc.CreateTime,
		"commit_time":  now.Format(time.RFC3339),
	}
	if err := org.Put("sandboxes", id, mustEncode(stored)); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// chef_wm_named_sandbox:sandbox_to_ejson, whose create_time is the time of
	// the commit.
	writeJSON(w, http.StatusOK, map[string]any{
		"guid":         id,
		"name":         id,
		"checksums":    doc.Checksums,
		"create_time":  now.Format("2006-01-02T15:04:05") + "+00:00",
		"is_completed": true,
	})
}

// newSandboxID returns a random id of the form erchef gives a sandbox: 32 hex
// digits. It must not derive from the checksums, or two clients uploading the
// same files at once would share a sandbox, and the first commit would end it
// for both.
func newSandboxID() string {
	id := make([]byte, 16)
	_, _ = rand.Read(id) // never fails
	return hex.EncodeToString(id)
}

// --- cookbooks ------------------------------------------------------------

func cookbookKey(name, version string) string { return name + "/" + version }

// collectionItemURL builds the URL for a versioned-collection item such as
// /organizations/{org}/cookbooks/{name} (shared by cookbooks and artifacts).
func collectionItemURL(r *http.Request, org, segment, name string) string {
	return requestBaseURL(r) + "/organizations/" + org + "/" + segment + "/" + name
}

func cookbookBaseURL(r *http.Request, org, name string) string {
	return collectionItemURL(r, org, "cookbooks", name)
}

// cookbookVersions returns name -> versions (each list sorted newest first).
func cookbookVersions(org *store.Org) (map[string][]string, error) {
	keys, err := org.Keys("cookbooks")
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, key := range keys {
		name, version, ok := strings.Cut(key, "/")
		if !ok {
			continue
		}
		out[name] = append(out[name], version)
	}
	for _, vers := range out {
		sort.Slice(vers, func(i, j int) bool { return compareVersions(vers[i], vers[j]) > 0 })
	}
	return out, nil
}

func (a *API) listCookbooks(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	limit, ok := numVersions(w, r, 1)
	if !ok {
		return
	}
	cv, err := cookbookVersions(org)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, collectionListBody(r, org, "cookbooks", "version", cv, limit))
}

// cookbookVersionsFor returns one cookbook's versions (sorted newest first)
// without building — and sorting — the version map for every other cookbook the
// way cookbookVersions does. Returns nil if the cookbook has no versions.
func cookbookVersionsFor(org *store.Org, name string) ([]string, error) {
	keys, err := org.Keys("cookbooks") // not Range, which reads every manifest
	if err != nil {
		return nil, err
	}
	var vers []string
	for _, key := range keys {
		if version, ok := strings.CutPrefix(key, name+"/"); ok {
			vers = append(vers, version)
		}
	}
	sort.Slice(vers, func(i, j int) bool { return compareVersions(vers[i], vers[j]) > 0 })
	return vers, nil
}

func (a *API) getCookbook(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	// erchef validates num_versions on this route too, then ignores it: one
	// cookbook always lists every version (chef_wm_cookbooks:to_json/3).
	if _, ok := numVersions(w, r, 1); !ok {
		return
	}
	name := r.PathValue("name")
	vers, err := cookbookVersionsFor(org, name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(vers) == 0 {
		writeError(w, http.StatusNotFound, "Cannot find a cookbook named "+name)
		return
	}
	writeJSON(w, http.StatusOK, collectionListBody(r, org, "cookbooks", "version", map[string][]string{name: vers}, allVersions))
}

// collectionListBody builds the Chef "name -> {url, versions:[...]}" structure
// shared by cookbooks and cookbook_artifacts. label is the per-entry key that
// names the item ("version" for cookbooks, "identifier" for artifacts). limit
// caps each list (allVersions for no cap); callers take it from numVersions
// where erchef honours num_versions.
func collectionListBody(r *http.Request, org *store.Org, segment, label string, items map[string][]string, limit int) map[string]any {
	out := map[string]any{}
	for name, vals := range items {
		if limit >= 0 && len(vals) > limit {
			vals = vals[:limit]
		}
		entries := make([]map[string]string, 0, len(vals))
		for _, v := range vals {
			entries = append(entries, map[string]string{
				"url": collectionItemURL(r, org.Name(), segment, name) + "/" + v,
				label: v,
			})
		}
		out[name] = map[string]any{
			"url":      collectionItemURL(r, org.Name(), segment, name),
			"versions": entries,
		}
	}
	return out
}

// allVersions is the numVersions result for num_versions=all.
const allVersions = -1

// invalidNumVersions is erchef's 400 for a num_versions it cannot parse
// (chef_wm_malformed:malformed_request_message(invalid_num_versions, ...)).
const invalidNumVersions = "You have requested an invalid number of versions (x >= 0 || 'all')"

// numVersions reads the num_versions query parameter the way
// chef_wm_util:num_versions/2 does: absent means def, "all" means every
// version, and anything else must be a non-negative integer in
// string:to_integer/1's syntax (one optional sign, digits, nothing after), or
// the request is a 400. A value too large for an int caps nothing. On a 400 it
// writes the response and returns ok=false.
func numVersions(w http.ResponseWriter, r *http.Request, def int) (limit int, ok bool) {
	vals := r.URL.Query()["num_versions"]
	if len(vals) == 0 {
		return def, true
	}
	if n, valid := parseNumVersions(vals[0]); valid {
		return n, true
	}
	writeError(w, http.StatusBadRequest, invalidNumVersions)
	return 0, false
}

func parseNumVersions(s string) (int, bool) {
	if s == "all" {
		return allVersions, true
	}
	digits := s
	negative := false
	if digits != "" && (digits[0] == '+' || digits[0] == '-') {
		negative = digits[0] == '-'
		digits = digits[1:]
	}
	if digits == "" || strings.Trim(digits, "0123456789") != "" {
		return 0, false
	}
	if strings.Trim(digits, "0") == "" {
		return 0, true // "0", "-0", "+000"
	}
	if negative {
		return 0, false
	}
	n, err := strconv.Atoi(digits)
	if err != nil {
		return allVersions, true // more versions than any cookbook can have
	}
	return n, true
}

// resolveVersion maps the "_latest" alias to the newest stored version.
func resolveVersion(org *store.Org, name, version string) (string, bool, error) {
	if version != "_latest" && version != "latest" {
		return version, true, nil
	}
	cv, err := cookbookVersions(org)
	if err != nil {
		return "", false, err
	}
	vers := cv[name]
	if len(vers) == 0 {
		return "", false, nil
	}
	return vers[0], true, nil // sorted newest first
}

// findVersion looks up a cookbook version and returns the spelling it is stored
// under. A version is its numbers, as in erchef, so 1.0 names the version stored
// as 1.0.0; new versions are stored in that three-part form. An older
// cinc-server-ng stored the spelling it was sent, which is found by comparing.
// When there is no such version, stored is the spelling to store it under.
func findVersion(org *store.Org, name, version string) (raw []byte, stored string, ok bool, err error) {
	canonical := chefobj.CanonicalVersion(version)
	if raw, ok, err = org.Get("cookbooks", cookbookKey(name, canonical)); err != nil || ok {
		return raw, canonical, ok, err
	}
	versions, err := cookbookVersionsFor(org, name)
	if err != nil {
		return nil, "", false, err
	}
	for _, v := range versions {
		if chefobj.CanonicalVersion(v) == canonical {
			raw, ok, err = org.Get("cookbooks", cookbookKey(name, v))
			return raw, v, ok, err
		}
	}
	return nil, canonical, false, nil
}

// writeVersionNotFound answers a request for a cookbook version that is not
// stored: 400 for one that is no version at all, as erchef answers it, and 404
// otherwise. A chef-repo loaded at startup may hold a version erchef would not
// accept, so the lookup comes first.
func writeVersionNotFound(w http.ResponseWriter, name, version string) {
	if !validCookbookVersion(version) {
		writeError(w, http.StatusBadRequest, "Invalid cookbook version '"+version+"'.")
		return
	}
	writeError(w, http.StatusNotFound, "Cannot find a cookbook named "+name+" version "+version)
}

func (a *API) getCookbookVersion(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	name := r.PathValue("name")
	version, ok, err := resolveVersion(org, name, r.PathValue("version"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "Cannot find a cookbook named "+name)
		return
	}
	raw, _, ok, err := findVersion(org, name, version)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeVersionNotFound(w, name, version)
		return
	}

	writeRaw(w, http.StatusOK, a.withFileURLs(raw, r, org.Name()))
}

func (a *API) putCookbookVersion(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	name := r.PathValue("name")
	version := r.PathValue("version")
	if msg := validateCookbookURL(name, version); msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}

	raw, err := decodeManifestBody(r)
	if err != nil {
		writeManifestError(w, err)
		return
	}
	tree, err := chefjson.Parse(raw)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	obj, _ := tree.(*chefjson.Object) // decodeManifestBody admits only objects
	if msg := validateCookbookManifest(obj, name, version, requestAPIVersion(r) >= 2); msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}

	// Taken once the body has been read, which a slow client can draw out.
	defer a.versionWrites.Lock(org.Name(), "cookbooks", name)()
	if !a.stillAllowed(w, r) {
		return
	}
	prev, version, existed, err := findVersion(org, name, version)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// The first version of a name creates the cookbook, whose ACL every later
	// version shares.
	isNew := false
	if !existed {
		if isNew, err = a.isNewObject(org, "cookbooks", name); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	// A frozen version is overwritten only with ?force, and stays frozen: erchef
	// (chef_wm_cookbook_version is_conflict/from_json) never clears "frozen?".
	if existed && storedFrozen(prev) {
		if !isForced(r) {
			writeError(w, http.StatusConflict, "The cookbook "+name+" at version "+chefobj.CanonicalVersion(version)+
				" is frozen. Use the 'force' option to override.")
			return
		}
		obj.Set("frozen?", true)
	}

	raw = chefjson.Marshal(obj) // with its defaults filled in
	m, err := chefjson.DecodeObject(raw)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	// Every referenced file must already be in the blob store, and stay there
	// until the manifest that references it is stored.
	if !a.withBlobRefs(org, func() bool {
		if !requireBlobs(w, org, m) {
			return false
		}
		if err := org.Put("cookbooks", cookbookKey(name, version), raw); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return false
		}
		return true
	}) {
		return
	}
	if err := a.grantCreatorIfNew(r, org, "cookbooks", name, isNew); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// An overwrite drops references of the previous manifest just as a delete
	// does, so it has to collect what those were the last reference to. Only
	// what the new manifest leaves out can be: the rest is not worth reading
	// every manifest in the org for, and usually there is nothing else. Run
	// after the Put, so gcOrphanedBlobs sees the new manifest and keeps anything
	// it still points at.
	if existed {
		var old map[string]any
		if json.Unmarshal(prev, &old) == nil {
			if err := a.gcOrphanedBlobs(org, droppedChecksums(old, m)); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
	}

	status := http.StatusCreated
	if existed {
		status = http.StatusOK
	}
	writeRaw(w, status, a.withFileURLs(raw, r, org.Name()))
}

// storedFrozen reports whether a stored cookbook version has "frozen?" set.
func storedFrozen(doc []byte) bool {
	var v struct {
		Frozen bool `json:"frozen?"`
	}
	return json.Unmarshal(doc, &v) == nil && v.Frozen
}

// isForced mirrors erchef's is_forced: a "force" query parameter with any value
// other than "false" (an empty one included) is a force.
func isForced(r *http.Request) bool {
	q := r.URL.Query()
	return q.Has("force") && q.Get("force") != "false"
}

func (a *API) deleteCookbookVersion(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	name := r.PathValue("name")
	version, ok, err := resolveVersion(org, name, r.PathValue("version"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "Cannot find a cookbook named "+name)
		return
	}
	defer a.versionWrites.Lock(org.Name(), "cookbooks", name)()
	if !a.stillAllowed(w, r) {
		return
	}
	_, stored, _, err := findVersion(org, name, version)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	raw, ok, err := org.Delete("cookbooks", cookbookKey(name, stored))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeVersionNotFound(w, name, version)
		return
	}
	if err := deleteVersionedACL(org, "cookbooks", name); err != nil {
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

// deleteVersionedACL drops a versioned object's ACL once its last version is
// gone. A cookbook's (or artifact's) ACL governs every version it has, so it
// must survive while any remains — and must not survive the last, or the next
// upload of that name inherits it.
func deleteVersionedACL(org *store.Org, coll, name string) error {
	remaining, err := hasVersion(org, coll, name)
	if err != nil || remaining {
		return err
	}
	return deleteACL(org, coll, name)
}

// hasVersion reports whether a versioned collection (cookbooks or cookbook
// artifacts, keyed "name/version") holds any version of name.
func hasVersion(org *store.Org, coll, name string) (bool, error) {
	keys, err := org.Keys(coll) // not Range, which reads every manifest
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(keys, func(key string) bool {
		return strings.HasPrefix(key, name+"/")
	}), nil
}

func (a *API) cookbooksLatest(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	if _, ok := numVersions(w, r, 1); !ok { // validated, then unused, as in erchef
		return
	}
	cv, err := cookbookVersions(org)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := map[string]string{}
	for name, vers := range cv {
		if len(vers) > 0 {
			out[name] = cookbookBaseURL(r, org.Name(), name) + "/" + vers[0]
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) cookbookRecipesEndpoint(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	if _, ok := numVersions(w, r, 1); !ok { // validated, then unused, as in erchef
		return
	}
	cv, err := cookbookVersions(org)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	seen := map[string]bool{}
	var recipes []string
	for name, vers := range cv {
		if len(vers) == 0 {
			continue
		}
		raw, ok, err := org.Get("cookbooks", cookbookKey(name, vers[0]))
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

// --- manifest helpers -----------------------------------------------------

// walkFileEntries invokes fn for every object in the manifest that carries a
// "checksum" string. This is shape-agnostic: it handles both the modern
// "all_files" manifest and the older per-segment ("recipes", "files", ...)
// layout.
func walkFileEntries(v any, fn func(obj map[string]any)) {
	switch t := v.(type) {
	case map[string]any:
		if _, ok := t["checksum"].(string); ok {
			fn(t)
		}
		for _, val := range t {
			walkFileEntries(val, fn)
		}
	case []any:
		for _, val := range t {
			walkFileEntries(val, fn)
		}
	}
}

func manifestChecksums(m map[string]any) []string {
	var sums []string
	walkFileEntries(m, func(obj map[string]any) {
		if sum, ok := obj["checksum"].(string); ok {
			sums = append(sums, sum)
		}
	})
	return sums
}

// droppedChecksums returns the checksums manifest prev references and next does
// not.
func droppedChecksums(prev, next map[string]any) []string {
	kept := map[string]bool{}
	for _, sum := range manifestChecksums(next) {
		kept[sum] = true
	}
	return slices.DeleteFunc(manifestChecksums(prev), func(sum string) bool { return kept[sum] })
}

// referencedChecksums returns the set of file-store checksums still referenced
// by any stored cookbook or cookbook_artifact manifest.
func referencedChecksums(org *store.Org) (map[string]bool, error) {
	refs := map[string]bool{}
	for _, coll := range []string{"cookbooks", "cookbook_artifacts"} {
		keys, err := org.Keys(coll)
		if err != nil {
			return nil, err
		}
		for _, key := range keys {
			raw, ok, err := org.Get(coll, key)
			if err != nil {
				return nil, err
			}
			if !ok {
				continue
			}
			var m map[string]any
			if json.Unmarshal(raw, &m) != nil {
				continue
			}
			for _, sum := range manifestChecksums(m) {
				refs[sum] = true
			}
		}
	}
	return refs, nil
}

// FileChecksums returns the checksums of every cookbook file org has a use for:
// those its cookbooks and artifacts are made of, and those of open sandboxes. A
// store cannot list its files, and any other is waiting to be swept.
func FileChecksums(org *store.Org, now time.Time) ([]string, error) {
	sums, err := referencedChecksums(org)
	if err != nil {
		return nil, err
	}
	open, err := openSandboxChecksums(org, now)
	if err != nil {
		return nil, err
	}
	maps.Copy(sums, open)
	return slices.Sorted(maps.Keys(sums)), nil
}

// requireBlobs reports whether every file manifest m references is in the
// blob store, answering 400 (or 500) when one is not. The caller holds the
// org's blob-reference lock shared through the write that records m.
func requireBlobs(w http.ResponseWriter, org *store.Org, m map[string]any) bool {
	for _, sum := range manifestChecksums(m) {
		has, err := org.HasBlob(sum)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return false
		}
		if !has {
			writeError(w, http.StatusBadRequest, "Manifest has a checksum that hasn't been uploaded: "+sum)
			return false
		}
	}
	return true
}

// withBlobRefs runs fn holding org's blob-reference lock shared (see
// blobRefLocks) and returns what fn does.
func (a *API) withBlobRefs(org *store.Org, fn func() bool) bool {
	l := a.blobRefs.org(org.Name())
	l.RLock()
	defer l.RUnlock()
	return fn()
}

// gcOrphanedBlobs deletes each candidate checksum from the file store unless it
// is still referenced by some remaining cookbook or artifact manifest. Call it
// after removing a manifest so its now-orphaned content becomes unavailable,
// while content shared with another version/artifact survives. So does content
// an unexpired sandbox names: its client was told not to upload the file, or
// has uploaded it already, and the manifest that uses it is still to come.
// SweepSandboxes reclaims that when the sandbox expires. It holds the org's
// blob-reference lock exclusively, so the caller must not hold it.
func (a *API) gcOrphanedBlobs(org *store.Org, candidates []string) error {
	if len(candidates) == 0 {
		return nil
	}
	l := a.blobRefs.org(org.Name())
	l.Lock()
	defer l.Unlock()
	promised, err := openSandboxChecksums(org, a.now())
	if err != nil {
		return err
	}
	var orphans []string
	for _, sum := range candidates {
		if !promised[sum] {
			orphans = append(orphans, sum)
		}
	}
	return collectOrphanedBlobs(org, orphans)
}

// collectOrphanedBlobs is gcOrphanedBlobs for a caller already holding the
// org's blob-reference lock exclusively, and having left out of candidates what
// an unexpired sandbox names.
func collectOrphanedBlobs(org *store.Org, candidates []string) error {
	if len(candidates) == 0 {
		return nil
	}
	referenced, err := referencedChecksums(org)
	if err != nil {
		return err
	}
	if testHookBlobGC != nil {
		testHookBlobGC()
	}
	for _, sum := range candidates {
		if !referenced[sum] {
			if err := org.DeleteBlob(sum); err != nil {
				return err
			}
		}
	}
	return nil
}

// errRepeatedNames reports a manifest with a repeated member name.
var errRepeatedNames = errors.New("manifest repeats a member name")

// decodeManifestBody reads a cookbook or artifact manifest. Unlike other
// documents, a manifest may not repeat a member name anywhere: the server acts
// on its checksums itself (the upload check, signed file URLs, blob garbage
// collection), and with a repeat it would read one member while a Ruby client
// reads another, so a checksum that was never uploaded could get through.
// Ruby's Hash cannot hold a repeated key, so no Chef tooling produces one.
func decodeManifestBody(r *http.Request) ([]byte, error) {
	raw, err := decodeObjectBody(r)
	if err != nil {
		return nil, err
	}
	if chefjson.HasRepeatedNames(raw) {
		return nil, errRepeatedNames
	}
	return raw, nil
}

// writeManifestError answers a manifest decodeManifestBody or
// checkManifestShape refused: with Chef's message for one in another API
// version's shape, as invalid JSON otherwise.
func writeManifestError(w http.ResponseWriter, err error) {
	if msg, ok := err.(manifestShapeError); ok {
		writeError(w, http.StatusBadRequest, string(msg))
		return
	}
	writeError(w, http.StatusBadRequest, "invalid JSON body")
}

// withFileURLs returns a stored manifest as the request's client reads it: in
// the shape its API version uses (shapeManifest), with each file's download
// URL added.
func (a *API) withFileURLs(raw []byte, r *http.Request, org string) []byte {
	tree, err := chefjson.Parse(raw)
	if err != nil {
		return raw
	}
	if obj, ok := tree.(*chefjson.Object); ok {
		shapeManifest(obj, requestAPIVersion(r))
	}
	walkFileObjects(tree, func(obj *chefjson.Object) {
		if sum, ok := obj.Get("checksum"); ok {
			if sum, ok := sum.(string); ok {
				obj.Set("url", a.fileStoreURL(r, org, sum, auth.FileStoreGet))
			}
		}
	})
	return chefjson.Marshal(tree)
}

// walkFileObjects is walkFileEntries over a chefjson tree: it calls fn for
// every object that carries a checksum, at any depth.
func walkFileObjects(v any, fn func(obj *chefjson.Object)) {
	switch t := v.(type) {
	case *chefjson.Object:
		if _, ok := t.Get("checksum"); ok {
			fn(t)
		}
		for _, m := range t.Members {
			walkFileObjects(m.Value, fn)
		}
	case []any:
		for _, e := range t {
			walkFileObjects(e, fn)
		}
	}
}

// manifestRecipes returns the run-list recipe names for a cookbook manifest:
// "<cookbook>" for the default recipe and "<cookbook>::<name>" otherwise.
func manifestRecipes(m map[string]any, cookbook string) []string {
	var recipes []string
	walkFileEntries(m, func(obj map[string]any) {
		path, _ := obj["path"].(string)
		if !strings.HasPrefix(path, "recipes/") || !strings.HasSuffix(path, ".rb") {
			return
		}
		base := strings.TrimSuffix(strings.TrimPrefix(path, "recipes/"), ".rb")
		if base == "default" {
			recipes = append(recipes, cookbook)
		} else {
			recipes = append(recipes, cookbook+"::"+base)
		}
	})
	return recipes
}

// compareVersions orders dotted numeric versions (e.g. "1.2.0" vs "1.10.0"),
// returning -1, 0, or 1. Missing trailing segments are treated as zero.
//
// A segment that is not an integer is compared lexically instead. Chef rejects
// such a version, but this server stores whatever it is handed, and the previous
// behaviour — strconv.Atoi with 0 on failure — made "1.0.0-alpha" and "1.0.0"
// compare *equal*. That leaves the ordering non-total, and the version sorts
// built on it use sort.Slice, which is not stable: which of two such versions
// "_latest" resolved to depended on the order the store happened to return them
// in. Lexical fallback is not semver prerelease ordering (nothing here claims to
// be), but it is deterministic, which is the property the callers need.
func compareVersions(a, b string) int {
	as := strings.Split(a, ".")
	bs := strings.Split(b, ".")
	for i := 0; i < len(as) || i < len(bs); i++ {
		av, bv := "0", "0"
		if i < len(as) {
			av = as[i]
		}
		if i < len(bs) {
			bv = bs[i]
		}
		if av == bv {
			continue
		}
		an, aerr := strconv.Atoi(av)
		bn, berr := strconv.Atoi(bv)
		if aerr != nil || berr != nil {
			return strings.Compare(av, bv)
		}
		if an != bn {
			if an < bn {
				return -1
			}
			return 1
		}
	}
	return 0
}
