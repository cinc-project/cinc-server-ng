package api

import (
	"errors"
	"net/http"
	"sync"

	"github.com/cinc-project/cinc-server-ng/internal/chefjson"
	"github.com/cinc-project/cinc-server-ng/internal/runlist"
	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// listBufPool reuses response buffers across list requests so a large list does
// not allocate (and discard) its whole JSON body every time.
var listBufPool = sync.Pool{New: func() any { b := make([]byte, 0, 4096); return &b }}

// registerObjectRoutes wires the standard Chef CRUD routes for a "named JSON
// object" collection such as nodes, roles, or environments. These share an
// identical shape: a list endpoint returning name->URL, plus create/get/
// update/delete/head on individual named objects.
func (a *API) registerObjectRoutes(mux *recordingMux, segment string) {
	base := "/organizations/{org}/" + segment
	mux.HandleFunc("GET "+base, a.listObjects(segment))
	mux.HandleFunc("POST "+base, a.createObject(segment))
	mux.HandleFunc("GET "+base+"/{name}", a.getObject(segment))
	mux.HandleFunc("PUT "+base+"/{name}", a.putObject(segment))
	mux.HandleFunc("DELETE "+base+"/{name}", a.deleteObject(segment))
	mux.HandleFunc("HEAD "+base+"/{name}", a.headObject(segment))
}

// objectURL builds the absolute URL for a named object. Global collections
// (users, which are not org-scoped) pass an empty org and are addressed at the
// top level — "/users/{name}" — rather than under "/organizations//...".
func objectURL(r *http.Request, org, segment, name string) string {
	if org == "" {
		return requestBaseURL(r) + "/" + segment + "/" + name
	}
	return requestBaseURL(r) + "/organizations/" + org + "/" + segment + "/" + name
}

// listObjects returns the collection's name->URL map. The keys are already
// sorted by the store, so the response is streamed directly into a reusable
// buffer — writing the shared URL prefix once per entry — instead of building an
// intermediate map and re-sorting and reflecting over it in encoding/json.
func (a *API) listObjects(segment string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org := a.org(w, r)
		if org == nil {
			return
		}
		keys, err := org.Keys(segment) // sorted
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		// Every value is the same prefix followed by the (escaped) name; escape the
		// constant prefix once rather than per entry.
		prefix := appendJSONStringContent(nil, objectURL(r, org.Name(), segment, ""))

		bufp := listBufPool.Get().(*[]byte)
		b := append((*bufp)[:0], '{')
		for i, k := range keys {
			if i > 0 {
				b = append(b, ',')
			}
			b = append(b, '"')
			b = appendJSONStringContent(b, k)
			b = append(b, '"', ':', '"')
			b = append(b, prefix...)
			b = appendJSONStringContent(b, k)
			b = append(b, '"')
		}
		b = append(b, '}')
		writeRaw(w, http.StatusOK, b)
		*bufp = b
		listBufPool.Put(bufp)
	}
}

// errNotObject reports a request body that is valid JSON but not an object.
var errNotObject = errors.New("request body is not a JSON object")

// decodeObjectBody reads the request body as a JSON object in the form erchef
// stores: the client's member order, exact integers, and erchef's number and
// string encoding (see chefjson).
func decodeObjectBody(r *http.Request) ([]byte, error) {
	raw, err := chefjson.Normalize(bodyReader(r))
	if err != nil {
		return nil, err
	}
	if raw[0] != '{' {
		return nil, errNotObject
	}
	return raw, nil
}

// normalizeRunLists puts a node's or role's run lists into the form erchef
// stores (chef_node:normalize/1, chef_role:normalize/1), after validation as
// erchef does it. Other collections are returned unchanged. What is stored is
// also what a PUT answers with and what search indexes.
func normalizeRunLists(segment string, raw []byte) ([]byte, error) {
	switch segment {
	case "nodes":
		return runlist.NormalizeNode(raw)
	case "roles":
		return runlist.NormalizeRole(raw)
	}
	return raw, nil
}

func (a *API) createObject(segment string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org := a.org(w, r)
		if org == nil {
			return
		}
		raw, err := decodeObjectBody(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		raw, name, msg := prepareObject(segment, "", raw)
		if msg != "" {
			writeError(w, http.StatusBadRequest, msg)
			return
		}
		if err := org.Create(segment, name, raw); errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, conflictMessage(segment))
			return
		} else if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if err := a.grantCreator(r, org, segment, name); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, map[string]string{
			"uri": objectURL(r, org.Name(), segment, name),
		})
	}
}

func (a *API) getObject(segment string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org := a.org(w, r)
		if org == nil {
			return
		}
		name := r.PathValue("name")
		raw, ok, err := viewObject(r, org, segment, name)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !ok {
			writeError(w, http.StatusNotFound, notFoundMessage(segment, name))
			return
		}
		writeRaw(w, http.StatusOK, raw)
	}
}

func (a *API) putObject(segment string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org := a.org(w, r)
		if org == nil {
			return
		}
		name := r.PathValue("name")
		if !exists(w, r, org, segment, name, notFoundMessage(segment, name)) {
			return
		}
		raw, err := decodeObjectBody(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		raw, newName, msg := prepareObject(segment, name, raw)
		if msg != "" {
			writeError(w, http.StatusBadRequest, msg)
			return
		}
		// Only an environment gets here with another name in its body: for a
		// node or role that is a mismatch, refused above.
		if newName != name {
			a.renameEnvironment(w, r, org, name, newName, raw)
			return
		}
		err = org.Update(segment, name, raw)
		if errors.Is(err, store.ErrNotFound) { // deleted since the check above
			writeError(w, http.StatusNotFound, notFoundMessage(segment, name))
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeRaw(w, http.StatusOK, raw)
	}
}

// exists reports whether coll holds key, writing a 404 carrying msg (or a 500
// on a store error) when it does not. A PUT on a named object is an update, as
// in erchef: it must find the object rather than create it, since creation goes
// through POST on the collection (which also grants the creator its ACL). The
// read the authorization layer already made for this object is reused, so the
// check costs nothing extra on the enforced hot path. A body erchef would refuse
// is a 400 even so (refuseMalformedUpdate).
func exists(w http.ResponseWriter, r *http.Request, org *store.Org, coll, key, msg string) bool {
	_, ok, err := viewObject(r, org, coll, key)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return false
	}
	if !ok {
		if refuseMalformedUpdate(w, r, coll, key) {
			return false
		}
		writeError(w, http.StatusNotFound, msg)
		return false
	}
	return true
}

func (a *API) deleteObject(segment string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org := a.org(w, r)
		if org == nil {
			return
		}
		name := r.PathValue("name")
		raw, ok, err := a.deleteWithACL(org, segment, name)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !ok {
			writeError(w, http.StatusNotFound, notFoundMessage(segment, name))
			return
		}
		writeRaw(w, http.StatusOK, raw)
	}
}

// deleteWithACL deletes an object and its ACL as one write. Apart, a delete of
// the object first would let the name be created again and then strip the new
// object's ACL, and a delete of the ACL first would leave the object readable
// under its container's ACL for a moment.
func (a *API) deleteWithACL(org *store.Org, segment, name string) (raw []byte, ok bool, err error) {
	err = a.store.TxExclusiveIn(org.Name(), func(tx *store.Store) error {
		org, err := txScope(tx, org)
		if err != nil {
			return err
		}
		if raw, ok, err = org.Delete(segment, name); err != nil || !ok {
			return err
		}
		return deleteACL(org, segment, name)
	})
	return raw, ok, err
}

func (a *API) headObject(segment string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org := a.org(w, r)
		if org == nil {
			return
		}
		_, ok, err := viewObject(r, org, segment, r.PathValue("name"))
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}
}
