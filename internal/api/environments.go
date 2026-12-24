package api

import (
	"errors"
	"net/http"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// defaultEnvironment is the immutable environment Chef guarantees in every org.
const defaultEnvironment = `{"name":"_default","description":"The default Chef environment","cookbook_versions":{},"json_class":"Chef::Environment","chef_type":"environment","default_attributes":{},"override_attributes":{}}`

// SeedOrg initializes a newly created organization with the objects Chef
// guarantees to exist: the _default environment. (Default authz groups and
// containers are added as those subsystems land.)
func SeedOrg(org *store.Org) error {
	_, ok, err := org.Get("environments", "_default")
	if err != nil {
		return err
	}
	if !ok {
		if err := org.Put("environments", "_default", []byte(defaultEnvironment)); err != nil {
			return err
		}
	}
	return seedAuthz(org)
}

// registerEnvironmentRoutes wires environments using the generic object CRUD
// but protects the immutable _default environment from mutation.
func (a *API) registerEnvironmentRoutes(mux *recordingMux) {
	a.registerObjectRoutes(mux, "environments")

	base := "/organizations/{org}/environments/_default"
	mux.HandleFunc("PUT "+base, func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusMethodNotAllowed, "The '_default' environment cannot be modified.")
	})
	mux.HandleFunc("DELETE "+base, func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusMethodNotAllowed, "The '_default' environment cannot be deleted.")
	})
}

// renameEnvironment stores raw, an update of the environment oldName whose body
// has the name newName, under that name, as erchef does. The environment takes
// its ACL along. Nodes, and roles' env_run_lists, refer to an environment by
// name and keep the old one, as on erchef.
//
// Renaming takes only update on the environment, as any PUT of it does, and
// nothing on the new name or the environments container: erchef authorizes the
// request against the existing object (chef_wm_named_environment:auth_info
// returns {object, AuthzId}, and oc_chef_wm_base:http_method_to_authz_perm maps
// PUT to update) and does not look at the name in the body.
func (a *API) renameEnvironment(w http.ResponseWriter, r *http.Request, org *store.Org, oldName, newName string, raw []byte) {
	err := renameTx(a.store, org.Name(), func(tx *store.Store) error {
		org, err := txScope(tx, org)
		if err != nil {
			return err
		}
		if _, ok, err := org.Delete("environments", oldName); err != nil {
			return err
		} else if !ok {
			return store.ErrNotFound
		}
		// _default exists by definition, stored or not.
		if newName == "_default" {
			return store.ErrConflict
		}
		if err := org.As(actorID(r)).Create("environments", newName, raw); err != nil {
			return err
		}
		return moveACL(org, "environments", oldName, newName)
	})
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, notFoundMessage("environments", oldName))
	case errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict, "Environment already exists")
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
		writeRaw(w, renamedLocation(w, objectURL(r, org.Name(), "environments", newName)), raw)
	}
}
