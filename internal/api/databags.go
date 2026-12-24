package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"

	"github.com/cinc-project/cinc-server-ng/internal/chefjson"
	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// Data bags are a two-level namespace: the "data_bags" collection registers the
// bags, and each bag's items live in their own "databag_items:<bag>"
// collection. Items are keyed by their "id" field rather than "name".
const dataBagsColl = "data_bags"

// dataBagNameRE is erchef's data_bag_name and data_bag_item_id rule
// (chef_regex ALTERNATIVE_NAME_REGEX): letters, digits, '_', ':', '.' and '-'.
var dataBagNameRE = regexp.MustCompile(`^[.A-Za-z0-9_:-]+$`)

func dataBagItemsColl(bag string) string { return "databag_items:" + bag }

func (a *API) registerDataBagRoutes(mux *recordingMux) {
	const base = "/organizations/{org}/data"
	mux.HandleFunc("GET "+base, a.listDataBags)
	mux.HandleFunc("POST "+base, a.createDataBag)
	mux.HandleFunc("GET "+base+"/{bag}", a.listDataBagItems)
	mux.HandleFunc("POST "+base+"/{bag}", a.createDataBagItem)
	mux.HandleFunc("DELETE "+base+"/{bag}", a.deleteDataBag)
	mux.HandleFunc("GET "+base+"/{bag}/{item}", a.getDataBagItem)
	mux.HandleFunc("PUT "+base+"/{bag}/{item}", a.putDataBagItem)
	mux.HandleFunc("DELETE "+base+"/{bag}/{item}", a.deleteDataBagItem)
}

func dataBagURL(r *http.Request, org, bag string) string {
	return requestBaseURL(r) + "/organizations/" + org + "/data/" + bag
}

func (a *API) listDataBags(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	bags, err := org.Keys(dataBagsColl)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := map[string]string{}
	for _, bag := range bags {
		out[bag] = dataBagURL(r, org.Name(), bag)
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) createDataBag(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	body, err := decodeObjectBody(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	name, _ := chefjson.String(body, "name")
	if name == "" {
		writeError(w, http.StatusBadRequest, "Field 'name' missing")
		return
	}
	if !dataBagNameRE.MatchString(name) {
		writeError(w, http.StatusBadRequest, "Field 'name' invalid")
		return
	}
	if err := a.storeDataBag(r, org, name); errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "Data bag already exists")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := a.grantCreator(r, org, "data", name); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"uri": dataBagURL(r, org.Name(), name)})
}

// storeDataBag stores a new, empty data bag, or returns store.ErrConflict when
// the name is taken. Item rows are keyed by the bag's name alone, and one
// written while an earlier bag of this name was being deleted would otherwise
// appear in the new bag, so any left over are removed. That happens in the
// transaction that creates the bag, with other writes held off: a bag created
// in between would have its own items taken for leftovers.
func (a *API) storeDataBag(r *http.Request, org *store.Org, name string) error {
	return a.store.TxExclusive(func(tx *store.Store) error {
		org, err := txScope(tx, org)
		if err != nil {
			return err
		}
		if err := org.As(actorID(r)).Create(dataBagsColl, name, mustEncode(map[string]any{"name": name})); err != nil {
			return err
		}
		return deleteDataBagItems(org, name)
	})
}

func (a *API) deleteDataBag(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	bag := r.PathValue("bag")
	if _, ok, err := org.Get(dataBagsColl, bag); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	} else if !ok {
		writeError(w, http.StatusNotFound, notFoundMessage(dataBagsColl, bag))
		return
	}
	// Everything that names the bag goes before the bag itself, as for actors
	// and groups: items and the ACL are keyed by the bag's name alone, and
	// while the record stands the name cannot be created again over them. A
	// failure part-way leaves a bag that still exists, whose delete can simply
	// be retried.
	if err := deleteDataBagItems(org, bag); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Items share the bag's ACL, so the bag's is the only one to drop.
	if err := deleteACL(org, "data", bag); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	raw, ok, err := org.Delete(dataBagsColl, bag)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, notFoundMessage(dataBagsColl, bag))
		return
	}
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil {
		writeRaw(w, http.StatusOK, raw)
		return
	}
	doc["chef_type"] = chefTypeDataBag
	doc["json_class"] = jsonClassDataBag
	writeJSON(w, http.StatusOK, doc)
}

// deleteDataBagItems removes every item row stored under a bag's name.
func deleteDataBagItems(org *store.Org, bag string) error {
	items := dataBagItemsColl(bag)
	ids, err := org.Keys(items)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if _, _, err := org.Delete(items, id); err != nil {
			return err
		}
	}
	return nil
}

// bagExists reports whether the named bag exists, writing a 404 carrying msg
// if not. erchef words that 404 by route and method, so the caller supplies it.
func (a *API) bagExists(w http.ResponseWriter, org *store.Org, bag, msg string) bool {
	_, ok, err := org.Get(dataBagsColl, bag)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return false
	}
	if !ok {
		writeError(w, http.StatusNotFound, msg)
		return false
	}
	return true
}

func (a *API) listDataBagItems(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	bag := r.PathValue("bag")
	if !a.bagExists(w, org, bag, dataBagNotFoundMessage(r.Method, bag)) {
		return
	}
	ids, err := org.Keys(dataBagItemsColl(bag))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := map[string]string{}
	for _, id := range ids {
		out[id] = dataBagURL(r, org.Name(), bag) + "/" + id
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) createDataBagItem(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	bag := r.PathValue("bag")
	if !a.bagExists(w, org, bag, dataBagNotFoundMessage(r.Method, bag)) {
		return
	}
	raw, id, err := decodeItem(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if id == "" {
		writeError(w, http.StatusBadRequest, "Field 'id' missing")
		return
	}
	if !dataBagNameRE.MatchString(id) {
		writeError(w, http.StatusBadRequest, "Field 'id' invalid")
		return
	}
	if err := org.Create(dataBagItemsColl(bag), id, raw); errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "Data bag item already exists")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeRaw(w, http.StatusCreated, withTypeAndBag(bag, raw))
}

func (a *API) getDataBagItem(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	bag := r.PathValue("bag")
	if !a.bagExists(w, org, bag, dataBagItemNotFoundMessage(r.Method, bag, r.PathValue("item"))) {
		return
	}
	raw, ok, err := org.Get(dataBagItemsColl(bag), r.PathValue("item"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, dataBagItemNotFoundMessage(r.Method, bag, r.PathValue("item")))
		return
	}
	writeRaw(w, http.StatusOK, raw)
}

func (a *API) putDataBagItem(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	bag := r.PathValue("bag")
	if !a.bagExists(w, org, bag, dataBagItemNotFoundMessage(r.Method, bag, r.PathValue("item"))) {
		return
	}
	item := r.PathValue("item")
	if !exists(w, r, org, dataBagItemsColl(bag), item, dataBagItemNotFoundMessage(r.Method, bag, item)) {
		return
	}
	raw, _, err := decodeItem(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	raw, ok, err := itemForUpdate(raw, item)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if !ok {
		writeError(w, http.StatusBadRequest, "DataBagItem name mismatch.")
		return
	}
	err = org.Update(dataBagItemsColl(bag), item, raw)
	if errors.Is(err, store.ErrNotFound) { // deleted since the check above
		writeError(w, http.StatusNotFound, dataBagItemNotFoundMessage(r.Method, bag, item))
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeRaw(w, http.StatusOK, withTypeAndBag(bag, raw))
}

// itemForUpdate is chef_data_bag_item:normalized_data_bag_for_update: an item
// that leaves out its id takes the one in the URL, and one with any other id
// (null included) is refused with ok false.
func itemForUpdate(raw []byte, urlID string) (_ []byte, ok bool, err error) {
	doc, err := chefjson.DecodeObject(raw)
	if err != nil {
		return nil, false, err
	}
	id, has := doc["id"]
	if !has {
		return chefjson.AppendMember(raw, "id", chefjson.Marshal(urlID)), true, nil
	}
	return raw, id == urlID, nil
}

func (a *API) deleteDataBagItem(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	bag := r.PathValue("bag")
	if !a.bagExists(w, org, bag, dataBagItemNotFoundMessage(r.Method, bag, r.PathValue("item"))) {
		return
	}
	item := r.PathValue("item")
	raw, ok, err := org.Delete(dataBagItemsColl(bag), item)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, dataBagItemNotFoundMessage(r.Method, bag, item))
		return
	}
	writeRaw(w, http.StatusOK, wrapStoredDataBagItem(bag, item, raw))
}

// decodeItem reads a data bag item body and returns it in the form erchef
// stores (chefjson.Normalize) plus its first "id" member.
func decodeItem(r *http.Request) (raw []byte, id string, err error) {
	raw, err = decodeObjectBody(r)
	if err != nil {
		return nil, "", err
	}
	// Chef::DataBagItem#to_json nests the item's own fields under raw_data
	// beside its class metadata; unwrap that form so the item is stored as its
	// fields, the same as a bare body. An item that merely has a raw_data field
	// (no Chef::DataBagItem json_class) is kept as is.
	if class, _ := chefjson.String(raw, "json_class"); class == "Chef::DataBagItem" {
		if tree, err := chefjson.Parse(raw); err == nil {
			if inner, ok := tree.(*chefjson.Object).Get("raw_data"); ok {
				if innerObj, ok := inner.(*chefjson.Object); ok {
					raw = chefjson.Marshal(innerObj)
				}
			}
		}
	}
	id, _ = chefjson.String(raw, "id")
	return raw, id, nil
}
