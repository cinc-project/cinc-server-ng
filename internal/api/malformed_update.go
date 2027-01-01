package api

import (
	"encoding/json"
	"net/http"
	"strings"
)

// refuseMalformedUpdate answers 400 to a PUT naming a missing object when its
// body is one the PUT would refuse anyway, and reports whether it did. erchef
// parses the body before it looks the object up (oc_chef_wm_base:
// malformed_request runs validate_request ahead of auth_info), so there a
// malformed body is a 400 whether or not the object exists. The existing object
// is read first here, because authorization depends on it and may pass it on
// to the handler, so the check is made once it turns out to be missing.
func refuseMalformedUpdate(w http.ResponseWriter, r *http.Request, coll, name string) bool {
	if r.Method != http.MethodPut || r.Body == nil { // nil: already judged (stillAllowed)
		return false
	}
	msg := malformedUpdate(r, coll, name)
	if msg == "" {
		return false
	}
	writeError(w, http.StatusBadRequest, msg)
	return true
}

// malformedUpdate returns the 400 message for the request's body as an update
// of name in coll, or "" when it is acceptable or coll's updates are not
// checked here.
func malformedUpdate(r *http.Request, coll, name string) string {
	const invalidJSON = "invalid JSON body"
	switch {
	case coll == "nodes" || coll == "roles" || coll == "environments":
		raw, err := decodeObjectBody(r)
		if err != nil {
			return invalidJSON
		}
		_, _, msg := prepareObject(coll, name, raw)
		return msg
	case strings.HasPrefix(coll, dataBagItemsColl("")):
		raw, _, err := decodeItem(r)
		if err != nil {
			return invalidJSON
		}
		if _, ok, err := itemForUpdate(raw, name); err != nil {
			return invalidJSON
		} else if !ok {
			return "DataBagItem name mismatch."
		}
	case coll == "clients":
		var obj map[string]any
		if json.NewDecoder(r.Body).Decode(&obj) != nil || obj == nil {
			return invalidJSON
		}
		if _, msg := clientDestinationName(obj, name); msg != "" {
			return msg
		}
		return validateClientFields(obj, requestAPIVersion(r) >= 1)
	}
	return ""
}
