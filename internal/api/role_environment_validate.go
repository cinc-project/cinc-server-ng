package api

import (
	"cmp"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/cinc-project/cinc-server-ng/internal/chefjson"
	"github.com/cinc-project/cinc-server-ng/internal/chefobj"
)

// erchef validates node, role and environment bodies (chef_node, chef_role
// and chef_environment) against chef_regex's patterns and chef_json_validator's
// run list specs, and answers 400 without storing anything. The messages are
// the ones chef_wm_malformed renders for each failure.
var (
	// roleNameRE is chef_regex's role_name (ALTERNATIVE_NAME_REGEX), which
	// is also its node_name.
	roleNameRE = regexp.MustCompile(`^[.A-Za-z0-9_:-]+$`)
	nodeNameRE = roleNameRE
	// environmentNameRE is chef_regex's environment_name (NAME_REGEX), which
	// is also its cookbook_name: no ':' allowed.
	environmentNameRE = regexp.MustCompile(`^[.A-Za-z0-9_-]+$`)

	// chef_regex's qualified_role, qualified_recipe and unqualified_recipe,
	// chosen by the item's prefix as chef_json_validator:item_type does. A
	// recipe may name its cookbook and pin a one-to-three part version.
	runListRoleRE   = regexp.MustCompile(`^role\[[.A-Za-z0-9_-]+\]$`)
	runListRecipeRE = regexp.MustCompile(`^recipe\[(?:[.A-Za-z0-9_-]+::)?[.A-Za-z0-9_-]+(?:@[0-9]+(?:\.[0-9]+){1,2})?\]$`)
	runListBareRE   = regexp.MustCompile(`^(?:[.A-Za-z0-9_-]+::)?[.A-Za-z0-9_-]+(?:@[0-9]+(?:\.[0-9]+){1,2})?$`)
)

// prepareObject turns a node, role or environment body into the document erchef
// stores: validated, with the fields it lacks filled in and its run lists
// normalized. It returns the document and its name, or the 400 message.
// urlName is the name in the request path on an update, "" on a create.
func prepareObject(segment, urlName string, raw []byte) (doc []byte, name, msg string) {
	const invalidJSON = "invalid JSON body"
	decoded, err := chefjson.DecodeObject(raw)
	if err != nil {
		return nil, "", invalidJSON
	}
	switch segment {
	case "nodes":
		msg = validateNode(urlName, raw, decoded)
	case "roles":
		msg = validateRole(urlName, raw, decoded)
	case "environments":
		msg = validateEnvironment(raw, decoded)
	}
	if msg != "" {
		return nil, "", msg
	}
	name, ok := decoded["name"].(string)
	if !ok {
		name = urlName
	}
	doc, err = normalizeRunLists(segment, chefobj.Complete(segment, name, raw, decoded))
	if err != nil {
		return nil, "", invalidJSON
	}
	return doc, name, ""
}

// The top-level keys erchef accepts (VALID_KEYS in chef_node, chef_role and
// chef_environment).
var (
	nodeKeys = []string{"name", "chef_environment", "json_class", "chef_type", "normal", "default",
		"override", "automatic", "run_list", "policy_name", "policy_group"}
	roleKeys = []string{"chef_type", "default_attributes", "description", "env_run_lists",
		"json_class", "name", "override_attributes", "run_list"}
	environmentKeys = []string{"name", "description", "json_class", "chef_type",
		"default_attributes", "override_attributes", "cookbook_versions"}
)

// checkKeys refuses a document with a top-level key outside valid, naming the
// first such key in the document as erchef does.
func checkKeys(raw []byte, doc map[string]any, valid []string) string {
	known := 0
	for _, k := range valid {
		if _, ok := doc[k]; ok {
			known++
		}
	}
	if known == len(doc) {
		return ""
	}
	// Only a refusal needs the document's order, which doc does not keep.
	tree, err := chefjson.Parse(raw)
	if err != nil {
		return "invalid JSON body"
	}
	for _, m := range tree.(*chefjson.Object).Members {
		if !slices.Contains(valid, m.Name) {
			return "Invalid key " + m.Name + " in request body"
		}
	}
	return ""
}

// checkClass checks json_class and chef_type, which must be exactly the
// type's own when present.
func checkClass(doc map[string]any, jsonClass, chefType string) string {
	if v, ok := doc["json_class"]; ok && v != jsonClass {
		return "Field 'json_class' invalid"
	}
	if v, ok := doc["chef_type"]; ok && v != chefType {
		return "Field 'chef_type' invalid"
	}
	return ""
}

// checkHashes checks that each of fields, when present, is an object
// (chef_json_validator:attribute_spec).
func checkHashes(doc map[string]any, fields ...string) string {
	for _, f := range fields {
		if v, ok := doc[f]; ok {
			if _, isObj := v.(map[string]any); !isObj {
				return "Field '" + f + "' is not a hash"
			}
		}
	}
	return ""
}

// validateNode is chef_node:validate_json_node: no unknown keys, and then each
// field in VALIDATION_CONSTRAINTS order. On an update the body may omit the
// name (the URL supplies it) but may not name a different node. A field present
// as null is refused: insert_autofill_fields fills in only a missing key.
func validateNode(urlName string, raw []byte, doc map[string]any) string {
	if v, ok := doc["name"]; urlName != "" && ok && v != urlName {
		return "Node name mismatch."
	}
	if msg := cmp.Or(checkKeys(raw, doc, nodeKeys), validateName(urlName, doc, nodeNameRE)); msg != "" {
		return msg
	}
	if env, ok := doc["chef_environment"]; ok {
		if s, isStr := env.(string); !isStr || !environmentNameRE.MatchString(s) {
			return "Field 'chef_environment' invalid"
		}
	}
	if msg := cmp.Or(
		checkClass(doc, "Chef::Node", "node"),
		checkHashes(doc, "normal", "default", "override", "automatic"),
	); msg != "" {
		return msg
	}
	if runList, ok := doc["run_list"]; ok && !validRunList(runList) {
		return "Field 'run_list' is not a valid run list"
	}
	for _, f := range []string{"policy_name", "policy_group"} {
		if v, ok := doc[f]; ok {
			if s, isStr := v.(string); !isStr || !policyNameRE.MatchString(s) {
				return "Field '" + f + "' invalid"
			}
		}
	}
	return ""
}

// validateName checks a body's name against re. A name missing on an update is
// the one in the URL.
func validateName(urlName string, doc map[string]any, re *regexp.Regexp) string {
	name, ok := doc["name"]
	if !ok {
		if urlName == "" {
			return "Field 'name' missing"
		}
		name = urlName
	}
	if s, isStr := name.(string); !isStr || !re.MatchString(s) {
		return "Field 'name' invalid"
	}
	return ""
}

// validateRole is chef_role:validate_role, which follows chef_node's order. On
// an update the body may omit its name (the URL supplies it), but may not name
// a different role.
func validateRole(urlName string, raw []byte, doc map[string]any) string {
	if v, ok := doc["name"]; urlName != "" && ok && v != urlName {
		return "Role name mismatch."
	}
	if msg := cmp.Or(
		checkKeys(raw, doc, roleKeys),
		validateName(urlName, doc, roleNameRE),
		checkClass(doc, "Chef::Role", "role"),
		checkHashes(doc, "default_attributes", "override_attributes"),
	); msg != "" {
		return msg
	}
	if runList, ok := doc["run_list"]; ok && !validRunList(runList) {
		return "Field 'run_list' is not a valid run list"
	}
	if v, ok := doc["env_run_lists"]; ok {
		envRunLists, isObj := v.(map[string]any)
		if !isObj {
			return "Field 'env_run_lists' contains invalid run lists"
		}
		for _, env := range slices.Sorted(maps.Keys(envRunLists)) {
			if !environmentNameRE.MatchString(env) {
				return "Invalid key '" + env + "' for env_run_lists"
			}
			if !validRunList(envRunLists[env]) {
				return "Field 'env_run_lists' contains invalid run lists"
			}
		}
	}
	return ""
}

// validRunList is chef_json_validator:run_list_spec.
func validRunList(v any) bool {
	items, ok := v.([]any)
	if !ok {
		return false
	}
	for _, item := range items {
		s, ok := item.(string)
		if !ok {
			return false
		}
		re := runListBareRE
		switch {
		case strings.HasPrefix(s, "recipe["):
			re = runListRecipeRE
		case strings.HasPrefix(s, "role["):
			re = runListRoleRE
		}
		if !re.MatchString(s) {
			return false
		}
	}
	return true
}

// validateEnvironment is chef_environment:validate_environment: the fields in
// environment_spec order, and only then unknown keys. The name is required on
// an update too; a different name there renames the environment.
func validateEnvironment(raw []byte, doc map[string]any) string {
	if msg := validateName("", doc, environmentNameRE); msg != "" {
		return msg
	}
	if v, ok := doc["description"]; ok {
		if _, isStr := v.(string); !isStr {
			return "Field 'description' invalid"
		}
	}
	return cmp.Or(
		checkClass(doc, "Chef::Environment", "environment"),
		checkHashes(doc, "default_attributes", "override_attributes", "cookbook_versions"),
		validateCookbookVersions(doc),
		checkKeys(raw, doc, environmentKeys),
	)
}

// validateCookbookVersions checks the entries of an environment's
// cookbook_versions (chef_cookbook_version:constraint_map_spec).
func validateCookbookVersions(doc map[string]any) string {
	versions, _ := doc["cookbook_versions"].(map[string]any)
	for _, cookbook := range slices.Sorted(maps.Keys(versions)) {
		if !environmentNameRE.MatchString(cookbook) {
			return "Invalid key '" + cookbook + "' for cookbook_versions"
		}
		c, isStr := versions[cookbook].(string)
		if !isStr || !validCookbookConstraint(c) {
			return "Invalid value '" + constraintText(versions[cookbook]) + "' for cookbook_versions"
		}
	}
	return ""
}

// constraintText renders a rejected cookbook_versions value for the error
// message: a string as itself, anything else as JSON.
func constraintText(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	b, _ := json.Marshal(v)
	return string(b)
}
