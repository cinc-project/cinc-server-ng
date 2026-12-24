// Package chefobj holds what erchef knows about the shape of a stored node,
// role or environment, for the API handlers and the chef-repo loader alike.
package chefobj

import "github.com/cinc-project/cinc-server-ng/internal/chefjson"

// field is a top-level member and the JSON value it takes when missing.
type field struct{ name, value string }

// defaults lists the members erchef adds to a document that lacks them, in
// the order it adds them: chef_node's CREATE_IF_MISSING_FIELDS, and chef_role's
// and chef_environment's DEFAULT_FIELD_VALUES.
var defaults = map[string][]field{
	"nodes": {
		{"chef_environment", `"_default"`},
		{"json_class", `"Chef::Node"`},
		{"chef_type", `"node"`},
		{"normal", `{}`},
		{"default", `{}`},
		{"override", `{}`},
		{"automatic", `{}`},
		{"run_list", `[]`},
	},
	"roles": {
		{"json_class", `"Chef::Role"`},
		{"chef_type", `"role"`},
		{"default_attributes", `{}`},
		{"override_attributes", `{}`},
		{"run_list", `[]`},
		{"env_run_lists", `{}`},
	},
	"environments": {
		{"description", `""`},
		{"json_class", `"Chef::Environment"`},
		{"chef_type", `"environment"`},
		{"default_attributes", `{}`},
		{"override_attributes", `{}`},
		{"cookbook_versions", `{}`},
	},
}

// Complete returns a node, role or environment document with the members
// erchef fills in: each default it lacks, and then its name, which an update
// may leave to the URL. A member present with any value, null included, is
// left alone. raw is the document in chefjson's stored form and decoded the
// same document decoded, which says what is missing without another parse.
// Documents of other collections are returned unchanged.
func Complete(collection, name string, raw []byte, decoded map[string]any) []byte {
	fields, ok := defaults[collection]
	if !ok {
		return raw
	}
	for _, f := range fields {
		if _, ok := decoded[f.name]; !ok {
			raw = chefjson.AppendMember(raw, f.name, []byte(f.value))
		}
	}
	if _, ok := decoded["name"]; !ok {
		raw = chefjson.AppendMember(raw, "name", chefjson.Marshal(name))
	}
	return raw
}
