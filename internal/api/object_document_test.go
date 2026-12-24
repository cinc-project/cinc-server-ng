package api

import (
	"net/http"
	"strings"
	"testing"
)

// mustDo sends a request and fails the test unless it answers want.
func mustDo(t *testing.T, method, url, body string, want int) (*http.Response, string) {
	t.Helper()
	resp, got := do(t, method, url, body)
	if resp.StatusCode != want {
		t.Fatalf("%s %s %s = %d, want %d: %s", method, url, body, resp.StatusCode, want, got)
	}
	return resp, got
}

// TestMissingFieldsAreFilledIn pins the document erchef stores when a body
// leaves fields out: the client's members in their order, then each default
// (chef_node, chef_role and chef_environment list them in this order), then,
// on an update, the name from the URL.
func TestMissingFieldsAreFilledIn(t *testing.T) {
	cases := []struct {
		name, segment, body, created, update, updated string
	}{
		{
			"node", "nodes", `{"name":"x"}`,
			`{"name":"x","chef_environment":"_default","json_class":"Chef::Node","chef_type":"node","normal":{},"default":{},"override":{},"automatic":{},"run_list":[]}`,
			`{"run_list":["a"],"normal":{"k":1}}`,
			`{"run_list":["recipe[a]"],"normal":{"k":1},"chef_environment":"_default","json_class":"Chef::Node","chef_type":"node","default":{},"override":{},"automatic":{},"name":"x"}`,
		},
		{
			"role", "roles", `{"name":"x"}`,
			`{"name":"x","json_class":"Chef::Role","chef_type":"role","default_attributes":{},"override_attributes":{},"run_list":[],"env_run_lists":{}}`,
			`{"description":"d"}`,
			`{"description":"d","json_class":"Chef::Role","chef_type":"role","default_attributes":{},"override_attributes":{},"run_list":[],"env_run_lists":{},"name":"x"}`,
		},
		{
			"environment", "environments", `{"name":"x"}`,
			`{"name":"x","description":"","json_class":"Chef::Environment","chef_type":"environment","default_attributes":{},"override_attributes":{},"cookbook_versions":{}}`,
			`{"cookbook_versions":{"a":"= 1.0.0"},"name":"x"}`,
			`{"cookbook_versions":{"a":"= 1.0.0"},"name":"x","description":"","json_class":"Chef::Environment","chef_type":"environment","default_attributes":{},"override_attributes":{}}`,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv, _ := newTestAPI(t)
			coll := srv.URL + "/organizations/acme/" + c.segment
			mustDo(t, "POST", coll, c.body, http.StatusCreated)
			if _, got := do(t, "GET", coll+"/x", ""); strings.TrimSpace(got) != c.created {
				t.Errorf("created\n got %s\nwant %s", got, c.created)
			}
			if _, got := mustDo(t, "PUT", coll+"/x", c.update, http.StatusOK); strings.TrimSpace(got) != c.updated {
				t.Errorf("PUT answered\n got %s\nwant %s", got, c.updated)
			}
			if _, got := do(t, "GET", coll+"/x", ""); strings.TrimSpace(got) != c.updated {
				t.Errorf("updated\n got %s\nwant %s", got, c.updated)
			}
		})
	}
}

// A node or role updated without its name in the body stays in search, which
// finds it by the stored document.
func TestUpdateWithoutNameStaysSearchable(t *testing.T) {
	for _, coll := range []string{"node", "role"} {
		t.Run(coll, func(t *testing.T) {
			srv, _ := newTestAPI(t)
			base := srv.URL + "/organizations/acme"
			mustDo(t, "POST", base+"/"+coll+"s", `{"name":"web"}`, http.StatusCreated)
			find := func() string {
				_, body := mustDo(t, "GET", base+"/search/"+coll+"?q=name:web", "", http.StatusOK)
				return body
			}
			if got := find(); !strings.Contains(got, `"total":1`) {
				t.Fatalf("search before the update = %s", got)
			}
			mustDo(t, "PUT", base+"/"+coll+"s/web", `{"run_list":["a"]}`, http.StatusOK)
			if got := find(); !strings.Contains(got, `"total":1`) {
				t.Errorf("search after an update without a name = %s", got)
			}
		})
	}
}

// TestDocumentFieldValidation covers the constraints of chef_node, chef_role
// and chef_environment beyond names and run lists, on create and update.
func TestDocumentFieldValidation(t *testing.T) {
	type tc struct{ fields, want string }
	hash := func(f string) string { return "Field '" + f + "' is not a hash" }
	invalid := func(f string) string { return "Field '" + f + "' invalid" }
	long := strings.Repeat("p", 256)
	cases := map[string][]tc{
		"nodes": {
			{`"bogus":1`, "Invalid key bogus in request body"},
			{`"zz":1,"aa":1`, "Invalid key zz in request body"},
			// Unknown keys are looked for before anything else.
			{`"run_list":"no","bogus":1`, "Invalid key bogus in request body"},
			{`"json_class":"Chef::Role"`, invalid("json_class")},
			{`"json_class":null`, invalid("json_class")},
			{`"chef_type":"role"`, invalid("chef_type")},
			{`"normal":[]`, hash("normal")},
			{`"default":"x"`, hash("default")},
			{`"override":1`, hash("override")},
			{`"automatic":null`, hash("automatic")},
			{`"policy_name":"a b"`, invalid("policy_name")},
			{`"policy_name":null`, invalid("policy_name")},
			{`"policy_name":"` + long + `"`, invalid("policy_name")},
			{`"policy_group":7`, invalid("policy_group")},
			{`"policy_group":"","run_list":"no"`, "Field 'run_list' is not a valid run list"},
		},
		"roles": {
			{`"bogus":1`, "Invalid key bogus in request body"},
			{`"run_list":"no","bogus":1`, "Invalid key bogus in request body"},
			{`"json_class":"Chef::Node"`, invalid("json_class")},
			{`"chef_type":1`, invalid("chef_type")},
			{`"default_attributes":[]`, hash("default_attributes")},
			{`"override_attributes":null`, hash("override_attributes")},
		},
		"environments": {
			{`"bogus":1`, "Invalid key bogus in request body"},
			// chef_environment looks for unknown keys last.
			{`"bogus":1,"cookbook_versions":7`, hash("cookbook_versions")},
			{`"description":1`, invalid("description")},
			{`"description":null`, invalid("description")},
			{`"json_class":"Chef::Role"`, invalid("json_class")},
			{`"chef_type":"role"`, invalid("chef_type")},
			{`"default_attributes":"x"`, hash("default_attributes")},
			{`"override_attributes":[]`, hash("override_attributes")},
		},
	}
	for segment, list := range cases {
		srv, _ := newTestAPI(t)
		coll := srv.URL + "/organizations/acme/" + segment
		mustDo(t, "POST", coll, `{"name":"there"}`, http.StatusCreated)
		_, before := do(t, "GET", coll+"/there", "")
		for _, c := range list {
			t.Run(segment+" "+c.fields[:min(len(c.fields), 40)], func(t *testing.T) {
				resp, body := do(t, "POST", coll, `{"name":"new",`+c.fields+`}`)
				wantError(t, "POST", resp, body, c.want)
				resp, body = do(t, "PUT", coll+"/there", `{"name":"there",`+c.fields+`}`)
				wantError(t, "PUT", resp, body, c.want)
				if _, got := do(t, "GET", coll+"/there", ""); got != before {
					t.Errorf("a refused update changed the object: %s", got)
				}
			})
		}
	}
}

// Fields erchef lets through are still accepted.
func TestDocumentFieldValidationAccepts(t *testing.T) {
	srv, _ := newTestAPI(t)
	base := srv.URL + "/organizations/acme"
	mustDo(t, "POST", base+"/nodes", `{"name":"n","policy_name":"a:b.c-1","policy_group":"prod","json_class":"Chef::Node","chef_type":"node","normal":{"a":[1]}}`, http.StatusCreated)
	// chef_role allows a description but does not constrain it.
	mustDo(t, "POST", base+"/roles", `{"name":"r","description":7}`, http.StatusCreated)
}

// TestDataBagItemUpdateID: an item PUT may leave the id out, which the URL
// supplies, but may not name another item, and answers with the item's type
// and bag as a create does (chef_wm_named_data_item:finalize_update_body).
func TestDataBagItemUpdateID(t *testing.T) {
	srv, _ := newTestAPI(t)
	base := srv.URL + "/organizations/acme/data"
	mustDo(t, "POST", base, `{"name":"bag"}`, http.StatusCreated)
	mustDo(t, "POST", base+"/bag", `{"id":"i","v":1}`, http.StatusCreated)

	for _, body := range []string{
		`{"id":"other"}`, `{"id":7}`, `{"id":null}`, `{"id":""}`,
		`{"json_class":"Chef::DataBagItem","raw_data":{"id":"other"}}`,
	} {
		resp, got := do(t, "PUT", base+"/bag/i", body)
		wantError(t, "PUT "+body, resp, got, "DataBagItem name mismatch.")
	}
	if _, got := do(t, "GET", base+"/bag/i", ""); strings.TrimSpace(got) != `{"id":"i","v":1}` {
		t.Fatalf("a refused update changed the item: %s", got)
	}

	for _, body := range []string{`{"v":3}`, `{"json_class":"Chef::DataBagItem","raw_data":{"v":3}}`} {
		_, got := mustDo(t, "PUT", base+"/bag/i", body, http.StatusOK)
		if want := `{"v":3,"id":"i","chef_type":"data_bag_item","data_bag":"bag"}`; strings.TrimSpace(got) != want {
			t.Errorf("PUT %s answered %s, want %s", body, got, want)
		}
		if _, got := do(t, "GET", base+"/bag/i", ""); strings.TrimSpace(got) != `{"v":3,"id":"i"}` {
			t.Errorf("stored after PUT %s = %s", body, got)
		}
	}
}

// TestEnvironmentRename: an environment PUT whose body has another name
// renames it (update_from_json, handle_rename). Nodes keep the old name in
// their chef_environment, as in erchef.
func TestEnvironmentRename(t *testing.T) {
	srv, _ := newTestAPI(t)
	base := srv.URL + "/organizations/acme"
	mustDo(t, "POST", base+"/environments", `{"name":"dev","description":"old"}`, http.StatusCreated)
	mustDo(t, "POST", base+"/environments", `{"name":"taken","description":"mine"}`, http.StatusCreated)
	mustDo(t, "POST", base+"/nodes", `{"name":"n","chef_environment":"dev"}`, http.StatusCreated)

	for _, name := range []string{"taken", "_default"} {
		_, got := mustDo(t, "PUT", base+"/environments/dev", `{"name":"`+name+`"}`, http.StatusConflict)
		if want := `{"error":["Environment already exists"]}`; strings.TrimSpace(got) != want {
			t.Errorf("rename onto %s = %s, want %s", name, got, want)
		}
	}
	if _, got := do(t, "GET", base+"/environments/taken", ""); !strings.Contains(got, `"mine"`) {
		t.Fatalf("a refused rename changed the environment holding the name: %s", got)
	}

	resp, put := mustDo(t, "PUT", base+"/environments/dev", `{"name":"prod","description":"new"}`, http.StatusCreated)
	if got, want := resp.Header.Get("Location"), base+"/environments/prod"; got != want {
		t.Errorf("Location = %q, want %q", got, want)
	}
	if !strings.HasPrefix(put, `{"name":"prod","description":"new"`) {
		t.Errorf("rename answered %s, want the environment", put)
	}
	if _, got := mustDo(t, "GET", base+"/environments/prod", "", http.StatusOK); got != put {
		t.Errorf("stored = %s, want %s", got, put)
	}
	mustDo(t, "GET", base+"/environments/dev", "", http.StatusNotFound)
	if _, got := do(t, "GET", base+"/nodes/n", ""); !strings.Contains(got, `"chef_environment":"dev"`) {
		t.Errorf("rename rewrote a node's environment: %s", got)
	}
	mustDo(t, "PUT", base+"/environments/dev", `{"name":"again"}`, http.StatusNotFound)
}
