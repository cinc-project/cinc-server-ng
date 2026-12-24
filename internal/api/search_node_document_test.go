package api

import (
	"encoding/json"
	"net/url"
	"testing"
)

// A node is searched as the document erchef indexes (chef_node:
// ejson_for_indexing): merged attributes, over which the node's own name,
// environment and run list win, plus the recipes and roles of its run list.
func TestSearchNodeDocument(t *testing.T) {
	srv, _ := newTestAPI(t)
	base := srv.URL + "/organizations/acme"
	if resp, body := do(t, "POST", base+"/nodes", `{
		"name":"n1","chef_environment":"prod","json_class":"Chef::Node","chef_type":"node",
		"run_list":["role[web]","recipe[nginx::default]"],
		"default":{"color":"red"},
		"normal":{"name":"attrname","chef_environment":"attrenv","role":"attrrole"},
		"override":{"color":"blue"},
		"automatic":{"ec2":{"instance_id":"i-1"},"app":{"inner":{"leaf":"x"}}}}`); resp.StatusCode != 201 {
		t.Fatalf("create node: %d %s", resp.StatusCode, body)
	}
	for q, want := range map[string]int{
		`role:web`:                 1,
		`role:attrrole`:            0,
		`recipe:nginx\:\:default`:  1,
		`run_list:role\[web\]`:     1,
		`name:n1`:                  1,
		`name:attrname`:            0,
		`chef_environment:prod`:    1,
		`chef_environment:attrenv`: 0,
		`chef_type:node`:           1,
		`color:blue`:               1,
		`color:red`:                0,
		`default_color:red`:        0,
		`ec2:*`:                    1,
		`ec2:instance_id`:          1,
		`instance_id:i-1`:          1,
		`ec2_instance_id:i-1`:      1,
		`app_inner_leaf:x`:         1,
		`leaf:x`:                   1,
		`inner_leaf:x`:             0,
	} {
		_, body := do(t, "GET", base+"/search/node?q="+url.QueryEscape(q), "")
		var got struct {
			Total int `json:"total"`
		}
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			t.Fatalf("%s: %v: %s", q, err, body)
		}
		if got.Total != want {
			t.Errorf("%s matched %d nodes, want %d", q, got.Total, want)
		}
	}
}
