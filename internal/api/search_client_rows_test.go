package api

import (
	"encoding/json"
	"reflect"
	"testing"
)

// A client found by search is the document GET /clients/NAME returns, at the
// request's API version: erchef builds both with chef_client:
// assemble_client_ejson.
func TestSearchClientRowIsTheClientDocument(t *testing.T) {
	srv, st := newTestAPI(t)
	org, _, err := st.Org("acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := org.Put("clients", "web01", []byte(`{"name":"web01","validator":false,"public_key":"PEM"}`)); err != nil {
		t.Fatal(err)
	}
	base := srv.URL + "/organizations/acme"
	for _, version := range []string{"0", "1"} {
		_, got := doAt(t, version, "GET", base+"/clients/web01", "")
		var want any
		if err := json.Unmarshal([]byte(got), &want); err != nil {
			t.Fatal(err)
		}
		_, body := doAt(t, version, "GET", base+"/search/client?q=name:web01", "")
		var res struct{ Rows []any }
		if err := json.Unmarshal([]byte(body), &res); err != nil || len(res.Rows) != 1 {
			t.Fatalf("v%s search = %s", version, body)
		}
		if !reflect.DeepEqual(res.Rows[0], want) {
			t.Errorf("v%s search row\n got %v\nwant %v", version, res.Rows[0], want)
		}

		// A partial search projects from the same document.
		_, body = doAt(t, version, "POST", base+"/search/client?q=name:web01",
			`{"name":["name"],"client":["clientname"],"org":["orgname"],"class":["json_class"],"key":["public_key"]}`)
		var part struct {
			Rows []struct{ Data map[string]any }
		}
		if err := json.Unmarshal([]byte(body), &part); err != nil || len(part.Rows) != 1 {
			t.Fatalf("v%s partial search = %s", version, body)
		}
		wantData := map[string]any{"name": "web01", "client": "web01", "org": "acme", "class": "Chef::ApiClient", "key": nil}
		if version == "0" {
			wantData["key"] = "PEM"
		}
		if !reflect.DeepEqual(part.Rows[0].Data, wantData) {
			t.Errorf("v%s partial row\n got %v\nwant %v", version, part.Rows[0].Data, wantData)
		}
	}
}

// A data bag item is indexed with the data_bag and chef_type that
// chef_data_bag_item:ejson_for_indexing sets, over its own, but neither is part
// of the item a search returns or a partial search projects from.
func TestSearchDataBagItemFields(t *testing.T) {
	srv, _ := newTestAPI(t)
	base := srv.URL + "/organizations/acme"
	do(t, "POST", base+"/data", `{"name":"Users"}`)
	do(t, "POST", base+"/data", `{"name":"other"}`)
	do(t, "POST", base+"/data/Users", `{"id":"alice","shell":"zsh"}`)

	count := func(q string) int {
		t.Helper()
		_, body := do(t, "GET", base+"/search/Users?q="+q, "")
		var res searchResult
		if err := json.Unmarshal([]byte(body), &res); err != nil {
			t.Fatalf("%s: %s", q, body)
		}
		return res.Total
	}
	check := func(when string, want int) {
		t.Helper()
		for _, q := range []string{"data_bag:Users", "chef_type:data_bag_item", "data_bag:Users+AND+shell:zsh"} {
			if got := count(q); got != want {
				t.Errorf("%s: %s matched %d, want %d", when, q, got, want)
			}
		}
		if got := count("data_bag:other"); got != 0 {
			t.Errorf("%s: data_bag:other matched %d in Users", when, got)
		}
	}
	check("built", 1)
	// An item written once the index exists, claiming to be something else.
	do(t, "POST", base+"/data/Users", `{"id":"bob","shell":"zsh","data_bag":"other","chef_type":"node"}`)
	check("maintained", 2)

	_, body := do(t, "POST", base+"/search/Users?q=id:alice", `{"id":["id"],"bag":["data_bag"],"type":["chef_type"]}`)
	var part struct {
		Rows []struct{ Data map[string]any }
	}
	if err := json.Unmarshal([]byte(body), &part); err != nil || len(part.Rows) != 1 {
		t.Fatalf("partial search = %s", body)
	}
	if want := map[string]any{"id": "alice", "bag": nil, "type": nil}; !reflect.DeepEqual(part.Rows[0].Data, want) {
		t.Errorf("partial row = %v, want %v", part.Rows[0].Data, want)
	}
}
