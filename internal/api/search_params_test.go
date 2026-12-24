package api

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

// q, start and rows are refused as erchef's chef_index_query refuses them, and
// before the index is looked up, as its validate_request runs first.
func TestSearchRefusesInvalidParameters(t *testing.T) {
	srv, _ := newTestAPI(t)
	base := srv.URL + "/organizations/acme/search/"
	seedNode(t, srv.URL+"/organizations/acme", "web01", "production", "x")

	for _, c := range []struct{ query, want string }{
		{"q=", "invalid search query: ''"},
		{"q=%5Bunclosed", "invalid search query: '[unclosed'"},
		{"rows=ten", "invalid 'rows' value: 'ten'"},
		{"rows=", "invalid 'rows' value: ''"},
		{"rows=-1", "invalid 'rows' value: '-1'"},
		{"rows=1.5", "invalid 'rows' value: '1.5'"},
		{"rows=-99999999999999999999", "invalid 'rows' value: '-99999999999999999999'"},
		{"start=x", "invalid 'start' value: 'x'"},
		{"start=-5", "invalid 'start' value: '-5'"},
		// The first of several is the one reported.
		{"q=%5Bunclosed&start=x&rows=y", "invalid search query: '[unclosed'"},
		{"start=x&rows=y", "invalid 'start' value: 'x'"},
	} {
		for _, index := range []string{"node", "no-such-bag"} {
			for method, body := range map[string]string{"GET": "", "POST": `{"n":["name"]}`} {
				resp, got := do(t, method, base+index+"?"+c.query, body)
				var e struct{ Error []string }
				if err := json.Unmarshal([]byte(got), &e); err != nil || resp.StatusCode != 400 ||
					len(e.Error) != 1 || e.Error[0] != c.want {
					t.Errorf("%s %s?%s = %d %s, want 400 %q", method, index, c.query, resp.StatusCode, got, c.want)
				}
			}
		}
	}
}

// What clients send is still accepted, as is anything Erlang reads as a
// non-negative integer.
func TestSearchAcceptsValidParameters(t *testing.T) {
	srv, _ := newTestAPI(t)
	base := srv.URL + "/organizations/acme"
	seedNode(t, base, "web01", "production", "x")

	for query, rows := range map[string]int{
		"":                               1,
		"q=*:*&start=0&rows=1000":        1,
		"q=name:web01&start=0&rows=1000": 1,
		"rows=0":                         0,
		"rows=%2B5":                      1,
		"rows=007":                       1,
		"rows=99999999999999999999":      1,
		"start=99999999999999999999":     0,
	} {
		resp, body := do(t, "GET", base+"/search/node?"+query, "")
		var r searchResult
		if err := json.Unmarshal([]byte(body), &r); err != nil || resp.StatusCode != 200 || r.Total != 1 || len(r.Rows) != rows {
			t.Errorf("%s = %d %s, want %d row(s) of 1", query, resp.StatusCode, body, rows)
		}
	}
}

// A query refused for its size says so, rather than being echoed whole.
func TestSearchLimitErrorGivesTheReason(t *testing.T) {
	srv, _ := newTestAPI(t)
	q := strings.Repeat("(", 5000) + "a" + strings.Repeat(")", 5000)
	resp, body := do(t, "GET", srv.URL+"/organizations/acme/search/node?q="+url.QueryEscape(q), "")
	if resp.StatusCode != 400 || !strings.Contains(body, "levels deep") || len(body) > 200 {
		t.Fatalf("deep query = %d %s", resp.StatusCode, body)
	}
}
