package api

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/auth"
	"github.com/cinc-project/cinc-server-ng/internal/store"
)

func hardeningOrg(t *testing.T) (*API, *store.Store, *store.Org) {
	t.Helper()
	st := store.New()
	if _, err := CreateOrganization(st, "acme", "Acme"); err != nil {
		t.Fatal(err)
	}
	org, _, err := st.Org("acme")
	if err != nil {
		t.Fatal(err)
	}
	return New(st, WithACLEnforcement(true)), st, org
}

func mustPut(t *testing.T, org *store.Org, coll, key, doc string) {
	t.Helper()
	if err := org.Put(coll, key, []byte(doc)); err != nil {
		t.Fatal(err)
	}
}

var root = Actor{Name: "root", IsGlobalAdmin: true}

// Two arrays (or objects) are not comparable, and comparing them panics.
func TestClientNamesOfTheWrongTypeAreRefused(t *testing.T) {
	a, _, org := hardeningOrg(t)
	mustPut(t, org, "clients", "web1", `{"name":"web1"}`)
	h := a.Handler()
	for _, names := range []string{
		`"name":[],"clientname":[]`, `"name":{},"clientname":{}`, `"name":[1],"clientname":[2]`,
		`"name":[],"clientname":"web1"`, `"name":"web1","clientname":[]`,
	} {
		if code, body := authzReq(t, h, root, "PUT", "/organizations/acme/clients/web1", "{"+names+"}"); code != 400 {
			t.Errorf("PUT {%s} = %d %s, want 400", names, code, body)
		}
	}
	if code, body := authzReq(t, h, root, "PUT", "/organizations/acme/clients/web1", `{"name":"web1","clientname":"web1"}`); code != 200 {
		t.Errorf("PUT with both names = %d %s, want 200", code, body)
	}
}

// Only users log in with a password, so a client's is not hashed, which is
// slow by design, nor stored.
func TestClientPasswordIsDropped(t *testing.T) {
	a, _, org := hardeningOrg(t)
	h := a.Handler()
	for _, req := range [][2]string{{"POST", "/organizations/acme/clients"}, {"PUT", "/organizations/acme/clients/web1"}} {
		if code, body := authzReq(t, h, root, req[0], req[1], `{"name":"web1","password":"hunter22"}`); code >= 300 {
			t.Fatalf("%s = %d %s", req[0], code, body)
		}
		if _, ok, _ := org.Get(PasswordsCollection, "web1"); ok {
			t.Errorf("%s stored a password for a client", req[0])
		}
		if raw, _, _ := org.Get("clients", "web1"); strings.Contains(string(raw), "password") {
			t.Errorf("%s left the password in the record: %s", req[0], raw)
		}
	}
}

func TestOrgMemberDoesNotSeePrivateUserFields(t *testing.T) {
	a, st, org := hardeningOrg(t)
	mustPut(t, st.Global(), "users", "boss",
		`{"username":"boss","email":"b@example.com","admin":true,"external_authentication_uid":"cn=boss","recovery_authentication_enabled":false,"public_key":"PEM"}`)
	mustPut(t, st.Global(), "users", "eve", `{"username":"eve"}`)
	associate(t, org, "boss", "eve")
	if err := addUserToOrgGroup(org, "users", "eve"); err != nil {
		t.Fatal(err)
	}
	h := a.Handler()
	const path = "/organizations/acme/users/boss"
	code, body := authzReq(t, h, Actor{Name: "eve"}, "GET", path, "")
	if want := `{"username":"boss","email":"b@example.com","public_key":"PEM"}`; code != 200 || strings.TrimSpace(body) != want {
		t.Errorf("a member reads %d %s, want %s", code, body, want)
	}
	if code, body := authzReq(t, h, root, "GET", path, ""); code != 200 || !strings.Contains(body, `"admin":true`) {
		t.Errorf("the superuser reads %d %s, want the whole record", code, body)
	}
}

// An invitation names its issuer by bare name. The next actor of that name is
// not the one who sent it.
func TestInvitationFromADeletedActorStaysVoid(t *testing.T) {
	for _, client := range []bool{false, true} {
		t.Run(fmt.Sprintf("client=%v", client), func(t *testing.T) {
			a, st, org := hardeningOrg(t)
			mustPut(t, st.Global(), "users", "eve", `{"username":"eve"}`)
			mustPut(t, org, "acls", "containers/groups", `{"create":{"users":["bob"],"clients":["bob"],"groups":[]}}`)
			coll, space, path := "users", st.Global(), "/users/bob"
			if client {
				coll, space, path = "clients", org, "/organizations/acme/clients/bob"
			} else {
				associate(t, org, "bob")
			}
			mustPut(t, space, coll, "bob", `{"name":"bob","username":"bob"}`)
			mustPut(t, org, assocReqColl, "eve-acme", string(mustEncode(map[string]any{
				"id": "eve-acme", "username": "eve", "orgname": "acme", "inviter": "bob", "inviter_client": client})))
			if ok, err := a.inviterAuthorized(org, "bob", client); err != nil || !ok {
				t.Fatalf("baseline: bob may invite = %v, %v", ok, err)
			}
			h := a.Handler()
			if code, body := authzReq(t, h, root, "DELETE", path, ""); code != 200 {
				t.Fatalf("delete bob = %d %s", code, body)
			}

			// A new bob, with the same authority.
			mustPut(t, space, coll, "bob", `{"name":"bob","username":"bob"}`)
			mustPut(t, org, "acls", "containers/groups", `{"create":{"users":["bob"],"clients":["bob"],"groups":[]}}`)
			if !client {
				associate(t, org, "bob")
			}
			code, body := authzReq(t, h, Actor{Name: "eve"}, "PUT", "/users/eve/association_requests/eve-acme", `{"response":"accept"}`)
			if code != 403 || !strings.Contains(body, "no longer valid") {
				t.Errorf("accept = %d %s, want erchef's 403", code, body)
			}
			if _, ok, _ := org.Get(assocColl, "eve"); ok {
				t.Error("eve joined the org")
			}
		})
	}
}

// An invitation is ordered against deleting the user it is for, which would
// otherwise leave it to the next user of the name.
func TestInvitationWaitsForAUserBeingDeleted(t *testing.T) {
	a, st, org := hardeningOrg(t)
	mustPut(t, st.Global(), "users", "carol", `{"username":"carol"}`)
	h := a.Handler()
	unlock := a.membership.Lock("") // as scopedDelete holds it
	done := make(chan int, 1)
	go func() {
		code, _ := authzReq(t, h, root, "POST", "/organizations/acme/association_requests", `{"user":"carol"}`)
		done <- code
	}()
	select {
	case code := <-done:
		t.Errorf("invited (%d) while the user was being deleted", code)
		done <- code
	case <-time.After(200 * time.Millisecond):
	}
	if _, _, err := st.Global().Delete("users", "carol"); err != nil {
		t.Fatal(err)
	}
	unlock()
	if code := <-done; code != 404 {
		t.Errorf("invitation = %d, want 404 for the deleted user", code)
	}
	if _, ok, _ := org.Get(assocReqColl, "carol-acme"); ok {
		t.Error("an invitation was left for the deleted user's name")
	}
}

// The members of a group update are looked up under the org's membership lock,
// so what that costs must not follow the length of the list.
func TestGroupUpdateDoesNotLookUpEachName(t *testing.T) {
	a, st, org := hardeningOrg(t)
	mustPut(t, org, "clients", "web1", `{"name":"web1"}`)
	names := []string{"web1"}
	for i := range 5000 {
		names = append(names, fmt.Sprintf("nobody%d", i))
	}
	body := mustEncode(map[string]any{"groupname": "admins", "actors": map[string]any{"clients": names, "users": names, "groups": names}})
	before := st.Counts().Reads.Load()
	if code, resp := authzReq(t, a.Handler(), root, "PUT", "/organizations/acme/groups/admins", string(body)); code != 200 {
		t.Fatalf("PUT group = %d %s", code, resp)
	}
	if n := st.Counts().Reads.Load() - before; n > 500 {
		t.Errorf("a group update of %d names made %d reads", len(names), n)
	}
	_, clients, _, err := a.knownGroupMembers(org, nil, names, nil)
	if err != nil || len(clients) != 1 || clients[0] != "web1" {
		t.Errorf("known clients = %v, %v, want web1 alone", clients, err)
	}
}

// Each repeat would be one more group to look through in every check made for
// the member.
func TestGroupUpdateKeepsAMemberOnce(t *testing.T) {
	a, _, org := hardeningOrg(t)
	mustPut(t, org, "clients", "web1", `{"name":"web1"}`)
	mustPut(t, org, "clients", "web2", `{"name":"web2"}`)
	body := `{"groupname":"admins","actors":{"users":[],"clients":["web2","web1","web2","web2"],"groups":["users","users"]}}`
	if code, resp := authzReq(t, a.Handler(), root, "PUT", "/organizations/acme/groups/admins", body); code != 200 {
		t.Fatalf("PUT group = %d %s", code, resp)
	}
	raw, _, err := org.Get("groups", "admins")
	if err != nil {
		t.Fatal(err)
	}
	if want := `"clients":["web2","web1"],"groups":["users"]`; !strings.Contains(string(raw), want) {
		t.Errorf("stored %s, want it to hold %s", raw, want)
	}
}

func TestKeysPerActorAreLimited(t *testing.T) {
	a, _, org := hardeningOrg(t)
	key, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := auth.EncodePublicKeyPEM(&key.PublicKey)
	mustPut(t, org, "clients", "web1", `{"name":"web1"}`)
	body := func(name string) string {
		return string(mustEncode(map[string]any{"name": name, "public_key": string(pub), "expiration_date": "infinity"}))
	}
	for i := range 99 {
		name := fmt.Sprintf("k%03d", i)
		mustPut(t, org, keysColl("clients", "web1"), name, body(name))
	}
	h := a.Handler()
	const keys = "/organizations/acme/clients/web1/keys"
	if code, resp := authzReq(t, h, root, "POST", keys, body("k100")); code != 201 {
		t.Fatalf("the 100th key = %d %s, want 201", code, resp)
	}
	if code, resp := authzReq(t, h, root, "POST", keys, body("k101")); code != 403 {
		t.Errorf("the 101st key = %d %s, want 403", code, resp)
	}
	if code, resp := authzReq(t, h, root, "PUT", keys+"/k000", body("k000")); code != 200 {
		t.Errorf("replacing a key of a full set = %d %s, want 200", code, resp)
	}
	if code, _ := authzReq(t, h, root, "DELETE", keys+"/k000", ""); code != 200 {
		t.Errorf("deleting a key of a full set = %d, want 200", code)
	}
	if code, resp := authzReq(t, h, root, "POST", keys, body("k101")); code != 201 {
		t.Errorf("a key in the place of a deleted one = %d %s, want 201", code, resp)
	}
}

func manifestDoc(name, version, note string) string {
	return fmt.Sprintf(`{"name":"%[1]s-%[2]s","cookbook_name":"%[1]s","version":"%[2]s","frozen?":false,"json_class":"Chef::CookbookVersion","chef_type":"cookbook_version","metadata":{"name":"%[1]s","version":"%[2]s","description":"%[3]s"}}`, name, version, note)
}

// A run list may pin one cookbook in as many ways as fit in a request. What
// that costs must not be multiplied by the cookbook's versions.
func TestDepsolverPinsDoNotMultiplyByVersions(t *testing.T) {
	srv, st := newTestAPI(t)
	org, _, _ := st.Org("acme")
	mustPut(t, org, "environments", "dev", `{"name":"dev"}`)
	for i := range 1000 {
		v := fmt.Sprintf("1.0.%d", i)
		mustPut(t, org, "cookbooks", "a/"+v, manifestDoc("a", v, ""))
	}
	url := srv.URL + "/organizations/acme/environments/dev/cookbook_versions"

	// Every spelling of a version that exists is met.
	for _, pin := range []string{"a@1.0.7", "a@1.0.07", "a@01.0.7"} {
		resp, body := do(t, "POST", url, `{"run_list":["`+pin+`"]}`)
		if resp.StatusCode != 200 || !strings.Contains(body, `"version":"1.0.7"`) {
			t.Errorf("%s = %d %.200s", pin, resp.StatusCode, body)
		}
	}
	if resp, body := do(t, "POST", url, `{"run_list":["a@1.0"]}`); resp.StatusCode != 200 || !strings.Contains(body, `"version":"1.0.0"`) {
		t.Errorf("a@1.0 = %d %.200s", resp.StatusCode, body)
	}

	var pins []string
	for i := range 40000 {
		pins = append(pins, fmt.Sprintf("a@2.0.%d", i))
	}
	list, _ := json.Marshal(map[string]any{"run_list": pins})
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	resp, body := do(t, "POST", url, string(list))
	runtime.ReadMemStats(&after)
	if resp.StatusCode != 412 || !strings.Contains(body, "(a = 2.0.39999)") {
		t.Errorf("unmet pins = %d %.200s", resp.StatusCode, body)
	}
	if mb := (after.TotalAlloc - before.TotalAlloc) >> 20; mb > 1500 { // it was over 4000, and is some 400
		t.Errorf("40000 pins on a cookbook of 1000 versions allocated %d MB", mb)
	}
}

// A dead end deep and wide in the dependencies has a chain back to the run
// list for each constraint, whose lengths multiply.
func TestDepsolverDeadEndMessageIsBounded(t *testing.T) {
	const n = 400
	deps := map[string][]cookbookDep{"x": nil}
	versions := map[string][]string{"x": {"1.0.0"}}
	for i := range n {
		c, d := fmt.Sprintf("c%03d", i), fmt.Sprintf("d%03d", i)
		versions[c], versions[d] = []string{"1.0.0"}, []string{"1.0.0"}
		if i+1 < n {
			deps[c] = []cookbookDep{{fmt.Sprintf("c%03d", i+1), constraint{}}}
			deps[d] = []cookbookDep{{"x", constraint{}}}
			continue
		}
		for j := range n {
			deps[c] = append(deps[c], cookbookDep{fmt.Sprintf("d%03d", j), constraint{}})
		}
		deps[d] = []cookbookDep{{"x", parseConstraint("> 5.0.0")}}
	}
	s := &depSolver{ctx: t.Context(), deadline: time.Now().Add(time.Minute), versions: versions,
		deps: func(name, _ string) ([]cookbookDep, error) { return deps[name], nil }}
	_, ok, err := s.solve([]depsolverItem{{cookbook: "c000"}})
	if ok || err != nil || s.deadEnd == nil {
		t.Fatalf("solve = %v, %v, dead end %v; want none and a dead end", ok, err, s.deadEnd)
	}
	links := 0
	for _, p := range s.deadEnd.paths {
		links += strings.Count(p, " -> ") + 1
	}
	if links == 0 || links > 1000 {
		t.Errorf("the dead end is told in %d links, want some and at most 1000", links)
	}
	if want := "(c000 = 1.0.0) -> (c001 = 1.0.0) -> "; !strings.HasPrefix(s.deadEnd.paths[0], want) {
		t.Errorf("first chain %.80s, want it to start %s", s.deadEnd.paths[0], want)
	}
}

// A published MD5 collision: two files with one checksum.
const (
	collisionA = "d131dd02c5e6eec4693d9a0698aff95c2fcab58712467eab4004583eb8fb7f8955ad340609f4b30283e488832571415a085125e8f7cdc99fd91dbdf280373c5bd8823e3156348f5bae6dacd436c919c6dd53e2b487da03fd02396306d248cda0e99f33420f577ee8ce54b67080a80d1ec69821bcb6a8839396f9652b6ff72a70"
	collisionB = "d131dd02c5e6eec4693d9a0698aff95c2fcab50712467eab4004583eb8fb7f8955ad340609f4b30283e4888325f1415a085125e8f7cdc99fd91dbd7280373c5bd8823e3156348f5bae6dacd436c919c6dd53e23487da03fd02396306d248cda0e99f33420f577ee8ce54b67080280d1ec69821bcb6a8839396f965ab6ff72a70"
	collided   = "79054025255fb1a26e4bc422aef54eb4"
)

func TestUploadDoesNotReplaceAStoredFile(t *testing.T) {
	srv, _ := newTestAPI(t)
	url := srv.URL + "/organizations/acme/file_store/" + collided
	a, _ := hex.DecodeString(collisionA)
	b, _ := hex.DecodeString(collisionB)
	for _, content := range [][]byte{a, b, a} {
		if resp, body := do(t, "PUT", url, string(content)); resp.StatusCode != 200 {
			t.Fatalf("upload = %d %s, want 200", resp.StatusCode, body)
		}
		if _, got := do(t, "GET", url, ""); got != string(a) {
			t.Fatal("a second upload replaced the stored file")
		}
	}
	if resp, _ := do(t, "PUT", url, "something else"); resp.StatusCode != 400 {
		t.Errorf("upload not matching its checksum = %d, want 400", resp.StatusCode)
	}
}

// Authorization that found an object missing asked only for create on its
// container. If another request creates the object first, the write changes
// that request's object, which takes update on it.
func TestCreateThatBecameAnUpdateNeedsUpdate(t *testing.T) {
	const acl = `{"create":{"users":["alice","mallory"],"clients":[],"groups":[]},` +
		`"read":{"users":[],"clients":[],"groups":["users"]},"update":{"users":[],"clients":[],"groups":["admins"]},` +
		`"delete":{"users":[],"clients":[],"groups":["admins"]},"grant":{"users":[],"clients":[],"groups":["admins"]}}`
	policy := func(who string) string {
		return `{"revision_id":"` + who + `","name":"x","run_list":["recipe[a::b]"],"cookbook_locks":{}}`
	}
	for _, tc := range []struct {
		method, path string
		body         func(string) string
	}{
		{"PUT", "/organizations/acme/cookbooks/x/1.0.0", func(who string) string { return manifestDoc("x", "1.0.0", who) }},
		{"PUT", "/organizations/acme/policy_groups/prod/policies/x", policy},
		{"POST", "/organizations/acme/policies/x/revisions", policy},
	} {
		t.Run(tc.path, func(t *testing.T) {
			a, _, org := hardeningOrg(t)
			associate(t, org, "alice", "mallory")
			for _, c := range []string{"cookbooks", "policies", "policy_groups"} {
				mustPut(t, org, "acls", "containers/"+c, acl)
			}
			h := a.Handler()
			raced := false
			a.afterAuthorize = func(*http.Request) {
				if raced {
					return
				}
				raced = true
				if code, body := authzReq(t, h, Actor{Name: "alice"}, tc.method, tc.path, tc.body("alice")); code >= 300 {
					t.Errorf("alice's create = %d %s", code, body)
				}
			}
			if code, body := authzReq(t, h, Actor{Name: "mallory"}, tc.method, tc.path, tc.body("mallory")); code != 403 {
				t.Errorf("mallory's write over alice's object = %d %s, want 403", code, body)
			}
			if err := org.Range("policy_groups", func(_ string, raw []byte) bool {
				if strings.Contains(string(raw), "mallory") {
					t.Errorf("the group deploys mallory's revision: %s", raw)
				}
				return true
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Deleting a cookbook's last version drops its ACL, which must not take that
// of a version being uploaded.
func TestDeleteOfLastVersionKeepsANewVersionsACL(t *testing.T) {
	for _, kind := range []struct{ coll, first, second string }{
		{"cookbooks", "1.0.0", "2.0.0"}, {"cookbook_artifacts", "aaa", "bbb"},
	} {
		t.Run(kind.coll, func(t *testing.T) {
			a, _, org := hardeningOrg(t)
			associate(t, org, "alice")
			mustPut(t, org, "acls", "containers/"+kind.coll, `{"create":{"users":["alice"],"clients":[],"groups":[]}}`)
			h := a.Handler()
			doc := func(name, v string) string {
				if kind.coll == "cookbooks" {
					return manifestDoc(name, v, "")
				}
				return `{"name":"` + name + `","identifier":"` + v + `","version":"1.0.0","metadata":{"name":"` + name + `","version":"1.0.0"}}`
			}
			for i := range 400 {
				name := fmt.Sprintf("cb%d", i)
				base := "/organizations/acme/" + kind.coll + "/" + name + "/"
				if code, body := authzReq(t, h, Actor{Name: "alice"}, "PUT", base+kind.first, doc(name, kind.first)); code != 201 {
					t.Fatalf("first version = %d %s", code, body)
				}
				var wg sync.WaitGroup
				wg.Go(func() {
					h.ServeHTTP(httptest.NewRecorder(), actorRequest("PUT", base+kind.second, doc(name, kind.second)))
				})
				wg.Go(func() {
					time.Sleep(time.Duration(rand.Intn(60)) * time.Microsecond)
					h.ServeHTTP(httptest.NewRecorder(), actorRequest("DELETE", base+kind.first, ""))
				})
				wg.Wait()
				_, stored, _ := org.Get(kind.coll, name+"/"+kind.second)
				_, hasACL, _ := org.Get("acls", aclKey(kind.coll, name))
				if stored && !hasACL {
					t.Fatalf("round %d: the new version was stored and the ACL dropped", i)
				}
			}
		})
	}
}

// actorRequest is a request by alice, or by the superuser for a DELETE.
func actorRequest(method, path, body string) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	actor := Actor{Name: "alice"}
	if method == "DELETE" {
		actor = root
	}
	return r.WithContext(WithActor(r.Context(), actor))
}
