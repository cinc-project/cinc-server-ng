package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
	"github.com/cinc-project/cinc-server-ng/internal/store/sqlite"
)

// eachBackend runs fn against a fresh store on each backend.
func eachBackend(t *testing.T, fn func(t *testing.T, st *store.Store)) {
	t.Run("memory", func(t *testing.T) { fn(t, store.New()) })
	t.Run("sqlite", func(t *testing.T) {
		be, err := sqlite.Open(filepath.Join(t.TempDir(), "x.db"))
		if err != nil {
			t.Fatal(err)
		}
		st := store.NewWithBackend(be)
		t.Cleanup(func() { st.Close() })
		fn(t, st)
	})
}

const (
	emailInUse = `{"error":["Username or email address already in use."]}`
	bobExists  = `{"error":["User 'bob' already exists"]}`
)

func wantAnswer(t *testing.T, what string, resp *http.Response, body string, status int, want string) {
	t.Helper()
	if resp.StatusCode != status || (want != "" && strings.TrimSpace(body) != want) {
		t.Errorf("%s = %d %s, want %d %s", what, resp.StatusCode, strings.TrimSpace(body), status, want)
	}
}

func usersWithEmail(t *testing.T, base, email string) []string {
	t.Helper()
	resp, body := do(t, "GET", base+"/users?email="+email, "")
	if resp.StatusCode != 200 {
		t.Fatalf("GET /users?email=%s = %d %s", email, resp.StatusCode, body)
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for n := range m {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// An address belongs to one user, whatever its case, and is free again once
// that user gives it up or is deleted.
func TestUserEmailIsUnique(t *testing.T) {
	eachBackend(t, func(t *testing.T, st *store.Store) {
		srv := httptest.NewServer(New(st).Handler())
		defer srv.Close()
		u := srv.URL + "/users"
		create := func(body string) (*http.Response, string) { return do(t, "POST", u, userBody(body)) }

		resp, body := create(`{"name":"alice","email":"alice@example.test"}`)
		wantAnswer(t, "create alice", resp, body, 201, "")
		resp, body = create(`{"name":"bob","email":"Alice@Example.test"}`)
		wantAnswer(t, "create with alice's email", resp, body, 409, emailInUse)
		resp, body = create(`{"name":"alice","email":"other@example.test"}`)
		wantAnswer(t, "create a taken name", resp, body, 409, emailInUse)
		resp, body = create(`{"name":"bob","email":"bob@example.test"}`)
		wantAnswer(t, "create bob", resp, body, 201, "")

		put := func(name, body string) (*http.Response, string) {
			return do(t, "PUT", u+"/"+name, userBody(body))
		}
		// oc_chef_wm_named_user's conflict message names the user, whichever
		// column conflicted.
		resp, body = put("bob", `{"name":"bob","email":"ALICE@example.test"}`)
		wantAnswer(t, "take alice's email", resp, body, 409, bobExists)
		resp, body = put("bob", `{"name":"robert","email":"alice@example.test"}`)
		wantAnswer(t, "rename and take alice's email", resp, body, 409, `{"error":["User 'robert' already exists"]}`)
		if got := getUser(t, u+"/bob")["email"]; got != "bob@example.test" {
			t.Errorf("bob's email after refused updates = %v", got)
		}
		resp, body = put("bob", `{"name":"bob","email":"BOB@example.test"}`)
		wantAnswer(t, "keep own email", resp, body, 200, "")
		resp, body = put("bob", `{"name":"robert","email":"bob@example.test"}`)
		wantAnswer(t, "rename keeping own email", resp, body, 201, "")

		resp, body = put("alice", `{"name":"alice","email":"new@example.test"}`)
		wantAnswer(t, "alice changes email", resp, body, 200, "")
		resp, body = put("robert", `{"name":"robert","email":"alice@example.test"}`)
		wantAnswer(t, "take the address alice gave up", resp, body, 200, "")
		do(t, "DELETE", u+"/robert", "")
		resp, body = create(`{"name":"carol","email":"alice@example.test"}`)
		wantAnswer(t, "take a deleted user's address", resp, body, 201, "")

		// Users with no address do not conflict with each other.
		for _, n := range []string{"ext1", "ext2"} {
			resp, body = do(t, "POST", u, `{"username":"`+n+`","display_name":"E","external_authentication_uid":"`+n+`"}`)
			wantAnswer(t, "create "+n, resp, body, 201, "")
		}
	})
}

// Of requests racing to take one address, by creating a user, changing one's
// address or renaming one onto it, exactly one succeeds.
func TestUserEmailUniqueUnderConcurrency(t *testing.T) {
	eachBackend(t, func(t *testing.T, st *store.Store) {
		srv := httptest.NewServer(New(st).Handler())
		defer srv.Close()
		u := srv.URL + "/users"
		for round := range 8 {
			email := fmt.Sprintf("shared%d@example.test", round)
			type request struct{ method, url, body string }
			var reqs []request
			for i := range 4 {
				n := fmt.Sprintf("r%d-%d", round, i)
				do(t, "POST", u, userBody(`{"name":"put-`+n+`"}`))
				do(t, "POST", u, userBody(`{"name":"ren-`+n+`"}`))
				reqs = append(reqs,
					request{"POST", u, userBody(`{"name":"new-` + n + `","email":"` + email + `"}`)},
					request{"PUT", u + "/put-" + n, `{"name":"put-` + n + `","display_name":"x","email":"` + email + `"}`},
					request{"PUT", u + "/ren-" + n, `{"name":"moved-` + n + `","display_name":"x","email":"` + email + `"}`})
			}
			var won atomic.Int32
			var wg sync.WaitGroup
			for _, rq := range reqs {
				wg.Go(func() {
					req, _ := http.NewRequest(rq.method, rq.url, strings.NewReader(rq.body))
					resp, err := http.DefaultClient.Do(req)
					if err != nil {
						t.Error(err)
						return
					}
					resp.Body.Close()
					switch resp.StatusCode {
					case 200, 201:
						won.Add(1)
					case 409:
					default:
						t.Errorf("%s %s = %d", rq.method, rq.url, resp.StatusCode)
					}
				})
			}
			wg.Wait()
			if got := usersWithEmail(t, srv.URL, email); won.Load() != 1 || len(got) != 1 {
				t.Fatalf("round %d: %d requests succeeded, holders %v, want one", round, won.Load(), got)
			}
		}
	})
}

// A store written before addresses were unique may hold one twice. Both users
// can still be updated, renamed and found, nobody else may join them, and one
// that moves away cannot come back.
func TestUserEmailExistingDuplicatesKeepWorking(t *testing.T) {
	eachBackend(t, func(t *testing.T, st *store.Store) {
		for _, n := range []string{"alice", "bob"} {
			doc := `{"username":"` + n + `","display_name":"x","email":"Shared@Example.test"}`
			if err := st.Global().Put("users", n, []byte(doc)); err != nil {
				t.Fatal(err)
			}
		}
		srv := httptest.NewServer(New(st).Handler())
		defer srv.Close()
		u := srv.URL + "/users"

		if got := usersWithEmail(t, srv.URL, "shared@example.test"); !slices.Equal(got, []string{"alice", "bob"}) {
			t.Fatalf("holders = %v, want alice and bob", got)
		}
		resp, body := do(t, "PUT", u+"/alice", `{"display_name":"Alice","email":"shared@example.test"}`)
		wantAnswer(t, "update alice, same address", resp, body, 200, "")
		resp, body = do(t, "PUT", u+"/bob", `{"name":"robert","display_name":"Bob","email":"SHARED@example.test"}`)
		wantAnswer(t, "rename bob, same address", resp, body, 201, "")
		resp, body = do(t, "POST", u, userBody(`{"name":"carol","email":"shared@example.test"}`))
		wantAnswer(t, "a third user", resp, body, 409, emailInUse)
		resp, body = do(t, "PUT", u+"/robert", `{"display_name":"Bob","email":"bob@example.test"}`)
		wantAnswer(t, "robert moves away", resp, body, 200, "")
		resp, body = do(t, "PUT", u+"/robert", `{"display_name":"Bob","email":"shared@example.test"}`)
		wantAnswer(t, "robert moves back", resp, body, 409, `{"error":["User 'robert' already exists"]}`)
	})
}

// GET /users?email= ignores case, as erchef's list_users_by_email does, and
// reads only the users that may hold the address.
func TestUserEmailFilter(t *testing.T) {
	st := store.New()
	srv := httptest.NewServer(New(st).Handler())
	defer srv.Close()
	for i := range 50 {
		n := fmt.Sprintf("user%d", i)
		if err := st.Global().Put("users", n, []byte(`{"username":"`+n+`","email":"`+n+`@example.test"}`)); err != nil {
			t.Fatal(err)
		}
	}
	if got := usersWithEmail(t, srv.URL, "USER7@Example.TEST"); !slices.Equal(got, []string{"user7"}) {
		t.Errorf("filter in another case = %v, want user7", got)
	}
	before := st.Counts().Reads.Load()
	if got := usersWithEmail(t, srv.URL, "user8@example.test"); !slices.Equal(got, []string{"user8"}) {
		t.Errorf("filter = %v, want user8", got)
	}
	if got := usersWithEmail(t, srv.URL, "nobody@example.test"); len(got) != 0 {
		t.Errorf("filter on an unused address = %v", got)
	}
	if reads := st.Counts().Reads.Load() - before; reads > 2 {
		t.Errorf("two lookups read %d records, want at most 2", reads)
	}
}

// The index is dropped once it has outgrown what it was built from, and the
// answers do not change.
func TestEmailIndexRebuilds(t *testing.T) {
	st := store.New()
	x := &emailIndex{}
	st.Watch(x.observe)
	put := func(name, email string) {
		if err := st.Global().Put("users", name, []byte(`{"email":"`+email+`"}`)); err != nil {
			t.Fatal(err)
		}
	}
	holders := func(email string) []string {
		got, err := x.holders(st.Global(), email)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	put("alice", "a0@x.test")
	if got := holders("a0@x.test"); !slices.Equal(got, []string{"alice"}) {
		t.Fatalf("holders = %v", got)
	}
	for i := range emailIndexSlack + 10 {
		put("alice", fmt.Sprintf("a%d@x.test", i+1))
	}
	if x.names != nil {
		t.Errorf("index still holds %d addresses for one user", len(x.names))
	}
	if got := holders("a5@x.test"); len(got) != 0 {
		t.Errorf("an address given up is held by %v", got)
	}
	if got := holders(fmt.Sprintf("a%d@x.test", emailIndexSlack+10)); !slices.Equal(got, []string{"alice"}) {
		t.Errorf("current address held by %v", got)
	}
}

// A reset of the global space says the index may be wrong, so an address it
// never heard of is found again.
func TestEmailIndexReset(t *testing.T) {
	st := store.New()
	if err := st.Global().Put("users", "alice", []byte(`{"email":"a@x.test"}`)); err != nil {
		t.Fatal(err)
	}
	x := &emailIndex{} // not watching: it misses the write below
	if _, err := x.holders(st.Global(), "a@x.test"); err != nil {
		t.Fatal(err)
	}
	if err := st.Global().Put("users", "bob", []byte(`{"email":"b@x.test"}`)); err != nil {
		t.Fatal(err)
	}
	holders := func() []string {
		got, err := x.holders(st.Global(), "b@x.test")
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := holders(); len(got) != 0 {
		t.Fatalf("holders = %v before the reset; the test proves nothing", got)
	}
	x.observe(store.Event{Org: "acme", Reset: true})
	if got := holders(); len(got) != 0 {
		t.Errorf("another org's reset rebuilt the index: %v", got)
	}
	x.observe(store.Event{Reset: true})
	if got := holders(); !slices.Equal(got, []string{"bob"}) {
		t.Errorf("holders = %v after the reset, want bob", got)
	}
}
