package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// interleavingBackend runs another request's writes at a chosen point of the
// request under test: right after it reads or deletes from a
// chosen collection outside a transaction. Inside one nothing can come in between, so
// the hooks do not run there.
type interleavingBackend struct {
	store.Backend
	afterGet, afterDelete string // collection to act on, "" for never
	other                 func(b store.Backend)
}

func (b *interleavingBackend) run(hook *string, coll string) {
	if *hook == coll {
		*hook = ""
		b.other(b.Backend)
	}
}

func (b *interleavingBackend) Get(ctx context.Context, org, coll, key string) ([]byte, bool, error) {
	v, ok, err := b.Backend.Get(ctx, org, coll, key)
	b.run(&b.afterGet, coll)
	return v, ok, err
}

func (b *interleavingBackend) Delete(ctx context.Context, org, coll, key string) ([]byte, bool, error) {
	v, ok, err := b.Backend.Delete(ctx, org, coll, key)
	b.run(&b.afterDelete, coll)
	return v, ok, err
}

func newInterleavedAPI(t *testing.T) (*interleavingBackend, *store.Org, func(method, path, body string, want int)) {
	t.Helper()
	be := &interleavingBackend{Backend: store.NewMemoryBackend()}
	st := store.NewWithBackend(be)
	org, err := st.CreateOrg("acme")
	if err != nil {
		t.Fatal(err)
	}
	h := New(st).Handler()
	return be, org, func(method, path, body string, want int) {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, "/organizations/acme"+path, strings.NewReader(body)))
		if rec.Code != want {
			t.Errorf("%s %s = %d, want %d: %s", method, path, rec.Code, want, rec.Body)
		}
	}
}

// An update that finds its object and loses it to a delete before writing is a
// 404 (update_from_json's not_found), and does not bring the object back.
func TestPutDoesNotResurrectADeletedObject(t *testing.T) {
	for _, c := range []struct{ path, coll, key, body string }{
		{"/nodes/x", "nodes", "x", `{"name":"x"}`},
		{"/roles/x", "roles", "x", `{"name":"x"}`},
		{"/environments/x", "environments", "x", `{"name":"x"}`},
		{"/data/bag/x", dataBagItemsColl("bag"), "x", `{"id":"x"}`},
	} {
		t.Run(c.coll, func(t *testing.T) {
			be, org, send := newInterleavedAPI(t)
			if err := org.Put(dataBagsColl, "bag", []byte(`{"name":"bag"}`)); err != nil {
				t.Fatal(err)
			}
			if err := org.Put(c.coll, c.key, []byte(c.body)); err != nil {
				t.Fatal(err)
			}
			be.other = func(b store.Backend) {
				if _, ok, err := b.Delete(context.Background(), "acme", c.coll, c.key); err != nil || !ok {
					t.Errorf("concurrent delete: ok=%v err=%v", ok, err)
				}
			}
			be.afterGet = c.coll
			send("PUT", c.path, c.body, http.StatusNotFound)
			if raw, ok, _ := org.Get(c.coll, c.key); ok {
				t.Errorf("the update brought the object back: %s", raw)
			}
		})
	}
}

// A delete takes the object and its ACL together: an object created under the
// name as soon as it is free keeps the ACL it was created with.
func TestDeleteLeavesARecreatedObjectItsACL(t *testing.T) {
	be, org, send := newInterleavedAPI(t)
	recreate := func(b store.Backend) {
		for _, w := range [][2]string{{"nodes", "x"}, {"acls", "nodes/x"}} {
			if err := b.Put(context.Background(), "acme", w[0], w[1], []byte(`{"name":"x"}`), store.Stamp{}); err != nil {
				t.Error(err)
			}
		}
	}
	recreate(be.Backend)
	be.other = recreate
	be.afterDelete = "nodes"
	send("DELETE", "/nodes/x", "", http.StatusOK)
	_, node, _ := org.Get("nodes", "x")
	_, acl, _ := org.Get("acls", "nodes/x")
	if node != acl {
		t.Errorf("after the delete: node present %v, its ACL present %v", node, acl)
	}
}

// Of two creates of one bag, the one that loses must not clear away items
// already added to the bag the other made.
func TestCreateDataBagKeepsAConcurrentBagsItems(t *testing.T) {
	be, org, send := newInterleavedAPI(t)
	items := dataBagItemsColl("bag")
	create := func(b store.Backend) {
		for _, w := range [][2]string{{dataBagsColl, "bag"}, {items, "live"}} {
			if err := b.Put(context.Background(), "acme", w[0], w[1], []byte(`{}`), store.Stamp{}); err != nil {
				t.Error(err)
			}
		}
	}
	be.other = create
	be.afterGet = dataBagsColl
	send("POST", "/data", `{"name":"bag"}`, http.StatusCreated)
	if be.afterGet == "" { // the other create came in between
		if _, ok, _ := org.Get(items, "live"); !ok {
			t.Error("the losing create deleted a live item")
		}
		return
	}
	// Nothing could come in between; the later create is the one refused.
	be.afterGet = ""
	create(be.Backend)
	send("POST", "/data", `{"name":"bag"}`, http.StatusConflict)
	if _, ok, _ := org.Get(items, "live"); !ok {
		t.Error("a refused create deleted a live item")
	}
}
