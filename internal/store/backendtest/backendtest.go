// Package backendtest is the shared conformance suite for store.Backend
// implementations. Each backend package calls Run from its own test, so the two
// backends are held to one identical behavioral contract.
package backendtest

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// Run exercises the full Backend contract against a fresh backend produced by
// newBackend for each sub-test.
func Run(t *testing.T, newBackend func(t *testing.T) store.Backend) {
	t.Helper()
	// seeded is a fresh backend holding the organizations most tests write
	// into: a backend refuses writes to an organization it does not have.
	seeded := func(t *testing.T) store.Backend {
		b := newBackend(t)
		for _, org := range []string{"acme", "beta", "other"} {
			if err := b.CreateOrg(org); err != nil {
				t.Fatalf("CreateOrg(%q): %v", org, err)
			}
		}
		return b
	}
	t.Run("ObjectRoundTrip", func(t *testing.T) { testObjectRoundTrip(t, seeded(t)) })
	t.Run("CopyIndependence", func(t *testing.T) { testCopyIndependence(t, seeded(t)) })
	t.Run("CreateConflict", func(t *testing.T) { testCreateConflict(t, seeded(t)) })
	t.Run("CreatePreservesOriginal", func(t *testing.T) { testCreatePreservesOriginal(t, seeded(t)) })
	t.Run("CreateAll", func(t *testing.T) { testCreateAll(t, seeded(t)) })
	t.Run("UpdateOnlyExisting", func(t *testing.T) { testUpdateOnlyExisting(t, seeded(t)) })
	t.Run("DeleteSemantics", func(t *testing.T) { testDeleteSemantics(t, seeded(t)) })
	t.Run("DeleteRace", func(t *testing.T) { testDeleteRace(t, seeded(t)) })
	t.Run("KeysSorted", func(t *testing.T) { testKeysSorted(t, seeded(t)) })
	t.Run("CollectionsSorted", func(t *testing.T) { testCollectionsSorted(t, seeded(t)) })
	t.Run("RangeEarlyStop", func(t *testing.T) { testRangeEarlyStop(t, seeded(t)) })
	t.Run("OrgNamespacing", func(t *testing.T) { testOrgNamespacing(t, seeded(t)) })
	t.Run("Blobs", func(t *testing.T) { testBlobs(t, seeded(t)) })
	t.Run("BlobViewShared", func(t *testing.T) { testBlobViewShared(t, seeded(t)) })
	t.Run("BlobViewColdStart", func(t *testing.T) { testBlobViewColdStart(t, seeded(t)) })
	t.Run("BlobViewFollowsWrites", func(t *testing.T) { testBlobViewFollowsWrites(t, seeded(t)) })
	t.Run("OrgLifecycle", func(t *testing.T) { testOrgLifecycle(t, newBackend(t)) })
	t.Run("DeleteOrgDropsData", func(t *testing.T) { testDeleteOrgDropsData(t, newBackend(t)) })
	t.Run("DeleteOrgIsolation", func(t *testing.T) { testDeleteOrgIsolation(t, newBackend(t)) })
	t.Run("SortOrderFidelity", func(t *testing.T) { testSortOrderFidelity(t, newBackend(t)) })
	t.Run("OpaqueBodies", func(t *testing.T) { testOpaqueBodies(t, seeded(t)) })
	t.Run("Concurrency", func(t *testing.T) { testConcurrency(t, seeded(t)) })
	t.Run("TxCommit", func(t *testing.T) { testTxCommit(t, newBackend(t)) })
	t.Run("TxRollback", func(t *testing.T) { testTxRollback(t, seeded(t)) })
	t.Run("TxReadsOwnWrites", func(t *testing.T) { testTxReadsOwnWrites(t, seeded(t)) })
	t.Run("TxRollbackKeepsConcurrentWrites", func(t *testing.T) { testTxRollbackKeepsConcurrentWrites(t, seeded(t)) })
	t.Run("TxUncommittedInvisible", func(t *testing.T) { testTxUncommittedInvisible(t, newBackend(t)) })
	t.Run("TxCreateRace", func(t *testing.T) { testTxCreateRace(t, seeded(t)) })
	t.Run("TxNoLostUpdateGet", func(t *testing.T) { testTxNoLostUpdate(t, seeded(t), readByGet) })
	t.Run("TxNoLostUpdateRange", func(t *testing.T) { testTxNoLostUpdate(t, seeded(t), readByRange) })
	t.Run("TxView", func(t *testing.T) { testTxView(t, newBackend(t)) })
	t.Run("MetaCreateStamps", func(t *testing.T) { testMetaCreateStamps(t, seeded(t)) })
	t.Run("MetaPutKeepsCreated", func(t *testing.T) { testMetaPutKeepsCreated(t, seeded(t)) })
	t.Run("MetaDeleteForgets", func(t *testing.T) { testMetaDeleteForgets(t, seeded(t)) })
	t.Run("MetaSet", func(t *testing.T) { testMetaSet(t, seeded(t)) })
	t.Run("MetaTxRollback", func(t *testing.T) { testMetaTxRollback(t, seeded(t)) })
	t.Run("MetaDeleteOrg", func(t *testing.T) { testMetaDeleteOrg(t, newBackend(t)) })
	t.Run("WriteToMissingOrgRefused", func(t *testing.T) { testWriteToMissingOrgRefused(t, newBackend(t)) })
	t.Run("DeletedOrgRecreatedEmpty", func(t *testing.T) { testDeletedOrgRecreatedEmpty(t, newBackend(t)) })
	t.Run("TxWriteToMissingOrgRefused", func(t *testing.T) { testTxWriteToMissingOrgRefused(t, newBackend(t)) })
	t.Run("TxOrgDeletedConcurrently", func(t *testing.T) { testTxOrgDeletedConcurrently(t, seeded(t)) })
}

func mustPut(t *testing.T, b store.Backend, org, coll, key, val string) {
	t.Helper()
	if err := b.Put(org, coll, key, []byte(val), store.Stamp{}); err != nil {
		t.Fatalf("Put(%q,%q,%q): %v", org, coll, key, err)
	}
}

func testObjectRoundTrip(t *testing.T, b store.Backend) {
	if _, ok, err := b.Get("acme", "nodes", "web"); err != nil || ok {
		t.Fatalf("missing Get: ok=%v err=%v", ok, err)
	}
	mustPut(t, b, "acme", "nodes", "web", `{"name":"web"}`)
	got, ok, err := b.Get("acme", "nodes", "web")
	if err != nil || !ok || string(got) != `{"name":"web"}` {
		t.Fatalf("Get after Put: got=%q ok=%v err=%v", got, ok, err)
	}
}

func testCopyIndependence(t *testing.T, b store.Backend) {
	mustPut(t, b, "acme", "nodes", "web", `{"a":1}`)
	got, _, _ := b.Get("acme", "nodes", "web")
	got[0] = 'X' // mutating the returned slice must not affect stored state
	again, _, _ := b.Get("acme", "nodes", "web")
	if string(again) != `{"a":1}` {
		t.Fatalf("stored value mutated via returned slice: %q", again)
	}
}

func testCreateConflict(t *testing.T, b store.Backend) {
	if err := b.Create("acme", "roles", "base", []byte(`{}`), store.Stamp{}); err != nil {
		t.Fatalf("first Create: %v", err)
	}
	if err := b.Create("acme", "roles", "base", []byte(`{}`), store.Stamp{}); err != store.ErrConflict {
		t.Fatalf("second Create: want ErrConflict, got %v", err)
	}
}

// testUpdateOnlyExisting asserts Update replaces an object as Put does, keeping
// its creation time, but never creates one: inside a transaction too.
func testUpdateOnlyExisting(t *testing.T, b store.Backend) {
	inTx := func(fn func(b store.Backend)) {
		if err := b.Tx(func(tx store.Backend) error { fn(tx); return nil }); err != nil {
			t.Fatalf("Tx: %v", err)
		}
	}
	missing := func(b store.Backend) {
		for _, org := range []string{"acme", "nope", ""} {
			if err := b.Update(org, "nodes", "web", []byte(`{}`), store.Stamp{}); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("Update of a missing object in org %q = %v, want ErrNotFound", org, err)
			}
			if _, ok, _ := b.Get(org, "nodes", "web"); ok {
				t.Errorf("Update created an object in org %q", org)
			}
		}
	}
	missing(b)
	inTx(missing)

	if err := b.Create("acme", "nodes", "web", []byte(`{"v":0}`), store.Stamp{At: t1, By: "users/alice"}); err != nil {
		t.Fatal(err)
	}
	present := func(val string) func(b store.Backend) {
		return func(b store.Backend) {
			if err := b.Update("acme", "nodes", "web", []byte(val), store.Stamp{At: t2, By: "clients/web"}); err != nil {
				t.Fatalf("Update: %v", err)
			}
			if got, _, _ := b.Get("acme", "nodes", "web"); string(got) != val {
				t.Errorf("after Update = %s, want %s", got, val)
			}
			wantMeta(t, mustMeta(t, b, "acme", "nodes", "web"), t1, t2, "clients/web")
		}
	}
	present(`{"v":1}`)(b)
	inTx(present(`{"v":2}`))
	if got, _, _ := b.Get("acme", "nodes", "web"); string(got) != `{"v":2}` {
		t.Errorf("after the transaction = %s", got)
	}
}

func testDeleteSemantics(t *testing.T, b store.Backend) {
	if _, existed, err := b.Delete("acme", "nodes", "ghost"); err != nil || existed {
		t.Fatalf("delete missing: existed=%v err=%v", existed, err)
	}
	mustPut(t, b, "acme", "nodes", "web", `{"name":"web"}`)
	old, existed, err := b.Delete("acme", "nodes", "web")
	if err != nil || !existed || string(old) != `{"name":"web"}` {
		t.Fatalf("delete existing: old=%q existed=%v err=%v", old, existed, err)
	}
	if _, ok, _ := b.Get("acme", "nodes", "web"); ok {
		t.Fatal("value present after delete")
	}
}

func testKeysSorted(t *testing.T, b store.Backend) {
	mustPut(t, b, "acme", "nodes", "c", `{}`)
	mustPut(t, b, "acme", "nodes", "a", `{}`)
	mustPut(t, b, "acme", "nodes", "b", `{}`)
	keys, err := b.Keys("acme", "nodes")
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 3 || keys[0] != "a" || keys[1] != "b" || keys[2] != "c" {
		t.Fatalf("Keys not sorted: %v", keys)
	}
	empty, err := b.Keys("acme", "missing")
	if err != nil || len(empty) != 0 {
		t.Fatalf("Keys of empty coll: %v err=%v", empty, err)
	}
}

func testCollectionsSorted(t *testing.T, b store.Backend) {
	mustPut(t, b, "acme", "roles", "x", `{}`)
	mustPut(t, b, "acme", "nodes", "x", `{}`)
	// A collection emptied by Delete must not be reported.
	mustPut(t, b, "acme", "envs", "x", `{}`)
	if _, _, err := b.Delete("acme", "envs", "x"); err != nil {
		t.Fatal(err)
	}
	colls, err := b.Collections("acme")
	if err != nil {
		t.Fatal(err)
	}
	if len(colls) != 2 || colls[0] != "nodes" || colls[1] != "roles" {
		t.Fatalf("Collections: %v", colls)
	}
}

func testRangeEarlyStop(t *testing.T, b store.Backend) {
	for _, k := range []string{"a", "b", "c", "d"} {
		mustPut(t, b, "acme", "nodes", k, `{}`)
	}
	seen := 0
	err := b.Range("acme", "nodes", func(key string, raw []byte) bool {
		seen++
		return seen < 2 // stop after the second
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen != 2 {
		t.Fatalf("Range did not stop early: visited %d", seen)
	}
}

func testOrgNamespacing(t *testing.T, b store.Backend) {
	mustPut(t, b, "acme", "nodes", "web", `{"org":"acme"}`)
	mustPut(t, b, "other", "nodes", "web", `{"org":"other"}`)
	mustPut(t, b, "", "users", "pivotal", `{"global":true}`)
	a, _, _ := b.Get("acme", "nodes", "web")
	o, _, _ := b.Get("other", "nodes", "web")
	g, _, _ := b.Get("", "users", "pivotal")
	if string(a) != `{"org":"acme"}` || string(o) != `{"org":"other"}` || string(g) != `{"global":true}` {
		t.Fatalf("org namespaces leaked: a=%q o=%q g=%q", a, o, g)
	}
}

func testBlobs(t *testing.T, b store.Backend) {
	if ok, err := b.HasBlob("acme", "deadbeef"); err != nil || ok {
		t.Fatalf("HasBlob missing: ok=%v err=%v", ok, err)
	}
	if err := b.PutBlob("acme", "deadbeef", []byte("filecontent")); err != nil {
		t.Fatal(err)
	}
	got, ok, err := b.Blob("acme", "deadbeef")
	if err != nil || !ok || string(got) != "filecontent" {
		t.Fatalf("Blob: got=%q ok=%v err=%v", got, ok, err)
	}
	got[0] = 'X'
	again, _, _ := b.Blob("acme", "deadbeef")
	if !bytes.Equal(again, []byte("filecontent")) {
		t.Fatalf("blob mutated via returned slice: %q", again)
	}
	if err := b.DeleteBlob("acme", "deadbeef"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := b.HasBlob("acme", "deadbeef"); ok {
		t.Fatal("blob present after delete")
	}
}

func testOrgLifecycle(t *testing.T, b store.Backend) {
	if err := b.CreateOrg("acme"); err != nil {
		t.Fatal(err)
	}
	if err := b.CreateOrg("acme"); err != store.ErrConflict {
		t.Fatalf("CreateOrg conflict: want ErrConflict, got %v", err)
	}
	if err := b.CreateOrg("beta"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := b.HasOrg("acme"); !ok {
		t.Fatal("HasOrg acme should be true")
	}
	if ok, _ := b.HasOrg("nope"); ok {
		t.Fatal("HasOrg nope should be false")
	}
	orgs, err := b.ListOrgs()
	if err != nil || len(orgs) != 2 || orgs[0] != "acme" || orgs[1] != "beta" {
		t.Fatalf("ListOrgs: %v err=%v", orgs, err)
	}
	if existed, _ := b.DeleteOrg("acme"); !existed {
		t.Fatal("DeleteOrg acme should report existed")
	}
	if existed, _ := b.DeleteOrg("acme"); existed {
		t.Fatal("second DeleteOrg acme should report not-existed")
	}
}

func testDeleteOrgDropsData(t *testing.T, b store.Backend) {
	if err := b.CreateOrg("acme"); err != nil {
		t.Fatal(err)
	}
	mustPut(t, b, "acme", "nodes", "web", `{}`)
	if err := b.PutBlob("acme", "cafe", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := b.DeleteOrg("acme"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := b.Get("acme", "nodes", "web"); ok {
		t.Fatal("object survived DeleteOrg")
	}
	if ok, _ := b.HasBlob("acme", "cafe"); ok {
		t.Fatal("blob survived DeleteOrg")
	}
}

// testCreatePreservesOriginal asserts a conflicting Create does not overwrite the
// existing value (Create is not an upsert).
func testCreatePreservesOriginal(t *testing.T, b store.Backend) {
	if err := b.Create("acme", "roles", "base", []byte(`{"v":1}`), store.Stamp{}); err != nil {
		t.Fatal(err)
	}
	if err := b.Create("acme", "roles", "base", []byte(`{"v":2}`), store.Stamp{}); err != store.ErrConflict {
		t.Fatalf("want ErrConflict, got %v", err)
	}
	got, _, _ := b.Get("acme", "roles", "base")
	if string(got) != `{"v":1}` {
		t.Fatalf("conflicting Create overwrote value: %q", got)
	}
}

// testDeleteOrgIsolation asserts DeleteOrg drops only the named org's data and
// leaves other orgs (and the global space) untouched.
func testDeleteOrgIsolation(t *testing.T, b store.Backend) {
	for _, org := range []string{"acme", "beta"} {
		if err := b.CreateOrg(org); err != nil {
			t.Fatal(err)
		}
		mustPut(t, b, org, "nodes", "web", `{}`)
	}
	mustPut(t, b, "", "users", "pivotal", `{}`) // global space
	if _, err := b.DeleteOrg("acme"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := b.Get("beta", "nodes", "web"); !ok {
		t.Fatal("DeleteOrg(acme) dropped beta's data")
	}
	if _, ok, _ := b.Get("", "users", "pivotal"); !ok {
		t.Fatal("DeleteOrg(acme) dropped the global space")
	}
}

// testSortOrderFidelity asserts Keys/Collections/ListOrgs return byte-ascending
// order (Go sort.Strings), not a case-insensitive or locale collation. This guards
// the documented risk that a SQL backend's ORDER BY collation diverges from the
// memory backend's sort.Strings for mixed-case/unicode keys.
func testSortOrderFidelity(t *testing.T, b store.Backend) {
	orgNames := []string{"Zorg", "acme", "Beta"}
	for _, o := range orgNames {
		if err := b.CreateOrg(o); err != nil {
			t.Fatal(err)
		}
	}
	keys := []string{"Zebra", "apple", "Banana", "10", "2", "apple2", "_under", "Ähen"}
	for _, k := range keys {
		mustPut(t, b, "acme", "nodes", k, `{}`)
	}
	want := append([]string(nil), keys...)
	sort.Strings(want)
	got, err := b.Keys("acme", "nodes")
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("Keys order diverges from sort.Strings:\n got=%v\nwant=%v", got, want)
	}

	colls := []string{"Roles", "nodes", "Environments", "data_bags"}
	for _, c := range colls {
		mustPut(t, b, "Beta", c, "x", `{}`)
	}
	wantColls := append([]string(nil), colls...)
	sort.Strings(wantColls)
	gotColls, err := b.Collections("Beta")
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(gotColls) != fmt.Sprint(wantColls) {
		t.Fatalf("Collections order diverges:\n got=%v\nwant=%v", gotColls, wantColls)
	}

	wantOrgs := append([]string(nil), orgNames...)
	sort.Strings(wantOrgs)
	gotOrgs, err := b.ListOrgs()
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(gotOrgs) != fmt.Sprint(wantOrgs) {
		t.Fatalf("ListOrgs order diverges:\n got=%v\nwant=%v", gotOrgs, wantOrgs)
	}
}

// testOpaqueBodies asserts the backend stores bodies as opaque bytes: arbitrary
// binary content (embedded NUL, non-UTF-8) round-trips exactly, for both objects
// and blobs.
func testOpaqueBodies(t *testing.T, b store.Backend) {
	body := []byte{'{', 0x00, 0xff, 0xfe, 'a', '}'}
	if err := b.Put("acme", "nodes", "bin", body, store.Stamp{}); err != nil {
		t.Fatal(err)
	}
	got, ok, err := b.Get("acme", "nodes", "bin")
	if err != nil || !ok || !bytes.Equal(got, body) {
		t.Fatalf("object body not preserved: got=%v ok=%v err=%v", got, ok, err)
	}
	if err := b.PutBlob("acme", "bincs", body); err != nil {
		t.Fatal(err)
	}
	gotBlob, ok, err := b.Blob("acme", "bincs")
	if err != nil || !ok || !bytes.Equal(gotBlob, body) {
		t.Fatalf("blob content not preserved: got=%v ok=%v err=%v", gotBlob, ok, err)
	}
}

// testConcurrency hammers the backend from many goroutines to surface data races
// (under -race) and, for SQL backends, write-lock contention. Each worker owns a
// disjoint key range, and concurrent Range scans run alongside the writers.
func testConcurrency(t *testing.T, b store.Backend) {
	const workers, ops = 8, 25
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			for i := range ops {
				key := fmt.Sprintf("w%d-k%d", w, i)
				if err := b.Put("acme", "nodes", key, []byte(`{}`), store.Stamp{}); err != nil {
					t.Errorf("concurrent Put: %v", err)
					return
				}
				if _, ok, err := b.Get("acme", "nodes", key); err != nil || !ok {
					t.Errorf("concurrent Get: ok=%v err=%v", ok, err)
					return
				}
			}
		})
	}
	// Concurrent readers scanning while writes are in flight.
	for range 2 {
		wg.Go(func() {
			for range ops {
				if err := b.Range("acme", "nodes", func(string, []byte) bool { return true }); err != nil {
					t.Errorf("concurrent Range: %v", err)
					return
				}
			}
		})
	}
	wg.Wait()
	keys, err := b.Keys("acme", "nodes")
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != workers*ops {
		t.Fatalf("lost writes under concurrency: got %d keys, want %d", len(keys), workers*ops)
	}
}

// testTxCommit asserts a Tx that returns nil applies all of its writes atomically.
func testTxCommit(t *testing.T, b store.Backend) {
	err := b.Tx(func(tx store.Backend) error {
		if err := tx.CreateOrg("acme"); err != nil {
			return err
		}
		return tx.Put("acme", "nodes", "web", []byte(`{"v":1}`), store.Stamp{})
	})
	if err != nil {
		t.Fatalf("Tx commit: %v", err)
	}
	got, ok, err := b.Get("acme", "nodes", "web")
	if err != nil || !ok || string(got) != `{"v":1}` {
		t.Fatalf("committed write not visible: got=%q ok=%v err=%v", got, ok, err)
	}
	if ok, _ := b.HasOrg("acme"); !ok {
		t.Fatal("committed CreateOrg not visible after Tx")
	}
}

// testTxRollback asserts a Tx whose fn returns an error discards every write made
// inside it and propagates that error.
func testTxRollback(t *testing.T, b store.Backend) {
	mustPut(t, b, "acme", "nodes", "web", `{"v":1}`)
	sentinel := errors.New("boom")
	err := b.Tx(func(tx store.Backend) error {
		if err := tx.Put("acme", "nodes", "web", []byte(`{"v":2}`), store.Stamp{}); err != nil {
			return err
		}
		if err := tx.Put("acme", "roles", "base", []byte(`{}`), store.Stamp{}); err != nil {
			return err
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("Tx should propagate fn's error, got %v", err)
	}
	got, _, _ := b.Get("acme", "nodes", "web")
	if string(got) != `{"v":1}` {
		t.Fatalf("rolled-back overwrite leaked: %q", got)
	}
	if _, ok, _ := b.Get("acme", "roles", "base"); ok {
		t.Fatal("rolled-back create leaked")
	}
}

// testTxReadsOwnWrites asserts reads inside a Tx observe that Tx's prior writes.
func testTxReadsOwnWrites(t *testing.T, b store.Backend) {
	err := b.Tx(func(tx store.Backend) error {
		if err := tx.Put("acme", "nodes", "web", []byte(`{"v":1}`), store.Stamp{}); err != nil {
			return err
		}
		got, ok, err := tx.Get("acme", "nodes", "web")
		if err != nil {
			return err
		}
		if !ok || string(got) != `{"v":1}` {
			return fmt.Errorf("tx did not read its own write: got=%q ok=%v", got, ok)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("Tx: %v", err)
	}
}

var (
	t1 = time.Date(2024, 3, 1, 17, 22, 9, 123456789, time.UTC)
	t2 = time.Date(2026, 11, 12, 2, 7, 41, 0, time.UTC)
)

func mustMeta(t *testing.T, b store.Backend, org, coll, key string) store.Meta {
	t.Helper()
	m, ok, err := b.Meta(org, coll, key)
	if err != nil || !ok {
		t.Fatalf("Meta(%q,%q,%q): ok=%v err=%v", org, coll, key, ok, err)
	}
	return m
}

func wantMeta(t *testing.T, got store.Meta, created, updated time.Time, by string) {
	t.Helper()
	if !got.CreatedAt.Equal(created) || !got.UpdatedAt.Equal(updated) || got.UpdatedBy != by {
		t.Fatalf("meta = {created %v, updated %v, by %q}, want {created %v, updated %v, by %q}",
			got.CreatedAt, got.UpdatedAt, got.UpdatedBy, created, updated, by)
	}
}

// testMetaCreateStamps asserts Create records the stamp as both the creation and
// the last update, and that an object never written has no metadata.
func testMetaCreateStamps(t *testing.T, b store.Backend) {
	if _, ok, err := b.Meta("acme", "nodes", "web"); err != nil || ok {
		t.Fatalf("Meta of a missing object: ok=%v err=%v", ok, err)
	}
	if err := b.Create("acme", "nodes", "web", []byte(`{}`), store.Stamp{At: t1, By: "users/alice"}); err != nil {
		t.Fatal(err)
	}
	wantMeta(t, mustMeta(t, b, "acme", "nodes", "web"), t1, t1, "users/alice")
	// A conflicting Create changes nothing, metadata included.
	if err := b.Create("acme", "nodes", "web", []byte(`{}`), store.Stamp{At: t2, By: "users/bob"}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("second Create: %v", err)
	}
	wantMeta(t, mustMeta(t, b, "acme", "nodes", "web"), t1, t1, "users/alice")
}

// testMetaPutKeepsCreated asserts Put of a new object stamps both times, and Put
// over an existing one moves only the update time and actor.
func testMetaPutKeepsCreated(t *testing.T, b store.Backend) {
	if err := b.Put("acme", "roles", "base", []byte(`{"v":1}`), store.Stamp{At: t1, By: "users/alice"}); err != nil {
		t.Fatal(err)
	}
	wantMeta(t, mustMeta(t, b, "acme", "roles", "base"), t1, t1, "users/alice")
	if err := b.Put("acme", "roles", "base", []byte(`{"v":2}`), store.Stamp{At: t2, By: "clients/web01"}); err != nil {
		t.Fatal(err)
	}
	wantMeta(t, mustMeta(t, b, "acme", "roles", "base"), t1, t2, "clients/web01")
}

// testMetaDeleteForgets asserts deleting an object drops its metadata, so a
// recreated object starts afresh.
func testMetaDeleteForgets(t *testing.T, b store.Backend) {
	if err := b.Put("acme", "nodes", "web", []byte(`{}`), store.Stamp{At: t1, By: "users/alice"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.Delete("acme", "nodes", "web"); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := b.Meta("acme", "nodes", "web"); err != nil || ok {
		t.Fatalf("Meta after Delete: ok=%v err=%v", ok, err)
	}
	if err := b.Create("acme", "nodes", "web", []byte(`{}`), store.Stamp{At: t2, By: "users/bob"}); err != nil {
		t.Fatal(err)
	}
	wantMeta(t, mustMeta(t, b, "acme", "nodes", "web"), t2, t2, "users/bob")
}

// testMetaSet asserts SetMeta replaces an object's metadata without touching its
// body (an import carrying times from another server), and refuses a missing
// object.
func testMetaSet(t *testing.T, b store.Backend) {
	if err := b.SetMeta("acme", "nodes", "web", store.Meta{CreatedAt: t1}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("SetMeta of a missing object: %v, want ErrNotFound", err)
	}
	if err := b.Put("acme", "nodes", "web", []byte(`{"v":1}`), store.Stamp{At: t2, By: "users/pivotal"}); err != nil {
		t.Fatal(err)
	}
	if err := b.SetMeta("acme", "nodes", "web", store.Meta{CreatedAt: t1, UpdatedAt: t1, UpdatedBy: "users/alice"}); err != nil {
		t.Fatal(err)
	}
	wantMeta(t, mustMeta(t, b, "acme", "nodes", "web"), t1, t1, "users/alice")
	if got, _, _ := b.Get("acme", "nodes", "web"); string(got) != `{"v":1}` {
		t.Fatalf("SetMeta changed the body: %q", got)
	}
	// Unknown times are kept as unknown.
	if err := b.SetMeta("acme", "nodes", "web", store.Meta{}); err != nil {
		t.Fatal(err)
	}
	wantMeta(t, mustMeta(t, b, "acme", "nodes", "web"), time.Time{}, time.Time{}, "")
}

// testMetaTxRollback asserts a rolled-back transaction discards metadata changes
// along with the body.
func testMetaTxRollback(t *testing.T, b store.Backend) {
	if err := b.Put("acme", "nodes", "web", []byte(`{"v":1}`), store.Stamp{At: t1, By: "users/alice"}); err != nil {
		t.Fatal(err)
	}
	sentinel := errors.New("boom")
	err := b.Tx(func(tx store.Backend) error {
		if err := tx.Put("acme", "nodes", "web", []byte(`{"v":2}`), store.Stamp{At: t2, By: "users/bob"}); err != nil {
			return err
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("Tx: %v", err)
	}
	wantMeta(t, mustMeta(t, b, "acme", "nodes", "web"), t1, t1, "users/alice")
}

// testMetaDeleteOrg asserts dropping an org drops its objects' metadata.
func testMetaDeleteOrg(t *testing.T, b store.Backend) {
	if err := b.CreateOrg("acme"); err != nil {
		t.Fatal(err)
	}
	if err := b.Put("acme", "nodes", "web", []byte(`{}`), store.Stamp{At: t1}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.DeleteOrg("acme"); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := b.Meta("acme", "nodes", "web"); err != nil || ok {
		t.Fatalf("Meta after DeleteOrg: ok=%v err=%v", ok, err)
	}
}

// testDeleteRace deletes one object from several goroutines at once: exactly
// one delete removes it, and says so.
func testDeleteRace(t *testing.T, b store.Backend) {
	const rounds, deleters = 100, 4
	for i := range rounds {
		if err := b.Put("acme", "nodes", "web", []byte(`{"n":1}`), store.Stamp{}); err != nil {
			t.Fatal(err)
		}
		var removed atomic.Int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		for range deleters {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				old, existed, err := b.Delete("acme", "nodes", "web")
				switch {
				case err != nil:
					t.Errorf("Delete: %v", err)
				case existed:
					removed.Add(1)
					if string(old) != `{"n":1}` {
						t.Errorf("Delete returned %q", old)
					}
				case old != nil:
					t.Errorf("Delete of nothing returned %q", old)
				}
			}()
		}
		close(start)
		wg.Wait()
		if n := removed.Load(); n != 1 {
			t.Fatalf("round %d: %d deletes reported removing the object, want 1", i, n)
		}
	}
}

// testCreateAll: every write lands with the first, or none does, in and out of
// a transaction.
func testCreateAll(t *testing.T, b store.Backend) {
	at := store.Stamp{At: time.Unix(100, 0).UTC(), By: "users/alice"}
	writes := func(key, val string) []store.Write {
		return []store.Write{
			{Collection: "clients", Key: key, Value: []byte(val)},
			{Collection: "acls", Key: key, Value: []byte(val)},
			{Collection: "rows", Key: key, Value: []byte(val)},
		}
	}
	want := func(key, val string) {
		t.Helper()
		for _, w := range writes(key, val) {
			got, ok, err := b.Get("acme", w.Collection, key)
			if err != nil || ok != (val != "") || string(got) != val {
				t.Errorf("%s/%s = %q, %v, %v; want %q", w.Collection, key, got, ok, err, val)
			}
		}
	}

	// The rest replace what is there, as Put does; the first may not.
	if err := b.Put("acme", "acls", "web", []byte("stale"), store.Stamp{}); err != nil {
		t.Fatal(err)
	}
	if err := b.CreateAll("acme", writes("web", "1"), at); err != nil {
		t.Fatal(err)
	}
	want("web", "1")
	if md, ok, err := b.Meta("acme", "rows", "web"); err != nil || !ok || md.UpdatedBy != at.By || !md.UpdatedAt.Equal(at.At) {
		t.Errorf("Meta = %+v, %v, %v", md, ok, err)
	}
	if err := b.CreateAll("acme", writes("web", "2"), at); !errors.Is(err, store.ErrConflict) {
		t.Errorf("CreateAll of an existing key = %v, want ErrConflict", err)
	}
	want("web", "1")
	if err := b.CreateAll("nope", writes("web", "1"), at); !errors.Is(err, store.ErrOrgNotFound) {
		t.Errorf("CreateAll in a missing org = %v, want ErrOrgNotFound", err)
	}

	boom := errors.New("boom")
	if err := b.Tx(func(tx store.Backend) error {
		if err := tx.CreateAll("acme", writes("db", "1"), at); err != nil {
			return err
		}
		return boom
	}); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	want("db", "")
	if err := b.Tx(func(tx store.Backend) error { return tx.CreateAll("acme", writes("db", "1"), at) }); err != nil {
		t.Fatal(err)
	}
	want("db", "1")

	// Of several racing for one name, one wins with all of its writes.
	var wg sync.WaitGroup
	var won atomic.Value
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			val := fmt.Sprint("racer", i)
			switch err := b.CreateAll("acme", writes("race", val), at); {
			case err == nil:
				won.Store(val)
			case !errors.Is(err, store.ErrConflict):
				t.Errorf("CreateAll: %v", err)
			}
		}()
	}
	wg.Wait()
	val, _ := won.Load().(string)
	if val == "" {
		t.Fatal("no racing CreateAll succeeded")
	}
	want("race", val)
}
