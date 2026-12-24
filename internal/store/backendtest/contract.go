package backendtest

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/store"
	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
)

// testOpaqueKeys asserts names that a database might take for equal, or give
// meaning to, are told apart everywhere they are used: merging two keys merges
// two principals.
func testOpaqueKeys(t *testing.T, b store.Backend) {
	ctx := context.Background()
	names := []string{
		"web", "Web", "WEB", "web ", " web", "web\t", "web\x00", "web\x00a", "web\x00b",
		"we%", "w_b", "web/a", "web//a", "web/a/", "web:a", "web\\a", "web'a", `web"a`, "web;a", ".", "..",
		"caf\u00e9", "cafe\u0301", "\u212a", "k", "K", "stra\u00dfe", "strasse", "\U0001f600",
		"10", "010", "1e1", "10.0", "NULL", "null", "true",
	}
	for _, n := range names {
		mustPut(t, b, "acme", "nodes", n, "key:"+n)
		mustPut(t, b, "acme", n, "x", "coll:"+n)
		if err := b.PutBlob(ctx, "acme", n, []byte("blob:"+n)); err != nil {
			t.Fatalf("PutBlob(%q): %v", n, err)
		}
		if err := b.CreateOrg(ctx, n); err != nil {
			t.Fatalf("CreateOrg(%q): %v", n, err)
		}
		mustPut(t, b, n, "nodes", "x", "org:"+n)
	}
	want := func(what, n, got string, ok bool, err error) {
		t.Helper()
		if err != nil || !ok || got != what+":"+n {
			t.Errorf("%s %q holds %q (ok=%v, %v)", what, n, got, ok, err)
		}
	}
	check := func(names []string) {
		t.Helper()
		for _, n := range names {
			v, ok, err := b.Get(ctx, "acme", "nodes", n)
			want("key", n, string(v), ok, err)
			v, ok, err = b.Get(ctx, "acme", n, "x")
			want("coll", n, string(v), ok, err)
			v, ok, err = b.Get(ctx, n, "nodes", "x")
			want("org", n, string(v), ok, err)
			v, ok, err = b.Blob(ctx, "acme", n)
			want("blob", n, string(v), ok, err)
		}
	}
	check(names)
	keys, err := b.Keys(ctx, "acme", "nodes")
	if err != nil || inOrder(keys) != inOrder(names) {
		t.Errorf("Keys = %q (%v), want %q", keys, err, names)
	}
	// Removing one leaves the rest.
	for i, n := range names {
		if _, ok, err := b.Delete(ctx, "acme", "nodes", n); err != nil || !ok {
			t.Fatalf("Delete(%q): existed=%v err=%v", n, ok, err)
		}
		if _, ok, err := b.Delete(ctx, "acme", n, "x"); err != nil || !ok {
			t.Fatalf("Delete from collection %q: existed=%v err=%v", n, ok, err)
		}
		if err := b.DeleteBlob(ctx, "acme", n); err != nil {
			t.Fatal(err)
		}
		if ok, err := b.DeleteOrg(ctx, n); err != nil || !ok {
			t.Fatalf("DeleteOrg(%q): existed=%v err=%v", n, ok, err)
		}
		check(names[i+1:])
	}
}

// testRetainedSlices asserts what Range and the viewers lend is never rewritten:
// the server keeps such slices.
func testRetainedSlices(t *testing.T, b store.Backend) {
	ctx := context.Background()
	big := func(c byte) string { return string(bytes.Repeat([]byte{c}, 4096)) }
	for _, k := range []string{"a", "b", "c"} {
		mustPut(t, b, "acme", "nodes", k, big(k[0]))
	}
	kept := map[string][]byte{}
	keep := func(k string, raw []byte) bool { kept[k] = raw; return true }
	if err := b.Range(ctx, "acme", "nodes", keep); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"a", "b"} {
		mustPut(t, b, "acme", "nodes", k, big('X'))
	}
	if _, _, err := b.Delete(ctx, "acme", "nodes", "c"); err != nil {
		t.Fatal(err)
	}
	if err := b.Range(ctx, "acme", "nodes", func(string, []byte) bool { return true }); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"a", "b", "c"} {
		if string(kept[k]) != big(k[0]) {
			t.Errorf("the slice Range lent for %q was rewritten", k)
		}
	}
}

// testObjectView asserts a backend's ViewObject, and its transaction's, answer
// as Get does.
func testObjectView(t *testing.T, b store.Backend) {
	check := func(tx store.Tx, key, want string, exists bool) {
		t.Helper()
		v, ok := tx.(connector.ObjectViewer)
		if !ok {
			return // optional
		}
		got, found, err := v.ViewObject(context.Background(), "acme", "nodes", key)
		if err != nil || found != exists || string(got) != want {
			t.Errorf("ViewObject(%q) = %q, %v, %v; want %q, %v", key, got, found, err, want, exists)
		}
	}
	mustPut(t, b, "acme", "nodes", "web", "1")
	mustPut(t, b, "acme", "nodes", "old", "1")
	check(b, "web", "1", true)
	check(b, "none", "", false)
	if err := b.Tx(context.Background(), func(tx store.Tx) error {
		check(tx, "web", "1", true)
		if err := tx.Put(context.Background(), "acme", "nodes", "web", []byte("2"), store.Stamp{}); err != nil {
			return err
		}
		if _, _, err := tx.Delete(context.Background(), "acme", "nodes", "old"); err != nil {
			return err
		}
		check(tx, "web", "2", true)
		check(tx, "old", "", false)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	check(b, "web", "2", true)
}

// testLifecycle asserts an open backend is reachable and owned, that closing it
// twice is harmless, and that nothing used after that panics or hangs.
func testLifecycle(t *testing.T, b store.Backend) {
	ctx := context.Background()
	if err := b.Ping(ctx); err != nil {
		t.Errorf("Ping = %v", err)
	}
	if !b.Held() {
		t.Error("an open backend is not held")
	}
	select {
	case <-b.Lost():
		t.Error("an open backend is lost")
	default:
	}
	for range 2 {
		if err := b.Close(); err != nil {
			t.Fatalf("Close = %v", err)
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, _ = b.Get(ctx, "acme", "nodes", "web")
		_ = b.Put(ctx, "acme", "nodes", "web", []byte("1"), store.Stamp{})
		_ = b.PutBlob(ctx, "acme", "c", []byte("1"))
		_ = b.Tx(ctx, func(tx store.Tx) error { return tx.Put(ctx, "acme", "nodes", "web", []byte("1"), store.Stamp{}) })
		_ = b.Ping(ctx)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("a call on a closed backend hangs")
	}
}
