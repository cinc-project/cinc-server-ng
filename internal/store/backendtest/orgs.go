package backendtest

import (
	"context"
	"errors"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// wantNoOrg asserts err is the refusal of a write to a missing organization.
func wantNoOrg(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, store.ErrOrgNotFound) {
		t.Fatalf("%s = %v, want ErrOrgNotFound", what, err)
	}
}

// wantOrgEmpty asserts org holds nothing: no collections, no web node, no
// blob, no metadata.
func wantOrgEmpty(t *testing.T, b store.Backend, org string) {
	t.Helper()
	if colls, err := b.Collections(context.Background(), org); err != nil || len(colls) != 0 {
		t.Fatalf("Collections(%q) = %v (%v), want none", org, colls, err)
	}
	if _, ok, err := b.Get(context.Background(), org, "clients", "ghost"); err != nil || ok {
		t.Fatalf("Get(%q, clients, ghost): ok=%v err=%v, want absent", org, ok, err)
	}
	if _, ok, err := b.Meta(context.Background(), org, "clients", "ghost"); err != nil || ok {
		t.Fatalf("Meta(%q, clients, ghost): ok=%v err=%v, want absent", org, ok, err)
	}
	if ok, err := b.HasBlob(context.Background(), org, "cafe"); err != nil || ok {
		t.Fatalf("HasBlob(%q, cafe): ok=%v err=%v, want absent", org, ok, err)
	}
}

// writeGhost attempts to write into org.
func writeGhost(b store.Tx, org string) [2]error {
	return [2]error{
		b.Put(context.Background(), org, "clients", "ghost", []byte(`{}`), store.Stamp{}),
		b.Create(context.Background(), org, "group_members", "clients\x00clients\x00ghost", []byte(`{}`), store.Stamp{}),
	}
}

// testWriteToMissingOrgRefused asserts a write into an organization that does
// not exist is refused and stores nothing, while the global space ("") is
// always writable.
func testWriteToMissingOrgRefused(t *testing.T, b store.Backend) {
	errs := writeGhost(b, "acme")
	wantNoOrg(t, "Put", errs[0])
	wantNoOrg(t, "Create", errs[1])
	wantNoOrg(t, "PutBlob", b.PutBlob(context.Background(), "acme", "cafe", []byte("x")))
	wantOrgEmpty(t, b, "acme")
	mustPut(t, b, "", "users", "pivotal", `{}`)
}

// testDeletedOrgRecreatedEmpty asserts that writes landing after an org is
// deleted (a request that found the org before the delete) are refused, and
// that an org recreated under the same name starts empty.
func testDeletedOrgRecreatedEmpty(t *testing.T, b store.Backend) {
	if err := b.CreateOrg(context.Background(), "acme"); err != nil {
		t.Fatal(err)
	}
	mustPut(t, b, "acme", "nodes", "web", `{}`)
	if _, err := b.DeleteOrg(context.Background(), "acme"); err != nil {
		t.Fatal(err)
	}
	errs := writeGhost(b, "acme")
	wantNoOrg(t, "Put after DeleteOrg", errs[0])
	wantNoOrg(t, "Create after DeleteOrg", errs[1])
	wantNoOrg(t, "PutBlob after DeleteOrg", b.PutBlob(context.Background(), "acme", "cafe", []byte("x")))
	if err := b.CreateOrg(context.Background(), "acme"); err != nil {
		t.Fatal(err)
	}
	wantOrgEmpty(t, b, "acme")
}

// testTxWriteToMissingOrgRefused asserts a transaction cannot write into an
// org that does not exist, or that it dropped, but can into one it created.
func testTxWriteToMissingOrgRefused(t *testing.T, b store.Backend) {
	err := b.Tx(context.Background(), func(tx store.Tx) error {
		return tx.Put(context.Background(), "acme", "clients", "ghost", []byte(`{}`), store.Stamp{})
	})
	wantNoOrg(t, "Tx Put into a missing org", err)
	wantOrgEmpty(t, b, "acme")

	if err := b.Tx(context.Background(), func(tx store.Tx) error {
		if err := tx.CreateOrg(context.Background(), "acme"); err != nil {
			return err
		}
		return tx.Put(context.Background(), "acme", "nodes", "web", []byte(`{}`), store.Stamp{})
	}); err != nil {
		t.Fatalf("Tx Put into an org it created: %v", err)
	}

	err = b.Tx(context.Background(), func(tx store.Tx) error {
		if _, err := tx.DeleteOrg(context.Background(), "acme"); err != nil {
			return err
		}
		errs := writeGhost(tx, "acme")
		for _, err := range errs {
			if !errors.Is(err, store.ErrOrgNotFound) {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("Tx writes into an org it dropped: %v, want each refused", err)
	}
	if ok, _ := b.HasOrg(context.Background(), "acme"); ok {
		t.Fatal("dropped org still exists")
	}
	wantOrgEmpty(t, b, "acme")
}

// testTxOrgDeletedConcurrently asserts that a transaction writing into an org
// that another writer deletes while it is open does not leave its writes
// behind under the org's name.
func testTxOrgDeletedConcurrently(t *testing.T, b store.Backend) {
	var done <-chan struct{}
	var delErr error
	txErr := b.Tx(context.Background(), func(tx store.Tx) error {
		if err := tx.Put(context.Background(), "acme", "clients", "ghost", []byte(`{}`), store.Stamp{}); err != nil {
			return err
		}
		done = concurrently(func() { _, delErr = b.DeleteOrg(context.Background(), "acme") })
		return nil
	})
	<-done
	if delErr != nil {
		t.Fatalf("DeleteOrg: %v", delErr)
	}
	if txErr != nil && !errors.Is(txErr, store.ErrOrgNotFound) {
		t.Fatalf("Tx = %v, want nil or ErrOrgNotFound", txErr)
	}
	if ok, _ := b.HasOrg(context.Background(), "acme"); ok {
		t.Fatal("deleted org still exists")
	}
	wantOrgEmpty(t, b, "acme")
	if err := b.CreateOrg(context.Background(), "acme"); err != nil {
		t.Fatal(err)
	}
	wantOrgEmpty(t, b, "acme")
}
