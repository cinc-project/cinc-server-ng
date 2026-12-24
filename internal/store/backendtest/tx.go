package backendtest

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// concurrently runs write on another goroutine while a transaction is open,
// and waits for it to finish or, for a backend that holds writers back until
// the transaction ends (SQLite), for a moment. The returned channel is closed
// once write has returned.
func concurrently(write func()) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		write()
	}()
	select {
	case <-done:
	case <-time.After(200 * time.Millisecond):
	}
	return done
}

// testTxRollbackKeepsConcurrentWrites asserts a rolled-back transaction
// discards only its own writes: what another writer committed while it was
// open, in any org and of any kind, survives.
func testTxRollbackKeepsConcurrentWrites(t *testing.T, b store.Backend) {
	mustPut(t, b, "acme", "nodes", "web", `{"v":1}`)
	mustPut(t, b, "beta", "keys", "old", `{}`)
	sentinel := errors.New("boom")
	var done <-chan struct{}
	var errs [4]error
	err := b.Tx(context.Background(), func(tx store.Tx) error {
		if err := tx.Put(context.Background(), "acme", "nodes", "web", []byte(`{"v":2}`), store.Stamp{}); err != nil {
			return err
		}
		if err := tx.Create(context.Background(), "acme", "clients", "mine", []byte(`{}`), store.Stamp{}); err != nil {
			return err
		}
		done = concurrently(func() {
			errs[0] = b.Put(context.Background(), "beta", "nodes", "theirs", []byte(`{"v":1}`), store.Stamp{})
			_, _, errs[1] = b.Delete(context.Background(), "beta", "keys", "old")
			errs[2] = b.PutBlob(context.Background(), "beta", "abc", []byte("content"))
			errs[3] = b.CreateOrg(context.Background(), "gamma")
		})
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("Tx = %v, want the sentinel", err)
	}
	<-done
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent write %d: %v", i, err)
		}
	}
	if _, ok, _ := b.Get(context.Background(), "beta", "nodes", "theirs"); !ok {
		t.Error("rollback lost a concurrent Put")
	}
	if _, ok, _ := b.Get(context.Background(), "beta", "keys", "old"); ok {
		t.Error("rollback undid a concurrent Delete")
	}
	if ok, _ := b.HasBlob(context.Background(), "beta", "abc"); !ok {
		t.Error("rollback lost a concurrent PutBlob")
	}
	if ok, _ := b.HasOrg(context.Background(), "gamma"); !ok {
		t.Error("rollback lost a concurrent CreateOrg")
	}
	if got, _, _ := b.Get(context.Background(), "acme", "nodes", "web"); string(got) != `{"v":1}` {
		t.Errorf("rolled-back overwrite leaked: %q", got)
	}
	if _, ok, _ := b.Get(context.Background(), "acme", "clients", "mine"); ok {
		t.Error("rolled-back create leaked")
	}
}

// testTxUncommittedInvisible asserts another reader does not see a
// transaction's writes until it commits.
func testTxUncommittedInvisible(t *testing.T, b store.Backend) {
	err := b.Tx(context.Background(), func(tx store.Tx) error {
		if err := tx.CreateOrg(context.Background(), "acme"); err != nil {
			return err
		}
		if err := tx.Put(context.Background(), "acme", "nodes", "web", []byte(`{}`), store.Stamp{}); err != nil {
			return err
		}
		if _, ok, err := b.Get(context.Background(), "acme", "nodes", "web"); err != nil || ok {
			return fmt.Errorf("uncommitted Put visible outside the transaction: ok=%v err=%v", ok, err)
		}
		if ok, err := b.HasOrg(context.Background(), "acme"); err != nil || ok {
			return fmt.Errorf("uncommitted CreateOrg visible outside the transaction: ok=%v err=%v", ok, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := b.Get(context.Background(), "acme", "nodes", "web"); !ok {
		t.Error("committed Put not visible")
	}
	if ok, _ := b.HasOrg(context.Background(), "acme"); !ok {
		t.Error("committed CreateOrg not visible")
	}
}

// testTxCreateRace asserts that when a transaction and another writer create
// the same key, exactly one of them succeeds and the stored value is its.
func testTxCreateRace(t *testing.T, b store.Backend) {
	var done <-chan struct{}
	var otherErr error
	txErr := b.Tx(context.Background(), func(tx store.Tx) error {
		if err := tx.Create(context.Background(), "acme", "clients", "web", []byte(`{"by":"tx"}`), store.Stamp{}); err != nil {
			return err
		}
		done = concurrently(func() {
			otherErr = b.Create(context.Background(), "acme", "clients", "web", []byte(`{"by":"other"}`), store.Stamp{})
		})
		return nil
	})
	<-done
	got, _, _ := b.Get(context.Background(), "acme", "clients", "web")
	switch {
	case txErr == nil && errors.Is(otherErr, store.ErrConflict):
		if string(got) != `{"by":"tx"}` {
			t.Errorf("transaction won, stored %q", got)
		}
	case otherErr == nil && errors.Is(txErr, store.ErrRetry):
		if string(got) != `{"by":"other"}` {
			t.Errorf("other writer won, stored %q", got)
		}
	default:
		t.Errorf("want exactly one create to win, the other refused: tx=%v other=%v stored=%q", txErr, otherErr, got)
	}
}

// testTxNoLostUpdate asserts a transaction that reads a key, then writes it
// back, cannot commit over another writer's change to that key made in
// between: either the transaction fails with ErrRetry or the other write
// is ordered after it. Both ways the other writer's value is what remains.
// read is how the transaction reads the key: a point read, or a Range as the
// rename scans do.
func testTxNoLostUpdate(t *testing.T, b store.Backend, read func(tx store.Tx) ([]byte, error)) {
	mustPut(t, b, "acme", "acls", "nodes/web", `{"read":["alice","bob"]}`)
	var done <-chan struct{}
	var otherErr error
	txErr := b.Tx(context.Background(), func(tx store.Tx) error {
		old, err := read(tx)
		if err != nil {
			return err
		}
		if string(old) != `{"read":["alice","bob"]}` {
			return fmt.Errorf("tx read %q", old)
		}
		done = concurrently(func() {
			otherErr = b.Put(context.Background(), "acme", "acls", "nodes/web", []byte(`{"read":["alice"]}`), store.Stamp{})
		})
		return tx.Put(context.Background(), "acme", "acls", "nodes/web", []byte(`{"read":["alicia","bob"]}`), store.Stamp{})
	})
	<-done
	if otherErr != nil {
		t.Fatalf("other writer: %v", otherErr)
	}
	if txErr != nil && !errors.Is(txErr, store.ErrRetry) {
		t.Fatalf("Tx = %v, want nil or ErrRetry", txErr)
	}
	if got, _, _ := b.Get(context.Background(), "acme", "acls", "nodes/web"); string(got) != `{"read":["alice"]}` {
		t.Errorf("stored %q: the transaction overwrote a concurrent write (tx err %v)", got, txErr)
	}
}

func readByGet(tx store.Tx) ([]byte, error) {
	v, _, err := tx.Get(context.Background(), "acme", "acls", "nodes/web")
	return v, err
}

func readByRange(tx store.Tx) ([]byte, error) {
	var v []byte
	err := tx.Range(context.Background(), "acme", "acls", func(k string, raw []byte) bool {
		if k == "nodes/web" {
			v = append([]byte(nil), raw...)
		}
		return true
	})
	return v, err
}

// testTxView asserts every read inside a transaction sees its own writes,
// deletes and org drop, and that rolling it back leaves the backend as it was.
func testTxView(t *testing.T, b store.Backend) {
	for _, org := range []string{"acme", "beta"} {
		if err := b.CreateOrg(context.Background(), org); err != nil {
			t.Fatal(err)
		}
	}
	mustPut(t, b, "acme", "nodes", "a", `{"n":"a"}`)
	mustPut(t, b, "acme", "nodes", "b", `{"n":"b"}`)
	mustPut(t, b, "acme", "roles", "r", `{}`)
	if err := b.PutBlob(context.Background(), "beta", "c1", []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := b.Put(context.Background(), "acme", "envs", "e", []byte(`{}`), store.Stamp{At: t1, By: "users/alice"}); err != nil {
		t.Fatal(err)
	}
	sentinel := errors.New("boom")
	err := b.Tx(context.Background(), func(tx store.Tx) error {
		if err := txViewChecks(tx); err != nil {
			return err
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("Tx = %v, want the sentinel", err)
	}
	if keys, _ := b.Keys(context.Background(), "acme", "nodes"); inOrder(keys) != "[a b]" {
		t.Errorf("after rollback Keys = %v, want [a b]", keys)
	}
	if _, ok, _ := b.Get(context.Background(), "acme", "roles", "r"); !ok {
		t.Error("rollback lost acme/roles/r")
	}
	if ok, _ := b.HasOrg(context.Background(), "acme"); !ok {
		t.Error("rollback lost org acme")
	}
	wantMeta(t, mustMeta(t, b, "acme", "envs", "e"), t1, t1, "users/alice")
	if ok, _ := b.HasBlob(context.Background(), "beta", "c1"); !ok {
		t.Error("rollback lost blob c1")
	}
}

// txViewChecks makes testTxView's writes through tx and checks what tx reads
// back.
func txViewChecks(tx store.Tx) error {
	if _, _, err := tx.Delete(context.Background(), "acme", "nodes", "a"); err != nil {
		return err
	}
	if err := tx.Put(context.Background(), "acme", "nodes", "c", []byte(`{"n":"c"}`), store.Stamp{}); err != nil {
		return err
	}
	if _, _, err := tx.Delete(context.Background(), "acme", "roles", "r"); err != nil {
		return err
	}
	if err := tx.Put(context.Background(), "acme", "envs", "e", []byte(`{"v":2}`), store.Stamp{At: t2, By: "users/bob"}); err != nil {
		return err
	}
	if keys, err := tx.Keys(context.Background(), "acme", "nodes"); err != nil || inOrder(keys) != "[b c]" {
		return fmt.Errorf("keys in tx = %v (%v), want [b c]", keys, err)
	}
	seen := map[string]string{}
	if err := tx.Range(context.Background(), "acme", "nodes", func(k string, raw []byte) bool {
		seen[k] = string(raw)
		return true
	}); err != nil {
		return err
	}
	if len(seen) != 2 || seen["b"] != `{"n":"b"}` || seen["c"] != `{"n":"c"}` {
		return fmt.Errorf("range in tx = %v", seen)
	}
	if colls, err := tx.Collections(context.Background(), "acme"); err != nil || inOrder(colls) != "[envs nodes]" {
		return fmt.Errorf("collections in tx = %v (%v), want [envs nodes]", colls, err)
	}
	md, ok, err := tx.Meta(context.Background(), "acme", "envs", "e")
	if err != nil {
		return err
	}
	if !ok || !md.CreatedAt.Equal(t1) || !md.UpdatedAt.Equal(t2) || md.UpdatedBy != "users/bob" {
		return fmt.Errorf("meta in tx = %+v ok=%v", md, ok)
	}
	if err := tx.SetMeta(context.Background(), "acme", "nodes", "a", store.Meta{}); !errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("SetMeta on a key deleted in tx = %v, want ErrNotFound", err)
	}
	if err := tx.SetMeta(context.Background(), "acme", "nodes", "b", store.Meta{CreatedAt: t2, UpdatedAt: t2, UpdatedBy: "users/carol"}); err != nil {
		return err
	}
	if md, ok, _ := tx.Meta(context.Background(), "acme", "nodes", "b"); !ok || md.UpdatedBy != "users/carol" {
		return fmt.Errorf("SetMeta not visible in tx: %+v ok=%v", md, ok)
	}
	if existed, err := tx.DeleteOrg(context.Background(), "acme"); err != nil || !existed {
		return fmt.Errorf("DeleteOrg in tx: existed=%v err=%v", existed, err)
	}
	if _, ok, _ := tx.Get(context.Background(), "acme", "nodes", "b"); ok {
		return errors.New("dropped org's object visible in tx")
	}
	if ok, _ := tx.HasOrg(context.Background(), "acme"); ok {
		return errors.New("dropped org listed in tx")
	}
	if err := tx.CreateOrg(context.Background(), "acme"); err != nil {
		return fmt.Errorf("recreate dropped org in tx: %v", err)
	}
	if colls, _ := tx.Collections(context.Background(), "acme"); len(colls) != 0 {
		return fmt.Errorf("recreated org in tx has collections %v", colls)
	}
	if orgs, err := tx.ListOrgs(context.Background()); err != nil || inOrder(orgs) != "[acme beta]" {
		return fmt.Errorf("ListOrgs in tx = %v (%v), want [acme beta]", orgs, err)
	}
	return nil
}
