package memory

import (
	"context"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
)

// plantResidue leaves rows under org without it existing, as a write that
// raced the org's deletion could before writes were refused, or as a database
// written by an older version may still hold.
func plantResidue(m *Backend, org string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.store(org, "clients", "ghost", []byte(`{}`), connector.Meta{UpdatedBy: "clients/ghost"})
	m.store(org, "group_members", "clients\x00clients\x00ghost", []byte(`{}`), connector.Meta{})
	if m.blobs[org] == nil {
		m.blobs[org] = map[string][]byte{}
	}
	m.blobs[org]["cafe"] = []byte("x")
}

func wantNoResidue(t *testing.T, b connector.Tx, org string) {
	t.Helper()
	if colls, err := b.Collections(context.Background(), org); err != nil || len(colls) != 0 {
		t.Fatalf("Collections = %v (%v), want none", colls, err)
	}
	if _, ok, _ := b.Meta(context.Background(), org, "clients", "ghost"); ok {
		t.Fatal("residue metadata survived CreateOrg")
	}
}

// TestMemoryCreateOrgPurgesResidue asserts a created org starts empty even if
// rows were left under its name.
func TestMemoryCreateOrgPurgesResidue(t *testing.T) {
	m := New()
	plantResidue(m, "acme")
	if err := m.CreateOrg(context.Background(), "acme"); err != nil {
		t.Fatal(err)
	}
	wantNoResidue(t, m, "acme")
	if ok, _ := m.HasBlob(context.Background(), "acme", "cafe"); ok {
		t.Fatal("residue blob survived CreateOrg")
	}
}

// TestMemoryTxCreateOrgPurgesResidue is the same through a transaction, as
// the API creates organizations: inside it and after it commits.
func TestMemoryTxCreateOrgPurgesResidue(t *testing.T) {
	m := New()
	plantResidue(m, "acme")
	if err := m.Tx(context.Background(), func(tx connector.Tx) error {
		if err := tx.CreateOrg(context.Background(), "acme"); err != nil {
			return err
		}
		wantNoResidue(t, tx, "acme")
		return tx.Put(context.Background(), "acme", "nodes", "web", []byte(`{}`), connector.Stamp{})
	}); err != nil {
		t.Fatal(err)
	}
	if colls, _ := m.Collections(context.Background(), "acme"); len(colls) != 1 || colls[0] != "nodes" {
		t.Fatalf("Collections = %v, want [nodes]", colls)
	}
	if ok, _ := m.HasBlob(context.Background(), "acme", "cafe"); ok {
		t.Fatal("residue blob survived the transaction's CreateOrg")
	}
}
