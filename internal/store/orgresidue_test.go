package store

import "testing"

// TestStoreCreateOrgResetsDerivedIndexes asserts creating an org tells the
// derived indexes to drop anything they hold under its name.
func TestStoreCreateOrgResetsDerivedIndexes(t *testing.T) {
	s := New()
	var got []Event
	s.Watch(func(ev Event) { got = append(got, ev) })
	if err := s.Tx(func(tx *Store) error {
		_, err := tx.CreateOrg("acme")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 || got[0].Org != "acme" || !got[0].Reset {
		t.Fatalf("events = %+v, want an org-wide drop of acme first", got)
	}
}
