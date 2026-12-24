package server

import (
	"database/sql"
	"testing"
)

// seizeSQLite makes someone else the owner of the database at path, as a second
// server does on a filesystem without working locks.
func seizeSQLite(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE store_owner SET token='another'`); err != nil {
		t.Fatal(err)
	}
}
