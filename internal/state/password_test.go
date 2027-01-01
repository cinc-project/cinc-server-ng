package state

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/api"
	"github.com/cinc-project/cinc-server-ng/internal/seeded"
	"github.com/cinc-project/cinc-server-ng/internal/store"
	"github.com/cinc-project/cinc-server-ng/internal/store/connector/checked"
)

// A global user loaded with a "password" field has it stashed out-of-band as a
// hash (so authenticate_user can validate it) and stripped from the stored
// record (so it is never returned) — matching POST /users.
func TestLoadStashesUserPassword(t *testing.T) {
	dir := t.TempDir()
	usersDir := filepath.Join(dir, "users")
	if err := os.MkdirAll(usersDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(usersDir, "dana.json"),
		[]byte(`{"username":"dana","password":"d4na","public_key":"x"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	st := store.New()
	if _, err := Load(st, dir); err != nil {
		t.Fatalf("load: %v", err)
	}

	pw, ok, err := st.Global().Get(api.PasswordsCollection, "dana")
	if err != nil {
		t.Fatal(err)
	}
	if !ok || !api.IsPasswordHash(pw) || !api.VerifyPassword(pw, "d4na") {
		t.Fatalf("password not stashed as a verifying hash: ok=%v pw=%q", ok, pw)
	}

	raw, ok, err := st.Global().Get("users", "dana")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("user not stored")
	}
	var u map[string]any
	if err := json.Unmarshal(raw, &u); err != nil {
		t.Fatal(err)
	}
	if _, leaked := u["password"]; leaked {
		t.Fatal("password leaked into stored user record")
	}
}

// The backend rolls every transaction back once, as one that loses a race is:
// the second run must still have the password to store.
func TestLoadRecordedSurvivesARetry(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "users"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "users", "dana.json"),
		[]byte(`{"username":"dana","password":"d4na","public_key":"x"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	st := store.NewWithBackend(checked.New(t, store.NewMemoryBackend()))
	rec, err := seeded.Open(st, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRecorded(st, dir, rec); err != nil {
		t.Fatal(err)
	}
	if pw, ok, err := st.Global().Get(api.PasswordsCollection, "dana"); err != nil || !ok || !api.VerifyPassword(pw, "d4na") {
		t.Errorf("no password stored: %v, %v", ok, err)
	}
	// The record is readable by whoever can read the store, so it holds names only.
	if err := st.Global().Range(seeded.Collection, func(key string, raw []byte) bool {
		if string(raw) != "{}" {
			t.Errorf("%s holds %s", key, raw)
		}
		return true
	}); err != nil {
		t.Fatal(err)
	}
}
