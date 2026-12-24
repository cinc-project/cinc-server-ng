package server

import (
	"context"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
)

// A password that cannot be opened keeps out its user, who is told no more than
// that, and nobody else.
func TestUnreadablePasswordLocksOutOnlyItsUser(t *testing.T) {
	raw := store.NewMemoryBackend()
	srv := startServer(t, Options{Backend: raw, StorageKeyFile: writeStorageKey(t, 'k')})
	for _, u := range []string{"alice", "bob"} {
		createUser(t, srv, `{"name":"`+u+`","username":"`+u+`","display_name":"`+u+`","email":"`+u+`@example.com","password":"pw-123456"}`)
	}
	login := func(user string) int {
		return statusOf(t, signed(t, srv, "POST", srv.URL()+"/authenticate_user", `{"username":"`+user+`","password":"pw-123456"}`))
	}
	if a, b := login("alice"), login("bob"); a != 200 || b != 200 {
		t.Fatalf("before = %d, %d", a, b)
	}
	if err := raw.Put(context.Background(), "", "passwords", "alice", []byte("not sealed"), connector.Stamp{}); err != nil {
		t.Fatal(err)
	}
	if a, b := login("alice"), login("bob"); a != 401 || b != 200 {
		t.Errorf("after = %d, %d, want 401 and 200", a, b)
	}
}
