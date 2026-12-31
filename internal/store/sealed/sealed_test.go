package sealed

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store/backendtest"
	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
	"github.com/cinc-project/cinc-server-ng/internal/store/memory"
)

var (
	ctx = context.Background()
	st  = connector.Stamp{}
)

func newLine(t *testing.T) string {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k)
}

func keys(t *testing.T, lines ...string) *Keys {
	t.Helper()
	k, err := ParseKeys([]byte(strings.Join(lines, "\n") + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func open(t *testing.T, b connector.Backend, k *Keys, o Options) connector.Backend {
	t.Helper()
	s, err := Open(ctx, b, k, o)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func put(t *testing.T, b connector.Backend, org, coll, key, val string) {
	t.Helper()
	if err := b.Put(ctx, org, coll, key, []byte(val), st); err != nil {
		t.Fatal(err)
	}
}

func get(t *testing.T, b connector.Backend, org, coll, key string) string {
	t.Helper()
	v, ok, err := b.Get(ctx, org, coll, key)
	if err != nil || !ok {
		t.Fatalf("Get(%q, %q, %q) = %v, %v", org, coll, key, ok, err)
	}
	return string(v)
}

// The wrapper is a backend like any other, whichever collections it seals.
func TestConformance(t *testing.T) {
	line := newLine(t)
	backendtest.Run(t, func(t *testing.T) connector.Backend {
		b := open(t, memory.New(), keys(t, line), Options{Local: true}).(*backend)
		b.sealed = func(coll string) bool { return true }
		return b
	})
}

func TestSealsWhatIsStored(t *testing.T) {
	raw := memory.New()
	b := open(t, raw, keys(t, newLine(t)), Options{})
	if err := b.CreateOrg(ctx, "acme"); err != nil {
		t.Fatal(err)
	}
	put(t, b, "", "server_keys", "admin", "PRIVATE")
	put(t, b, "acme", "passwords", "alice", "HASH")
	put(t, b, "", "users", "alice", "{}")
	if err := b.Tx(ctx, func(tx connector.Tx) error {
		return tx.Put(ctx, "", "passwords", "bob", []byte("HASH"), st)
	}); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][3]string{{"", "server_keys", "admin"}, {"acme", "passwords", "alice"}, {"", "passwords", "bob"}} {
		stored := get(t, raw, c[0], c[1], c[2])
		if strings.Contains(stored, "PRIVATE") || strings.Contains(stored, "HASH") {
			t.Errorf("%v is stored in the clear", c)
		}
	}
	if got := get(t, raw, "", "users", "alice"); got != "{}" {
		t.Errorf("a user record is stored as %q", got)
	}
	if got := get(t, b, "", "server_keys", "admin"); got != "PRIVATE" {
		t.Errorf("read back %q", got)
	}
}

// Someone who can write to the database must not be able to pass one user's
// password off as another's, or as another organization's.
func TestValueCannotBeMoved(t *testing.T) {
	raw := memory.New()
	b := open(t, raw, keys(t, newLine(t)), Options{})
	if err := b.CreateOrg(ctx, "acme"); err != nil {
		t.Fatal(err)
	}
	put(t, b, "", "passwords", "mallory", "HASH")
	stored := get(t, raw, "", "passwords", "mallory")
	for _, c := range [][3]string{{"", "passwords", "pivotal"}, {"acme", "passwords", "mallory"}, {"", "server_keys", "mallory"}} {
		put(t, raw, c[0], c[1], c[2], stored)
		if _, _, err := b.Get(ctx, c[0], c[1], c[2]); !errors.Is(err, ErrUnreadable) {
			t.Errorf("moved to %v: %v, want ErrUnreadable", c, err)
		}
	}
	put(t, raw, "", "passwords", "pivotal", "plain")
	if _, _, err := b.Get(ctx, "", "passwords", "pivotal"); !errors.Is(err, ErrUnreadable) {
		t.Errorf("a value in the clear: %v, want ErrUnreadable", err)
	}
	// It can still be replaced and deleted, and does not hide the others.
	seen := 0
	if err := b.Range(ctx, "", "passwords", func(string, []byte) bool { seen++; return true }); err != nil || seen != 1 {
		t.Errorf("Range saw %d values (%v), want the one readable", seen, err)
	}
	if _, existed, err := b.Delete(ctx, "", "passwords", "pivotal"); err != nil || !existed {
		t.Errorf("Delete = %v, %v", existed, err)
	}
}

// A local store is sealed the first time it is given a key, times and all, and
// cannot be opened without one after that.
func TestFirstKeySealsLocalStore(t *testing.T) {
	raw := memory.New()
	if err := raw.CreateOrg(ctx, "acme"); err != nil {
		t.Fatal(err)
	}
	put(t, raw, "", "server_keys", "admin", "PRIVATE")
	put(t, raw, "acme", "passwords", "alice", "HASH")
	if err := raw.SetMeta(ctx, "acme", "passwords", "alice", connector.Meta{UpdatedBy: "users/bob"}); err != nil {
		t.Fatal(err)
	}
	if b := open(t, raw, nil, Options{Local: true}); b != connector.Backend(raw) {
		t.Error("without a key, a store that is not sealed is wrapped")
	}
	k := keys(t, newLine(t))
	b := open(t, raw, k, Options{Local: true})
	if strings.Contains(get(t, raw, "", "server_keys", "admin")+get(t, raw, "acme", "passwords", "alice"), "HASH") {
		t.Error("not sealed")
	}
	if get(t, b, "", "server_keys", "admin") != "PRIVATE" || get(t, b, "acme", "passwords", "alice") != "HASH" {
		t.Error("sealing changed a value")
	}
	if m, _, _ := b.Meta(ctx, "acme", "passwords", "alice"); m.UpdatedBy != "users/bob" {
		t.Errorf("sealing changed the metadata: %+v", m)
	}
	if _, err := Open(ctx, raw, nil, Options{Local: true}); !errors.Is(err, ErrKeyNeeded) {
		t.Errorf("opened without a key: %v", err)
	}
	other := keys(t, newLine(t))
	if _, err := Open(ctx, raw, other, Options{Local: true}); !errors.Is(err, ErrUnreadable) || !strings.Contains(err.Error(), k.ring[0].name()) {
		t.Errorf("opened with another key: %v, want an error that names the missing one", err)
	}
}

func TestSharedStoreNeedsKey(t *testing.T) {
	if _, err := Open(ctx, memory.New(), nil, Options{}); !errors.Is(err, ErrKeyNeeded) {
		t.Errorf("without a key: %v", err)
	}
	raw := memory.New()
	put(t, raw, "", "server_keys", "admin", "PRIVATE")
	if _, err := Open(ctx, raw, keys(t, newLine(t)), Options{}); err == nil {
		t.Error("a shared store holding a private key in the clear was accepted")
	}
}

// A new first line reseals everything, after which the old one is not needed.
func TestRotation(t *testing.T) {
	raw, oldLine, newL := memory.New(), newLine(t), newLine(t)
	b := open(t, raw, keys(t, oldLine), Options{})
	put(t, b, "", "server_keys", "admin", "PRIVATE")
	open(t, raw, keys(t, newL, oldLine), Options{})
	b = open(t, raw, keys(t, newL), Options{})
	if got := get(t, b, "", "server_keys", "admin"); got != "PRIVATE" {
		t.Errorf("after rotation: %q", got)
	}
	if _, err := Open(ctx, raw, keys(t, oldLine), Options{}); err == nil {
		t.Error("the retired key still opens the store")
	}
}

func TestReset(t *testing.T) {
	raw, kept := memory.New(), newLine(t)
	b := open(t, raw, keys(t, kept), Options{})
	put(t, b, "", "server_keys", "admin", "PRIVATE")
	put(t, b, "", "passwords", "alice", "HASH")
	put(t, b, "", "users", "alice", "{}")
	if _, err := Open(ctx, raw, nil, Options{Reset: true, Local: true}); !errors.Is(err, ErrKeyNeeded) {
		t.Errorf("reset without a key = %v: a forgotten flag must not discard anything", err)
	}
	var lost []string
	note := func(org, coll, key string, _ error) { lost = append(lost, coll+"/"+key) }
	// With the right key nothing is lost.
	open(t, raw, keys(t, kept), Options{Reset: true, Unreadable: note})
	if len(lost) != 0 {
		t.Errorf("discarded %v, which could be opened", lost)
	}
	b = open(t, raw, keys(t, newLine(t)), Options{Reset: true, Unreadable: note})
	if len(lost) != 2 {
		t.Errorf("discarded %v, want both values", lost)
	}
	if _, ok, err := b.Get(ctx, "", "passwords", "alice"); ok || err != nil {
		t.Errorf("the password is still there: %v, %v", ok, err)
	}
	if got := get(t, b, "", "users", "alice"); got != "{}" {
		t.Errorf("the user is now %q", got)
	}
}

func TestParseKeys(t *testing.T) {
	good := newLine(t)
	secret := "correct horse battery staple"
	for name, c := range map[string]struct {
		file string
		ok   bool
	}{
		"one":        {good, true},
		"two":        {good + "\r\n\n" + newLine(t) + "\n", true},
		"empty":      {"\n", false},
		"passphrase": {secret, false},
		"short":      {base64.StdEncoding.EncodeToString([]byte("sixteen byte key")), false},
		"twice":      {good + "\n" + good, false},
		"bad second": {good + "\n" + secret, false},
	} {
		_, err := ParseKeys([]byte(c.file))
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && (strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), good)) {
			t.Errorf("%s: the error quotes the key: %v", name, err)
		}
	}
}

func TestNonceIsFresh(t *testing.T) {
	raw := memory.New()
	b := open(t, raw, keys(t, newLine(t)), Options{})
	put(t, b, "", "passwords", "a", "same")
	one := get(t, raw, "", "passwords", "a")
	put(t, b, "", "passwords", "a", "same")
	if bytes.Equal([]byte(one), []byte(get(t, raw, "", "passwords", "a"))) {
		t.Error("the same value sealed twice is the same")
	}
}

// What others could read before is not to be trusted because it is sealed now.
func TestResetDiscardsWhatWasExposed(t *testing.T) {
	raw := memory.New()
	put(t, raw, "", "server_keys", "acme-validator", "PRIVATE")
	put(t, raw, "", "passwords", "alice", "HASH")
	var lost []string
	b := open(t, raw, keys(t, newLine(t)), Options{Reset: true,
		Unreadable: func(_, coll, key string, _ error) { lost = append(lost, coll+"/"+key) }})
	if len(lost) != 2 {
		t.Errorf("discarded %v, want both", lost)
	}
	for _, c := range sealedCollections {
		if got, err := b.Keys(ctx, "", c); err != nil || len(got) != 0 {
			t.Errorf("%s still holds %v (%v)", c, got, err)
		}
	}
}

// The operator is told, once, that sealing does not undo earlier exposure.
func TestExposedIsReported(t *testing.T) {
	raw, k, told := memory.New(), keys(t, newLine(t)), 0
	put(t, raw, "", "server_keys", "admin", "PRIVATE")
	for range 2 {
		open(t, raw, k, Options{Local: true, Exposed: func(error) { told++ }})
	}
	open(t, memory.New(), k, Options{Local: true, Exposed: func(error) { told++ }})
	if told != 1 {
		t.Errorf("told %d times, want once, for the store that held one in the clear", told)
	}
}

// eraser is a store that can erase what it no longer holds.
type eraser struct {
	connector.Backend
	fail         error
	erased, inTx int
}

func (e *eraser) Erase(context.Context) error {
	e.erased++
	return e.fail
}

func (e *eraser) TxErasing(ctx context.Context, fn func(connector.Tx) error) error {
	e.inTx++
	return e.Tx(ctx, fn)
}

// What sealing replaced is erased from the store, once it has worked.
func TestExposedIsErased(t *testing.T) {
	k, full := keys(t, newLine(t)), errors.New("disk full")
	raw := &eraser{Backend: memory.New(), fail: full}
	put(t, raw, "", "server_keys", "admin", "PRIVATE")
	var told []error
	o := Options{Local: true, Exposed: func(err error) { told = append(told, err) }}

	// A failure neither stops the server nor is forgotten.
	b := open(t, raw, k, o)
	if got := get(t, b, "", "server_keys", "admin"); got != "PRIVATE" {
		t.Errorf("the credential reads %q", got)
	}
	open(t, raw, k, o)
	raw.fail = nil
	open(t, raw, k, o)
	if len(told) != 3 || !errors.Is(told[0], full) || !errors.Is(told[1], full) || told[2] != nil {
		t.Errorf("told %v, want two failures and a success", told)
	}
	open(t, raw, k, o)
	if raw.erased != 3 || len(told) != 3 || raw.inTx != 1 {
		t.Errorf("erased %d times (told %d, sealed erasing %d), want 3, 3 and 1", raw.erased, len(told), raw.inTx)
	}

	// Nothing was ever in the clear in a new store, nor after a new storage key.
	fresh := &eraser{Backend: memory.New()}
	line := newLine(t)
	open(t, fresh, keys(t, line), o)
	open(t, fresh, keys(t, newLine(t), line), o)
	if fresh.erased != 0 {
		t.Error("a store that never held one in the clear was erased")
	}
}

// Without the interface the operator hears that the old values may remain.
func TestExposedWithoutErasing(t *testing.T) {
	raw := memory.New()
	put(t, raw, "", "server_keys", "admin", "PRIVATE")
	var told error
	open(t, raw, keys(t, newLine(t)), Options{Local: true, Exposed: func(err error) { told = err }})
	if told == nil {
		t.Error("nothing says that the old value may remain")
	}
}
