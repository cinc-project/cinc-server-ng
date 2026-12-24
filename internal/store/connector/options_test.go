package connector

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var netConn = Connector{Name: "net", Options: []OptionSpec{
	{Name: "host", Required: true, Public: true, Doc: "server"},
	{Name: "pool", Type: Int, Default: "10", Public: true},
	{Name: "wait", Type: Duration, Public: true},
	{Name: "password"},
}}

func TestParseOptions(t *testing.T) {
	o, err := netConn.ParseOptions(map[string]string{"host": "db1", "wait": "3s", "password": "hunter2"})
	if err != nil {
		t.Fatal(err)
	}
	if o.String("host") != "db1" || o.Int("pool") != 10 || o.Duration("wait") != 3*time.Second {
		t.Errorf("options = %v", o)
	}
	if s, err := o.Secret("password"); err != nil || s != "hunter2" {
		t.Errorf("password = %q, %v", s, err)
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
		if s := fmt.Sprintf(verb, o) + fmt.Sprintf(verb, &o) + fmt.Sprintf(verb, []Options{o}); strings.Contains(s, "hunter2") {
			t.Errorf("%s prints the password: %s", verb, s)
		}
	}
	if got := o.Describe(); got != "host=db1 pool=10 wait=3s" {
		t.Errorf("Describe = %q", got)
	}
}

// No error may repeat a value that is, or might be, a secret.
func TestParseOptionsErrors(t *testing.T) {
	secretInt := Connector{Name: "net", Options: []OptionSpec{{Name: "pin", Type: Int}}}
	for _, c := range []struct {
		conn   Connector
		values map[string]string
		want   string
	}{
		{netConn, map[string]string{}, `requires the option "host"`},
		{netConn, map[string]string{"host": "h", "pool": "many"}, `not "many"`},
		{netConn, map[string]string{"host": "h", "pasword": "hunter2"}, `did you mean "password"?`},
		{netConn, map[string]string{"host": "h", "zzzzzzzz": "hunter2"}, "it has host, pool"},
		{netConn, map[string]string{"host": "h", "password": "hunter2", "password_file": "f"}, "not both"},
		{netConn, map[string]string{"host": "h", "host_file": "f"}, `no option "host_file"`},
		{secretInt, map[string]string{"pin": "hunter2"}, "must be a whole number"},
		{Connector{Name: "memory"}, map[string]string{"path": "hunter2"}, "it has none"},
	} {
		_, err := c.conn.ParseOptions(c.values)
		if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%v: err = %v, want one with %q", c.values, err, c.want)
		}
	}
}

// A secret in a file is read anew each time, so it can be rotated.
func TestSecretFile(t *testing.T) {
	f := filepath.Join(t.TempDir(), "pw")
	o, err := netConn.ParseOptions(map[string]string{"host": "h", "password_file": f})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.Secret("password"); err == nil {
		t.Error("a missing file is no error")
	}
	for _, want := range []string{"one", "two\n"} {
		if err := os.WriteFile(f, []byte(want+"\r\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := o.Secret("password"); err != nil || got != want {
			t.Errorf("password = %q (%v), want %q", got, err, want)
		}
	}
	defer func() {
		if recover() == nil {
			t.Error("String returned a secret")
		}
	}()
	_ = o.String("password")
}

func TestErrors(t *testing.T) {
	cause := errors.New("connection refused")
	for _, err := range []error{ErrConflict, ErrNotFound, ErrOrgNotFound, ErrRetry, ErrNotOwner, NotApplied(cause), fmt.Errorf("x: %w", NotApplied(cause))} {
		if !Refused(err) {
			t.Errorf("Refused(%v) = false", err)
		}
	}
	if Refused(cause) || Refused(nil) {
		t.Error("an unclassified error counts as refused")
	}
	if err := NotApplied(cause); !errors.Is(err, cause) || err.Error() != cause.Error() {
		t.Errorf("NotApplied lost its cause: %v", err)
	}
	if NotApplied(nil) != nil {
		t.Error("NotApplied(nil) is an error")
	}
	if !IsUnavailable(fmt.Errorf("open: %w", Unavailable(cause))) || IsUnavailable(cause) {
		t.Error("IsUnavailable")
	}
}
