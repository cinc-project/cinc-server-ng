package checked_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
	"github.com/cinc-project/cinc-server-ng/internal/store/backendtest"
	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
	"github.com/cinc-project/cinc-server-ng/internal/store/connector/checked"
)

// The checks must not get in the way of a caller that keeps to the contract.
func TestFacade(t *testing.T) {
	backendtest.RunFacade(t, func(t *testing.T) store.Backend { return checked.New(t, store.NewMemoryBackend()) })
}

type recorder struct {
	errs     []string
	cleanups []func()
}

func (r *recorder) Errorf(format string, args ...any) {
	r.errs = append(r.errs, fmt.Sprintf(format, args...))
}
func (r *recorder) Cleanup(fn func()) { r.cleanups = append(r.cleanups, fn) }

func TestReportsMisuse(t *testing.T) {
	ctx := context.Background()
	for want, misuse := range map[string]func(b connector.Backend){
		"was written to": func(b connector.Backend) {
			_ = b.Range(ctx, "", "c", func(_ string, raw []byte) bool { raw[0] = 'X'; return true })
		},
		"Get was called from inside a Range callback": func(b connector.Backend) {
			_ = b.Range(ctx, "", "c", func(k string, _ []byte) bool { _, _, _ = b.Get(ctx, "", "c", k); return true })
		},
		"Put was called from inside a transaction, but not on it": func(b connector.Backend) {
			_ = b.Tx(ctx, func(connector.Tx) error { return b.Put(ctx, "", "c", "j", []byte("1"), connector.Stamp{}) })
		},
	} {
		r := &recorder{}
		b := checked.New(r, store.NewMemoryBackend())
		if err := b.Put(ctx, "", "c", "k", []byte("1"), connector.Stamp{}); err != nil {
			t.Fatal(err)
		}
		misuse(b)
		for _, fn := range r.cleanups {
			fn()
		}
		if !strings.Contains(strings.Join(r.errs, "\n"), want) {
			t.Errorf("reported %q, want %q", r.errs, want)
		}
	}
}
