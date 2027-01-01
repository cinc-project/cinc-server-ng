package sqlite

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
)

func openLogged(t *testing.T, opts ...Option) (*Backend, func() []map[string]any) {
	t.Helper()
	var log bytes.Buffer
	opts = append(opts, WithLogger(slog.New(slog.NewJSONHandler(&log, nil))))
	b, err := Open(filepath.Join(t.TempDir(), "x.db"), opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	if err := b.CreateOrg(t.Context(), "acme"); err != nil {
		t.Fatal(err)
	}
	return b, func() []map[string]any {
		var out []map[string]any
		for line := range strings.Lines(log.String()) {
			m := map[string]any{}
			if err := json.Unmarshal([]byte(line), &m); err != nil {
				t.Fatal(err)
			}
			out = append(out, m)
		}
		log.Reset()
		return out
	}
}

// failWrites makes SQLite itself refuse every new node.
func failWrites(t *testing.T, b *Backend) {
	t.Helper()
	if _, err := b.db.Exec(`CREATE TRIGGER broken BEFORE INSERT ON objects WHEN NEW.collection='nodes'
BEGIN SELECT RAISE(ABORT, 'disk trouble'); END`); err != nil {
		t.Fatal(err)
	}
}

func TestFailedWriteIsLoggedOnce(t *testing.T) {
	for name, opts := range map[string][]Option{"alone": nil, "group commit": {WithGroupCommit()}} {
		t.Run(name, func(t *testing.T) {
			b, lines := openLogged(t, opts...)
			failWrites(t, b)
			put := func(tx connector.Objects) error {
				return tx.Put(t.Context(), "acme", "nodes", "web1", []byte("SECRET"), connector.Stamp{})
			}
			for op, write := range map[string]func() error{
				"put":         func() error { return put(b) },
				"transaction": func() error { return b.Tx(t.Context(), func(tx connector.Tx) error { return put(tx) }) },
			} {
				if write() == nil {
					t.Fatalf("%s succeeded", op)
				}
				got := lines()
				if len(got) != 1 {
					t.Fatalf("%s: lines = %v, want one", op, got)
				}
				l := got[0]
				if l["level"] != "ERROR" || l["operation"] != op || !strings.Contains(l["error"].(string), "disk trouble") {
					t.Errorf("%s: line = %v", op, l)
				}
				if _, ok := l["waited_ms"].(float64); !ok {
					t.Errorf("%s: no wait in %v", op, l)
				}
				if all, _ := json.Marshal(l); strings.Contains(string(all), "SECRET") {
					t.Errorf("%s: logged the document: %s", op, all)
				}
			}
		})
	}
}

// A batch that cannot be committed fails every write in it, for one reason.
func TestFailedBatchIsOneEvent(t *testing.T) {
	b, lines := openLogged(t, WithGroupCommit())
	if _, err := b.db.Exec(`
CREATE TABLE parent (id INTEGER PRIMARY KEY);
CREATE TABLE child (id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED);`); err != nil {
		t.Fatal(err)
	}
	insert := func(tb *Backend) error { _, err := tb.q.Exec(`INSERT INTO child VALUES (1)`); return err }
	b.cw.runBatch([]*writeJob{
		{op: "put", done: make(chan error, 1), apply: insert},
		{op: "update", done: make(chan error, 1), apply: func(*Backend) error { return nil }},
		{op: "put", done: make(chan error, 1), apply: func(*Backend) error { return nil }},
	})
	got := lines()
	if len(got) != 1 || got[0]["batch"] != 3.0 || got[0]["operation"] != "put,update" {
		t.Errorf("lines = %v, want one for the batch of 3", got)
	}
}

func TestExpectedOutcomesAreNotLogged(t *testing.T) {
	for name, opts := range map[string][]Option{"alone": nil, "group commit": {WithGroupCommit()}} {
		t.Run(name, func(t *testing.T) {
			b, lines := openLogged(t, opts...)
			ctx := t.Context()
			errHandler := errors.New("the handler changed its mind")
			for _, c := range []struct {
				want, got error
			}{
				{connector.ErrConflict, b.CreateOrg(ctx, "acme")},
				{connector.ErrNotFound, b.Update(ctx, "acme", "nodes", "none", nil, connector.Stamp{})},
				{connector.ErrOrgNotFound, b.Put(ctx, "none", "nodes", "web1", nil, connector.Stamp{})},
				{connector.ErrRetry, b.Tx(ctx, func(connector.Tx) error { return connector.ErrRetry })},
				{context.Canceled, b.Tx(ctx, func(connector.Tx) error { return context.Canceled })},
				{errHandler, b.Tx(ctx, func(connector.Tx) error { return errHandler })},
			} {
				if !errors.Is(c.got, c.want) {
					t.Errorf("got %v, want %v", c.got, c.want)
				}
			}
			if got := lines(); len(got) != 0 {
				t.Errorf("logged %v", got)
			}
		})
	}
}
