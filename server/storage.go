package server

import (
	"context"
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/store"
	"github.com/cinc-project/cinc-server-ng/internal/store/all"
	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
	"github.com/cinc-project/cinc-server-ng/internal/store/sealed"
)

// How long a write and a transaction may take in a store reached over a
// network, unless its connector says otherwise. Deletes and renames hold off
// other writes, so one stalled connection could otherwise stop them all.
const (
	defaultWriteTimeout = 10 * time.Second
	defaultTxTimeout    = 15 * time.Second
)

// buildStore opens the store opts names: an injected Backend if there is one,
// otherwise the one the selected connector opens.
//
// Its credentials are sealed if there is a storage key. With reset, those that
// cannot be opened are discarded.
func buildStore(opts Options, reset bool) (*store.Store, error) {
	keys, err := opts.storageKeys()
	if err != nil {
		return nil, err
	}
	if opts.Backend != nil {
		// Whoever made it knows where it keeps things.
		b, err := seal(opts, opts.Backend, keys, true, reset)
		if err != nil {
			return nil, err
		}
		return store.NewWithBackend(b), nil
	}
	conn, o, err := opts.storage()
	if err != nil {
		return nil, err
	}
	ctx := opts.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	b, err := conn.Open(ctx, o.WithLogger(opts.Logger))
	if err != nil {
		return nil, fmt.Errorf("open storage %q (%s): %w", conn.Name, o.Describe(), err)
	}
	if b, err = seal(opts, b, keys, conn.Local, reset); err != nil {
		return nil, fmt.Errorf("open storage %q (%s): %w", conn.Name, o.Describe(), err)
	}
	st := store.NewWithBackend(b)
	st.SetLimits(storeLimits(conn))
	return st, nil
}

// storageKeys reads the storage key file, or returns nil if there is none.
func (o *Options) storageKeys() (*sealed.Keys, error) {
	if o.StorageKeyFile == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(o.StorageKeyFile)
	if err != nil {
		return nil, fmt.Errorf("read storage key file: %w", err)
	}
	return sealed.ParseKeys(raw)
}

// seal wraps b, just opened, in the encryption of its credentials. It closes b
// if it fails.
func seal(opts Options, b store.Backend, keys *sealed.Keys, local, reset bool) (store.Backend, error) {
	ctx := opts.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	s, err := sealed.Open(ctx, b, keys, sealed.Options{
		Local: local,
		Reset: reset,
		Unreadable: func(org, coll, key string, err error) {
			msg := "a stored credential cannot be used"
			if reset {
				msg = "discarded a stored credential; its owner needs a new one"
			}
			opts.Logger.Error(msg, "org", org, "collection", coll, "name", key, "error", err)
		},
		Exposed: func(err error) {
			opts.Logger.Warn("the private keys and password hashes in the store are now sealed. They were stored in the clear until now, " +
				"and may still be read from backups: rotate the superuser's and validators' keys")
			if err != nil {
				opts.Logger.Warn("they may also still be read from unused parts of the store, which could not be erased", "error", err)
			}
		},
	})
	if err == nil {
		var copying bool
		if _, copying, err = s.Get(ctx, "", sealed.Collection, copyingKey); err == nil && copying {
			err = errUnfinishedCopy
		}
	}
	if err != nil {
		_ = b.Close() // already failing; a close error adds nothing
		return nil, err
	}
	return s, nil
}

func storeLimits(conn connector.Connector) store.Limits {
	l := store.Limits{Write: conn.WriteTimeout, Tx: conn.TxTimeout}
	if !conn.Local {
		if l.Write == 0 {
			l.Write = defaultWriteTimeout
		}
		if l.Tx == 0 {
			l.Tx = defaultTxTimeout
		}
	}
	return l
}

// storage returns the selected connector and its validated options, with the
// deprecated DB and SQLiteGroupCommit mapped onto them.
func (o *Options) storage() (connector.Connector, connector.Options, error) {
	fail := func(err error) (connector.Connector, connector.Options, error) {
		return connector.Connector{}, connector.Options{}, err
	}
	conn, ok := all.Find(o.Storage)
	if !ok {
		var names []string
		for _, c := range all.Connectors() {
			names = append(names, strconv.Quote(c.Name))
		}
		return fail(fmt.Errorf("unknown storage %q (want %s)", o.Storage, strings.Join(names, " or ")))
	}
	values := maps.Clone(o.StorageOpts)
	if values == nil {
		values = map[string]string{}
	}
	if o.DB != "" && hasOption(conn, "path") {
		if v, set := values["path"]; set && v != o.DB {
			return fail(fmt.Errorf("storage %q: DB and the option \"path\" name different files", conn.Name))
		}
		values["path"] = o.DB
	}
	if hasOption(conn, "group_commit") {
		v, set := values["group_commit"]
		switch {
		case o.StorageOpts == nil:
			// An embedder of before StorageOpts: off unless asked for.
			values["group_commit"] = strconv.FormatBool(o.SQLiteGroupCommit)
		case o.SQLiteGroupCommit && set:
			if on, err := strconv.ParseBool(v); err == nil && !on {
				return fail(fmt.Errorf("storage %q: SQLiteGroupCommit and the option \"group_commit\" disagree", conn.Name))
			}
		}
	}
	parsed, err := conn.ParseOptions(values)
	if err != nil {
		return fail(err)
	}
	return conn, parsed, nil
}

func hasOption(conn connector.Connector, name string) bool {
	return slices.ContainsFunc(conn.Options, func(s connector.OptionSpec) bool { return s.Name == name })
}
