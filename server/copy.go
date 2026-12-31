package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/api"
	"github.com/cinc-project/cinc-server-ng/internal/store"
	"github.com/cinc-project/cinc-server-ng/internal/store/sealed"
)

// copyingKey names, in sealed.Collection, the mark of a store being copied into.
const copyingKey = "copying"

var errUnfinishedCopy = errors.New("a copy into this store did not finish: delete it, and copy again")

// copyBatch is how many objects CopyStore writes in one transaction.
const copyBatch = 100

// CopyResult is what CopyStore copied.
type CopyResult struct {
	Orgs, Objects, Files int
	// MissingFiles are cookbook files, as "<org>/<checksum>", that the source
	// refers to but does not have.
	MissingFiles []string
}

// ErrCopyUnseals is returned by CopyStore for a source with a storage key and a
// target without one, unless CopyUnsealed is given.
var ErrCopyUnseals = errors.New("the source is encrypted, and the target would hold its private keys and password hashes in the clear")

// CopyOption changes what CopyStore does.
type CopyOption func(*copyConfig)

type copyConfig struct{ unsealed bool }

// CopyUnsealed lets CopyStore copy an encrypted store into one that is not.
func CopyUnsealed() CopyOption { return func(c *copyConfig) { c.unsealed = true } }

// CopyStore copies the store that from names into the empty one that to names,
// and compares the two. Only the options about storage matter. No server may be
// running on either. The source is not changed, other than being brought to the
// current schema.
func CopyStore(from, to Options, opts ...CopyOption) (res CopyResult, err error) {
	var cfg copyConfig
	for _, o := range opts {
		o(&cfg)
	}
	// Before either store is opened, which may create it.
	if from.StorageKeyFile != "" && to.StorageKeyFile == "" && !cfg.unsealed {
		return res, ErrCopyUnseals
	}
	from.withDefaults()
	to.withDefaults()
	conn, connOpts, err := to.storage()
	if err != nil {
		return res, fmt.Errorf("target: %w", err)
	}
	if !conn.Durable {
		return res, fmt.Errorf("target: %s storage does not outlive this command", conn.Name)
	}
	if conn, o, err := from.storage(); err != nil {
		return res, fmt.Errorf("source: %w", err)
	} else if !conn.Durable {
		return res, fmt.Errorf("source: %s storage holds nothing once its server has stopped", conn.Name)
	} else if conn.Status != nil {
		// Opening one that does not exist would create it.
		if _, err := conn.Status(context.Background(), o); err != nil {
			return res, fmt.Errorf("source: %w", err)
		}
	}
	src, err := buildStore(from, false)
	if err != nil {
		return res, fmt.Errorf("source: %w", err)
	}
	defer closeStore(src, &err)
	dst, err := buildStore(to, false)
	if err != nil {
		return res, fmt.Errorf("target: %w", err)
	}
	defer closeStore(dst, &err)

	if err := requireEmpty(dst); err != nil {
		return res, fmt.Errorf("target (%s): %w", connOpts.Describe(), err)
	}
	if err := dst.Global().Put(sealed.Collection, copyingKey, []byte("{}")); err != nil {
		return res, err
	}
	orgs, err := src.ListOrgs()
	if err != nil {
		return res, err
	}
	res.Orgs = len(orgs)
	for _, name := range orgs {
		if _, err := dst.CreateOrg(name); err != nil {
			return res, err
		}
	}
	for _, name := range append([]string{""}, orgs...) {
		if err := copyOrg(src, dst, name, &res); err != nil {
			return res, fmt.Errorf("copy organization %q: %w", name, err)
		}
	}
	for _, name := range append([]string{""}, orgs...) {
		if err := compareOrg(src, dst, name); err != nil {
			return res, fmt.Errorf("compare organization %q: %w", name, err)
		}
	}
	// Last: until this is gone, no server accepts the target.
	_, _, err = dst.Global().Delete(sealed.Collection, copyingKey)
	return res, err
}

func closeStore(st *store.Store, err *error) {
	if cerr := st.Close(); *err == nil {
		*err = cerr
	}
}

func requireEmpty(st *store.Store) error {
	orgs, err := st.ListOrgs()
	if err != nil {
		return err
	}
	colls, err := collections(st.Global())
	if err != nil {
		return err
	}
	if len(orgs) > 0 || len(colls) > 0 {
		return errors.New("the store is not empty")
	}
	return nil
}

// collections lists an organization's collections, without the store's own notes.
func collections(org *store.Org) ([]string, error) {
	colls, err := org.Collections()
	if org.Name() == "" {
		colls = slices.DeleteFunc(slices.Clone(colls), func(c string) bool { return c == sealed.Collection })
	}
	return colls, err
}

func space(st *store.Store, name string) (*store.Org, error) {
	if name == "" {
		return st.Global(), nil
	}
	org, ok, err := st.Org(name)
	if err == nil && !ok {
		err = store.ErrOrgNotFound
	}
	return org, err
}

func copyOrg(src, dst *store.Store, name string, res *CopyResult) error {
	from, err := space(src, name)
	if err != nil {
		return err
	}
	to, err := space(dst, name)
	if err != nil {
		return err
	}
	colls, err := collections(from)
	if err != nil {
		return err
	}
	for _, coll := range colls {
		keys, err := from.Keys(coll)
		if err != nil {
			return err
		}
		for batch := range slices.Chunk(keys, copyBatch) {
			if err := dst.Tx(func(tx *store.Store) error { return copyBatchInto(tx, from, coll, batch) }); err != nil {
				return fmt.Errorf("%s: %w", coll, err)
			}
			res.Objects += len(batch)
		}
	}
	sums, err := api.FileChecksums(from, time.Now())
	if err != nil {
		return err
	}
	for _, sum := range sums {
		data, ok, err := from.Blob(sum)
		if err != nil {
			return err
		}
		if !ok {
			res.MissingFiles = append(res.MissingFiles, name+"/"+sum)
			continue
		}
		if err := to.PutBlob(sum, data); err != nil {
			return err
		}
		res.Files++
	}
	return nil
}

func copyBatchInto(tx *store.Store, from *store.Org, coll string, keys []string) error {
	to, err := space(tx, from.Name())
	if err != nil {
		return err
	}
	for _, key := range keys {
		val, ok, err := from.Get(coll, key)
		if err == nil && !ok {
			err = store.ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("read %q: %w", key, err)
		}
		m, _, err := from.Meta(coll, key)
		if err != nil {
			return err
		}
		if err := to.Put(coll, key, val); err != nil {
			return fmt.Errorf("write %q: %w", key, err)
		}
		if err := to.SetMeta(coll, key, m); err != nil {
			return err
		}
	}
	return nil
}

// compareOrg reads back all that was copied.
func compareOrg(src, dst *store.Store, name string) error {
	from, err := space(src, name)
	if err != nil {
		return err
	}
	to, err := space(dst, name)
	if err != nil {
		return err
	}
	want, err := collections(from)
	if err != nil {
		return err
	}
	got, err := collections(to)
	if err != nil {
		return err
	}
	if !slices.Equal(want, got) {
		return fmt.Errorf("the target holds %q, want %q", got, want)
	}
	for _, coll := range want {
		if err := compareCollection(from, to, coll); err != nil {
			return fmt.Errorf("%s: %w", coll, err)
		}
	}
	sums, err := api.FileChecksums(from, time.Now())
	if err != nil {
		return err
	}
	for _, sum := range sums {
		a, aok, err := from.Blob(sum)
		if err != nil {
			return err
		}
		b, bok, err := to.Blob(sum)
		if err != nil {
			return err
		}
		if aok != bok || !bytes.Equal(a, b) {
			return fmt.Errorf("the file %s differs", sum)
		}
	}
	return nil
}

func compareCollection(from, to *store.Org, coll string) error {
	want, err := from.Keys(coll)
	if err != nil {
		return err
	}
	got, err := to.Keys(coll)
	if err != nil {
		return err
	}
	if !slices.Equal(want, got) {
		return fmt.Errorf("the target holds %d objects, want %d", len(got), len(want))
	}
	for _, key := range want {
		a, _, err := from.Get(coll, key)
		if err != nil {
			return err
		}
		b, _, err := to.Get(coll, key)
		if err != nil {
			return err
		}
		am, _, err := from.Meta(coll, key)
		if err != nil {
			return err
		}
		bm, _, err := to.Meta(coll, key)
		if err != nil {
			return err
		}
		if !bytes.Equal(a, b) || !am.CreatedAt.Equal(bm.CreatedAt) || !am.UpdatedAt.Equal(bm.UpdatedAt) || am.UpdatedBy != bm.UpdatedBy {
			return fmt.Errorf("%q differs", key)
		}
	}
	return nil
}
