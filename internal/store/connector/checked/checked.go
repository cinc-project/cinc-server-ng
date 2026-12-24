// Package checked wraps a Backend for tests of the code that uses one. It makes
// use of everything the contract permits a connector to do, and reports what
// the contract forbids a caller to, so that code relying on how the memory
// store or SQLite happens to behave fails its own tests:
//
//   - Keys, Collections, ListOrgs and Range return things in random order.
//   - Every value lent is a fresh slice, reported if the caller writes to it.
//   - A call from inside a Range callback is reported: a store may have only one
//     connection, or hold a lock.
//   - A write that bypasses the transaction it is made in is reported: it
//     would wait for the transaction, which waits for it.
//   - Every transaction loses a race once: it is run, rolled back and answered
//     with ErrRetry, so that the store runs it again. Only code that retries,
//     as store.Store does, can use the result.
package checked

import (
	"bytes"
	"context"
	"math/rand/v2"
	"runtime"
	"sync"

	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
)

// TB is the part of testing.TB used here.
type TB interface {
	Errorf(format string, args ...any)
	Cleanup(func())
}

// New wraps b. Its optional interfaces are hidden.
func New(t TB, b connector.Backend) connector.Backend {
	c := &checker{t: t, busy: map[string]string{}, rehearsed: map[string]bool{}}
	t.Cleanup(c.verify)
	return &backend{objects: objects{c: c, b: b}, Blobs: b, b: b}
}

type checker struct {
	t  TB
	mu sync.Mutex
	// busy says what each goroutine is in the middle of: "Range" or "Tx".
	busy map[string]string
	// rehearsed holds the goroutines whose last transaction was rolled back
	// and is expected again.
	rehearsed map[string]bool
	lent      []loan
}

type loan struct {
	what       string
	slice, was []byte
}

// maxLoans bounds the memory a long test's loans take.
const maxLoans = 10000

func (c *checker) lend(what string, v []byte) []byte {
	v = bytes.Clone(v)
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.lent) < maxLoans {
		c.lent = append(c.lent, loan{what, v, bytes.Clone(v)})
	}
	return v
}

func (c *checker) verify() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, l := range c.lent {
		if !bytes.Equal(l.slice, l.was) {
			c.t.Errorf("the read-only value of %s was written to: %q became %q", l.what, l.was, l.slice)
		}
	}
}

// goroutine identifies the calling goroutine, by the header of its stack trace:
// "goroutine 7 [running]:".
func goroutine() string {
	buf := make([]byte, 40)
	buf = buf[:runtime.Stack(buf, false)]
	id, _, _ := bytes.Cut(bytes.TrimPrefix(buf, []byte("goroutine ")), []byte(" "))
	return string(id)
}

// enter marks the calling goroutine as in the middle of what, until the
// returned func is called.
func (c *checker) enter(what string) (leave func()) {
	id := goroutine()
	c.mu.Lock()
	defer c.mu.Unlock()
	old := c.busy[id]
	c.busy[id] = what
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if old == "" {
			delete(c.busy, id)
		} else {
			c.busy[id] = old
		}
	}
}

func (c *checker) check(call string, write, inTx bool) {
	id := goroutine()
	c.mu.Lock()
	in := c.busy[id]
	c.mu.Unlock()
	switch {
	case in == "Range":
		c.t.Errorf("%s was called from inside a Range callback", call)
	case in == "Tx" && write && !inTx:
		c.t.Errorf("%s was called from inside a transaction, but not on it", call)
	}
}

// objects implements connector.Tx over b.
type objects struct {
	c  *checker
	b  connector.Tx
	tx bool
}

func (o objects) Get(ctx context.Context, org, coll, key string) ([]byte, bool, error) {
	o.c.check("Get", false, o.tx)
	v, ok, err := o.b.Get(ctx, org, coll, key)
	return bytes.Clone(v), ok, err
}

func (o objects) Put(ctx context.Context, org, coll, key string, val []byte, st connector.Stamp) error {
	o.c.check("Put", true, o.tx)
	return o.b.Put(ctx, org, coll, key, val, st)
}

func (o objects) Create(ctx context.Context, org, coll, key string, val []byte, st connector.Stamp) error {
	o.c.check("Create", true, o.tx)
	return o.b.Create(ctx, org, coll, key, val, st)
}

func (o objects) CreateAll(ctx context.Context, org string, writes []connector.Write, st connector.Stamp) error {
	o.c.check("CreateAll", true, o.tx)
	return o.b.CreateAll(ctx, org, writes, st)
}

func (o objects) Update(ctx context.Context, org, coll, key string, val []byte, st connector.Stamp) error {
	o.c.check("Update", true, o.tx)
	return o.b.Update(ctx, org, coll, key, val, st)
}

func (o objects) Delete(ctx context.Context, org, coll, key string) ([]byte, bool, error) {
	o.c.check("Delete", true, o.tx)
	return o.b.Delete(ctx, org, coll, key)
}

func shuffled(s []string, err error) ([]string, error) {
	rand.Shuffle(len(s), func(i, j int) { s[i], s[j] = s[j], s[i] })
	return s, err
}

func (o objects) Keys(ctx context.Context, org, coll string) ([]string, error) {
	o.c.check("Keys", false, o.tx)
	return shuffled(o.b.Keys(ctx, org, coll))
}

func (o objects) Collections(ctx context.Context, org string) ([]string, error) {
	o.c.check("Collections", false, o.tx)
	return shuffled(o.b.Collections(ctx, org))
}

func (o objects) Range(ctx context.Context, org, coll string, fn func(key string, raw []byte) bool) error {
	o.c.check("Range", false, o.tx)
	type kv struct {
		k string
		v []byte
	}
	var all []kv
	if err := o.b.Range(ctx, org, coll, func(k string, v []byte) bool {
		all = append(all, kv{k, v})
		return true
	}); err != nil {
		return err
	}
	rand.Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })
	defer o.c.enter("Range")()
	for _, e := range all {
		if !fn(e.k, o.c.lend(org+"/"+coll+"/"+e.k, e.v)) {
			return nil
		}
	}
	return nil
}

func (o objects) Meta(ctx context.Context, org, coll, key string) (connector.Meta, bool, error) {
	o.c.check("Meta", false, o.tx)
	return o.b.Meta(ctx, org, coll, key)
}

func (o objects) SetMeta(ctx context.Context, org, coll, key string, m connector.Meta) error {
	o.c.check("SetMeta", true, o.tx)
	return o.b.SetMeta(ctx, org, coll, key, m)
}

func (o objects) CreateOrg(ctx context.Context, name string) error {
	o.c.check("CreateOrg", true, o.tx)
	return o.b.CreateOrg(ctx, name)
}

func (o objects) DeleteOrg(ctx context.Context, name string) (bool, error) {
	o.c.check("DeleteOrg", true, o.tx)
	return o.b.DeleteOrg(ctx, name)
}

func (o objects) ListOrgs(ctx context.Context) ([]string, error) {
	o.c.check("ListOrgs", false, o.tx)
	return shuffled(o.b.ListOrgs(ctx))
}

func (o objects) HasOrg(ctx context.Context, name string) (bool, error) {
	o.c.check("HasOrg", false, o.tx)
	return o.b.HasOrg(ctx, name)
}

type backend struct {
	objects
	connector.Blobs
	b connector.Backend
}

func (b *backend) PutBlob(ctx context.Context, org, checksum string, data []byte) error {
	b.c.check("PutBlob", true, false)
	return b.b.PutBlob(ctx, org, checksum, data)
}

func (b *backend) DeleteBlob(ctx context.Context, org, checksum string) error {
	b.c.check("DeleteBlob", true, false)
	return b.b.DeleteBlob(ctx, org, checksum)
}

func (b *backend) Tx(ctx context.Context, fn func(tx connector.Tx) error) error {
	b.c.check("Tx", true, false)
	id := goroutine()
	b.c.mu.Lock()
	rehearse := !b.c.rehearsed[id]
	if rehearse {
		b.c.rehearsed[id] = true
	} else {
		delete(b.c.rehearsed, id)
	}
	b.c.mu.Unlock()

	defer b.c.enter("Tx")()
	return b.b.Tx(ctx, func(tx connector.Tx) error {
		err := fn(objects{c: b.c, b: tx, tx: true})
		if rehearse {
			return connector.ErrRetry // whatever fn made of it, the next run decides
		}
		return err
	})
}

func (b *backend) Ping(ctx context.Context) error { return b.b.Ping(ctx) }
func (b *backend) Held() bool                     { return b.b.Held() }
func (b *backend) Lost() <-chan struct{}          { return b.b.Lost() }
func (b *backend) Close() error                   { return b.b.Close() }
