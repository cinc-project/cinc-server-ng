# Writing a storage connector

The server keeps its data in a storage system reached through a connector.
`memory` and `sqlite` are the two there are. This is how to add another. The
reasons behind the rules are in the
[design](specs/2026-09-10-storage-connectors-design.md); the rules themselves are
the documentation of package `internal/store/connector`, which is the only
package of the server's that a connector imports.

## The steps

1. Create `internal/store/<name>/` with a type that implements
   `connector.Backend`.
2. Describe it in a `connector.Connector` value: its name, its options, whether
   it is `Durable` and `Local`, and how to `Open` it.
3. Add it to the list in `internal/store/all/all.go`. `--storage <name>`, `--help`,
   option checking and the startup banner follow from that.
4. Call `backendtest.Run` from its tests, and run them with `-race`.

```go
func TestConformance(t *testing.T) {
	backendtest.Run(t, func(t *testing.T) store.Backend { return openEmpty(t) })
}
```

## Is the storage system suitable?

It must offer strongly consistent reads, an atomic conditional write, atomic
writes across keys, and a way to refuse writes from a process that no longer
owns the store. The server keeps indexes in memory, including the one that
decides group membership, so a stale read or a lost write grants access that was
revoked. An object store or a read replica does not qualify.

## What the server does for you

Do not implement these in a connector:

- sorting: return `Keys`, `Collections` and `ListOrgs` in any order
- limiting key length: organization, collection and key total at most 2,048 bytes
- sharing one read of a file between concurrent downloads
- running a transaction again after `ErrRetry`
- write deadlines: the context has one, unless the store is `Local`
- keeping the search and group indexes in step after a failed write

## What to get right

**Keys are bytes.** Compare them exactly. A collation that ignores case or
trailing spaces turns two users into one.

**Classify write errors.** `ErrConflict`, `ErrNotFound`, `ErrOrgNotFound` and
`ErrRetry` say that nothing was stored. Wrap any other error in
`connector.NotApplied` only if you are certain of the same. Leave the rest alone:
the server then reads back what is stored. Never run a write again whose outcome
you do not know.

**Lost races are `ErrRetry`, not `ErrConflict`.** `ErrConflict` reaches the client
as "already exists".

**Secrets.** An option is a secret unless it is marked `Public`. Read it with
`Options.Secret` for each new connection, so that a rotated password is picked
up, and keep it out of error messages.

**Ownership.** `Open` returns a store this process alone owns, or an
`*connector.OwnedError`. `Held` reports, without I/O, whether that is still
certain. Every write must check it, in the same transaction, and return
`ErrNotOwner` once another process is the owner, even a delete that finds nothing.
Close the channel `Lost` returns as soon as you know, and look for it now and
then while there are no writes. The server then drops everything it derived from
the store and calls `Open` again. Run `backendtest.RunShared` if more than one
process can reach the store.

**Credentials.** The server encrypts the collections `server_keys` and `passwords`
before they reach a connector, and insists on it unless `Local` is set. Set it only
if nobody but this host's administrators can read the data.

**Status.** `Connector.Status` describes a store without owning or changing it, and
fails if there is none. The `storage` commands need it so that a mistyped name does
not create a new store.

**Logging.** Return errors rather than logging them: the server logs the requests
they fail. `Options.Logger` is for what only the connector knows, such as how long a
failed write waited for a lock, or that one failed commit took many writes with
it. Log such a failure once, without keys, values or secrets, and never log
`ErrConflict`, `ErrNotFound`, `ErrOrgNotFound`, `ErrRetry` or a cancelled context.

**Optional interfaces** (`ObjectViewer`, `BlobViewer`) may only save copying. The
conformance suite runs with them hidden as well.

**Erasing.** Implement `Eraser` if the storage keeps overwritten and deleted values
in its own files until the space is reused. The server calls it once, when it
encrypts credentials that were stored in the clear. Without it, or if it fails,
the operator is warned that the old values may remain. SQLite's is `VACUUM` and a
checkpoint.

## Testing code that uses the store

`connector/checked` wraps a backend and does everything the contract permits:
listings in random order, and every transaction rolled back once with `ErrRetry`.
It also reports calls that would deadlock a store with a single connection. The
API tests run on it (`newTestAPI`).
