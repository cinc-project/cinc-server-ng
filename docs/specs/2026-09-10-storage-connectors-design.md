# Storage Connectors: Backends as Independent, Self-Describing Units

Status: proposed
Date: 2026-09-10, revised 2026-12-24
Extends: `2026-06-29-pluggable-persistent-storage-design.md`

## Summary

`store.Backend` carries two implementations, memory and SQLite, that share a
process and a disk with the server. This design makes it carry storage that does
not: PostgreSQL first, others later.

There are two halves to that. The visible half is packaging: selection is a
`switch`, configuration is per-backend flags, and adding a backend edits core. The
half that matters more is semantic. The store facade and the authorization layer
rely on things that are true of an in-process backend and false of a networked one:

1. **Nobody else writes.** Group membership, search, references, emails and user
   names are cached in memory and patched only by this process's own writes. A
   second process on the same data makes authorization decisions from stale groups.
2. **A write that returned an error did not happen.** Over a network it may have.
3. **`ErrConflict` means the name is taken.** It also means a transaction lost a
   race, which SQLite never reports and PostgreSQL routinely will.
4. **Any Go string is a key.** `group_members` keys contain NUL bytes, which a
   PostgreSQL `text` column cannot store.
5. **The database is as private as the server's disk.** It holds the superuser's
   private key in plain text.

A connector author cannot fix any of these from inside a connector, so each is
settled in the contract or in core, before PostgreSQL is written.

## Goals

- **Adding a connector is a new package plus one line in a manifest.** No new field
  in `server.Options`, no new flag, no `case`, no `if storage == "x"`.
- **No leaks in either direction.** Core never asks which connector it has. A
  connector never needs to know what a group, an ACL or a derived index is.
- **Correctness and safety are never optional.** What core depends on is a
  mandatory method or a tested rule. Optional interfaces only make things faster.
- **Safe by default over a network.** Exclusive ownership, verified TLS, no secret
  on a command line or in a log, no plaintext superuser key off the host.
- **An ordinary database event is an ordinary event.** A failover, a network blip or a
  rolling update causes a pause, not a page.
- **The conformance suite is strict enough that passing it means something.**

## Non-goals

- **Several active servers on one store.** That needs a change feed for every
  derived index and distributed versions of the locks in `internal/api`. This
  design makes the single-writer rule *enforced*, and gives active/passive failover.
- **Every storage system.** See "What can be a connector".
- **A plugin loader or a public contract.** The contract stays under `internal/`.
  It can move to a public package once a networked connector has shaped it;
  publishing earlier would freeze it on the evidence of two local ones.
- **Server-side search or ACL evaluation.** A backend stores opaque bytes.

## Where things stand

Since the first draft, `main` has gained object metadata, `CreateAll`, `Update`,
`ErrOrgNotFound`, `Pinger`, `BlobViewer`, ordered write reporting and an overlay
transaction for the memory backend. Transaction isolation and `/_status` pings,
which that draft proposed, are done and tested.

| What remains | Location |
| --- | --- |
| Selection by `switch`; `DB` and `SQLiteGroupCommit` in shared options | `server/server.go`, `buildStore` and `Options` |
| `--db` and `--sqlite-group-commit`, silently ignored under `--storage memory` | `cmd/cinc-server-ng/main.go`, `parseFlags` |
| `f.storage == "sqlite"` in the banner and `--init` | `cmd/cinc-server-ng/main.go`, `run` |
| Memory backend in `package store`, reaching `View` through the unexported `viewer` interface, which no other package can implement | `internal/store/store.go` |
| No `context.Context`, so a stalled backend holds a request, and the write gate, indefinitely | `internal/store/backend.go` |
| "Run one active instance" is documentation only | `docs/DEPLOYMENT.md` |

### Evidence gathered for this revision

Two throwaway experiments against `main` at `f32a8a5`:

- **A hostile `Range`** (fresh slice per call, overwritten when the callback
  returned, with re-entry detection) under the full test suite. No callback
  re-entered the store. Search failed throughout: `collectAll`, `collectMatches`
  and `fetchMatches` keep the slice after the callback, which `Org.Range`'s comment
  forbids. It is harmless today because both backends hand out bytes they never
  rewrite.
- **A backend that commits a delete and then returns an error**, as a dropped
  connection does. The `group_members` row was gone and no event was reported, so a
  built group index would keep granting the removed member the group's permissions
  until something else invalidated it.

## Architecture

```
internal/store/
  store.go, order.go, watch.go   Store/Org facade: sorting, limits, contexts,
                                 retries, blob sharing, write reporting
  connector/      THE CONTRACT: interfaces, value types, errors, option specs.
                  Imports only the standard library.
  connector/checked/   test-only decorator that exercises every permission
  backendtest/    conformance suite
  all/            the manifest: one file listing every connector
  memory/  sqlite/  postgres/
```

`connector` imports nothing internal. Connectors import `connector`. `store`
imports `connector` and `memory`, so `store.New()` stays a direct construction.
`server` imports `all`. `internal/store` keeps aliases (`type Meta =
connector.Meta`, `ErrConflict = connector.ErrConflict`, and so on), so callers in
`internal/api` do not change when the types move.

The manifest is a plain list, not `init` registration into a global:

```go
package all

func Connectors() []connector.Connector {
	return []connector.Connector{memory.Connector, sqlite.Connector, postgres.Connector}
}
```

Nothing depends on import order, a test can pass its own list, and grepping one
file answers "what is linked in". A connector with a heavy dependency can sit in
its own file here behind a build tag for operators who want it left out.

### The contract

```go
type Backend interface {
	Objects
	Orgs
	Blobs

	// Tx runs fn atomically. See "Transactions".
	Tx(ctx context.Context, fn func(tx Tx) error) error
	// Ping reports whether the backend can serve reads.
	Ping(ctx context.Context) error
	// Held reports, without I/O, whether this process can still be sure it
	// owns the store. Checked on every request. See "Ownership".
	Held() bool
	// Lost is closed, for good, when ownership is lost.
	Lost() <-chan struct{}
	Close() error
}

// Tx is what a transaction can do. It has no Tx, Close, Ping or blob methods,
// so nesting one or closing the store from inside it does not compile.
type Tx interface {
	Objects
	Orgs
}
```

`Objects` has today's `Get`, `Put`, `Create`, `CreateAll`, `Update`, `Delete`,
`Keys`, `Range`, `Collections`, `Meta` and `SetMeta`; `Orgs` and `Blobs` likewise.
Each gains a leading `ctx`.

**`Ping`, `Held` and `Lost` are mandatory.** As an optional interface, a networked
connector that forgot `Ping` would report healthy with its database down. A
mandatory method costs the memory backend one line and makes every author decide.

**Blobs are outside transactions.** No caller uses them inside one today, and
promising it would rule out ever keeping cookbook files anywhere but the object
database. See "Splitting blobs out".

### Core does what every connector would otherwise repeat

Anything a connector could get subtly wrong, and core can do once, moves up:

- **Sorting.** `Keys`, `Collections` and `ListOrgs` may return any order; the facade
  sorts by byte. Already-sorted input is cheap to sort, and a database's collation
  stops mattering. `Range` stays unordered, as `Org.Range` documents: streaming
  callers do not pay for an order they mostly do not use, and there is no need for
  an ordered/unordered pair of methods.
- **Sharing blob reads.** `sqlite/blobshare.go` stops N slow downloads of a 250 MiB
  file holding N copies. That is protection against memory exhaustion, and every
  connector that reads by copy needs it, so it moves to the facade.
- **Key limits.** See "Keys".
- **Retries, deadlines and write reporting.** See the following sections.

### Optional interfaces

An optional interface may only be a performance improvement: with it hidden, the
server must behave identically and stay safe. Two qualify, `ObjectViewer` (today's
unexported `viewer`) and `BlobViewer`, both lending stored bytes instead of copying.

Decorators that embed `Backend`, like `faultyBackend` in the API tests, silently
hide optional interfaces. Under this rule that is harmless, and the suite proves it
by running every connector with them hidden as well as exposed.

`Statser` and `Migrator` from the first draft are dropped. Neither had a consumer
that needed it: `Open` brings the schema up to date or fails.

## Semantics

These are the rules a connector is held to. Each has a conformance case.

### Keys

Organizations, collections, keys and checksums are **opaque byte strings**: compared
byte for byte, never normalized, folded, trimmed or split. Keys contain `/`, `:` and
NUL (`group_members` is `group NUL kind NUL actor`). A connector that folds case
merges `Admin` with `admin`; one that truncates merges two long names. Either turns
one principal into another, so this is an authorization rule, not a formatting one.

The empty organization is the global space. A connector must keep it distinct from
every named one, and never list it.

Databases limit index entries (PostgreSQL to about a third of a page), and several
name patterns have no upper bound today. So organization, collection and key may
total at most 2,048 bytes, enforced in core for the same answer on every backend:

- Only **creating** a key is refused. Reading and deleting an over-long one still
  works, or an old membership row could never be revoked.
- The API bounds *names* lower, with a 400, leaving room for keys derived from them.
  Otherwise a node could be created and then its longer ACL key refused.
- An over-long name in a request's signature headers is an unknown actor, with the
  same 401 as any other.

### Values

Values are arbitrary bytes, not necessarily UTF-8 or JSON. Times keep nanosecond
precision, and an unknown time stays unknown.

A slice from `Get` belongs to the caller. A slice from `Range`, `ObjectViewer` or
`BlobViewer` is read-only, **may be kept**, and is never rewritten. That matches what
search already does and what both backends already provide; a connector that reuses
a read buffer must copy out of it. Forbidding retention instead would make search
copy every match on the memory backend to satisfy a rule nothing needs.

Identity (pointer or capacity) means nothing. Caching on it is allowed only if a
miss is merely slower.

A `Range` callback must not call the store. The memory backend holds its lock during
the callback and a database holds a connection, so nesting can deadlock or drain a
pool. No caller does it today.

### Consistency

A read that begins after a write returned sees that write, from any goroutine. No
stale replicas and no eventually consistent reads: the store re-reads a key to
settle the order of two overlapping writes, and an old value there would be
reported to every index as the current one.

### Transactions

- All of a transaction's writes commit, or none do, and none is visible before.
- Reads inside it see its own writes.
- If another writer changed an object after the transaction read it, and the
  transaction writes that object, the transaction fails with `ErrRetry`.
- Nothing is promised about objects it read but did not write. Core must not rely
  on more, even though SQLite provides it.

`ErrRetry` is new. Today the memory backend reports a lost race as `ErrConflict`,
and handlers turn `ErrConflict` into 409, so one that lost a race would answer that
the object already exists. No request is known to trigger this today, because the
locks in `internal/api` keep the affected handlers apart; a networked backend would.
`ErrConflict` keeps the one meaning, "the key or organization exists".

The facade retries `ErrRetry` a bounded number of times with jitter, then returns it,
which becomes an ordinary logged 500. Each attempt starts with a fresh event buffer.
`fn` must therefore be safe to run again; the ten existing call sites are audited
as part of the change, and `checked` runs each transaction body twice, discarding the
first, so that a new one that is not is found by its own test.

### Failed writes

A write error is one of three things:

| Error | Meaning | The facade |
| --- | --- | --- |
| `ErrConflict`, `ErrNotFound`, `ErrOrgNotFound`, `ErrRetry` | nothing was stored | reports nothing |
| `ErrNotApplied` (wrapping the cause) | failed, and certainly not stored | reports nothing |
| `ErrNotOwner` | refused because this process no longer owns the store | stops serving |
| anything else | it may have been stored | resynchronizes, then returns the error |

The default is the careful one: a connector that does not classify an error gets the
safe treatment. Resynchronizing means reporting the key's current value or, if that
cannot be read, a reset of the organization, so its indexes are dropped and rebuilt
on next use. While the store is unreachable the rebuild fails and so does the
request: a failure denies access instead of using stale membership. An unknown
outcome is never retried, because the write may have happened.

This works only if the outcome is **settled**: when the method returns, the write has
either committed or never will. A statement abandoned on a dead connection can still
commit after the re-read. Until a connector has settled a write, `Held()` is false.

A connector that batches writes must treat an unknown commit as unknown for *every*
write in the batch, and never run the batch again. A delete run twice finds nothing
the second time and reports that nothing was deleted, which hides it.

Unknown outcomes are logged by the facade, with the key. The API's own logging skips
a request whose client has gone, which is exactly when these happen.

Two fixes in core come with this. The reset event is today a delete with no
collection name, and `userNames` and `emailIndex` ignore it for the global space. It
becomes an explicit event kind that every observer must handle.

### Contexts and deadlines

`Org.WithContext(ctx)` returns a handle carrying a context, as `Org.As(actor)`
carries an actor. `a.org(w, r)` sets it from the request, so most handlers do not
change.

- **Reads** are cancelled with the request.
- **Writes** ignore the client going away (`context.WithoutCancel`) and have a
  deadline of their own. Otherwise a client could turn any write into an unknown
  outcome by hanging up.
- **Transactions** have one deadline for the whole body. `TxExclusive` holds off
  every other write, and deleting a node or role uses it, so an unbounded one would
  let a single stalled connection stop the server writing. It becomes per organization
  where the operation is; only changes to global users need to hold off everyone.
- **Blobs** get a deadline scaled to their size, and a limit on how many one
  organization writes at once. Any member may upload files of up to 250 MiB.

### Ownership

`Open` returns a backend that **exclusively owns** its store until `Close`, or fails.
Exclusivity is required by the derived indexes and by the membership, actor, email
and blob-reference locks in `internal/api`, all of which are process-local.

There are two separate guarantees, because neither is enough alone:

1. **A former owner's writes fail.** Each `Open` creates a random 128-bit token and
   records it in the store. Every write checks it in the same transaction. The token,
   not a counter, is the identity: a counter repeats after a restore from backup.
2. **A former owner stops answering.** Reads come partly from memory, so the store
   cannot refuse them. Ownership is a lease the owner renews. `Held()` turns false
   when the last successful renewal, timed from when it was *sent*, is older than the
   lease allows, and that is before anyone else can take over. Middleware checks it
   when a request arrives and again before its response is sent, and answers 503.

Rules for every connector:

- **Order**: take ownership, then migrate, then read. A standby therefore builds its
  indexes from what the previous owner left. The active/passive setup described in
  `DEPLOYMENT.md` is unsafe today if the standby is already running, since its
  indexes date from its own startup.
- **A refused write is an error, always `ErrNotOwner`.** It must not look like "no
  such row", or an administrator removing a member through a former owner would be
  told there was nothing to remove.
- **`Held()` can recover; `Lost()` cannot.** A takeover always writes a new token, so a
  late renewal that still finds this process's token proves nobody owned the store in
  between. The indexes are then valid and serving resumes. One that finds another
  token closes `Lost()`, and nothing derived from that store may be used again.
- **An unsettled write suspends, it does not lose.** `Held()` stays false while the
  connector keeps trying to settle it. Nothing is answered in that time, so nothing
  stale is, and the store resynchronizes before serving again.
- **Nothing but ownership counts as losing it.** Lease renewal has its own connection,
  outside the pool. A busy pool or a failed `Ping` never affects it.
- `Close` releases the lease, if the token is still this process's, so a planned
  handover does not wait for it to expire.
- If the store is owned or cannot be reached, `Open` waits. See "Operations".

Elapsed time is the larger of the monotonic and wall clocks, because a monotonic
clock can stop while a machine is suspended. What remains is a virtual machine paused
without either clock noticing: it can answer reads already in progress when it
resumes. Its writes still fail.

**Memory** holds its store by construction.

**SQLite** uses an operating system lock on a file beside the database for the lease,
released by the kernel if the process dies, and the token in a table for the writes.
The token matters because file locks are unreliable on some network filesystems, and
moving the file to shared storage is a documented failover method. SQLite's own
exclusive mode would break the documented online backup. The lock file is named after
the database's resolved path, so a symlink does not get a second one; created
owner-only and without following links; and never truncated or deleted, since deleting
it lets two processes each lock their own. A server older than this ignores the lock,
so an upgrade must stop the old one first.

## Operations

### Serving states

The server binds its port before it opens the store, and keeps it bound. What changes
is the state, which decides the answer to everything:

| State | When | Requests | `/_status` |
| --- | --- | --- | --- |
| `starting` | opening, building indexes | 503 | 503 |
| `standby` | another process owns the store | 503 | 503 |
| `migrating` | applying a schema change | 503 | 503 |
| serving | `Held()` is true | normal | 200, erchef's body, as today |
| `suspended` | `Held()` is false: lease late, or a write unsettled | 503 | 503 |
| `draining` | stopping | normal | 503, as today |

`/_status` names the state but not the owner, since it needs no authentication.
`/_status`, `/_stats` and liveness are answered in every state, and the state check
sits inside the request metrics, so an outage is visible in them.

**Losing the store does not end the process.** `Lost()` closes every client
connection, discards the whole store and API object graph, and runs normal startup
again from the beginning: take ownership, migrate, build. It is as safe as exiting,
because nothing derived survives, and it is the startup path rather than a second one;
a test asserts that no package-level state is derived from a store. It matters because
of how clients and supervisors behave. Chef clients retry a 503 for one to two minutes
but a refused connection for only about 25 seconds. systemd stops restarting a unit
after five quick failures, and Kubernetes backs off for up to five minutes, both of
which would outlast the database event that caused them. An embedder is told through a
callback and can do the same or stop.

**Waiting.** At first start, `Open` retries for `--storage-wait`, two minutes by
default, whether the store is owned or unreachable, and then exits naming the holder's
host, process and version, or the error. `--storage-wait=forever` is for standbys and
Kubernetes. After a store has once been open the server waits forever. Retries back
off with jitter. Errors that waiting cannot fix fail at once at first start: a wrong
password, TLS verification, an unknown option, a wrong storage key, a newer schema.
After a successful start, a refused password is retried and logged loudly, since it is
usually a rotation in progress.

**Timings** for a networked connector, and what must hold between them:

| Setting | Value |
| --- | --- |
| Lease | 30 s |
| Renewed every, giving up after | 5 s, 5 s |
| `Held()` false after | 25 s without a renewal |
| Deadline for a write, a transaction | 10 s, 15 s |
| Session limit in the database | 2 s less than the matching deadline |
| Default `--storage-wait` | 120 s, more than the lease plus the longest transaction |

A crash therefore costs up to 30 s of lease and 13 s of abandoned transaction, then
startup. A blip shorter than 25 s that interrupts no write costs nothing.

### Health checks and deployment

- **Readiness is `/_status`.** It is based on ownership and on a database round trip
  having succeeded within the last few seconds, on a connection of its own. Today a
  single ping over 400 ms fails it, so a slow database would get the only server
  removed from the load balancer.
- **Liveness is a new `/_live`** that fails only if the process is broken. A database
  outage must never cause restarts. The image's `HEALTHCHECK` uses it.
- **Kubernetes.** A default `Deployment` cannot roll: the new pod waits for ownership,
  and the old one is not stopped until the new one is ready. The documentation ships
  tested manifests: one replica in a `StatefulSet`, or a `Deployment` with
  `strategy: Recreate`. Active/passive is two one-replica workloads behind one
  Service, upgraded standby first. No PodDisruptionBudget with `minAvailable: 1`,
  which blocks every node drain.
- **Planned handover.** With a standby, `--shutdown-delay` only adds downtime, since
  nothing else can serve during it. Stopping, including the sandbox sweep and `Close`,
  is bounded by `--shutdown-timeout`, or the process is killed holding the lease.

### A standby checks itself

A standby that waits for months with a wrong password, a missing storage key or an old
binary is discovered at the worst moment. Before waiting, and every few minutes while
it does, it checks without taking ownership: connection and TLS, server version, schema
version, grants and table ownership, and a sealed marker value that proves the storage
key. A failure stops a first start; later it shows in `/_status` as
`standby_misconfigured`. Every check runs again after ownership is taken.

### Credentials that change

Every `*_file` option, the TLS files included, is read again for each new connection,
and connections live at most 30 minutes, with jitter. A bad rotation then shows up
while other connections still work, not hours later during a blip, and short-lived
tokens such as cloud IAM work through a file. A password from the environment needs a
restart to change.

### Commands

Each opens the store, does one thing and exits. Those that write take
ownership, and all but `takeover` fail at once if a server has it.

| Command | Does |
| --- | --- |
| `storage status` | reads only: holder, last renewal, schema and version |
| `storage migrate` | applies migrations; bootstraps nothing, needs no storage key |
| `storage takeover` | for an owner that is stuck but still renewing: replaces its token, so it loses the store at its next renewal, then waits out the full lease |
| `storage copy --from … --to …` | copies one store to another |
| `storage reset-credentials` | recovers from a lost storage key |

**`storage copy`** is how an existing SQLite user moves to PostgreSQL, and how they go
back. It owns both stores, requires the target to be empty, copies everything the
contract can express including metadata, seals or unseals as each side requires, and
compares counts and hashes. The target is marked complete last, and a server refuses
one that is not. The source is not changed. Writes made after switching are lost on
going back unless they are copied back too.

### Upgrades, rollback and backups

- Migrations run without `statement_timeout`, or a large table could never finish, but
  with a short `lock_timeout`, and each checks the token. A long data rewrite is done
  in resumable batches. With `auto_migrate=false` the procedure is stop, back up,
  `storage migrate`, start; it cannot run beside a live server.
- **Phase 2 is the first release that cannot simply be rolled back**: it adds the token
  table, and older binaries refuse a newer schema. From then on each migration records
  the oldest binary that can still use the result, so additive ones stop blocking a
  rollback. That is never set to a binary without the ownership check. The README says
  to back up before upgrading.
- **The storage key belongs with the backups' lifetime.** A backup needs the key it was
  sealed with, so a retired key is kept as long as the oldest backup that used it.
- A dump restored into a new database works: its lease has expired. Restoring over a
  live server's database is detected, but stop the server first.

### Load

- **After an outage the whole fleet returns at once**, onto cold indexes. Building the
  search index reads one document per round trip: at 1 ms, 50 seconds for 50,000 nodes.
  An optional `BatchGetter` (it only affects speed) reads them in groups. The node and
  group indexes are built before reporting ready, up to a time limit, and startup
  upgrades that have finished are recorded, not repeated on every start.
- **PostgreSQL sizing** is documented: connections used, WAL and dead rows from node
  saves, and database growth from cookbook files. The migration sets autovacuum
  thresholds for `objects`, and stores blobs without trying to compress them again.
- **A full or read-only database stops renewals**, so the server suspends for reads as
  well. That cannot be avoided under the lease rule, so it needs a disk alert.

### What to watch

`/_stats` gains: the state and seconds since the last renewal; losses and takeovers by
reason; unknown outcomes, settling time and resynchronizations; retries; pool
connections used, waited for and timed out; latency per store operation; index build
time; schema version. The documentation suggests alerts on no serving instance for a
minute, a renewal older than half the lease, any unknown outcome, a standby that is
missing or misconfigured, pool waits, and database disk space.

## Configuration

```go
type Connector struct {
	Name    string
	Summary string       // for --help
	Durable bool         // contents survive a restart
	Local   bool         // contents stay on this host; see "Security"
	Options []OptionSpec
	Open    func(ctx context.Context, o Options) (Backend, error)
}

type OptionSpec struct {
	Name     string     // "path", "pool"
	Type     OptionType // String, Int, Bool, Duration
	Required bool
	Default  string
	Doc      string
	Public   bool       // may be printed and given on the command line
}
```

`Durable` and `Local` are facts about the connector. Policies derived from them live
in core. `Local` and `Public` are phrased so that forgetting one is safe: the author
gets required encryption and a redacted option, not a leak.

```
--storage sqlite   --storage-opt path=./cinc.db
--storage postgres --storage-opt host=db1 --storage-opt user=cinc \
                   --storage-opt password_file=/run/secrets/db
```

- **Environment**: one variable per option, `CINC_SERVER_NG_STORAGE_OPT_HOST=db1`.
  The first draft's comma-separated list could not carry a password or path with a
  comma in it. Flags win over the environment.
- **Validation is central**: unknown keys (with a suggestion), duplicates, missing
  required options and bad types are errors. An error quotes an option's value only if
  the option is known and public: in `--storage-opt pasword=hunter2` core cannot know
  that the value was a secret.
- **`--help`, the banner and the `--init` message** come from the `Connector`. The
  banner prints public options only.
- **`--db` stays** as shorthand for SQLite's `path`. It is in every documented
  command, and deprecating it would cost users more than it saves here.
  `--sqlite-group-commit` becomes an alias for `group_commit`, with a notice.
- **An explicit `--db` with a connector that has no `path` is an error.** Today
  `--db cinc.db` without `--storage sqlite` runs in memory and loses everything at
  exit. A `CINC_SERVER_NG_DB` that does not apply is still ignored.

`server` is a public package, so `Options.DB` and `Options.SQLiteGroupCommit` stay as
deprecated fields that map onto the new `StorageOpts map[string]string`. Setting both
to different values is an error. The CLI defaults group commit on and the library
defaults it off; the option's default is on, and the deprecated field keeps the
library's old behavior for embedders who do not use `StorageOpts`.

## Security

The threats added by storage outside the process, what answers each, and how it is
tested:

| Threat | Control | Test |
| --- | --- | --- |
| Someone who can read the database, a replica or a backup becomes the superuser | `server_keys` and `passwords` are encrypted (below) | the raw stored values hold no PEM or hash; a wrong key refuses to start |
| Password seen in `ps`, shell history or a unit file | an option not marked public is refused on the command line; use `<name>_file` or the environment | CLI test |
| Password in a log or error | such options are a type that prints as `[redacted]`; connection strings never appear in errors | `Open` fails against a bad address with a canary password, and with it under a misspelled name; the canary is nowhere |
| Interception between server and database | TLS with certificate and host name verification by default | a server without TLS, or with the wrong certificate, is refused before a password is sent |
| Two servers, or a paused one that resumes, act on stale authorization | the lease and the write token | pause, take over, resume: the old one writes nothing and answers 503, the new one is never refused |
| A lost connection hides a revocation | unknown outcomes resynchronize; batches are never replayed | fault injection on every write method |
| The database goes back in time (restore, failover to a lagging replica) | detected, and treated as losing ownership | restore an older copy under a running server |
| A partial restore creates a new superuser | "fresh" is judged from the whole store (below) | a populated store without its keys refuses to start |
| Principals merged by collation, case or truncation | opaque byte keys, one limit in core | adversarial keys |
| SQL injection through names | values are always bound; the schema name is validated and quoted | adversarial keys and schema names |
| Unauthenticated requests exhaust the database pool and fail health checks | limits below | flood with well-formed, badly signed requests |
| Another database role reads, plants or blocks | a dedicated schema and separate roles (see PostgreSQL) | the suite runs as the unprivileged role |

What a client sees does not change: a storage failure is a logged 500 with erchef's
generic body (`internal/api/internal_error.go`), never the driver's text. Taking,
losing and refusing ownership, migrations, and unknown outcomes are all logged.

### Encryption of credentials

`server_keys` holds the PEM private keys of the superuser and each configured
organization's validator. On a local file readable only by its owner, that is a
contained risk. In a shared database, anyone with `SELECT` or a backup can sign as
`pivotal`, and so control every node the server manages. `passwords` leads to the same
place more slowly: the hashes are strong, but passwords may be six characters long,
and a console administrator is one of them.

Both collections are sealed in the facade, above the connector, so every backend gets
it. Values use AES-256-GCM with a random nonce, which is safe at this volume. The
associated data is a format version, a purpose string and the length-prefixed
organization, collection and key, so a value cannot be moved to another name.

- **`--storage-key-file`** holds 32-byte keys, base64, one per line. Anything of
  another length is an error, so a passphrase is never silently accepted. The first
  seals; the rest only open. Rotation is adding a new first line and restarting, which
  re-seals everything. Old lines are kept until no backup needs them. The file must not
  be stored with the database or its backups. Each value carries its key's ID, so the
  error for a missing key can say which.
- **Required unless the connector is `Local`.** There, a plaintext value in either
  collection is an error. A local store given a key for the first time is sealed once
  and marked, after which plaintext is refused as well.
- **A `server_keys` value that cannot be opened stops startup.** Making a new
  superuser key instead would lock out every holder of the old one. A single
  unopenable password only refuses that user, and is logged.
- **A lost key is recoverable, explicitly.** `storage reset-credentials` discards what
  cannot be opened: the superuser gets a new key, stored validator keys are dropped and
  affected users need new passwords. Nodes keep working, as only their public keys are
  stored. Anyone able to run it could already write to the database.
- **Sealing does not undo exposure.** Earlier backups, the WAL and free pages can
  still hold the plaintext, so the documentation says to rotate the superuser's and
  validators' keys after turning it on.

This does not protect against someone who can *write* to the database: they can
replace a public key or edit a group. Nor does it cover data bags or node attributes,
which often hold secrets and are stored as Chef Infra Server stores them. Access
control and encryption at rest remain the operator's job. The documentation says so,
and says that restoring an old backup restores revoked keys and memberships.

### Judging whether a store is fresh

Today a missing `server_keys/admin` row alone makes startup create a new superuser key
and overwrite `pivotal`'s record. An operator who leaves that collection out of a
backup, to be careful, triggers it on restore. Only a store with no users and no
organizations is fresh. Otherwise a missing key is an error, and
`storage reset-credentials` recovers from it. The superuser's record and key, which are
two writes today, become one transaction; otherwise a crash between them would turn a
first install into a store that refuses to start.

### Limits

Signature checks read the actor's record and keys before they can refuse a request,
and `/_status` pings the store without authentication. Both are local reads today.
Over a network with a bounded pool, a flood of badly signed requests would queue out
real work and fail the health check, and a load balancer would remove the only server.

- Waiting for a pool connection has a short limit, then a 503.
- Lookups before authentication have a smaller share of the pool than work after it.
- `/_status` reports the last known result and never causes a database call itself.

## Conformance

```go
backendtest.Run(t, open)        // the contract
backendtest.RunFacade(t, open)  // what the facade and derived indexes rely on
backendtest.RunShared(t, open)  // ownership, for anything two processes can open
```

`open` can open the same store twice, which is what makes ownership and persistence
testable. Every case runs plain, and again with optional interfaces hidden.

**`checked`** makes a permission visible by always using it: it shuffles `Range`,
`Keys` and `Collections`; returns fresh slices, and reports a caller that modified
one; fails a store call from inside a `Range` callback, or a call that bypasses the
transaction from inside one, which would deadlock a pool of one connection; and runs
transaction bodies twice. `internal/api`'s `newTestAPI` uses it, so the callers are
held to the contract as well as the connectors.

**`RunFacade`** covers what is now tested only against particular backends: each
committed write reported once, nothing for a refused or rolled-back one, the last
report of a key carrying its stored value, and `GroupsGeneration` advancing for
`groups` but not `group_members`. With a fault injector it asserts that a write that
commits and then fails leaves every index agreeing with the store.

**New cases for `Run`**: keys with NUL, `/`, `:`, `%`, invalid UTF-8, differing only
in case or trailing space, and at the size limit; non-UTF-8 values; an empty value
versus a missing one; nanosecond times; slices kept across later writes; reads of
collections that never existed; a cancelled context; no secret in an `Open` error.

**`RunShared`** covers: a second `Open` refused, and admitted after `Close`; every
write method on a former owner, on present and missing keys, returning `ErrNotOwner`;
suspension and recovery with the token unchanged; a former owner paused and its
connection silently dropped (not closed) before a write, after its token check, during
its commit and while settling; loss during startup; and the store replaced by an older
copy of itself.

Tests needing a real server skip without one, and
`CINC_SERVER_NG_REQUIRE_POSTGRES=1` turns the skip into a failure in CI, as
`CINC_SERVER_NG_REQUIRE_CONFORMANCE` does for knife.

## What can be a connector

A storage system qualifies if it offers strongly consistent reads, an atomic
conditional write, atomic writes across keys, and some way to refuse a former
owner's writes.

| System | Fit |
| --- | --- |
| PostgreSQL, MySQL/MariaDB | yes; MySQL needs binary key columns, since its default collations fold case |
| etcd, FoundationDB | semantics fit; value and transaction size limits do not suit cookbook files, so they need blobs split out |
| DynamoDB | possible with strongly consistent reads; transaction size limits need checking against organization creation and renames |
| S3 and similar | blobs only |
| Redis with asynchronous replication, Cassandra | no: an acknowledged write can be lost or read stale |

If a candidate does not fit, that is an answer. The contract is not weakened to
admit it, because every other caller would then have to handle the weak case.

PostgreSQL and MySQL qualify as single servers or with synchronous replication. Their
usual asynchronous replication can lose acknowledged writes in a failover, a
revocation among them. The server will notice and restart cleanly, but it cannot
bring the write back. The documentation states this rather than leaving it to be found.

### Splitting blobs out

Objects in a database and cookbook files in an object store is a likely later
request; Chef Infra Server keeps them apart too, in bookshelf. It is not built here,
but nothing here should block it. What it needs:

- `Blobs` is already its own interface, outside `Tx`.
- "Refuse a blob for a missing organization" and "a new organization starts empty"
  cannot be atomic across two systems. Keying blobs by a unique ID per organization
  *creation*, not by name, gives the same result: a late write lands under an ID
  nothing refers to, to be collected later. PostgreSQL's schema below uses such IDs
  from the start.

## The PostgreSQL connector

Written using only `connector` and `backendtest`. If it needs a change to core
beyond its line in `all`, that is a finding about this design and is fixed here first.

```sql
CREATE TABLE orgs (
  id   bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  name bytea NOT NULL UNIQUE);           -- '' is the global space, never listed
CREATE TABLE objects (
  org_id bigint NOT NULL REFERENCES orgs ON DELETE CASCADE,
  collection bytea NOT NULL, key bytea NOT NULL, body bytea NOT NULL,
  created_at bigint, updated_at bigint, updated_by text,
  PRIMARY KEY (org_id, collection, key));
CREATE TABLE blobs (
  org_id bigint NOT NULL REFERENCES orgs ON DELETE CASCADE,
  checksum bytea NOT NULL, content bytea NOT NULL,
  PRIMARY KEY (org_id, checksum));
CREATE TABLE owner (                     -- changes only at a takeover
  one boolean PRIMARY KEY DEFAULT true CHECK (one),
  token bytea NOT NULL, epoch bigint NOT NULL);
CREATE TABLE lease (                     -- changes at every renewal
  one boolean PRIMARY KEY DEFAULT true CHECK (one),
  token bytea NOT NULL, expires_at timestamptz NOT NULL,
  renewals bigint NOT NULL, holder text NOT NULL);
```

- **`bytea` keys.** `text` cannot hold NUL, so the first draft's schema could not have
  stored a group member. `bytea` also takes collation out of the picture.
- **`bigint` nanoseconds**, because `timestamptz` keeps only microseconds.
- **The foreign key** refuses a write into an organization being deleted. SQLite's
  `WHERE EXISTS` guard is safe there because it has one writer; under PostgreSQL's
  concurrency, the organization could be deleted after the check.
- **Isolation.** Single statements run at the default `READ COMMITTED`. Transactions
  run at `REPEATABLE READ`: at the default level, a transaction that reads an object
  and writes it back can overwrite a concurrent change. Serialization failures and
  deadlocks map to `ErrRetry`.
- **Taking ownership**, in one transaction: lock the `lease` row; if it has not
  expired by the database's `clock_timestamp()`, it is owned; otherwise write a new
  token to both rows and increment `epoch`, which only labels log lines. Only the
  database's clock decides expiry. There is no advisory lock: any role that can
  connect could hold one and block startup.
- **The write check.** Every object and organization write includes `SELECT 1 FROM
  owner WHERE token = $1 FOR SHARE`, and returns whether it matched separately from
  its own result. A takeover updates that row, so it waits for writes in flight, and
  later ones are refused. Renewals touch only `lease`, so they never wait for writes.
  Storing a blob is not checked: content is addressed by checksum, so a former owner
  can only store what is harmless. Deleting a blob is checked.
- **Settling an unknown outcome** ends the one session that ran it:
  `pg_terminate_backend` with a timeout, for that process ID *and* its start time, as
  IDs are reused. It returns once the session is gone, so the write has committed or
  never will, and the key can be read. Until it is done, the server is suspended. No
  other write is affected, and a former owner gains nothing by it.
- **Abandoned work ends by itself.** Each session sets `statement_timeout` and
  `idle_in_transaction_session_timeout` below the client's own deadlines, and TCP
  keepalives; PostgreSQL's defaults leave these off or to the operating system.
- **An error the server sent is a definite answer.** A full disk or a failed
  constraint means "not applied". Only a connection lost with a write or commit
  outstanding is unknown; otherwise a full disk would end a session for every write.
- **Noticing that the database changed.** If `renewals` is ever lower than already
  seen, or a new connection reports a different `pg_postmaster_start_time()`, the
  store may have been restored or failed over to a replica, and `Lost()` closes.
  `synchronous_commit` may not be `off`.
- **Connection settings.** The driver (`pgx`) follows libpq: it reads `PG*` variables,
  `.pgpass` and service files, and defaults to `sslmode=prefer`, which falls back to
  plain text. The connector sets every field itself, defaults to `verify-full`, and is
  tested with a hostile `PG*` environment. The only weaker modes are `verify-ca` and
  one named `insecure`, which warns at every start. Under `insecure`, only SCRAM
  authentication is accepted, or whoever answered could simply ask for the password. A
  `host` containing `://` or `@` is refused unquoted, since it is probably a
  connection string with a password in it. A `host` that is a path is a Unix socket,
  without TLS.
- **PostgreSQL 14 or later**, checked at `Open`: `pg_terminate_backend` has no timeout
  before it. **No transaction-mode pooler** in between, since session settings, and
  ending a session by its ID, both need a real session. Settings are sent as startup
  parameters, which poolers tend to refuse, so that it fails clearly.
- **Schema and roles.** Tables live in a dedicated schema, `cinc` by default, not
  `public`, where every role can create objects in databases upgraded from PostgreSQL
  14 or earlier. Every name is qualified and `search_path` is pinned. `Open` refuses a
  schema where others can create, or tables with an unexpected owner. `row_security`
  is `off`, which makes a row policy an error instead of silently hiding group
  members. The documentation gives the exact grants: the serving role needs only
  `SELECT`, `INSERT`, `UPDATE` and `DELETE` on these tables, and `CONNECT` on the
  database is revoked from `PUBLIC`.
- **Options**: `host`, `port`, `user`, `password` (not public), `dbname`, `schema`,
  `tls`, `tls_ca`, `tls_cert`, `tls_key`, `pool`, `auto_migrate`. There is no `dsn`:
  it would be a second way to say everything, with an `sslmode` inside it that
  bypasses the default.
- **Migrations** follow the existing rules: append-only, one transaction each,
  recorded, refusing a newer schema. They run after ownership is taken, so two servers
  never race; only creating the ownership tables themselves comes before, and a server
  that loses that race retries. With `auto_migrate=false`, a pending migration is an
  error, and `storage migrate` under the owning role applies it. It bootstraps nothing
  and needs no storage key, so the migrating role never sees a credential.

The cost to measure is round trips. A check-in makes several reads per write, and each
now crosses a network; `store.Counts()` counts them. The `owner` check also locks one
hot row, which batching writes should amortize. Overlapping locks on that row and on
`orgs` also create multixacts, so their age is watched as well as latency. Results,
with the time from restart to ready at 10,000 and 50,000 nodes, are published before
the connector is recommended for a large fleet.

## Build sequence

Each phase ships alone, starts from a failing test, and passes
`make test && make lint`.

| # | Phase | Visible change |
| --- | --- | --- |
| 1 | Correctness in core: `ErrRetry`; unknown outcomes and failed batches (#397); judging freshness from the whole store, with the superuser and its key in one transaction | a failed write no longer leaves indexes stale; a store missing its keys refuses to start |
| 2 | SQLite ownership lock and write token; serving states, `/_live`, `--storage-wait`, bounded stop; Kubernetes and systemd examples | a second server on one database is refused; not reversible without a backup |
| 3 | Extract `connector`, move memory to its own package, export `ObjectViewer` | none |
| 4 | Contract shape: contexts, narrow `Tx`, mandatory `Ping`, `Held` and `Lost`; sorting, key limit and blob sharing in the facade; an exclusive gate per organization; limits on lookups and pings | over-long names are a 400 |
| 5 | `checked`, `RunFacade`, `RunShared`, adversarial cases | none |
| 6 | `Connector`, option validation, `--storage-opt`; old flags mapped onto it | new flags; a misplaced `--db` is an error |
| 7 | Encryption of `server_keys` and `passwords` | `--storage-key-file` |
| 8 | `storage` commands, `copy` among them; reopening after a loss; standby checks; metrics | new commands |
| 9 | PostgreSQL | `--storage postgres` |

Phases 1 and 2 improve the server as it is and are worth doing even if the rest never
happens. Phase 4 touches hot paths, so it lands with the fleet and check-in
benchmarks compared before and after. Phase 9 depends on all the others, and is
not announced until `storage copy` works in both directions.

Documentation changes with the phase that causes them: the README's storage section
and its claim that the SQLite driver is the only third-party dependency,
`DEPLOYMENT.md` on running one instance, `CLAUDE.md`'s backend differences, and a
guide to writing a connector.

## Alternatives considered

- **Several active servers.** `LISTEN/NOTIFY` or a change table could feed the
  indexes, but the feed lags, so a revoked member keeps access for the length of the
  lag, and the process-local locks would still need replacing. It is a separate
  design. Nothing here prevents it.
- **Capabilities** (`Capabilities().OrderedScan`), with core branching on them.
  Every caller would have to handle the weak case, and authorization would gain a new
  way to go wrong.
- **Ordering `Range` in the contract**, with an unordered fast path. This was the
  first draft's choice. It taxes the memory backend's scans and gives connectors two
  methods, for an order that `Org.Range` already tells callers not to expect.
- **Forbidding callers to keep `Range` slices.** Also in the first draft. Search
  keeps them, safely, on both backends.
- **`init` registration.** Familiar from `database/sql`, but it is global mutable
  state in exchange for not writing a list.
- **An epoch counter and an advisory lock for ownership.** An earlier revision of this
  design. Incrementing the epoch to settle an unknown write let a replaced server take
  the store back, a restored backup reused old epochs, and any role that could connect
  could hold the lock.
- **Connection strings as the configuration format.** Paths and passwords need URL
  escaping, and secrets cannot be told apart from the rest.
- **Not storing the superuser's private key at all**, as Chef Infra Server does not.
  Better in principle, but `--key-out` on a restart and the default webui key depend
  on it. Worth revisiting separately; encryption does not get in the way.

## Open questions

1. **Should `--storage-key-file` be required for connectors that are not local?** This
   proposes yes. It adds a secret that must be backed up apart from the database,
   because losing it means resetting the superuser's key and every password.
2. **Is 2,048 bytes the right key limit?** It fits PostgreSQL and MySQL. Existing
   stores should be checked for longer keys before it is enforced.
3. **Does `pgx` belong in the default binary?** Proposed yes, with a build tag to
   leave it out. It ends the single-driver claim in the README.
4. **How much does the per-write `owner` check cost?** If batching does not absorb it,
   the alternative needs the same guarantee, not a weaker one.
5. **Is rebuilding whenever the database restarts acceptable?** It costs index builds
   after each failover. Skipping it when the database's identity, timeline, token and
   renewal count all match would be faster, but could miss a restore made since the last
   renewal, so this design does not.
