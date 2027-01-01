# CLAUDE.md

cinc-server-ng is a drop-in replacement for **both** Chef Infra Server and chef-zero, written in Go. It speaks the real Chef Infra Server API and authenticates unmodified `chef-client`/`knife`/`cinc` clients via genuine Mixlib::Authentication signed requests. State lives behind a pluggable `store.Backend`: memory by default (the chef-zero role) or SQLite for durable state (`--storage sqlite --db <path>`). Fidelity to real Chef Infra Server behavior is the goal; Policyfiles/policy groups are first-class.

## Commands

`make help` documents every target. Most used: `make build`, `make test` (`go test ./... -race -cover`), `make lint` (golangci-lint; subsumes `make vet` and a gofmt check, and covers the conformance/differential build tags). Single test: `go test ./internal/api/ -run TestName -v` (most logic lives in `internal/api`).

What `make help` does not say: `make conformance` skips when knife is unusable unless `CINC_SERVER_NG_REQUIRE_CONFORMANCE=1` (CI and the make target set it), which turns that skip into a failure; and the differential harness is itself unit-tested without a real Chef Infra Server by comparing two cinc-server-ng instances, so `go test ./differential/` runs in the normal suite.

Flags: `make run ARGS="..."`, or `--help`. `--storage sqlite` requires `--db`; `--init` seeds the store and exits without serving. Dev database, test accounts, and cinc-console wiring live in `docs/DEVELOPMENT.md`.

Always run `make test && make lint` before committing. Development is strict TDD: write a failing test first.

## Architecture

Request flow and layering (each layer is a separate package; understanding the request path requires all of them):

```
cmd/cinc-server-ng (flag parsing)
  └─ server.New(Options)            server/        — bootstraps store+admin+orgs, wires middleware
       authMiddleware               server/auth.go — verifies Mixlib signature (skipped if DisableAuth),
         └─ withAPIVersion          internal/api   — stores the actor in ctx via api.WithActor
              └─ authzMiddleware     (api, only when EnforceACL) — org membership gate, then ACL/group enforcement
                   └─ withJSONErrors (api) — converts unrouted 404/405 to JSON
                        └─ mux       internal/api/api.go — http.ServeMux, one handler set per resource
```

- **`internal/store`** — the only state. `Store` holds a global space (collections `users`, `organizations`) plus per-org `Org`s. `Org.data` is `collection -> key -> raw JSON []byte` (e.g. `nodes`, `roles`, `acls`, `groups`, `association_users`); `Org.blobs` is `checksum -> bytes` (cookbook file store). Values are stored in the form a real Chef Infra Server stores them (`internal/chefjson`), so documents round-trip as they do through erchef. Methods: `Get/Put/Create/Update/Delete/Keys` (`Update` refuses a missing key, so a PUT racing a DELETE cannot bring the object back), `PutBlob/Blob/HasBlob/DeleteBlob` (not in a transaction: `Tx` has no blobs).
- **`internal/store/connector`** — the contract with a storage system, and all a connector (`internal/store/memory`, `internal/store/sqlite`) imports; `internal/store/all` lists them. What every connector would repeat is in the `store` facade instead: sorting, key limit, deadlines, `ErrRetry`, sharing blob reads. `backendtest.Run` holds each to the contract. See `docs/STORAGE-CONNECTORS.md`.
- **`internal/api`** — all HTTP handlers, one file per resource (`nodes`/generic in `object.go`, `cookbooks.go`, `databags.go`, `policies.go`, `acl.go`, `authz.go`, `association*.go`, `search.go`, `keys.go`, `server_endpoints.go`, …). `api.Handler()` builds the mux; `register<Resource>Routes` registers each.
- **`internal/chefjson`** — erchef's JSON form: client member order and repeated names kept (first wins on read), exact integers, floats kept as floats, jiffy's string escaping. Every handler that stores a client document goes through `Normalize`; read fields with `String`/`DecodeObject`, edit with `Parse`/`Object.Set`/`Marshal`. Decoding a stored document into `map[string]any` and re-encoding it loses all of that.
- **`internal/auth`** — Mixlib signed-header verification/signing (protocol 1.0/1.1/1.3), verified against the real gem.
- **`internal/search`** — in-process Solr-style query engine + Chef document flattener (no external search engine).
- **`internal/repo`** — loads an on-disk chef-repo (objects, data bags, cookbook dirs) into an org at startup. `internal/state` does so for a whole server, and `internal/seeded` records what they loaded.

## Conventions

- **Errors are always JSON.** Use `writeError(w, status, msg...)` → `{"error":[...]}`; never `http.Error`. Responses use `writeJSON` / `writeRaw` (`respond.go`). The `withJSONErrors` catch-all guarantees even unrouted 404/405 are JSON.
- **Every 5xx is one log line,** written by `RequestLog` (`request_log.go`) once the request is over. `writeError` and `WriteInternalError` keep the cause for it on the `causeWriter`, the outermost response writer, so a 5xx sent any other way must call `noteCause` (`noteNotReady` for a refusal that every request gets, which is rate-limited), and a new wrapper of `http.ResponseWriter` must have an `Unwrap` method, or the cause, the actor and the request ID are lost. Clip what the client chose (`ClipForLog`) and pass it as an attribute, never in the message; log `r.URL.Path`, never the query (file-store signatures). A line logged while serving a request carries `"request_id", RequestID(w)`.
- **A handler may panic and the server goes on** (`causeWriter.serve` answers 500), so release locks and transactions with `defer`.
- **Handler shape:** `org := a.org(w, r)` (writes 404 and returns nil if the org is missing); read path params with `r.PathValue(...)`; resolve the actor (when needed) from context.
- **Authorization gating is opt-in at the api/server layer** (the `EnforceACL` option / `authz_enforce.go`; the library zero value is permissive), but the standalone `cinc-server-ng` binary enforces by default (`--enforce-acls=false` to opt out; `--no-auth` implies off). When enforcing, object creation writes a per-object ACL (`writeCreatorACL`): the container's effective ACL, as erchef copies it, plus full control for the creator (unless the creator is a validator registering a client: erchef creates that one as the authz superuser) and, for a client, for the client itself (bifrost's rule) and a registered client joins the org's `clients` group (`addClientToOrgGroup`) which has create on the nodes container — mirroring real Chef so the standard chef-client bootstrap works. The bootstrap admin (`pivotal`) is a superuser. Don't assume enforcement in handlers.
- **API version negotiation** runs ahead of routing and, in the server, ahead of the signature check (`WithAPIVersion`, `server_endpoints.go`), as erchef's `service_available` does: a non-integer or out-of-range `X-Ops-Server-API-Version` is erchef's 406 `invalid-x-ops-server-api-version`, even unsigned. `/server_api_version` itself needs a signature; only `/_status` and `/_live` are unauthenticated.
- **Every failed authentication answers with one message.** In `authMiddleware`, any 401 that could depend on whether the named actor exists (unknown name, bad signature, only expired keys, a web-UI request naming no user or with a bad webui signature) goes through `authFailed`: erchef's "Failed to authenticate as '<name>'..." body, the real reason logged via `Options.Logger`. This deliberately differs from erchef, which says "Invalid signature" for a real actor and so lets anyone enumerate user and client names (`differential/known.go`). Don't add a distinguishing 401; 401s judged from headers alone (format, clock skew) keep their own text.
- **README prose uses no em dashes.** Use a colon, comma, or parentheses instead. (This applies to `README.md` only, not to code comments or other docs.)
- **Tests:** API-layer tests use `newTestAPI(t)` + `do(t, method, url, body)` (no auth, raw store). Server-layer tests use `startServer(t, Options{})` + `signed(t, srv, …)` (full middleware, real signatures). `newTestAPI` runs on `connector/checked`, which shuffles listings, rolls every transaction back once with `ErrRetry`, and reports a store call made from inside a `Range` callback. Note it does **not** seed default groups/ACLs — only `server.New`/`CreateOrganization` do.

The README status table is the authoritative feature map; package doc comments are accurate. Design specs live in `docs/specs/`.

## Authorization: the two fail-open surfaces

Enforcement can leak in two independent ways, and a change usually has to answer for both. Getting one right proves nothing about the other.

Ahead of both, `orgMembershipGate` refuses a user not associated with the org on every org route, classified or not (erchef's `authorized_by_org_membership_check`): clients and the superuser pass, and `principals`/`required_recipe` are exempt as in erchef. So the surfaces below leak only to org members and clients, and a stale ACL entry or group row naming an ex-member is inert only because of the gate.

1. **An unclassified route.** `classifyRequest` is an allowlist; a route it does not recognize is *permitted*. `refuseUnclassifiedWrite` closes this for mutating methods (declare a deliberate exception in `openWrites`, with a reason), but unclassified **reads** are still allowed through by design. A read route that should be restricted needs either a case in `classifyRequest` or its own check in the handler — and if you choose the handler, write the check, don't just note it in a comment.
2. **An object with no stored ACL.** `loadACL` falls back to `fallbackACL`. For an object in one of the org's containers that is the container's ACL as stored now (plus the client itself, for a client): what the object would have been created with, less a creator. The organization, containers and default groups fall back to erchef's org policy (`acl_policy.go`), and only global users still get `defaultACL()`, which gives the `users` group create/update/delete. Every create path must call `grantCreator` (or `grantCreatorIfNew` after `isNewObject`, for a handler that creates by writing a first version, revision or push) so the creator is recorded and the container's ACL is snapshotted as erchef does; a new container gets `grantContainerCreator` (its creator only, no parent ACL). Forgetting fails closed to the container's ACL without the creator, and tracks later container edits rather than snapshotting them. Objects that reach the store without a request (repo/state loaders, older versions, permissive runs) get theirs from `UpgradeObjectACLs` at startup under enforcement, which also rewrites clients still holding the pre-0.21.1 default ACL.

Other invariants that are easy to violate one half of:

- **ACLs are keyed `"<type>/<name>"` and store actors typed, as `users` and `clients` lists.** An ACL outlives its object unless the delete handler removes it explicitly. A client and a global user may share a name (as on Chef), so a check matches a name only in the list of the actor's own type (`aceNamesFor`); an untyped `actors` list in a stored entry grants nothing. Anything else that compares `actor.Name` (self-service, membership, invitations) must check `actor.IsClient` too. `resolveAuth` returns every same-named candidate, user first, and the actor is the one whose key verifies: user-first is what stops a client registered with a user's (public) key from capturing that user's requests. The reverse (a user renamed onto a client's name holding its key) is closed by refusing any key a same-named actor of the other kind already holds, on create, update, the keys API and rename (`samename_keys.go`); a new path that gives an actor a key or a name must call `refuseSameNameKey`. A web-UI request runs only as a user, never the same-named client.
- **Group membership is the union of the group document and the `group_members` rows.** The split is what keeps fleet bootstrap linear. Read it with `groupMembership()`, never from the document alone, and revoke both halves — dropping only the rows leaves a hand-authored or explicitly-written document still naming the actor.
- **Split request paths with `api.PathSegments(r.URL.EscapedPath())`, never `r.URL.Path`.** The mux matches the escaped path and unescapes each segment, so `/nodes/a%2Fb` is the node `a/b`; splitting the decoded path reads it as an unknown route, which classification then lets through.
- **What the client can draw out must not sit between a check and its use.** The auth layer reads the actor's keys only once the body is in, and a handler that waits after authorization, for slow work (key generation, hashing) or for a lock (`membership`, `policyWrites`, `versionWrites`), calls `a.stillAllowed` once it holds its locks. That checks the signer and runs `authorize` again on what is stored now; without it, a request held back or queued outlives the revocation of the key that signed it, the demotion of its sender (who could queue its own reinstatement), or the org it was judged against. It also settles whether a `createIn` write is a create or an update. `grantCreator` takes the membership lock, so a caller holding it uses `writeCreatorACL`.
- **No response is sent under a lock.** `bufferWrites` holds the answer to every mutating request until its handler has returned, because a client that reads nothing, or a little now and then, would otherwise keep the handler's lock (a response has no overall timeout, by design; `Options.SendTimeout` only ends one nobody has read from for minutes). A read that takes a lock must release it before writing.
- **Adding an actor to a group grants permission; removing the actor from the org must remove it from the groups.** `association_users` and group membership are read by different code (`orgMembershipGate`/`orgViewAllowed` vs `actorAllowed`); the gate hides stale group rows while the user is out, but re-inviting them brings the rows back into force.

## Derived indexes and the write stream

`searchIdx` and `groups` are patched from `store.Watch` observers, which run **synchronously on the goroutine performing the write**. So an observer must be cheap, must not write back into the store, and must be safe against the readers of whatever it mutates — a published index is not frozen, and the cache lock only guards *which* index is current, not the contents of one that is. A `searchIdx` build holds only its own index: writes that land meanwhile are left in `pending` and applied when it ends, and it reads documents one by one, because `Range` on the memory backend holds the store's lock while its callback runs. What a client chooses the size of is worked out before or between holds of the index's lock, never under it: `observe` flattens the document first, and `postingsView.match` compares values against a pattern with no lock held. `groupsGen` deliberately does not advance for `group_members` writes (that would restore the quadratic bootstrap), so a rebuild has to be serialized against the observer rather than relying on the generation.

A write error other than `ErrConflict`, `ErrNotFound` or `ErrOrgNotFound` does not mean nothing was stored: the store re-reads the key and reports what it holds, or, if it cannot, sends an event with `Reset` set. Every observer must handle `Reset` for each org it covers, the global space included, by discarding what it holds. `userNames` and `emailIndex` once ignored it for the global space.

## Seeds are loaded at every start

`--repo` and `--state` run on each `server.New`, on a durable store too. An object that grants access (user, password, member, client, group, organization) must go through `seeded.Record.Write`, which writes it once and records its name in the same transaction; a plain `Put` would bring back a credential or membership that was revoked over the API. A loader for a new kind of such an object must do the same.

## Ownership of the store

A server owns its store alone. `whileHeld` (`server/held.go`) answers 503 while `store.Held()` is false, on arrival and again before the response starts. SQLite owns with a lock file (keeps a second server out) and a random token that every write transaction checks (`Backend.begin`): any new write path in the connector must go through `coalesce` or `begin`, never straight to `b.db`. (`Erase` is the one exception: `VACUUM` cannot run in a transaction, and only rewrites what is committed.) `server.Runner` (what the binary uses) binds the port before opening the store and, when the store is lost, discards the whole `Server` and builds a new one, so nothing derived from a store may live in a package-level variable. A plain `server.New`/`Start` does not wait or recover.

Credentials (`server_keys`, `passwords`) are encrypted by `internal/store/sealed`, a `Backend` wrapped around the connector's when there is a storage key. A new collection that holds secrets must be added there (`isSealed`). The global collection `storage` holds the store's own notes (the sealed marker, an unfinished copy) and is not copied.

## Backend differences the default tests will not catch

Almost every test runs on the memory backend. These differ under `--storage sqlite`:

- **Exclusivity.** `TxExclusiveIn(org)` holds off that org's writes and every transaction; `TxExclusive` holds off everything, and is only for changes that reach across orgs (renaming a user, deleting an org).
- **Request contexts.** `a.org`/`a.global(r)` carry the request's context, which ends reads of a GET or HEAD whose client has gone. Never of a request that writes: hanging up would stop it halfway. What several requests share (an index build) uses `org.Detached()`.
- **`Range` slice identity.** The memory backend passes the stored slice; SQLite scans a fresh slice per row, per call. Anything caching on pointer identity silently never hits.
- **`Range` ordering.** SQLite is `ORDER BY key`; the memory backend is map iteration order. Sort if you depend on order.
- **`Tx` isolation.** SQLite is a real transaction that holds other writers back until it ends. The memory backend buffers a transaction's writes in an overlay (`memtx.go`) and applies them under the lock at commit, so rollback discards only its own writes; but other writers keep going while it is open, its reads see their commits (no snapshot), and the commit fails with `ErrRetry` if another writer changed (or created) an object the transaction writes after it read it. `Store.Tx` runs a transaction that got `ErrRetry` again, so its `fn` must be safe to run twice: derive every write from reads made through `tx`, and assign, never accumulate, captured variables. `ErrConflict` only ever means the name is taken.
- **Blob and object bytes are copies** on both, but only SQLite pays a real read per `Get` — read amplification shows up in `store.Counts()`.

When a change touches a store read path, ask what it does on both, and reach for `sqlite.Open(t.TempDir()+"/x.db")` in the test if the answer differs.

## Writing a test for an authorization change

Server-layer, with real signatures, is where authz behaviour is worth pinning:

```go
srv := startServer(t, Options{Orgs: []string{"acme"}, EnforceACL: true})
key := []byte(createUser(t, srv, `{"name":"mallory"}`))   // returns chef_key.private_key
code := statusOf(t, signedAs(t, "mallory", key, "GET", srv.URL()+"/users", ""))
```

`srv.ValidatorKey(org)` is the bootstrap key a node registers with — the right actor for "what can someone who only has a validator key do?". Always assert the **baseline denial** before the exploit, or a test can pass because the setup was wrong. `make test` runs `-race`; a race in a derived index only surfaces if the test drives writes and reads concurrently through the real handler.
