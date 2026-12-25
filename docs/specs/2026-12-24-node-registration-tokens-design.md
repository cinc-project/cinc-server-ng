# Registration tokens for nodes

**Status:** proposed, ready to build
**Date:** 2026-12-24
**Companions:** [Inviting people](2026-12-24-inviting-people-design.md), which builds on this, and
[Post-quantum keys and signatures](2026-12-24-request-signing-design.md), which has the goal of all
three, and what a node does with its key afterwards.

A registration token lets one machine, or a bounded group of them, register itself with an
organization. It replaces the validator key, and the private keys that `cinc` and the web console
send to new nodes today.

**MUST**, **MUST NOT** and **SHOULD** are requirements, and each MUST has a test. Anything this
document does not allow is refused.

## Problem

There are three ways to add a node today, and each puts a secret where it need not be:

| How | Secret that travels | What it can do if stolen |
|---|---|---|
| By hand, or `knife bootstrap` with a validator | The organization's validator key | Register any number of clients, forever. It is the same on every node. |
| `cinc node bootstrap` | The node's private key, made on the workstation and sent over SSH or WinRM | Act as that node until the key is replaced. |
| The web console's script | The node's private key, inside a script that people paste, mail and save | The same. |

None of them suits machines that set themselves up, such as an autoscaling group: all that is left
there is to put the validator key in the image.

## Goals

- The node makes its own key, and the private half never leaves it.
- A leaked token is worth little: it expires, is used up, can be revoked, and says who made it.
- **Every new node gets a post-quantum key.**
- **Cinc Client and Chef Infra Client need no changes.** The token is used once, before the first
  run, and a small plugin signs with the new kind of key. With `--key-kind rsa` not even that is
  needed.
- One command for a person, one line to paste on a machine, one file for cloud-init.
- Everything that works today goes on working, on servers without HTTPS too: there, `cinc` and the
  console do what they do now.

## In short

```
operator                          server                             new machine
  | POST registration_tokens        |                                      |
  |-------------------------------->| stores a hash, scope, limits, creator |
  |<------- token, shown once ------|                                      |
  |                       token (cloud-init, SSH, paste)                   |
  |----------------------------------------------------------------------->|
  |                                 |                            makes key |
  |                                 |<- POST registrations ----------------|
  |                                 |   Bearer token, name, public key     |
  |                                 | one transaction: use the token, make |
  |                                 | client, ACL, group row, node, record |
  |                                 |----------------- 201 --------------->|
  |                                 |<== cinc-client, signed with key =====|
```

## Design

### 1. The token

```
cincreg1_<id>_<secret>
```

- `id` is 80 random bits and `secret` 256, from a CSPRNG, in lowercase base32 without padding: 16
  and 52 characters.
- The `id` is not secret. It names the token in lists, logs and the audit record.
- The server stores the SHA-384 of the secret, never the secret. A fast hash is right: 256 random
  bits cannot be guessed, so there is nothing for a slow one to slow down.
- It is compared in constant time. For an unknown `id`, a dummy is compared instead.
- The fixed prefix lets secret scanners find a token that was committed by mistake. The `1` in it is
  the version of the format. A server refuses a version it does not know, and never tries another.
- A token works on the server that made it and nowhere else, because only that one has the row.

**Why not a JWT?** A JWT is worth its complexity when the verifier cannot ask the issuer. Here they
are the same process, which has to write to its store for each registration anyway. A JWT would
cost:

- a signing key that could enroll machines into every organization, and that needs its own file,
  permissions, rotation and backup rules;
- a record of each token anyway: without one, a forged token looks like a real one, and a token can
  be neither listed nor revoked;
- the known JWT mistakes (algorithm confusion, header parameters, claim parsing), each with rules to
  write and test.

A stored random token needs only the record. kubeadm's [bootstrap
tokens](https://kubernetes.io/docs/reference/access-authn-authz/bootstrap-tokens/) have the same
shape: a public ID, a secret, an expiry.

### 2. What the server stores

A row in the organization's `registration_tokens` collection, under the `id`:

| Field | Meaning |
|---|---|
| `secret_sha384` | See above. |
| `node_name`, `name_prefix` or `client_id` | Exactly one. |
| `max_uses`, `uses` | `max_uses` is required with `name_prefix`, and 1 otherwise. |
| `expires_at` | Always set. |
| `revoked_at`, `revoked_by` | Set by a revocation. |
| `created_at`, `created_by` | The user, the name of the key that signed, and whether it was through the web console. |
| `chef_environment` and `run_list`, or `policy_name` and `policy_group`; perhaps `first_run_list` | What the node starts with (section 5). |

Tokens belong to an organization and are deleted with it, so one cannot outlive its organization and
work in a new one of the same name.

### 3. Three kinds

| | For one node | For a group | For a node that exists |
|---|---|---|---|
| Made with | `cinc node token create` | the same, with `--prefix` | `cinc node rejoin` |
| Scope | one exact name | names with a prefix, such as `web-` | one client, by its own id and not its name |
| Uses | 1 | `max_uses`, 1 to 10,000 | 1 |
| Lifetime, default | 1 hour | 24 hours | 1 hour |
| Lifetime, most | 24 hours | 7 days, or what `--registration-token-max-ttl` says | 24 hours |
| Who may make it | Create on `clients` and `nodes` | The same | Update on that client |

- **The third kind replaces all keys of the client** and leaves the rest: the node, its ACL, its
  run-list. It skips step 7 below for that client and no other. It MUST be refused for a client with
  the `validator` flag. The audit record says that it was this.
- A request over a limit is refused, not shortened. No setting allows a token without an expiry or
  without a limit on its uses.
- A prefix is at least 3 characters from the set that client names allow, and is compared literally.
  There are no wildcards or patterns to get wrong.
- The kind for one node is the default everywhere. Nothing makes a group token unless asked for a
  prefix.

### 4. Registering

```http
POST /organizations/acme/registrations
Authorization: Bearer cincreg1_…
Content-Type: application/json

{"name": "web-01", "public_key": "-----BEGIN PUBLIC KEY-----\n…", "proof": {…}}
```

The checks, in this order:

1. **Shape.** One `Authorization` header with a well-formed token: otherwise `401`. A request that
   is also signed is refused, not guessed at. A body over 32 KiB is `413`, and it is not read before
   the secret has matched.
2. **The token.** Look up the organization and the `id`, and compare the secret. Until the secret
   has matched, every failure is the same `401`, whether the organization, the `id` or the secret
   was wrong.
3. **Its standing.** Not expired, revoked or used up, and its creator may still make tokens (section
   6). These are `401` too, but each says what is wrong: whoever holds the secret may know, and the
   person debugging a node at 3 a.m. has to.
4. **The body.** Exactly `name`, `public_key` and `proof`; any other name, or one that is there
   twice, is `400`. So nobody can ask for `validator` or `admin`. The name follows the rules for
   client names. The key is of a kind that the token and the server allow. An RSA key has at least
   2048 bits. The new key is named `pq-1`, or `default` if it is RSA. **The `proof` MUST be right**,
   which shows that the machine has the private key ([2.0, "Proving a new
   key"](2026-12-24-signing-2.0-spec.md#proving-a-new-key)). Otherwise someone could register a key
   that belongs to another.
5. **Scope.** The name is the token's, or starts with its prefix: otherwise `403`. So is
   `<org>-validator`, always.
6. **A repeat.** If this very registration has been made already, answer as it was answered then ("A
   lost response", below).
7. **Nothing is replaced.** `409` if a client *or a node* of that name exists, or if a user of that
   name holds the key (`refuseSameNameKey`).
8. **Write**, in one transaction: count the use, create the client with its ACL and its row in the
   `clients` group, create the node with its ACL, and append the audit record.

The response is `201` with the names of the client and the node, the organization's URL, the token's
`id`, and its `first_run_list` if it has one. It holds no secret.

**A node that already exists is as important as a client.** Deleting a client leaves its node
behind. Without step 7, a group token could take over such a node, with everything that searches and
policies say about it.

**One transaction** means that a crash or a refusal cannot use up a token without making a client,
or make a client that no record explains. Inside it, the token's row, the client and the node are
read again, because it may run more than once.

**The creator's rights** are looked up before the transaction, in the group index that is kept in
memory. Looking them up inside would read every row of the `clients` group for each registration,
which is quadratic for a fleet. Instead, the organization's `membership` lock MUST be held for
reading from that check until the commit. Whatever takes a user's rights away through a group or the
organization holds the same lock for writing. The order of the locks is token, membership,
transaction.

**A lost response.** The audit record is what says that a registration was made. If it has one with
this token's `id`, this name and this key's fingerprint, and that client still exists with that key,
the answer is the same `201` and nothing is written. This is so for every kind of token, and is
looked at before `used up` in step 3 is. A token that has expired or been revoked, or whose creator
has lost their rights, gets its `401` here as well. The node still has its key, so a signed request
tells it whether it was registered.

**One code path.** The client MUST be created by the function that `POST
/organizations/{org}/clients` uses, taken out of `createActor`: the membership lock, leftover keys
and the ACL are handled there. As with a validator, nobody becomes the new client's creator, so
making a token does not give its creator a lasting hold on the nodes.

**No actor is not the same as every right.** These routes have no signature, so no actor in the
context, and there is code that takes that to mean that all is allowed: `dropRequestedPrivilege`
then keeps `"admin": true`, and `inviterAuthorized` accepts an empty inviter. So the shared function
MUST be told who it acts for ("enrolled by token …"), and MUST make the record from fields that it
knows by name, never from the request.

**The node belongs to the client.** Its ACL MUST be what it would be if the new client had created
it with `POST /nodes`: the container's, and full control for that client. The `clients` group may
only create and read nodes, so without this grant the first run could not save its node and would
fail with `403`.

**Many nodes at once.** The registrations of one token MUST be put in line with a lock per token
before the transaction starts. One server owns the store, so a lock in the process is enough.
Without it, the memory backend refused some of them: see "Will it scale?". If a transaction still
loses its race, the answer is `503` with `Retry-After`, never `500`.

**The kind of key** is `mldsa87`, or what the server asks for: see [Post-quantum keys and
signatures](2026-12-24-request-signing-design.md#1-the-kinds-of-key). Cinc Client 19.4.46 can sign
with it through the plugin that the script installs. If the client can't, because its OpenSSL is
older than 3.5, the script stops before it uses the token, and names the two ways on: a newer
client, or a token made with `--key-kind rsa`. It MUST NOT choose RSA by itself, because nobody
would notice. A node that uses chef-vault needs an RSA key for that as well, which the token has to
allow (`--with-vault-key`). The server keeps it for that alone: see ["What still needs
RSA"](2026-12-24-request-signing-design.md#7-people-and-what-still-needs-rsa).

### 5. What the node starts with

Every token MUST say what its nodes run, in one of two ways, and never both:

- `chef_environment` and `run_list`. Both are required, also when they are `_default` and empty, so
  that nobody gets those by forgetting. `cinc` fills them in, as `cinc node bootstrap` does.
- `policy_name` and `policy_group`.

The server writes it into the node it creates, so the first run has it already.

**Something for the first run only.** A token MAY also have a `first_run_list`, with either. It is
in the `201`, for the script to pass to `cinc-client -o`, and is not saved in the node. Cinc Client
does not save the node after such a run, so the script then does a normal run as well. That one
counts as the first check-in.

- **Who makes a token MUST be allowed to read what it names:** the policy and its group, or the
  environment, the roles and the cookbooks. A name that they may not read gets the same answer as
  one that does not exist.
- It is checked when the token is made, so that a typo is the operator's error at once, not that of
  200 machines later. A policy MUST exist in its group. An environment MUST exist.
- It is not checked again at registration.
- The node cannot choose: its request has no such fields.

**What this does not promise.** It is a starting point, not a lock. A node may change its own node
object, as on every Chef Infra Server. So don't let a node's environment or run-list decide which
secrets it can read.

### 6. Making, listing and revoking

| Operation | Endpoint, under `/organizations/{org}` |
|---|---|
| Make | `POST /registration_tokens` |
| List, or show one | `GET /registration_tokens`, `GET /registration_tokens/{id}` |
| Revoke one, or all | `DELETE /registration_tokens/{id}`, `DELETE /registration_tokens` |
| Register | `POST /registrations` |
| Read the audit record | `GET /registrations`, with `?token=<id>` and paging |

These paths have no `_cinc` in them, so that other servers can have them too. Chef Infra Server uses
none of them today. A server that has them lists `registration_tokens` in the `features` member of
its `X-Ops-Server-API-Version` header, next to
[`sign_versions`](2026-12-24-signing-2.0-spec.md#versions-and-how-each-side-says-what-it-can-do),
and `cinc` goes by that.

All but registering need a signed request from a **user** with create on both the `clients` and the
`nodes` containers, or, for `rejoin`, with update on that client. In the default policy that is the
organization's admins.

- **No client may do any of this**, whatever an ACL or its `validator` flag says. Otherwise a
  validator key could turn itself into tokens, and outlive its own removal. Asking `authorize` for
  create on `clients` is not enough: it lets a validator through before it looks at anything else,
  and with `--enforce-acls=false` it is not asked at all. So the handlers MUST refuse clients
  themselves, and the check in `classifyRequest` MUST do so before the validator's exception. It is
  tested with enforcement on and off.
- **The creator's rights are checked again at each registration.** Once they lose them, leave the
  organization or are deleted, their tokens stop working. Removing or deleting a user also revokes
  their tokens for good, so that inviting them back, or giving their name to someone else, does not
  revive them. Renaming a user renames them in their tokens. A superuser counts as allowed while
  they are one, read from the store each time, and need not be a member. With `--enforce-acls=false`
  a creator only has to exist, as for everything else there.
- **Reads are restricted too.** The server lets a read through that it does not know, so each route
  here MUST have a case in `classifyRequest`, and a test that a member without the rights gets
  `403`. `POST /registrations` is exempt from signing: exactly that method and that path, split with
  `PathSegments`. So are `GET` and `POST /join` and the one for key links, for [joining as a
  person](2026-12-24-inviting-people-design.md#3-joining), and no others. It is in `openWrites`,
  with the reason.
- The secret is in the response that makes the token, once, with `Cache-Control: no-store`. Listing
  and showing return neither it nor its hash.

### 7. The audit record

Each registration appends to the organization's `registrations` collection: time, name, fingerprint
of the key, token `id`, the token's creator, and the address that connected. Behind a proxy that is
the proxy's, because a forwarded address can be made up.

- It outlives the client and the token. Tokens and records are removed 90 days after they are last
  of use (`--registration-log-retention`), by the sweep that removes old sandboxes.
- `GET /registrations?token=<id>` answers the question after a leak: which machines came in with
  this?
- Refused registrations are not stored, so that nobody can fill the store. They go to the log with
  the token's `id` and the reason, and to the metric
  `cinc_server_ng_registrations_total{outcome="…"}`. An alert on `scope`, `conflict` or `used_up` is
  a good leak detector.
- No log line, error or metric MAY contain a secret or an `Authorization` header. Names that come
  from a request are written so that they can't forge another line, or control a terminal.

### 8. Transport

A token is only as safe as its connection. The server MUST refuse to make one, and say how to fix
it, unless one of these is so:

- it serves HTTPS itself (`--tls-cert`);
- `--external-url` starts with `https://`, for a server behind a proxy;
- it listens on a loopback address only.

The refusal is a `403` with `"code": "https_required"` next to `error`, so that a program can tell
it from missing rights. `cinc node bootstrap` and the console then do what they do today, and say
so. **They MUST NOT do that with a server that says it has tokens, or that they know a modern
address of:** sending a private key is never the answer to an error. `cinc` does the same when the
profile has `ssl_verify_mode :verify_none`, because a token must not go to a server that nobody
checked. `cinc node token create` has nothing to go back to: it prints the reason.

The server does not go by `X-Forwarded-Proto`, which anyone can send. The node checks the server
before it sends the token, by the pins that it was given, or the certificates for a server without a
modern address. The script never sends a token without one of them.

With `--no-auth`, these routes answer `404`: there is nothing to protect, and no code that is only
partly on.

### 9. The validator key

It keeps working. `--validator-registration=false` makes the server refuse, with `403` and a pointer
to tokens, every client created on the strength of the `validator` flag. Such a client can still
sign requests; it just cannot register others. `POST /organizations` still returns a validator key,
as `knife` expects.

Later, and announced: `cinc-server-ng setup` stops writing `<org>-validator.pem` unless asked, and
new installations from packages start with `--validator-registration=false`.

## How people use it

**One machine.** Nothing changes to look at. `cinc node bootstrap web01 …` makes a token for one
node, and sends that instead of a private key. On a server without tokens it gets a `404` and does
what it does today. If it fails or is interrupted, it revokes the token, and deletes the client and
the node if this token made them and the node has never finished a run. So it can simply be run
again.

**A machine you can't log in to.** `cinc node token create` prints a line to paste there, which is
all that machine needs. Nothing has to be installed on it first:

```
$ cinc node token create web-01 --run-list 'recipe[base]'
Run this on web-01, as a user who may use sudo. It works once, until 15:00:

    d=$(mktemp -d) && curl -fsSk --proto '=https' -o "$d/join.sh" https://chef.example.com/_cinc/join.sh &&
    echo '5d41…c592  '"$d/join.sh" | sha384sum -c - && printf %s 'cincreg1_…' | sudo sh "$d/join.sh" \
    https://chef.example.com:8443/organizations/myorg 'sha384//t0k…' 'sha384//Yf2…'
```

- The script installs Cinc Client and the plugin, makes the key, registers, writes `client.rb`, does
  the first run and sets up the timer. It says what it does at each step, and running it again goes
  on where it stopped.
- **The script is checked before it runs, by its own SHA-384.** That is why `-k` does no harm: it
  does not matter where the script comes from, only that it is this one. Neither a stolen
  certificate nor any CA is enough to change what runs as root. `cinc` takes the hash from the
  server over the connection that it has verified itself. On systems without `sha384sum`, such as
  macOS, the line has `shasum -a 384`; `--os` chooses.
- **The token goes to the modern address only**, and the script checks that against the two pins at
  the end of the line. The certificate needs no question and no copying. A server that has no modern
  address yet has its ordinary one there, with one pin, of its present certificate's key, and nodes
  then get an RSA key.
- **It is downloaded into a new folder that only this user can write to.** In `/tmp` itself another
  user could put a `join.sh` there first, and change it while `sudo` asks for a password. The script
  is one function that is called in its last line, so that half a script does nothing.
- The token goes in through a pipe. As an argument, every user of the machine could read it while
  Cinc Client is being installed. The script reads it first of all, and gives nothing else its
  input. It does stay in the shell's history, where it is used up.
- **What the script installs is checked.** It has the SHA-384 of the Cinc Client packages that this
  version of the server knows, and of the plugin, and MUST NOT run anything else as root.
  `--client-version` with another version needs its hash as well.
- `/_cinc/join.sh` is a fixed file in the server's binary, served without a signature. It has
  nothing from the request in it, such as the host's name: the shell would run it, and the hash
  would not fit. What it needs to know are its arguments, and it checks their form before it uses
  them.
- With `--legacy=false` there is no old address to get it from. Then `cinc node token create` prints
  the whole script, as for cloud-init.

**Cloud-init, Windows, or a server with a private CA behind a proxy:**

```sh
cinc node token create web-01 --run-list 'recipe[base]' --script linux > user-data.sh
```

This writes the same script with everything in it, the certificates too. The console's "paste a
script" becomes the line above, with a token where it has a private key today.

**A group:**

```sh
cinc node token create --prefix web- --max-uses 50 --ttl 24h \
  --policy-name web --policy-group prod --script linux > user-data.sh
```

All these machines get the same script, so it has to find each a name:

- By default that is the prefix and 10 random characters, such as `web-k3v9q2m7xt`. It cannot clash,
  and needs nothing from the cloud.
- `--name-from hostname` takes the host's name, for hosts whose names start with the prefix already.
  If one does not, the script stops and says so.
- The name and the key are saved before the first attempt, so that a second attempt is the same
  registration. For the same reason, don't make an image of a machine that has run the script.

Machines that are gone leave their client and node behind, as they do today. Registering does not
remove them: the hook that ends a machine should, or a job that deletes nodes that have not checked
in for long.

**After a leak:**

```sh
cinc node token list
cinc node token show <id>       # which machines it registered
cinc node token revoke <id>     # or --all
```

The part of the script that matters. It uses the Ruby that comes with Cinc Client, so it needs no
`openssl` and is the same on Linux and Windows. It keeps the token out of the process list and the
environment:

```ruby
key = CincModern.new_key(KEY_PATH)                           # ML-DSA-87, mode 0600, never over a file that is there
http = CincModern.connect(SERVER, pins: PINS)                # no CAs; refuses any key but these
body = { name: NODE_NAME, public_key: key.public_to_pem, proof: CincModern.proof(key, "register", ORG, NODE_NAME) }
http.post(PATH, JSON.generate(body), "Authorization" => "Bearer #{token}", "Content-Type" => "application/json")
```

`--script windows` writes PowerShell instead. On Windows the permissions of the folder protect the
key, which the script sets as `cinc node bootstrap` does. PowerShell can be set to log the scripts
it runs, and then the token is in that log: one more reason for tokens that are short-lived and for
one node. It keeps the key when the request fails, uses the same one when it is run again, and tries
again after `503` and network errors with growing, random waits.

### Autoscaling groups, honestly

A launch template lives for months and a group token for a week at most, so a token in the template
stops working. That is on purpose: user data can be read by every process on the machine, and by
anyone who may read the template. Pick one:

1. **A token per machine**, made by whatever starts it: Terraform, a lifecycle hook, a pipeline.
   Best.
2. **A group token in a secret store** (Secrets Manager, Vault), which a daily job replaces and the
   machine reads at boot with its cloud role. No secret in the template.
3. Later, **no token at all**: see "What comes next".

## Will ops be OK with it?

| Concern | Answer |
|---|---|
| New files, keys or services | None. No signing key to protect, rotate or back up. |
| Upgrade | Adds collections. Nothing to migrate. |
| Going back a version | An older server ignores the collections. Tokens don't work there; nodes do. |
| Restoring a backup | Tokens used since the backup can be used again, because their clients are gone too. `cinc-server-ng storage after-restore` revokes them all, with invitations and links. This belongs in `INSTALL.md`. |
| Copying a store (`storage copy`) | Tokens MUST NOT be copied, so that a staging copy does not accept production's, and the comparison after the copy (`compareOrg`) must leave them out too. The audit record is copied. |
| Memory storage | Tokens and clients are lost together at a restart, so nothing can be replayed. |
| Finding out why a node failed | The node gets the reason in the response, the log has it with the token's `id`, and `token show` has the rest. |
| Clocks | The server's clock alone decides expiry. A new machine's clock matters only for checking the certificate and for its signed requests, as today. |

## Will it scale?

Measured with a prototype of the transaction in section 4 (seven objects written, one of them read
first): 10,000 registrations, 64 at a time, on an Apple M4 Pro with its built-in SSD. Two runs of
each:

| | Registrations per second | Slowest 1% took over |
|---|---|---|
| SQLite, a token per node | 3,354 and 698 | 86 ms and 1.0 s |
| SQLite, one token for all | 3,061 and 3,431 | 111 ms and 88 ms |
| Memory, a token per node | about 80,000 | 3 ms |
| Memory, one token for all | about 46,000, **but 18 and 17 of 10,000 refused** | 7 ms |

- This is the store alone, without HTTP, TLS or building the ACLs. Even at the slowest figure,
  10,000 new machines take 15 seconds, and their first runs are far more work for the server than
  registering is.
- Storing each token costs little: 10,000 were made in about a second.
- The refusals on the memory backend are why section 4 requires a lock per token.
- Slice 2 MUST add this as a benchmark over HTTP, and `cmd/fleetsim` a mode that registers its
  fleet.

## Will it be hacked?

What an attacker gets, and what stops them:

| They have | They can | Limits |
|---|---|---|
| A token for one node, before it is used | Register that one name, with their key | An hour by default. The real machine's registration then fails with `401`, "already used", which is the alarm. |
| The same token, after | Nothing | Used up, unless an older backup is restored: see above. |
| A group token | Register machines with that prefix, and read what any node of the organization can | `max_uses`, expiry, revocation, the audit record, the metric |
| A node's private key | Be that node | The key never left it. Delete the client. |
| A copy of the database | No tokens: only hashes of 256 random bits | They do get what a database has always held. `--storage-key-file` encrypts the keys and password hashes in it. |
| Write access to the database | Everything | Out of scope, as for the rest of the server. |
| The account of an admin | Make tokens | The record names the account and its key. Removing the user ends their tokens. |
| The network between node and server | Nothing | TLS, checked by the node. |

**What stays a risk:** a node can read what the `clients` group can read, which by default is every
cookbook, role, environment, data bag and node of the organization. A stolen group token is a way to
become a node. So data bags with secrets should be encrypted, a prefix narrow, and `max_uses` close
to the real number. That is Chef's permission model, and tokens neither fix it nor make it worse.

## Security review

The risks that a review of this design against the code looked at, and how each is handled:

| Risk | Handled by |
|---|---|
| A node gets a kind of key that its client cannot sign with | The script tries it before it uses the token (4) |
| Someone registers a key that is not theirs | A proof with every new key (4) |
| A route without a signature is taken for one with every right | The code is told who it acts for (4) |
| A token gives its maker's nodes a policy that the maker may not read | Checked when it is made (5) |
| Another user of the machine changes the script before it runs as root | A folder of its own ("How people use it") |
| A false package is installed as root | Its hash is in the script |
| A machine-in-the-middle attaches the real certificate to their own | Only the server's own certificate counts |
| One stolen key enrolls machines everywhere, unnoticed | There is no key that makes tokens (1) |
| A node left behind by a deleted client is taken over | `409` for nodes as well as clients (4) |
| The first run cannot save its node | The node belongs to the client (4) |
| A token keeps working after its creator was removed or lost their rights | Checked at each use, under the `membership` lock (4, 6) |
| A validator key makes tokens, because `authorize` lets validators through | Users only, checked in the handler too (6) |
| Any member lists tokens, because the server allows reads it does not know | The routes must be classified (6) |
| A failure uses up a token without making a client | One transaction (4) |
| A token outlives its organization and works in a new one of the same name | It belongs to the organization (2) |
| A group token is used without limit | `max_uses` and an expiry are required (3) |
| Registrations fail when many nodes share a token | A lock per token (4) |
| A server behind a proxy, or without HTTPS, can't be used any more | `--external-url`, and `cinc` falls back to today's way (8) |
| Nobody can tell why a registration failed | The reason is given once the secret has matched (4) |
| A long-lived token sits in an image or a launch template | See "Autoscaling groups" |

## Building it

Each slice is one PR, with its tests first.

1. **Tokens.** Make, list, show, revoke; the classification of the routes; the TLS rule; removal by
   the sweep.
2. **Registering.** `createActor`'s client part as a shared function, then the endpoint, the lock,
   the audit record and the metric, and `/_cinc/join.sh`. The benchmark and the `fleetsim` mode.
3. **`cinc-api`**: `RegistrationTokens` and `Registrations`.
4. **`cinc-cli`**: `cinc node token create|list|show|revoke`, the line to paste, `--script`, and
   `cinc node bootstrap` with a token. Its tests on real machines cover both, on Linux and Windows.
5. **`cinc-console`**: its script with a token in place of the private key, and a page that lists
   tokens.
6. **`--validator-registration`**, and the guides. The defaults change in a later release.

Slices 1 and 2 are of use alone: the script needs nothing but the API. With tokens a node exists
before its first run. `cinc node bootstrap` takes a node that exists as one in use, and the console
will not discard its client then. Slices 4 and 5 MUST go by `ohai_time` for both.

The differential harness compares against a real Chef Infra Server, which has none of these routes.
They are tested here, not there.

### Tests that must exist

- **Every row** of the check order in section 4, and that what comes before the secret matches gives
  byte-identical answers.
- **End to end:** an unmodified `cinc-client` registers with the script and completes a run, on
  SQLite and on memory, and again with `--validator-registration=false`.
- **Takeover:** an existing client; a node without a client; `<org>-validator`; a user of the same
  name with the same key. All refused, and nothing changed.
- **Who may make tokens:** an admin may. A member, a node, a validator and a user of another
  organization may not, for each route.
- **Creator:** tokens stop when the creator is demoted, removed or deleted, and stay dead when they
  come back.
- **Races**, with `-race`: 100 registrations with one single-use token make one client; 200 with
  `max_uses` 50 make exactly 50; a revocation during a wave stops it; no `500`s on either backend.
- **Atomic:** a store error at each write leaves no client, no node, no record, and the token
  unused.
- **Lost response:** the same name and key gets `201` again and writes nothing, for a group token
  with uses left as well. With another key it is `401` for a used token and `409` for one with uses
  left. After a revocation it is `401`.
- **Cost:** the store reads for one registration do not grow with the number of clients
  (`store.Counts()`).
- **Without HTTPS:** `cinc node bootstrap` still works against a server on plain HTTP.
- **The line to paste** works on a clean machine of each supported system with nothing but `curl`.
  With one byte of the script changed it does not run. With another key of the server it stops
  before it sends the token.
- **Rejoin:** another client, a client that was deleted and made again under the name, a validator,
  and an admin who has lost the right since, are all refused. `/_cinc/join.sh` is the same bytes
  whatever the request says.
- **A body** with `admin`, `validator`, other spellings of these, or a name twice makes nothing.
- **The script** in half does nothing, does not run with a package whose hash is another, and can't
  be changed by another user of the machine.
- **Secrets:** no token secret in the store, the log, an error or a metric.
- **Same result as today:** the client, its ACL and its group row equal those that a validator's
  registration makes, and the node and its ACL those that the client's own first `POST /nodes`
  makes.

## What comes next

- **No token at all: cloud and workload identity.** The machine proves who it is with a signed
  statement from its platform, and a rule in the organization says what that may register. Google,
  Azure, Kubernetes and most CI systems issue OpenID Connect tokens that name the server they are
  for, so one implementation covers them. AWS needs its own: a signed `GetCallerIdentity` request
  rather than the instance identity document, which [can be stolen and
  reused](https://goteleport.com/docs/installation/agents/aws-ec2/). It would be another credential
  at `POST /registrations`, with the same checks after it. It needs its own document.
- **TPM attestation** for hardware, in the same place.

## Out of scope

- People and their computers: [Inviting people](2026-12-24-inviting-people-design.md).
- How requests are signed after registration: [Post-quantum keys and
  signatures](2026-12-24-request-signing-design.md).
- Limiting what a registered node can read or change.
- Registering a *new* machine under a name that is taken: an admin deletes the client and the node
  first. The *same* machine gets a new key with a token from `cinc node rejoin`: see ["Moving a
  node"](2026-12-24-request-signing-design.md#6-moving-a-node).
