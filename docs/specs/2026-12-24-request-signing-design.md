# Post-quantum keys and signatures

**Status:** proposed, ready to build. SHA-256 for existing clients is done
**Date:** 2026-12-24
**Companions:** [Signing protocol 2.0](2026-12-24-signing-2.0-spec.md), the format, for anyone to implement.
[Registration tokens for nodes](2026-12-24-node-registration-tokens-design.md) and [Inviting
people](2026-12-24-inviting-people-design.md), which are how machines and people get the keys
described here.

**The goal of these documents: every machine and every person moves to a modern system for joining a
server and for talking to it.** Private keys are made where they are used, and are not sent. Every
new key is post-quantum. Everything that uses Chef's protocol today goes on working until its owner
turns it off.

**MUST**, **MUST NOT** and **SHOULD** are requirements, and each MUST has a test.

## Why now

RSA and elliptic curves fall to a large enough quantum computer. Those who buy this software have
dates:

| Who | What | By |
|---|---|---|
| US national security systems ([NSA, CNSA 2.0 FAQ 2.2](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF)) | ML-DSA-87 and ML-KEM-1024 in new acquisitions | 1 January 2027 |
| The same | What can't support them is phased out; then they are mandatory | End of 2030; end of 2031 |
| US federal high-value and high-impact systems ([Executive Order of June 2026](https://www.federalregister.gov/documents/2026/06/25/2026-12909/securing-the-nation-against-advanced-cryptographic-attacks)) | Post-quantum key establishment; signatures | End of 2030; end of 2031 |
| Every user of NIST's standards ([IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)) | RSA, ECDSA and EdDSA deprecated at every size; disallowed | After 2030; after 2035 |
| EU, high-risk uses ([roadmap](https://digital-strategy.ec.europa.eu/en/policies/post-quantum-cryptography)) | Moved to post-quantum | End of 2030 |
| Germany ([BSI TR-02102-1, 2026-01](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Publikationen/TechnischeRichtlinien/TR02102/BSI-TR-02102.pdf?__blob=publicationFile)) | Post-quantum signatures, as a rule only together with a classical one | 2035 at the latest |

**NSA and BSI want different things.** NSA wants ML-DSA-87 and does not ask for a second algorithm.
BSI recommends both together. So there are two kinds of key, and an operator can require either.

## What an attacker can do, and what stops it

In order of how much it would hurt:

| | The attack | Today | With this |
|---|---|---|---|
| 1 | **Pose as the server.** A node runs what the server sends as root | Take the certificate's key, or any one of the more than 100 CAs that Cinc Client trusts. Or a quantum computer | The node knows the server's own key, and accepts nothing else (section 5) |
| 2 | **Pose as an admin or a node** with a stolen key | Works until somebody replaces the key | Keys are made where they are used. The server shows which key added which, and replacing all of them is one command (section 6) |
| 3 | **Pose as an admin or a node** by working out the private key from the public one, which any user can read | Needs a quantum computer | Needs to break ML-DSA |
| 4 | **Record traffic now, and read it later**, with the secrets in it | Prevented for clients that support it, if the server ends TLS itself | Required on the modern endpoint, and measured |
| 5 | **Change, repeat or redirect a request** | The query string is not signed, a request can be repeated for 15 minutes, and it does not say which server it is for | All of it is signed, works once, and for one server |
| 6 | **Push a client back to the old system** | Not applicable | The modern endpoint does not have the old system (section 5) |

Number 4 is the only one that can happen before quantum computers exist. The signatures are about
being done before they do: a fleet takes years to move, and what moves last is on machines that
nobody logs in to.

**What stays out of reach of all this:** the server itself. Whoever controls it controls the nodes.
See "Out of scope" for what would change that.

## It can be built with what is there

Tested on 2026-12-24 and 25, with an unmodified Cinc Client 19.4.46:

- **A complete run with nothing but an ML-DSA-87 key**, in the format of signing 2.0, with a plugin
  of about 45 lines in `client.d`. A prototype in front of a cinc-server-ng checked every signature,
  and refused anything unsigned.
- **Strict trust in one server**, with 10 more lines. The client then refused an ordinary
  certificate from a CA that it otherwise trusts, one with the real certificate attached to it, and
  a key exchange that is not post-quantum. Without them it accepted the first of these. **That can't
  be had by settings:** Cinc Client always adds its own list of CAs.
- **ML-KEM-1024**, which it does not offer by itself. The plugin can turn it on.
- Go 1.27 and the client's OpenSSL 3.5.9 verified each other's ML-DSA signatures.

| One signature, on an Apple M4 Pro | Sign | Verify | Size |
|---|---|---|---|
| RSA-2048 | 0.8 ms | 0.02 ms | 256 bytes |
| RSA-3072 | 2.2 ms | 0.07 ms | 384 bytes |
| ML-DSA-87 | 0.4 ms | 0.15 to 0.22 ms | 4,627 bytes |
| ML-DSA-87 and ECDSA P-384 | | about 0.75 ms | 4,723 bytes |

## Design

### 1. The kinds of key

| Kind | Signs with | For |
|---|---|---|
| **`mldsa87`** | ML-DSA-87 | **The default for every new machine and person.** What NSA asks for |
| `mldsa87-p384` | ML-DSA-87 and ECDSA P-384, both | Those who follow BSI. An attacker has to break both |
| `rsa` | Mixlib, as today | Existing nodes, `knife`, chef-vault, other Chef tools |

- **The list is short on purpose.** There is no Ed25519, P-256 or RSA-PSS on its own: something new
  should not start with what is deprecated after 2030. There is no smaller ML-DSA either. It would
  save 1.8 KB a request, and add a choice that someone gets wrong.
- **Adding a kind later** takes a row in this table, code to check it, and a new value of
  `algorithm`. The store, tokens and invitations don't change. It is tested, with a kind that exists
  only in the tests.
- **The code that reads keys learns the new kinds before any can be stored.** Today `ParsePublicKey`
  takes the first PEM block and ignores the rest, `sameKey` says "different" about a key that it
  can't read, and an actor whose keys can't be read is treated as unknown. Each of these would fail
  open or in silence.
- **A key has a `use`:** `sign`, or `decrypt` for chef-vault (section 7). It can go from `sign` to
  `decrypt`, and never back. Every way of writing a key MUST keep `use`, the kind, and who added it:
  `putKey` makes the row anew from three fields today. `SigningKeys` MUST leave out the second kind,
  also where it falls back to the actor's own `public_key`.
- Each key records when it was added, by which key or token, and whether the server made it.

### 2. The signature

It is version 2.0 of Chef's signing protocol, and has [its own
document](2026-12-24-signing-2.0-spec.md), so that other servers and clients can have it too.

- What people know keeps working: `authentication_protocol_version '2.0'` in `client.rb`,
  `--min-sign-version 2.0`, and `2.0` in the metric and in the list of who signs with what.
- The server lists the versions that it accepts in the `X-Ops-Server-API-Version` header. That then
  differs from Chef Infra Server's, which goes into `differential/known.go`.
- **The authorities that it accepts** are, on the old address, those of `--external-url` and
  `--authority`, or else the names in its certificate. On the modern address they are the same names
  with that address's port, and nothing else. If there are none, 2.0 is off, and the startup log
  says why.
- `WithoutTrailingSlash` changes the path before authentication, and `r.URL` has lost the original
  spelling. The check MUST use `r.RequestURI`.

### 3. A request works once

- Nonces are in memory, because otherwise each read would be a write. One server owns a store, so
  there is nobody to share them with.
- **"The moment at which this server became the only one with the store" is when it got the store's
  lock, not when the process started.** A server that stands by binds its port early, and may wait
  for hours.
- A server that stops in good order writes its nonces to the store, and the next one reads and
  deletes them. So an ordinary restart or upgrade refuses nothing. After a crash, clients sign again
  and go on.
- The time that it never goes back behind is kept in the store too. It is written every 30 seconds,
  and set a minute ahead.
- **A clock that jumps ahead for a moment must not lock everybody out.** If the wall clock moves by
  more than 5 minutes against the monotonic one, the mark is not written, and the log says so. A
  server that finds a mark far ahead of its clock does not start, and names `cinc-server-ng storage
  reset-clock`, which waits until everything that was signed before has expired.

### 4. The web console

The console signs for the person who is logged in, so its key is worth as much as all of theirs
together.

- It gets a `mldsa87` key of its own, and signs as `service:webui`. Once that key is set, the old
  way of the web UI is refused for everyone. **Until then, moving people to new keys does not
  protect them from the loss of the console's RSA key.** The startup log says so.
- The limits of today's web UI requests stay as they are.
- Server and console SHOULD be on one machine or on a private network, and the key SHOULD be
  replaced each year: `cinc-server-ng webui-key rotate`.

### 5. The modern endpoint

`--modern-addr` opens a second address, by default port 8443, on which **only** this is spoken:

| | |
|---|---|
| TLS | 1.3, with a post-quantum key exchange: X25519MLKEM768, SecP384r1MLKEM1024 or MLKEM1024 |
| Certificate | An ML-DSA-87 key |
| Signatures | 2.0 |
| Without a signature | Registering and joining with a token, the links to cookbook files, `/_status` and `/_live` |

The existing address stays as it is, for everything that is there today.

**Why a second address, and not both on one?**

- **There is nothing to be pushed back to.** A node that has moved knows this address only.
- **Nobody is locked out by it.** A client says that it understands ML-DSA certificates, but not
  whether it trusts this one. In a test, a Go program that understood them, and knew only the old
  certificate, failed as soon as the server had both. With an address of its own, only those who
  were sent there see it.
- **It is moved to, and back from, one node at a time.**
- **It is simple to check:** one small list, and everything else refused.

**The server's key is pinned.** What a client knows about the server is the SHA-384 of its public
key, and always of two: the one in use, and the next. It gets them with its token, its invitation,
or its move.

- The plugin and `cinc` MUST accept a connection to this address only if the server's own
  certificate has one of these keys. The list of CAs MUST NOT be used for it, and other certificates
  that the server sends count for nothing. This is checked in the handshake, before anything is
  sent. **It applies to this address only.** Downloads from elsewhere are checked as they are today.
- **The date and name in the certificate are not a reason to refuse,** as with an SSH host key: the
  key is the proof. So a forgotten renewal can't cut off a whole fleet at once.
- **The next key** is made with the first, and its private half is kept offline: `cinc-server-ng
  modern-key init` writes it to a file and says to take it away. After a theft, `modern-key rotate`
  puts it to use, makes another, and clients learn that one with their next run. They need no visit.
- **Only the next key can change the pins.** If the current one could, its thief would send the
  nodes pins of their own, and shut the real server out for good. So:
  - A client takes a new next key only over a connection to a server that has the *present* next
    key. That is, after a rotation.
  - When it sees the next key for the first time, it forgets the old one, and writes that down
    before it does anything else.
  - `rotate` revokes all open tokens, invitations and links, because their lines have the old key in
    them.
  - **If the offline key is lost as well, the nodes have to join again.** The documentation says so
    where it says to take it away.
- An organization with a private CA that issues ML-DSA certificates can pin that CA instead. Then
  the certificate MUST be verified against it by signature, name and date.
- **A proxy can't end TLS for this address,** because it would need the key. It has to pass the
  connection through. If there is no way around it, `--modern-tls=external` says that something else
  sees to this table, the startup log repeats it, and the profiles of section 8 refuse it.

**Everything that a node gets comes this way.** A pinned connection is worth nothing if the recipes
come over another one:

- Every URL in an answer on this address MUST be one of this address. Today the links to cookbook
  files have the host of `--external-url`, if that is set, and so the old one.
- The plugin MUST refuse a link to a cookbook file, or a redirect, to anywhere else.
- It MUST compare each file with the checksum in the manifest *after* it was downloaded. Cinc Client
  does that only before, to see whether it has the file already.

**What it is not good for:** browsers, `knife`, and `curl` on most systems. They use the old
address.

**On the old address,** `cinc_server_ng_tls_connections_total{group}` counts connections by key
exchange. A test MUST hold the present order of preference in place.

### 6. Moving a node

The plugin does it, if the operator has put it there and turned it on. **It changes no file that a
cookbook manages:** its key is `client.pq.pem` beside `client.pem`, and what it knows about the
server is in `modern.json`. `client.rb` and `client_key` stay as they are.

1. **Look first.** Is OpenSSL new enough? Is the clock right within 30 seconds? Can it reach the
   modern address, with a key that is pinned? Is the client's key in the Windows certificate store,
   which Cinc Client manages itself? If anything is wrong, it does nothing, and says so in the log
   and to the server.
2. Take a lock. Make the new key, and write it completely before it is used: another file, `fsync`,
   rename.
3. Add it, with a request that is signed with the old key and has a proof for the new one.
4. Sign a request with it to the modern address. From then on use that address and that key.
5. **The server marks the old key as replaced.** It works for 14 more days, on the old address only,
   and then the server removes it. Any use in that time is logged as a warning, and counted. **It
   can only be used to do what a node does in a run.** To add, change or delete a key, or to change
   a client or user, is a `409` with the code `key_replaced`. Otherwise a thief could use those days
   to undo the move.

It runs while `client.d` is loaded, in the parent process, so that a client that runs as a service
does not go on with what it read earlier.

**Why not delete the old key at once?** Because there would be no way back. A server restored from
yesterday's backup would not know the new key, and a machine restored from an old image would have
only the old one. Cinc Client is also what one would repair them with.

**If a stranger has the old key too:** they could add a key of their own before the node does, and
stay when the old one is gone. So:

- With every run, the plugin asks for the list of the node's keys. If there is one that it did not
  make, or its own was already replaced, it says so loudly and moves no further. The server's list
  shows every client with more keys than it should have.
- **Self-service is for keys that were made on the node.** Where the key was sent there, by an
  earlier `cinc node bootstrap` or the console's script, the way is a token: `cinc node rejoin`.

**`cinc node rejoin web-01`** makes a token that is good once, for an hour, for this one *existing*
client. Registering with it removes all its keys and sets the new one, and keeps the node, its ACL
and its history. It is the third kind in [the tokens'
document](2026-12-24-node-registration-tokens-design.md#3-three-kinds). It is also the answer for a
restored machine, for a lost key, and for a clone:

**Clones.** Machines that were copied from one image share a key today, and nobody notices. The
first of them to move would cut off the others. The second one gets that `409`, stops, and says that
it is a copy. It needs a name and a token of its own.

**The operator** sees all this in the list that shows who still signs with SHA-1 today: the kind of
key, who is ready, who has moved, who was stopped and why.

**The plugin** is a bridge. The same code is proposed to Cinc Client, and the plugin steps aside for
a client that has it.

- It changes the client's code while it runs, so it MUST know the versions that it was tested with.
  With another it checks itself against the server before it does anything else.
- It comes as a package, signed like the others, and is installed by the join script or a cookbook.
  Without it, a client with only a new key stops with a clear error. It does not sign in the old
  way.
- It MUST set the connection up before it is opened, for every connection to the server: Cinc Client
  keeps some open. It MUST sign every attempt, turn off `Net::HTTP`'s own repeats, and give no
  signature to another host.

**Going back a version.** An older server does not know the new keys, and would treat their owners
as unknown. So the first new key raises the version of the store, and an older binary refuses to
start on it.

### 7. People, and what still needs RSA

**People** run `cinc user key upgrade`. It does the same as the steps above, for their profile.

- **`knife`** and other Chef tools need RSA, and use the old address. `cinc join --with-knife` makes
  such a key as well, under a name of its own.
- **chef-vault** encrypts *to* a node's RSA key, and looks for the key named `default` first. So
  that name stays with the RSA key, which is why a 2.0 key can't have it. When a node that uses a
  vault has moved, the server keeps its RSA key with the use `decrypt`: it is handed out, and never
  accepted for a signature. On the node it stays where it was, in `client_key`, where chef-vault
  reads it. What is in such a vault is not post-quantum safe. The plugin MUST look for chef-vault,
  and keep the key if in doubt.

**The server's own keys.** The superuser's key and those of the validators are RSA today, made at
the first start.

- `setup`, the first start and `storage reset-credentials` MUST make keys of the kind that the
  server is set to. Otherwise the way out of an emergency would make a key that is refused.
- **The server MUST NOT start if no superuser key could sign a request.**
- `create_key` has the server make a private key and send it. It works for RSA as before, and
  `--create-key=false` turns it off. `POST /organizations` then makes no validator.

### 8. Turning the old system off

`--legacy=false` closes the old address to everything but `/_status`, and with it every version of
Mixlib. **Before that, `cinc-server-ng modern check`** says who and what would stop working:
clients, people, the console, the superuser, validators. It ends with an error if there is anything.

| Stage | New keys | Old clients |
|---|---|---|
| First release with it | RSA, unless asked for | Work |
| After the outside review | `mldsa87`. If a client can't, the command stops and names `--key-kind rsa` | Work |
| Once the plugin has been out for a while | The same | Work, with a warning each day that says how many are left |
| A major version, before the end of 2030 | The same | Refused, unless `--legacy` is set |

**Profiles** are for those who have to comply. They set the modern endpoint, and need
`--legacy=false`:

| | `cnsa2` | `bsi` |
|---|---|---|
| Keys | `mldsa87` | `mldsa87-p384` |
| Key exchange | MLKEM1024 | X25519MLKEM768 or SecP384r1MLKEM1024 |
| Encryption | AES-256 | AES-256 |
| Build | With Go's FIPS 140-3 module | Any |

- A server that can't keep to its profile MUST NOT start, and says what is missing.
- Cinc Client offers neither MLKEM1024 nor SecP384r1MLKEM1024 by itself. The plugin MUST turn them
  on, and the list above shows which clients have offered them, before `cnsa2` can be used.
- **FIPS 140-3:** Go's module v1.26.0 has ML-DSA and [a certificate,
  #5581](https://go.dev/doc/security/fips140). There SHOULD be a build with it, `GOFIPS140=v1.26.0`.
  The client's OpenSSL is Cinc Client's side of this, and has to be checked before anyone claims it
  for a node.

**A profile is a set of settings, not a certification.** It also MUST NOT be offered under these
names before this table is done, because the signatures are only one of the places with cryptography
in them:

| Where | Now | For `cnsa2` |
|---|---|---|
| Tokens, invitations, pins | New here | SHA-384 for everyone |
| Storage key, and what it encrypts | HKDF with SHA-256; AES-256 | HKDF with SHA-384, by a new version of the format |
| Passwords | PBKDF2 with SHA-256 | With SHA-512, at the next login. Or none: passwords are for the console only |
| Links to cookbook files | HMAC with SHA-256 | HMAC with SHA-384 |
| Cookbook files are named by their MD5 | Chef's format | Stays, and is written down as an exception. It names files; that they are the right ones comes from TLS |
| The server's certificate for BSI | ML-DSA alone | There is no certificate with both kinds of key yet. Written down as an exception in `bsi` |
| Packages of the server, `cinc` and the plugin | Their present signatures | Open. BSI asks for post-quantum signatures on updates above all |

## When something goes wrong

Each of these is a page in the documentation before the feature is on by default, and is tried out
once:

| What happened | What to do |
|---|---|
| **The server's key was stolen** | `modern-key rotate`. Clients accept the next key already. Whoever had it could give the nodes orders, so treat them as taken over |
| **An admin's key was stolen** | `cinc user key link <name> --replace`, which ends everything that the thief could have left behind. Then the list of what this key added: other keys, tokens, invitations |
| **Everything has to be replaced** | `cinc-server-ng keys expire --before <time>`, and tokens to rejoin |
| **A backup was restored** | `cinc-server-ng storage after-restore`. It revokes all tokens, invitations and links, because used ones are good again, and marks keys that were deleted since as doubtful if the log is there |
| **A flaw in ML-DSA or in its code** | `--key-kinds` takes a kind out of use at once. RSA keys that are not removed yet work again on the old address, or those who want to be ready for this use `mldsa87-p384`, which does not fall with it. Then a new kind, and tokens to rejoin |

## Operations that this needs

- **`--no-auth` with stored data is a startup error** unless `--insecure` is there too. A server
  that asked for signatures yesterday must not come up open today because a line fell out of a unit
  file. With memory storage, as in containers and CI, it only warns.
- **Keys that are about to expire are visible:** the gauge
  `cinc_server_ng_keys_expiring{within="7d|30d"}`, and a warning in the log each day that names
  them.
- **Replacing a key is one command:** `cinc client key rotate`, and `cinc user key rotate`, with the
  steps of section 6.
- **Moving old clients to SHA-256** is done: cinc-cli 0.34.1 and cinc-console 0.19.2 set it on new
  nodes, and cinc-server-ng
  [v0.29.0](https://github.com/cinc-project/cinc-server-ng/releases/tag/v0.29.0) shows who is left
  and can refuse them. See ["Moving clients to
  SHA-256"](../DEPLOYMENT.md#moving-clients-to-sha-256). It is a good step for a fleet that can't
  move to new keys yet, and none that has to come first.

## People and CI

There is deliberately no endpoint that gives a bearer token for a password. It would let anyone try
passwords, for a token that works for whoever holds it. People at a terminal have a key of their
own, and in the browser they log in to the console. CI has a user with a key that expires; the
better answer is the job's own OpenID Connect identity, which is the same work as for cloud
machines: see "What comes next" in the nodes' document.

## Four questions

**Will ops be OK with it?** Nothing changes for a server that is only updated: the new address is
off until it is asked for, and the store stays readable for older versions until the first new key.
A fleet moves by installing a package. It can be stopped at any point, and for 14 days a node can go
back.

**Will it scale?** 10,000 nodes that check in every 30 minutes with 30 requests each are 170
requests a second: 2.5 to 4% of one core for signatures, 13% with pairs, and 5 MB of nonces at most.
On the wire it is about 1 MB a second more, and 12 KB for each new connection. After a crash all
clients sign again, over the 30 seconds or so in which they retry.

**Will it be hacked?** See the tables here and in the 2.0 document. The code is small and strict on
purpose, and it gets an outside review before any default changes.

**Is it easy to use?** Nobody has to know any of this. New nodes and people get the right key, and
existing ones move with one package or one command.

## Security review

The risks that reviews of this design against the code looked at, and how each is handled:

| Risk | Handled by |
|---|---|
| Any CA in the client's list can vouch for a false server | Pins, in code, and no CAs for this address (5) |
| The real certificate is attached to a false one, and the pin is "found" | Only the server's own certificate counts (5) |
| The pinned certificate expires, and the fleet is cut off | The key is the proof, not the date (5) |
| The server's TLS key is stolen | A second pinned key, kept offline, and the only one that can change the pins (5) |
| Cookbook files come over a connection that is not pinned | Only from the modern address, and checked after the download (5) |
| A clock that jumps locks everybody out | The mark is not written, and can be set back (3) |
| A signed request is passed on to another server | The server's own name is signed, and compared with its settings (2.0) |
| A request is repeated after a failover, or when a clock was set back | Counted from when the store was taken, and a time that is never gone back behind (3) |
| Strangers fill the table of nonces, or make the server hash big bodies | The credential, the key and the signature come first (2.0) |
| One half of a pair is lost when a key is read | The kind is stored, and a key is read whole (1, 2.0) |
| An RSA key that is kept for chef-vault signs requests | Its `use`, which can't be changed (1) |
| The console's old RSA key can pose as people who have moved | Refused once the new one is set (4) |
| A thief of an old key makes themself permanent | The list of keys, who added them, and `rejoin` for keys that travelled (6) |
| A restored server or machine can't check in any more | 14 days, and `rejoin` (6) |
| One of several clones moves, and cuts off the rest | The others are told (6) |
| An older binary treats moved nodes as unknown | It does not start (6) |
| The superuser is locked out by the settings meant to protect it | Checked at the start (7) |
| Someone registers or adds another's public key | A proof, for every way in which a key gets in (2.0) |
| The header that names a person is added to someone else's request | It must be signed, and only the console's key may (2.0) |
| The time it takes, or the answer, says who exists | A stand-in of the kind that was claimed (2.0) |
| A node with a wrong clock can't check in | It is looked at before the move, and the refusal has a code of its own |
| Weak random numbers on a new machine | Keys come from OpenSSL or Go, never from the script. Signing is the "hedged" kind |

## Building it

Each slice is one PR in one repository, with its tests first. **Nothing here is on by default until
slice 8.**

1. **Keys:** the new kinds can be read, compared and stored, with `use` and who added them; the
   version of the store.
2. **Signatures:** checking them, with authorities, nonces, codes, and the lists. **The test vectors
   come with this one.**
3. **The modern endpoint**, its keys, and `modern check`.
4. **`cinc-api` and `cinc`:** pins, signing, and `cinc user key upgrade`. **People can move.**
5. **The plugin**, tested on its own with new nodes. Then moving existing ones, `rejoin`, and the 14
   days. The same as a proposal to Cinc Client. **Nodes can move.**
6. **The console.**
7. **The outside review**, of 1 to 6 and of the 2.0 document. What it finds is fixed.
8. **The defaults change**, tokens and invitations first.
9. **Pairs, the rest of the cryptography, the FIPS build, and then the profiles.**

Tokens and invitations can be built before any of this, with RSA: only the kind of key differs.
`--no-auth`, the warnings about keys, `rotate` and `after-restore` depend on none of it.

### Tests that must exist

- **The whole way:** a real Cinc Client with only a new key, on Linux and Windows, as a service and
  from a timer: register, run, retry after a `503` and after a timeout, follow a redirect, and
  download cookbooks. The same for `cinc`, on macOS too.
- **Cookbook files** come from the modern address with `--external-url` set to the old one; a link
  or redirect to another, and a file with another checksum, are refused.
- **A thief of the server's present key** can't change the pins of a client, before or after a
  rotation.
- **A false server** is refused by both, and gets not one byte of a request: a valid certificate
  from a trusted CA; the real certificate attached to another; the old certificate; a key exchange
  that is not post-quantum. Rotating to the next key works without touching the clients.
- **Other people's code:** the vectors of the 2.0 document, of RFC 9421 and of C2SP; signatures made
  by OpenSSL checked by Go, and the other way around.
- **Everything in the 2.0 document that is refused**, one test each. A request for one server that
  is sent to another. The same request twice, at once and one after the other, over a restart, a
  crash, a failover after hours of standing by, and a clock that was set back.
- **Strangers:** the memory and the time that unsigned and wrongly signed requests cost do not grow
  with the body, and are the same for names that exist and names that don't.
- **Keys:** one block of a pair missing, a third, text around them; a `decrypt` key that signs; a
  changed `use`; the bodies with `public_key` in them twice.
- **Moving:** stopped at each step; two at once; as a service; a clone; a thief who was first; a
  restored server and a restored machine, each within the 14 days and after them; a node with
  chef-vault can still open it.
- **`--legacy=false`** with each thing that would stop working is refused by `modern check`. An
  older binary on a newer store does not start.
- **Everything that passes today passes unchanged:** the golden vectors,
  `server/webui_impersonation_test.go`, `server/bootstrap_e2e_test.go`, `make conformance` and the
  comparison with Chef Infra Server.
- **Fuzzing** of the parsers for the new headers and keys.

## Out of scope

- A replacement for chef-vault.
- **Signing cookbooks and policies by their authors**, so that not even the server could change
  them. It is the most useful next step: it is the only thing that helps if the server itself is
  taken over. The keys here are what it would use.
- Hardware keys. Few can do ML-DSA yet; when they can, only the client changes.
- Single sign-on, which belongs to the web console.
