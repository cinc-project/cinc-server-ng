# Deploying cinc-server-ng: TLS and load balancers

This covers running the standalone binary where real clients reach it over
HTTPS: serving TLS directly, putting it behind a reverse proxy or load
balancer, and stopping it without dropping requests.

To install the `.deb` or `.rpm` package, which sets up a systemd service with
HTTPS already on, start with [INSTALL.md](INSTALL.md).

## Topologies

| topology | TLS terminates at | cinc-server-ng flags |
|---|---|---|
| Direct | cinc-server-ng | `--tls-cert`, `--tls-key` |
| Reverse proxy / L7 load balancer (nginx, Caddy, HAProxy, AWS ALB, GCP HTTPS LB) | the proxy | none required; `--external-url` if the proxy rewrites `Host` |
| L7 load balancer, re-encrypting to the backend | the proxy, then again at cinc-server-ng | `--tls-cert`, `--tls-key`, and as above |
| L4 / TCP passthrough (AWS NLB, HAProxy `mode tcp`) | cinc-server-ng | `--tls-cert`, `--tls-key` |

### Run one active instance

Put **one** active cinc-server-ng behind a load balancer, never several. State
lives in the process (the memory backend) or in a local SQLite file, and the
search index and group-membership index are built in memory and updated as
that process writes. A second instance on the same SQLite file would not see the
first one's writes in its search results or authorization decisions, so it is
refused: a server owns its database while it runs, by a lock on `<database>.lock`
beside it. Leave that file alone; it holds nothing, and deleting it while a
server runs lets a second one in. Use the load balancer for TLS, a stable
address, health checking and draining.

A server that finds the database in use answers everything with `503` and tries
again until it is free, for `--storage-wait` (two minutes by default), and then
exits. So a restart that overlaps the old process sorts itself out.

**For a standby** on the same host, start a second server with
`--storage-wait forever`. It takes over within seconds of the first one's end,
however that ended, having read everything that one wrote. Point the load balancer
at both; `/_status` is `200` only on the one that is serving. Leave
`--shutdown-delay` at `0` here, since the standby cannot serve until the first
server has stopped.

**Standbys on another host** need a filesystem with locks that work between hosts.
Many network filesystems have none, and SQLite itself is unsafe on those. There,
start the standby only once the primary is known to have stopped. If a second
server does start, it takes the database over, and the first one notices at its
next write or within a few seconds, and answers `503` until the second one has
been stopped.

**Versions before this one take no lock.** On the first upgrade to a version that
does, make sure the old process has stopped before the new one starts.

## Serving TLS directly

```sh
cinc-server-ng --addr 0.0.0.0:443 \
  --tls-cert /etc/cinc/server.crt --tls-key /etc/cinc/server.key \
  --storage sqlite --db /var/lib/cinc/cinc.db
```

- `--tls-cert` is a PEM certificate, optionally followed by its intermediates
  (a full chain, as ACME clients write it). `--tls-key` is the matching PEM
  private key (RSA, ECDSA or Ed25519). Set both or neither.
- Both are read at startup, so a missing or mismatched pair fails immediately,
  not at a client's first handshake.
- TLS 1.2 is the minimum version by default. HTTP/2 is negotiated
  automatically for clients that offer it.
- TLS 1.3 connections use the hybrid post-quantum key exchange
  (X25519MLKEM768) with any client that offers it, so recorded traffic stays
  safe from later decryption by a quantum computer. TLS 1.2 has no such
  exchange. `--tls-min-version 1.3` (or `CINC_SERVER_NG_TLS_MIN_VERSION=1.3`)
  refuses TLS 1.2, so no connection falls back to classical key exchange.
  Current chef-client, knife and cinc releases all speak TLS 1.3; check older
  clients and any monitoring probes before turning it on.
- Plain HTTP sent to the TLS port gets a `400`. There is no HTTP-to-HTTPS
  redirect: Chef clients are configured with a `chef_server_url`, not
  redirected to one.
- In containers, `CINC_SERVER_NG_TLS_CERT` and `CINC_SERVER_NG_TLS_KEY` set the
  same options.

**Renewing the certificate.** Replace the files, then send the process
`SIGHUP`. Connections opened after that get the new certificate; existing ones
keep the old one until they close. If the new files cannot be loaded (for
example a renewal caught half-written), the error is logged and the previous
certificate stays in service. This matters most on the memory backend, where a
restart loses all state. A certbot deploy hook:

```sh
certbot renew --deploy-hook 'pkill -HUP -x cinc-server-ng'
```

On Kubernetes, a mounted Secret is updated in place but nothing sends a
signal; use a reloader sidecar that signals the process (with
`shareProcessNamespace: true`), or terminate TLS at the ingress instead.

**Clients.** Point `chef_server_url` at `https://`. For a certificate from a
private CA, put the CA certificate in the client's `trusted_certs` directory. If
the certificate is self-signed, `cinc config create` offers to trust it.

## Behind a reverse proxy or load balancer

Four things matter here.

### 1. The returned URLs must name the public address

Chef responses contain absolute URLs: node and role URIs, search results,
sandbox URIs, and the pre-signed cookbook `file_store` URLs a chef-client
downloads cookbook files from. By default cinc-server-ng builds them from the
request, as Chef Infra Server does:

- the host comes from the `Host` header, so the proxy must pass the client's
  `Host` through unchanged;
- the scheme is `https` when the connection to cinc-server-ng is TLS, or when
  the proxy sends `X-Forwarded-Proto: https`. Only the values `http` and
  `https` are honoured, and in a chain of proxies the first entry wins.

When the proxy cannot do that (it rewrites `Host` to the backend's address,
or terminates TLS without sending `X-Forwarded-Proto`), set the public address
explicitly. This corresponds to erchef's `base_resource_url`:

```sh
cinc-server-ng --external-url https://chef.example.com
```

It must be `scheme://host[:port]` only. A path such as
`https://example.com/chef` is refused (see point 2 for why).

### 2. Don't change the request path or body

Every request is signed with Mixlib::Authentication, and the signature
covers the HTTP method, the **path**, a hash of the **body**, the timestamp
and the user ID. It does not cover the host, scheme or port, so terminating TLS
and changing the address are safe. A proxy that strips a path prefix
(`location /chef/ { proxy_pass http://backend/; }`) or modifies the body breaks
every signature. Serve the API at the root of its own host name.

The proxy must also forward the `X-Ops-*` request headers unmodified. Some
WAFs and API gateways strip unfamiliar headers. Requests are rejected once
their timestamp is more than 15 minutes from the server clock, so keep the
server's clock synchronized.

### 3. Health checks and draining

- Health check: `GET /_status`. No authentication. Returns `200` with
  `{"status":"pong",...}` when serving, `500` with `{"status":"fail",...}` when
  the store does not answer a ping within 400 ms (for example a closed or
  unreadable SQLite database), and `503` with `{"status":"draining"}` while
  shutting down. The body has Chef Infra Server's shape: `upstreams` reports
  `chef_sql` (the store backend), `chef_solr` (the in-process search index) and
  `oc_chef_authz` (in-process authorization) as `pong` or `fail`; `keygen` is
  all zeros, since keys are generated per request rather than from a
  pre-generated pool; `indexing.mode` is `inline`, since writes update the
  search index before the request returns.
- `/_status` also answers `503` while the server is not serving yet or not
  sure that it owns its store, with the state as its `status`: `starting`,
  `standby` (another process is using the store) or `suspended`. API requests get
  a `503` too, which Chef clients retry for a minute or more. The port is bound
  before the store is opened, so wait for `/_status`, not for the port, before
  using a server or its `--key-out` file.
- `GET /_live` answers `200` in every one of those states, for as long as the process can answer at all.
  Use it where a failure means a restart (a Kubernetes liveness probe), and
  `/_status` where it means no traffic. Restarting a standby, or a server whose
  storage is out, only makes the wait longer.
- `GET /_stats` has `cinc_server_ng_serving` and `cinc_server_ng_store_held`
  (each `0` or `1`), `cinc_server_ng_store_losses_total` and
  `cinc_server_ng_store_unknown_outcomes_total`. Alert when no instance is
  serving for a minute, and on any increase of the last two.
- `--shutdown-delay` (default `0`): on `SIGTERM` or `SIGINT`, the server first
  drains. `/_status` starts failing so the load balancer takes it out of
  rotation, every other request is still served, and each connection is closed
  after its current response so clients reconnect through the load balancer.
  Set it longer than the time your load balancer takes to mark a backend
  unhealthy (health-check interval × unhealthy threshold). A second signal
  skips the rest of the delay.
- `--shutdown-timeout` (default `30s`): after the delay, how long in-flight
  requests (for example a slow cookbook upload) get to finish before their
  connections are cut. If any are cut, the process exits non-zero.
- On Kubernetes, set `terminationGracePeriodSeconds` above
  `shutdown-delay + shutdown-timeout`, and see [Kubernetes](#kubernetes).

### 4. Timeouts and body sizes

- cinc-server-ng closes idle kept-alive connections after **2 minutes**. Keep
  the load balancer's idle timeout below that (the AWS ALB default of 60 s is
  fine). If it is longer, the server can close a connection just as the load
  balancer reuses it, which shows up as sporadic 502s.
- The server allows 10 s to receive request headers and sets no overall
  request timeout, so large cookbook transfers on slow links complete. Don't
  set a short overall timeout on the proxy either.
- Request bodies are on a clock, `--body-timeout` (default `2m`). An API body
  is read before its signature is checked, so it must arrive whole within that
  time, or the connection is closed; a full 2,000,000-byte body needs about
  130 kbit/s. A cookbook file upload has no overall limit and is closed only
  after it sends nothing for that long, like nginx's `client_body_timeout`.
  A negative value turns this off.
- A response has no overall limit either. It is ended, with its connection, only
  once the client has taken nothing at all of it for `--send-timeout` (default
  `2m`), like nginx's `send_timeout`, so a slow download of a large cookbook
  file completes. A negative value turns this off.
- `--max-connections` (default `0`, no limit) caps the client connections held
  open at once; more wait in the listen backlog until one closes. If you set
  it, leave room for your fleet's concurrent chef-client runs plus the load
  balancer's kept-alive connections, and keep it below the process's open file
  limit.
- API request bodies are capped at 2,000,000 bytes (`--max-request-size`) and
  cookbook files at 250 MiB (`--max-file-size`), Chef Infra Server's defaults;
  larger ones get `413`. Set the proxy's limit to at least the file cap. nginx
  defaults to 1 MiB, which rejects ordinary cookbook uploads with `413`.

### nginx

```nginx
upstream cinc {
    server 127.0.0.1:8889;
    keepalive 32;
}

server {
    listen 443 ssl;
    http2 on;
    server_name chef.example.com;

    ssl_certificate     /etc/letsencrypt/live/chef.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/chef.example.com/privkey.pem;

    client_max_body_size 250m;

    location / {
        proxy_pass http://cinc;            # no trailing slash: keep the path as signed
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Request-Id $request_id;   # one ID in both logs
        proxy_read_timeout 300s;
        proxy_request_buffering off;       # stream cookbook uploads
    }
}
```

Run cinc-server-ng with its default `--addr 127.0.0.1:8889`, so only the proxy
can reach it. A client that could connect to it directly would bypass the
proxy and could set `X-Forwarded-Proto` itself.

### Caddy

Caddy passes `Host` through and sets `X-Forwarded-Proto` by default, and
obtains and renews the certificate itself:

```caddy
chef.example.com {
    request_body {
        max_size 250MiB
    }
    reverse_proxy 127.0.0.1:8889
}
```

### AWS

- **ALB** (TLS at the ALB): an HTTP target group on port 8889, health check
  path `/_status`, success code `200`. The ALB preserves `Host` and sets
  `X-Forwarded-Proto`, so no extra flags are needed. Set the target group's
  deregistration delay to at least `--shutdown-delay`.
- **NLB** with a TCP listener (TLS at cinc-server-ng): run with `--tls-cert`
  and `--tls-key`; health check over HTTPS to `/_status`. A TLS listener on the
  NLB terminates there instead, which behaves like the ALB case but without
  `X-Forwarded-Proto`, so set `--external-url`.

## Logs

The server logs to standard error, and prints its startup banner to standard
output. `--log-level` (`debug`, `info`, `warn`, `error`) and `--log-format`
(`text`, `json`) control the log; `CINC_SERVER_NG_LOG_LEVEL` and
`CINC_SERVER_NG_LOG_FORMAT` are their variables. The banner, and the error of a
server that cannot start, are plain text in either format.

**Failed requests.** Each request answered with a `5xx` is one line:

| Field | |
| --- | --- |
| `method`, `path`, `status`, `duration_ms` | The request. The path is logged without its query, which can hold the signature of a cookbook file's URL. |
| `error` | The cause. The client is told only `internal service error`. |
| `actor`, `actor_type` | The user or client whose signature was verified. Until one is, `claimed_actor` is the name that the request gives. |
| `route` | The route, as in the metric `cinc_server_ng_http_server_errors_total{route}`. |
| `request_id` | See below. |
| `remote_request_id` | The ID of the chef-client run, which chef-client prints at log level `debug` as `request_id`. |
| `stack` | For a bug in the server that made a request panic. |

A `500` is logged at `error` and a `503` at `warn`. While the server refuses every
request (see [Health checks and draining](#3-health-checks-and-draining)), or its
health check fails, that is a `warn` at most once a minute and otherwise `debug`:
watch `cinc_server_ng_http_requests_total{outcome="5xx"}` for how many there are.
A request whose client hung up first is logged at `debug`, unless it was a write,
which the server carries on with.

**Request IDs.** Every answer has an `X-Request-Id`, and so has every line logged
about that request. A proxy can choose it by sending the header, as the nginx
example above does; an ID longer than 128 characters, or with characters other
than letters, digits and `-_.:+/=`, is replaced.

**Access log.** `--access-log` (`CINC_SERVER_NG_ACCESS_LOG=true`) logs every other
request too, with the same fields, at level `info`. The server sends itself a few
requests when it starts, which have the request ID `prewarm`.

**Storage.** A write that SQLite fails is logged once, as `sqlite write failed`,
with its `operation`, its `error`, `waited_ms` (how long it waited for its turn to
write) and `took_ms` (how long it then ran). `SQLITE_BUSY` means that another
process, such as a backup, held the database's write lock. With group commit,
`batch` is how many writes shared the commit. The requests that failed because of
it have their own lines.

Request bodies, `Authorization` headers, keys and passwords are never logged, and
long values are cut short.

## Moving clients to SHA-256

Cinc Client, Chef Infra Client and `knife` sign their requests with SHA-1 (versions
1.0 and 1.1 of the signing protocol) unless told otherwise. All current releases can
use SHA-256 (version 1.3), with this line in `client.rb`, or in `config.rb` for
`knife`:

```ruby
authentication_protocol_version '1.3'
```

`cinc` and cinc-console always sign with 1.3, and nodes set up by `cinc node
bootstrap` (cinc-cli 0.34.1 or later) or the console's script (0.19.2 or later) have
the line. To move the others and then refuse SHA-1:

1. Add the line to `client.rb` on each node, with a cookbook for instance.
2. See who is left. This lists every client of the organization and every user in it,
   with the version each last used, for anyone who may list both:

   ```sh
   knife raw /_cinc/signing
   ```

   ```json
   {
     "since": "2026-12-24T09:00:00Z",
     "clients": [
       {"name": "db01"},
       {"name": "web01", "version": "1.3", "last_signed": "2026-12-24T10:30:12Z", "last_sha1": "2026-12-24T09:30:07Z"}
     ],
     "users": []
   }
   ```

   `last_sha1` is when it last signed with SHA-1. `db01`, with only a name, has not
   been heard from since the server started, at `since`: it may still use SHA-1. The
   list is kept in memory, so give each node time to check in after a restart.
   `cinc_server_ng_signed_requests_total{version}` on `/_stats` counts requests by
   version for the whole server, the superuser's included.
3. When nobody uses SHA-1, start the server with `--min-sign-version 1.3` (or
   `CINC_SERVER_NG_MIN_SIGN_VERSION=1.3`). Anything older gets a `401` that names the
   line to add, and an entry in the server's log. The default, `1.0`, refuses nothing.

Do this one server at a time, and check `knife` and any scripts of your own as well as
the nodes. If something was missed, remove the setting and restart.

## Running cinc-console against it

[cinc-console](https://github.com/cinc-project/cinc-console) signs every
request with a **webui key** and names the logged-in user
(`X-Ops-Request-Source: web`). The server checks the signature against its
webui public key, then applies that user's ACLs. Whoever holds the webui
private key can act as any user, the superuser included.

### Give the console its own key

The Linux packages do this for you on a new installation: the first start
generates a pair in `/etc/cinc-server-ng/webui`, and the service passes the
public half as `--webui-key`. A `--webui-key` in `CINC_SERVER_NG_OPTS` wins over
it. A server that already had a database when it was upgraded gets no such key,
since its console may be signing with `pivotal`'s; see
[INSTALL.md](INSTALL.md#7-add-the-web-console-optional). The rest of this section
is for servers run any other way.

Without `--webui-key`, the webui key **is** the bootstrap admin key. That's convenient in
development ([DEVELOPMENT.md](DEVELOPMENT.md#connecting-cinc-console)), but it
hands `pivotal`'s private key to the console. In production, generate a
dedicated pair and give the server only the public half:

```sh
openssl genrsa -traditional -out webui_priv.pem 2048
openssl rsa -in webui_priv.pem -pubout -out webui_pub.pem

cinc-server-ng --storage sqlite --db /data/cinc.db \
  --webui-key /data/webui_pub.pem
```

- `--webui-key` accepts a public key (`PUBLIC KEY` or `RSA PUBLIC KEY`) as
  well as a private key, so `webui_priv.pem` never has to be on the server.
  The startup banner names the key in use
  (`webui impersonation: enabled (key: ...)`).
- Give `webui_priv.pem` to the console (`CINC_WEBUI_KEY_FILE`) and to nothing
  else.
- The admin key and the webui key rotate independently. To rotate the webui
  key, generate a new pair, replace both files, and restart both processes.

Without `--webui-key`, the webui key is whichever keys `pivotal` can sign
with at the moment of each request: its unexpired keys, as
`GET /users/pivotal/keys` lists them, and only while `pivotal` is the
superuser. Rotating `pivotal`'s key through the keys API therefore rotates
the webui key too: the old key stops working for the console at once, and
the console must be given the new private key. A key cannot be changed or
deleted by a request it signed, as on Chef Infra Server, so add the new key
first and sign the removal of the old one with it.

`--key-out` writes the private key the server bootstrapped `pivotal` with,
the only one it holds. Once `pivotal` has replaced, deleted or let that key
expire, `--key-out` leaves the file as it is and prints a warning rather
than write a key that no longer authenticates; keep the new key yourself.

### Create a user to log in as

The console logs users in with a password, which it checks with
`POST /authenticate_user`. A fresh server has only `pivotal`, which has a key
but no password. The simplest fix is to have the server create the first
admin at startup:

```sh
cinc-server-ng --storage sqlite --db /data/cinc.db --orgs myorg \
  --webui-key /data/webui_pub.pem --key-out /data/pivotal.pem \
  --bootstrap-user alice --bootstrap-password-file /run/secrets/alice
```

`alice` is created with that password, joins the global `server-admins` group
(so she can create users and organizations) and becomes a member and admin of
every `--orgs` org. The password comes from the file (one trailing newline is
dropped) or from `CINC_SERVER_NG_BOOTSTRAP_PASSWORD`; there is no password
flag. Set `--bootstrap-email` for a real address (the default is
`alice@localhost.localdomain`). On every later start the user is left as it is,
so a password changed through the console or `cinc user password` survives a
restart; only the memberships are re-applied. `--key-out` is still how you get
`pivotal`'s key.

Or create users by hand, as `pivotal`, with
[cinc-cli](https://github.com/cinc-project/cinc-cli) (or the equivalent `knife`
commands):

```sh
cinc user create alice --email alice@example.com \
  --first-name Alice --last-name Smith --password '...' --key-file alice.pem
cinc org member add alice            # joins the org's "users" group: read access
cinc group member add admins alice   # optional: full control of the org
```

`--key-file` saves the user's own API key, so the same account also works from
the command line. Users change their password with `cinc user password <name>`.

Point the console at the server root, without `/organizations/<org>`
(`CINC_SERVER_URL=https://chef.example.com`). If the console goes through the
same proxy as other clients, the notes above about `Host` and
`X-Forwarded-Proto` apply unchanged.

## Docker

```sh
docker run -p 443:8889 \
  -v /etc/cinc/tls:/tls:ro -v cinc-data:/data \
  -e CINC_SERVER_NG_TLS_CERT=/tls/server.crt \
  -e CINC_SERVER_NG_TLS_KEY=/tls/server.key \
  ghcr.io/cinc-project/cinc-server-ng:latest \
  --addr 0.0.0.0:8889 --storage sqlite --db /data/cinc.db --shutdown-delay 15s
```

The image's `HEALTHCHECK` (`cinc-server-ng healthcheck`) probes over TLS
whenever `CINC_SERVER_NG_TLS_CERT` is set, so configuring TLS through the
environment keeps the health check working. If you pass `--tls-cert` on the
command line instead, override the check with
`--health-cmd "/cinc-server-ng healthcheck --tls"`. The TLS probe does not
verify the certificate: it dials loopback, which the certificate does not name,
and it sends nothing and trusts nothing beyond the status code. Send `SIGHUP`
after renewing with `docker kill --signal HUP <container>`.

### Docker Compose, hardened

The binary writes only to the SQLite database (and `--key-out`, if set), so
the container runs with a read-only root filesystem, no capabilities and no
privilege escalation. The volume is its only writable path.

```yaml
services:
  cinc-server-ng:
    # Pin a release, ideally by digest: ghcr.io/cinc-project/cinc-server-ng:<version>@sha256:<digest>
    image: ghcr.io/cinc-project/cinc-server-ng:<version>
    restart: unless-stopped
    user: "65532:65532"        # the image's nonroot user, set explicitly
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    command:
      - --addr=0.0.0.0:8889
      - --storage=sqlite
      - --db=/data/cinc.db
      - --orgs=acme
      - --key-out=/data/pivotal.pem
      - --shutdown-delay=5s
    environment:
      # Set in .env next to this file (or your secret store), not inline.
      CINC_SERVER_NG_STATS_PASSWORD: ${CINC_STATS_PASSWORD:?set CINC_STATS_PASSWORD}
    ports:
      - "127.0.0.1:8889:8889"  # loopback: a TLS proxy on the host fronts it
    volumes:
      - cinc-data:/data

volumes:
  cinc-data:
```

- **The volume must be writable by UID 65532.** A new named volume takes its
  ownership from the image's `/data`, so it works as is. For a bind mount,
  create the directory first and `chown 65532:65532` it; mode `0700` keeps
  other host users out of the database and keys.
- **Bind to loopback, or to an internal network,** when a proxy terminates TLS
  in front of the server, for the reasons given under "Behind a reverse proxy
  or load balancer". To serve TLS from the container itself, add the
  `CINC_SERVER_NG_TLS_*` settings shown above and publish the port on the
  public interface instead.
- **One replica.** Don't scale this service (see "Run one active instance").
- The image's `HEALTHCHECK` applies unchanged. It asks whether the process is
  alive, so `docker compose ps` shows `healthy` for a server that is still
  waiting for its database as well. For whether it is serving, ask `/_status`.

## Kubernetes

Use one replica in a `StatefulSet`, which stops the old pod before it starts the
new one. A default `Deployment` starts the new pod first and waits for it to be
ready, which it cannot be while the old one has the database; if you use one,
set `strategy: {type: Recreate}`. Don't add a `PodDisruptionBudget` with
`minAvailable: 1`: with a single replica it blocks every node drain.

```yaml
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: cinc-server-ng
spec:
  serviceName: cinc-server-ng
  replicas: 1
  selector:
    matchLabels: {app: cinc-server-ng}
  template:
    metadata:
      labels: {app: cinc-server-ng}
    spec:
      terminationGracePeriodSeconds: 45  # above --shutdown-timeout (30s)
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        fsGroup: 65532
      containers:
        - name: cinc-server-ng
          image: ghcr.io/cinc-project/cinc-server-ng:latest  # pin a version
          args: ["--addr", "0.0.0.0:8889", "--storage", "sqlite", "--db", "/data/cinc.db",
                 "--storage-wait", "forever", "--key-out", "/data/admin.pem"]
          ports:
            - {name: http, containerPort: 8889}
          readinessProbe:
            httpGet: {path: /_status, port: http}
            periodSeconds: 5
          livenessProbe:
            httpGet: {path: /_live, port: http}
            periodSeconds: 10
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: {drop: [ALL]}
          volumeMounts:
            - {name: data, mountPath: /data}
  volumeClaimTemplates:
    - metadata:
        name: data
      spec:
        accessModes: [ReadWriteOncePod]
        resources: {requests: {storage: 10Gi}}
```

## What TLS costs

See [`benchmarks/v0.17.0-tls.md`](benchmarks/v0.17.0-tls.md). In short: on a
kept-alive connection, which is how chef-client and load balancers talk to the
server, the cost is small. A full handshake on every request is what's
expensive, so make sure clients and the load balancer reuse connections.
