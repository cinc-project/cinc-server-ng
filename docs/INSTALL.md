# Installing cinc-server-ng on Linux

This takes you from a fresh Debian, Ubuntu or Red Hat family machine to a
running server with an organization, a user and a first node. The packages are
tested on Debian 12 and 13, Ubuntu 22.04 and 24.04, and Rocky Linux 8, 9 and 10.

You need a machine for the server with port 443 free, and a workstation with
the [`cinc` command line](https://github.com/cinc-project/cinc-cli), v0.32.0 or
later, a single binary from its [releases
page](https://github.com/cinc-project/cinc-cli/releases). Nodes and the
workstation must be able to resolve the server's host name; `chef.example.com` stands for it below. Set that name on the server
before starting it for the first time (`sudo hostnamectl set-hostname
chef.example.com`), because the generated certificate is made out to it.

## 1. Install the package

Pick a version from the
[releases page](https://github.com/cinc-project/cinc-server-ng/releases). On an
ARM machine, use `arm64` in place of `amd64`.

**Debian and Ubuntu**

```sh
VERSION=v<version>
BASE=https://github.com/cinc-project/cinc-server-ng/releases/download/$VERSION
curl -fLO "$BASE/cinc-server-ng_${VERSION}_linux_amd64.deb"
curl -fLO "$BASE/SHA256SUMS"
sha256sum -c --ignore-missing SHA256SUMS
sudo apt install "./cinc-server-ng_${VERSION}_linux_amd64.deb"
```

**Red Hat Enterprise Linux, Rocky, Alma, Fedora**

```sh
VERSION=v<version>
BASE=https://github.com/cinc-project/cinc-server-ng/releases/download/$VERSION
curl -fLO "$BASE/cinc-server-ng_${VERSION}_linux_amd64.rpm"
curl -fLO "$BASE/SHA256SUMS"
sha256sum -c --ignore-missing SHA256SUMS
sudo dnf install "./cinc-server-ng_${VERSION}_linux_amd64.rpm"
```

The packages are not GPG-signed; the checksum is what verifies the download.

## 2. Start the server

```sh
sudo systemctl enable --now cinc-server-ng
systemctl status cinc-server-ng
```

The server now answers on `https://chef.example.com`. The first start generates
a self-signed certificate and the key of the superuser, `pivotal`.

If a firewall is running, open the port: `sudo ufw allow 443/tcp`, or
`sudo firewall-cmd --permanent --add-service=https && sudo firewall-cmd --reload`.

## 3. Connect the cinc command line

The workstation needs the admin key. Only root can read it on the server, so
make a copy you can fetch, and print the certificate's fingerprint while you
are there:

```sh
# On the server
sudo install -m 0600 -o "$USER" /etc/cinc-server-ng/keys/pivotal.pem ~/pivotal.pem
sudo openssl x509 -noout -fingerprint -sha256 -in /etc/cinc-server-ng/tls/server.crt
```

```sh
# On the workstation
mkdir -p ~/.cinc
scp chef.example.com:pivotal.pem ~/.cinc/pivotal.pem
ssh chef.example.com rm pivotal.pem
```

`pivotal` has full control of the server, so treat its key like a root password.

Create a profile. The organization in the URL is the one you create next:

```sh
cinc config create \
  --server-url https://chef.example.com/organizations/myorg \
  --client-name pivotal --client-key ~/.cinc/pivotal.pem
```

The server's certificate is self-signed, so `cinc` shows you its fingerprint and
asks whether to trust it. Answer `y` only if it is the one the server printed: a
different one means something is intercepting the connection. With a certificate
from a public CA there is no question.

```sh
cinc org list
```

An empty list means you are connected: a new server has no organizations.

## 4. Create an organization and a user

```sh
cinc org create myorg "My Organization" --filename myorg-validator.pem
cinc user create alice --email alice@example.com --key-file ~/.cinc/alice.pem
cinc org member add alice
cinc group member add admins alice
```

`cinc user create` asks for a password. The last command makes `alice` an admin
of the organization; leave it out for an ordinary member.
`myorg-validator.pem` lets new nodes register themselves, and the server does
not show it again, so keep it safe.

For everyday work, switch the profile to `alice`:

```sh
cinc config create \
  --server-url https://chef.example.com/organizations/myorg \
  --client-name alice --client-key ~/.cinc/alice.pem
```

## 5. Add a node

From the workstation, over SSH:

```sh
cinc node bootstrap node1.example.com --ssh-user <user> --node-name node1
cinc node list
```

This installs Cinc Client on the node, copies the certificates you trust to it,
registers it and does a first run. The node's SSH host key must already be in
your `known_hosts`.

To set a node up by hand instead, install Cinc Client on it, copy
`myorg-validator.pem` to `/etc/cinc/` and the server's certificate,
`/etc/cinc-server-ng/tls/server.crt`, to `/etc/cinc/trusted_certs/`, and write
`/etc/cinc/client.rb`:

```ruby
chef_server_url        'https://chef.example.com/organizations/myorg'
validation_client_name 'myorg-validator'
validation_key         '/etc/cinc/myorg-validator.pem'
```

Run `sudo cinc-client` on it. Delete the validator key from the node after that
first run.

## Files

| Path | What it is |
|---|---|
| `/etc/cinc-server-ng/cinc-server-ng.env` | Settings. Your changes are kept on upgrade. |
| `/etc/cinc-server-ng/tls/` | `server.crt` and `server.key`. |
| `/etc/cinc-server-ng/keys/pivotal.pem` | The superuser's private key, written by the server. |
| `/var/lib/cinc-server-ng/cinc.db` | All state: a SQLite database, with its `-wal` and `-shm` files. |

The service runs as the unprivileged user `cinc-server-ng`. Its log is in the
journal: `journalctl -u cinc-server-ng`.

## Changing settings

Edit `/etc/cinc-server-ng/cinc-server-ng.env`, which describes each setting, then
run `sudo systemctl restart cinc-server-ng`. Any flag in
`cinc-server-ng --help` can go in `CINC_SERVER_NG_OPTS`.

### Using your own certificate

Replace the generated pair, keeping the key readable by the service:

```sh
sudo install -m 0644 fullchain.pem /etc/cinc-server-ng/tls/server.crt
sudo install -m 0640 -g cinc-server-ng privkey.pem /etc/cinc-server-ng/tls/server.key
sudo systemctl reload cinc-server-ng
```

A reload drops no connections. Do the same after each renewal.

To terminate TLS at a proxy on the same host instead, see the settings for that
in the file above, and [DEPLOYMENT.md](DEPLOYMENT.md) for the proxy's side.

## Backups

Back up the database and `/etc/cinc-server-ng`. Don't copy
`cinc.db` from a running server: recent writes may only be in its `-wal` file.
With the `sqlite3` command installed, this makes a consistent copy:

```sh
sudo sqlite3 /var/lib/cinc-server-ng/cinc.db "VACUUM INTO '/root/cinc-backup.db'"
```

The database holds private keys and password hashes. To encrypt those in it and in
its backups, see "Encrypted credentials" in the [README](../README.md#persistence-and-storage).
Back up the storage key too, but somewhere else.

## Upgrading

Back up, then install the newer package the same way as the first. A running
service is restarted on the new version, and the database is migrated at that
start. Going back to an older version is possible only if that version still knows
how to use the migrated database; it refuses to start otherwise.

## Removing

`sudo apt remove cinc-server-ng` or `sudo dnf remove cinc-server-ng` stops the
service and leaves the data in `/var/lib/cinc-server-ng` and the keys and
certificates in `/etc/cinc-server-ng`. Delete those directories yourself if you
no longer need them.

## If it does not start

`journalctl -u cinc-server-ng -n 50` has the reason. The common ones:

- **`bind: address already in use`**: another program has port 443. Stop it, or
  set `CINC_SERVER_NG_OPTS="--addr :8443"` and add the port to the server URL in
  your profile.
- **`permission denied` on the TLS key**: run
  `sudo chgrp cinc-server-ng <key> && sudo chmod 640 <key>`.
- **A client says the certificate is not valid for the host name**: it was
  generated for another name. Delete both files in `/etc/cinc-server-ng/tls`,
  set the host name and restart the service. Then run `cinc config create` again
  on the workstation to trust the new certificate, and copy it to
  `/etc/cinc/trusted_certs/` on the nodes.
