# Installing cinc-server-ng on Linux

This takes you from a fresh Debian, Ubuntu or Red Hat family machine to a
running server with an organization, a user and a first node. The packages are
tested on Debian 12 and 13, Ubuntu 22.04 and 24.04, and Rocky Linux 8, 9 and 10.

You need a machine for the server with port 443 free, and a workstation with
`knife` ([Cinc Workstation](https://cinc.sh/start/workstation/) or Chef
Workstation). Nodes and the workstation must be able to resolve the server's
host name; `chef.example.com` stands for it below. Set that name on the server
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

## 3. Connect knife

Copy the contents of `/etc/cinc-server-ng/keys/pivotal.pem` from the server
(only root can read it there) to `~/.cinc/pivotal.pem` on your workstation, and
`chmod 600` it. It has full control of the server, so treat it like a root
password. Then create `~/.cinc/credentials` (`~/.chef/` for Chef Workstation):

```toml
[default]
client_name     = "pivotal"
client_key      = "/home/you/.cinc/pivotal.pem"
chef_server_url = "https://chef.example.com/organizations/myorg"
```

Trust the self-signed certificate, and check the connection:

```sh
knife ssl fetch
knife ssl check
```

`knife ssl fetch` trusts whatever answers. To be sure it is your server, compare
the output of `openssl x509 -noout -fingerprint -sha256 -in <file>` for the file
it saved with that for `/etc/cinc-server-ng/tls/server.crt` on the server.

## 4. Create an organization and a user

```sh
knife org create myorg "My Organization" -f myorg-validator.pem
knife user create alice --email alice@example.com --password '<password>' -f alice.pem
knife org user add myorg alice --admin
```

`myorg-validator.pem` lets new nodes register themselves. For everyday work, put
`alice` and the path of `alice.pem` in `~/.cinc/credentials` in place of
`pivotal`.

## 5. Add a node

From the workstation, over SSH:

```sh
knife bootstrap node1.example.com -U <ssh-user> --sudo -N node1
```

This copies the certificates you trusted in step 3 to the node. To set a node up
by hand instead, install Cinc Client on it, copy `myorg-validator.pem` to
`/etc/cinc/` and the certificate to `/etc/cinc/trusted_certs/`, and write
`/etc/cinc/client.rb`:

```ruby
chef_server_url        'https://chef.example.com/organizations/myorg'
validation_client_name 'myorg-validator'
validation_key         '/etc/cinc/myorg-validator.pem'
```

Run `sudo cinc-client` on it, then `knife node list` shows it. Delete the
validator key from the node after that first run.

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

## Upgrading

Back up, then install the newer package the same way as the first. A running
service is restarted on the new version, and the database is migrated at that
start. Going back to an older version on a migrated database is not supported.

## Removing

`sudo apt remove cinc-server-ng` or `sudo dnf remove cinc-server-ng` stops the
service and leaves the data in `/var/lib/cinc-server-ng` and the keys and
certificates in `/etc/cinc-server-ng`. Delete those directories yourself if you
no longer need them.

## If it does not start

`journalctl -u cinc-server-ng -n 50` has the reason. The common ones:

- **`bind: address already in use`**: another program has port 443. Stop it, or
  set `CINC_SERVER_NG_OPTS="--addr :8443"` and add the port to `chef_server_url`.
- **`permission denied` on the TLS key**: run
  `sudo chgrp cinc-server-ng <key> && sudo chmod 640 <key>`.
- **knife reports a host name mismatch**: the certificate was generated for
  another name. Delete both files in `/etc/cinc-server-ng/tls`, set the host
  name, restart the service, and run `knife ssl fetch` again.
