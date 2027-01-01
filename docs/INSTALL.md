# Installing cinc-server-ng on Linux

This takes you from a fresh Debian, Ubuntu or Red Hat family machine to a
running server with an organization, a user and a first managed node. The packages are
tested on Debian 12 and 13, Ubuntu 22.04 and 24.04, and Rocky Linux 8, 9 and 10.

You need a machine for the server with port 443 free, and a workstation with
the [`cinc` command line](https://github.com/cinc-project/cinc-cli), v0.34.0 or
later ([how to install it](https://github.com/cinc-project/cinc-cli#install)).
Nodes and the workstation must be able to resolve the server's host name;
`chef.example.com` stands for it below.

## The short way

If you can log in to the server's machine over SSH, as root or as a user who can
run `sudo` without a password, run this on the workstation:

```sh
cinc server create root@chef.example.com
```

It asks for the names of an organization and a user, and whether you want the
[web console](https://github.com/cinc-project/cinc-console) too. Then it installs
the packages, opens the ports if a firewall is running on the machine, creates
the organization and the user, and makes a profile on the workstation that trusts
the server's certificate. If something goes wrong, fix it and run the same
command again.

Open port 443, and 8443 for the console, in your cloud provider's firewall
yourself. Then go on to [adding a node](#5-add-a-node). The console, if you chose
it, is at `https://chef.example.com:8443`.

Steps 1 to 4 do the same by hand, and step 7 adds the console.

## 1. Install the package

First set the machine's name (`sudo hostnamectl set-hostname chef.example.com`),
because the certificate generated in the next step is made out to it.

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

The packages are not GPG-signed. The checksum shows that the download is intact.
Releases after v0.29.0 also carry a signed statement that this repository's release
workflow built them, which the [GitHub CLI](https://cli.github.com) checks:

```sh
gh attestation verify "cinc-server-ng_${VERSION}_linux_amd64.deb" \
  --repo cinc-project/cinc-server-ng \
  --signer-workflow cinc-project/cinc-server-ng/.github/workflows/binaries.yml
```

## 2. Start the server

```sh
sudo systemctl enable --now cinc-server-ng
systemctl status cinc-server-ng
```

The server now answers on `https://chef.example.com`. The first start generates
a self-signed certificate and the key of the superuser, `pivotal`.

If a firewall is running, open the port: `sudo ufw allow 443/tcp`, or
`sudo firewall-cmd --permanent --add-service=https && sudo firewall-cmd --reload`.

## 3. Create an organization and a user

On the server, with your own names:

```sh
sudo cinc-server-ng setup --org myorg --user alice --email alice@example.com
```

It asks for a password for `alice`, which only the web console uses, and makes
`alice` an admin of `myorg` who may also create users and organizations. It
writes two private keys to the current directory, readable only by you:

- `alice.pem` signs in as `alice`.
- `myorg-validator.pem` lets new nodes register themselves. You need it only to
  set nodes up by hand. If you lose it, an admin can replace it, which stops the
  old one working:
  `cinc client reregister myorg-validator --key-file myorg-validator.pem`.

Then it prints the commands for the next step, filled in for your server. If it
stops halfway, run it again: it carries on, and never replaces a key.

If the server does not listen on port 443 with the packaged certificate, say so:
`--addr 127.0.0.1:8443`, or `--addr 127.0.0.1:8889 --tls-cert ""` behind a proxy
on the same host. `--url` sets the address to print for workstations, and
`cinc-server-ng setup --help` lists the rest.

## 4. Connect the cinc command line

Run what `setup` printed on the workstation. It looks like this:

```sh
mkdir -p ~/.cinc
scp you@chef.example.com:/home/you/alice.pem ~/.cinc/alice.pem
cinc config create \
  --server-url https://chef.example.com/organizations/myorg \
  --client-name alice --client-key ~/.cinc/alice.pem
cinc config validate
```

The server's certificate is self-signed, so `cinc` shows you its fingerprint and
asks whether to trust it. Answer `y` only if it is the one `setup` printed: a
different one means something is intercepting the connection. With a certificate
from a public CA there is no question.

Then delete `alice.pem` from the server.

### The superuser

The superuser, `pivotal`, has full control of the server. `setup` uses its key,
`/etc/cinc-server-ng/keys/pivotal.pem`, without it leaving the server, and
everyday work does not need it. A few things do, such as adding a user to an
organization without an invitation. For those, copy the key to your workstation,
treat it like a root password, and make a second profile:

```sh
ssh -t chef.example.com 'sudo install -m 0600 -o "$USER" /etc/cinc-server-ng/keys/pivotal.pem ~/pivotal.pem'
scp chef.example.com:pivotal.pem ~/.cinc/pivotal.pem
ssh chef.example.com rm pivotal.pem
cinc config create --profile pivotal \
  --server-url https://chef.example.com/organizations/myorg \
  --client-name pivotal --client-key ~/.cinc/pivotal.pem
```

With it, this adds another user. Without the last command they are an ordinary
member rather than an admin:

```sh
cinc user create bob --email bob@example.com --key-file bob.pem --profile pivotal
cinc org member add bob --profile pivotal
cinc group member add admins bob --profile pivotal
```

## 5. Add a node

From the workstation, over SSH. The node needs `curl`, and `<user>` must be able
to run `sudo` there without a password:

```sh
cinc node bootstrap node1.example.com --ssh-user <user> --node-name node1 \
  --interval 30m
cinc node status
```

This installs Cinc Client on the node, copies the certificates you trust to it,
registers it, does a first run and sets up a systemd timer that runs Cinc Client
every 30 minutes. It prints each step, and usually takes less than a minute.
`cinc node status` shows when each node last ran.

It logs in with your SSH agent or a key in `~/.ssh`, as `ssh` does; name another
with `--ssh-identity-file`. The first time you connect to a machine, it shows you
the host key and asks whether to trust it.

If something is wrong, it says what, and you can fix that and run the same
command again. You can also do that after stopping it with Ctrl-C.

For a Windows node, pass `--winrm-user Administrator` instead of `--ssh-user`. It
then connects over WinRM, asks for the password, and `--interval` sets up a
scheduled task. On a network you don't trust, add `--winrm-ssl`: see [the cinc
guide](https://github.com/cinc-project/cinc-cli/blob/main/docs/README.md).

To set a node up by hand instead, install Cinc Client on it, copy
`myorg-validator.pem` to `/etc/cinc/` and the server's certificate,
`/etc/cinc-server-ng/tls/server.crt`, to `/etc/cinc/trusted_certs/`, and write
`/etc/cinc/client.rb`:

```ruby
chef_server_url        'https://chef.example.com/organizations/myorg'
validation_client_name 'myorg-validator'
validation_key         '/etc/cinc/myorg-validator.pem'
authentication_protocol_version '1.3'
```

The last line makes the node sign its requests with SHA-256 instead of SHA-1.

Run `sudo cinc-client` on it. It does not run again by itself: see the timer in
the next step. Delete the validator key from the node after that
first run. The node is named after its fully qualified host name; to choose
another, add `node_name 'node1'` to `client.rb` before the first run.

## 6. Manage the node

The node checks in, but has nothing to do yet. This cookbook has it write a file.
On the workstation:

```sh
mkdir -p cookbooks/base/recipes
cat > cookbooks/base/metadata.rb <<'EOF'
name 'base'
version '0.1.0'
EOF
cat > cookbooks/base/recipes/default.rb <<'EOF'
file '/etc/motd' do
  content "Managed by Cinc\n"
end
EOF
```

Upload it and add it to the node's run-list. The node applies it at its next run,
or right away with the last command:

```sh
cinc cookbook upload cookbooks/base
cinc node run-list add node1 'recipe[base]'
cinc node run node1 --ssh-user <user>
```

From now on the node picks up changes by itself: raise the version in
`metadata.rb`, upload again, and it applies them at its next run.

To manage the schedule from the cookbook too, add this to the recipe. It takes over
the timer `--interval` made, and creates one on a node that has none:

```ruby
chef_client_systemd_timer 'cinc-client' do
  interval '30min'
end
```

**With a Policyfile** instead of a run-list, put this `Policyfile.rb` beside
`cookbooks`:

```ruby
name 'base'
default_source :supermarket
run_list 'base::default'
cookbook 'base', path: 'cookbooks/base'
```

Lock it and push it to a policy group, then bootstrap new nodes into the group:

```sh
cinc policy install
cinc policy push prod
cinc node bootstrap node2.example.com --ssh-user <user> --node-name node2 \
  --interval 30m --policy-name base --policy-group prod
```

To move a node you already have, run `cinc node policy-set node1 prod base`.

## 7. Add the web console (optional)

[cinc-console](https://github.com/cinc-project/cinc-console) is a separate web
application. Its package, v0.19.1 or later, goes on the server's machine and finds
the server's address, certificate and key by itself. Follow [its package
guide](https://github.com/cinc-project/cinc-console/blob/main/docs/PACKAGES.md),
and log in as `alice` with the password from step 3.

### On another machine

There, run it with [Docker
Compose](https://github.com/cinc-project/cinc-console/blob/main/deploy/compose/README.md).
It needs a key that lets it act for the users who log in. The server generated one
at its first start, in `/etc/cinc-server-ng/webui`, and trusts its public half.
Copy the private half, `webui_priv.pem`, which only root can read, to the
console's machine. Then delete it from the server, unless a console runs there
too: whoever has it can act as any user.

A server first installed with v0.27.0 or older has no such key: its console signs
with `pivotal`'s, or with one you named with `--webui-key`, and an upgrade leaves
that as it is. To give it one, generate a pair and install the public half:

```sh
openssl genrsa -traditional -out webui_priv.pem 2048
openssl rsa -in webui_priv.pem -pubout -out webui_pub.pem
sudo install -m 0644 webui_pub.pem /etc/cinc-server-ng/webui_pub.pem
```

In `/etc/cinc-server-ng/cinc-server-ng.env`, set the flag below, beside any others
you have there, and run `sudo systemctl restart cinc-server-ng`. A key named this
way is used instead of the generated one on any server:

```sh
CINC_SERVER_NG_OPTS="--webui-key /etc/cinc-server-ng/webui_pub.pem"
```

Give the console `webui_priv.pem` as above. It also needs a copy of
`/etc/cinc-server-ng/tls/server.crt`, unless you use a certificate from a public
CA.

### If the console refuses the right password

Look at `journalctl -u cinc-server-ng` for `web UI signature did not verify`: the
console's private key does not match the server's public one.

## Files

| Path | What it is |
|---|---|
| `/etc/cinc-server-ng/cinc-server-ng.env` | Settings. Your changes are kept on upgrade. |
| `/etc/cinc-server-ng/tls/` | `server.crt` and `server.key`. |
| `/etc/cinc-server-ng/keys/pivotal.pem` | The superuser's private key, written by the server. |
| `/etc/cinc-server-ng/webui/` | The web console's key pair, generated at the first start of a new installation, and the setting that uses it. |
| `/etc/cinc-server-ng/webui_pub.pem` | A console key of your own, if you added one in step 7. |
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
sudo sh -c "umask 077 && sqlite3 /var/lib/cinc-server-ng/cinc.db \"VACUUM INTO '/root/cinc-backup.db'\""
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
