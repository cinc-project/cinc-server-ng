#!/bin/sh
set -e

if ! getent group cinc-server-ng >/dev/null; then
  groupadd --system cinc-server-ng
fi
if ! getent passwd cinc-server-ng >/dev/null; then
  useradd --system --gid cinc-server-ng --no-create-home \
    --home-dir /var/lib/cinc-server-ng --shell /usr/sbin/nologin \
    --comment "cinc-server-ng service" cinc-server-ng
fi
# Lets the service read its private key; nobody else but root can.
chgrp cinc-server-ng /etc/cinc-server-ng/tls
# The service writes the admin key here.
chown cinc-server-ng:cinc-server-ng /etc/cinc-server-ng/keys

# Skipped where systemd is not running, such as a container image build. The
# service is left disabled on a first install; on an upgrade, try-restart moves
# a running one to the new binary.
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  systemctl try-restart cinc-server-ng.service || true
fi

# dpkg passes "configure" and the previously configured version, if any; rpm
# passes how many versions are now installed.
if { [ "$1" = configure ] && [ -z "$2" ]; } || [ "$1" = 1 ]; then
  # Lets the first start generate a webui key. Not generated here, or every
  # machine cloned from an image with the package in it would share one.
  : >/etc/cinc-server-ng/webui/.first-install
  cat <<'MESSAGE'

cinc-server-ng is installed. To get started:

  1. Start the server, now and at every boot:

       sudo systemctl enable --now cinc-server-ng

     It listens on https://<this host>:443, with a self-signed certificate
     until you add your own in /etc/cinc-server-ng/tls.

  2. Set up the cinc command line on your workstation with the admin user
     "pivotal", whose key is:

       /etc/cinc-server-ng/keys/pivotal.pem

  3. Create your first organization from there:

       cinc org create myorg "My Organization" --filename myorg-validator.pem

Settings:  /etc/cinc-server-ng/cinc-server-ng.env
Logs:      journalctl -u cinc-server-ng
Guide:     https://github.com/cinc-project/cinc-server-ng/blob/main/docs/INSTALL.md

MESSAGE
fi
