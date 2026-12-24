#!/bin/sh
set -e

# The database in /var/lib/cinc-server-ng, the keys in /etc/cinc-server-ng and
# the user that owns them are left in place, even on a purge.
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
fi
